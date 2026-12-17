//! Atomic generation hot-reload (`shared/current` -> `gen-<N>/`) and
//! `state/selection.bin` persistence restoration (SPEC §5.7, §5.8).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use aether_rules::RuleMatcher;
use aether_runtime::{RuntimeProfile, decode_runtime_profile, decode_selection_state};

use crate::EngineError;

/// A validated, immutable pair of `runtime.bin` + `rules.arule` for generation `N`.
pub struct LoadedGeneration {
    pub generation: u64,
    pub profile: RuntimeProfile,
    pub matcher: RuleMatcher,
    /// `gen-<N>/` on disk; Map Local and script files live under it.
    /// `None` for generations built in memory (tests).
    pub dir: Option<PathBuf>,
}

/// Holds the active [`LoadedGeneration`] behind an atomic pointer swap.
///
/// On any validation failure during [`Self::reload`], the previously active
/// generation remains untouched and continues serving traffic (SPEC §5.7).
#[derive(Default)]
pub struct GenerationStore {
    active: RwLock<Option<Arc<LoadedGeneration>>>,
}

impl GenerationStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned `Arc` to the currently active generation (non-blocking).
    #[must_use]
    pub fn current(&self) -> Option<Arc<LoadedGeneration>> {
        self.active.read().ok().and_then(|g| g.clone())
    }

    /// Reads `shared_dir/current`, loads and validates `runtime.bin` + `rules.arule`
    /// with matching `generation`, and atomically swaps it in.
    ///
    /// If any step fails, the old generation stays active and the error is returned.
    pub fn reload(
        &self,
        shared_dir: &Path,
        expected_generation: Option<u64>,
    ) -> Result<u64, EngineError> {
        let loaded = load_generation_from_dir(shared_dir, expected_generation)?;
        let generation = loaded.generation;
        if let Ok(mut guard) = self.active.write() {
            *guard = Some(Arc::new(loaded));
        }
        Ok(generation)
    }
}

/// Loads and validates `shared_dir/<current>/{runtime.bin, rules.arule}`.
pub fn load_generation_from_dir(
    shared_dir: &Path,
    expected_generation: Option<u64>,
) -> Result<LoadedGeneration, EngineError> {
    let current_text = std::fs::read_to_string(shared_dir.join("current"))?;
    let gen_dir_name = current_text.trim();
    if gen_dir_name.is_empty()
        || gen_dir_name.contains('/')
        || gen_dir_name.contains('\\')
        || gen_dir_name.contains("..")
    {
        return Err(EngineError::InvalidCurrentPointer(gen_dir_name.to_string()));
    }

    let gen_dir = shared_dir.join(gen_dir_name);
    let runtime_bytes = std::fs::read(gen_dir.join("runtime.bin"))?;
    let profile = decode_runtime_profile(&runtime_bytes)?;

    if let Some(exp) = expected_generation
        && profile.generation != exp
    {
        return Err(EngineError::GenerationMismatch {
            expected: exp,
            found: profile.generation,
        });
    }

    // Schema 5 (ADR-0024): every referenced script / Map Local file must be
    // present with the hash the generation names, or the old generation stays.
    if let Some(http) = &profile.http {
        verify_gen_files(&gen_dir, http)?;
    }

    // RuleMatcher::from_file verifies full ARULE §7 + matching generation!
    let matcher = RuleMatcher::from_file(gen_dir.join("rules.arule"), Some(profile.generation))?;

    Ok(LoadedGeneration {
        generation: profile.generation,
        profile,
        matcher,
        dir: Some(gen_dir),
    })
}

/// Checks that every file `http` references exists under `gen_dir` with the
/// SHA-256 it is named by. Files are hashed in a stream, never held whole.
pub(crate) fn verify_gen_files(
    gen_dir: &Path,
    http: &aether_runtime::HttpEngineConfig,
) -> Result<(), EngineError> {
    use sha2::{Digest, Sha256};

    for (dir, sha) in http.referenced_files() {
        let Some(rel) = aether_runtime::gen_file_rel_path(dir, sha) else {
            return Err(EngineError::GenerationFile(format!(
                "invalid reference {sha:?}"
            )));
        };
        let mut file = std::fs::File::open(gen_dir.join(&rel))
            .map_err(|e| EngineError::GenerationFile(format!("{rel}: {e}")))?;
        let mut hasher = Sha256::new();
        std::io::copy(&mut file, &mut hasher)
            .map_err(|e| EngineError::GenerationFile(format!("{rel}: {e}")))?;
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        if hex != sha {
            return Err(EngineError::GenerationFile(format!(
                "{rel}: content does not match its hash"
            )));
        }
    }
    Ok(())
}

/// `(generation, network epoch)` and the selections computed for it.
type Overlay = (Option<(u64, u64)>, HashMap<String, String>);

/// In-memory manual selection map restored from `shared/state/selection.bin` (SPEC §5.8).
#[derive(Debug, Default)]
pub struct SelectionStore {
    selections: RwLock<HashMap<String, String>>,
    /// Selections forced by the current network policy (ADR-0019), consulted
    /// before the manual ones; tagged with the `(generation, network epoch)`
    /// they were computed for.
    overlay: RwLock<Overlay>,
}

impl SelectionStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores selections from `shared_dir/state/selection.bin`, silently
    /// ignoring any node ID that does not exist in `profile` (SPEC §5.8).
    pub fn restore_from_shared_dir(&self, shared_dir: &Path, profile: &RuntimeProfile) {
        let path = shared_dir.join("state").join("selection.bin");
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        let Ok(state) = decode_selection_state(&bytes) else {
            return;
        };

        let valid_nodes: HashSet<&str> = profile.nodes.iter().map(|n| n.id.as_str()).collect();
        let valid_groups: HashSet<&str> = profile.groups.iter().map(|g| g.id.as_str()).collect();

        if let Ok(mut guard) = self.selections.write() {
            guard.clear();
            for (group_id, node_id) in state.selections {
                if valid_groups.contains(group_id.as_str())
                    && valid_nodes.contains(node_id.as_str())
                {
                    guard.insert(group_id, node_id);
                }
            }
        }
    }

    /// Updates a manual group selection immediately (called on IPC `SelectNode`).
    pub fn select(&self, group_id: String, node_id: String) {
        if let Ok(mut guard) = self.selections.write() {
            guard.insert(group_id, node_id);
        }
    }

    /// Returns the selected member for `group_id`: the network policy's
    /// choice first, then the manual one.
    #[must_use]
    pub fn selected(&self, group_id: &str) -> Option<String> {
        if let Ok(o) = self.overlay.read()
            && let Some(id) = o.1.get(group_id)
        {
            return Some(id.clone());
        }
        self.selections
            .read()
            .ok()
            .and_then(|g| g.get(group_id).cloned())
    }

    /// Replaces the network-policy overlay (M4.14, ADR-0019).
    pub fn set_overlay(&self, key: (u64, u64), overlay: HashMap<String, String>) {
        if let Ok(mut o) = self.overlay.write() {
            *o = (Some(key), overlay);
        }
    }

    /// The `(generation, network epoch)` the overlay was computed for.
    #[must_use]
    pub fn overlay_key(&self) -> Option<(u64, u64)> {
        self.overlay.read().ok().and_then(|o| o.0)
    }
}

#[cfg(test)]
mod gen_file_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use aether_runtime::{HttpEngineConfig, HttpScript, HttpScriptKind, HttpScriptOrigin};
    use sha2::{Digest, Sha256};

    fn hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn with_script(sha: String) -> HttpEngineConfig {
        HttpEngineConfig {
            scripts: vec![HttpScript {
                name: "fixture".into(),
                kind: HttpScriptKind::Generic,
                pattern: None,
                sha256: sha,
                requires_body: false,
                binary_body_mode: false,
                max_size: 0,
                timeout_ms: 1000,
                argument: None,
                origin: HttpScriptOrigin::Loon,
                cron: None,
            }],
            ..HttpEngineConfig::default()
        }
    }

    #[test]
    fn present_missing_and_tampered_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("aether-genfiles-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        let js = b"$done({})";
        let sha = hex(js);
        let http = with_script(sha.clone());

        // Missing.
        assert!(matches!(
            verify_gen_files(&dir, &http),
            Err(EngineError::GenerationFile(_))
        ));
        // Present and matching.
        std::fs::write(dir.join(format!("scripts/{sha}.js")), js).unwrap();
        verify_gen_files(&dir, &http).unwrap();
        // Tampered.
        std::fs::write(dir.join(format!("scripts/{sha}.js")), b"$done({x:1})").unwrap();
        assert!(matches!(
            verify_gen_files(&dir, &http),
            Err(EngineError::GenerationFile(_))
        ));
        // Not a hash: never turned into a path.
        assert!(verify_gen_files(&dir, &with_script("../x".into())).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

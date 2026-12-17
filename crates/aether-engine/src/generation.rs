//! Atomic generation hot-reload (`shared/current` -> `gen-<N>/`) and
//! `state/selection.bin` persistence restoration (SPEC §5.7, §5.8).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock};

use aether_rules::RuleMatcher;
use aether_runtime::{RuntimeProfile, decode_runtime_profile, decode_selection_state};

use crate::EngineError;

/// A validated, immutable pair of `runtime.bin` + `rules.arule` for generation `N`.
pub struct LoadedGeneration {
    pub generation: u64,
    pub profile: RuntimeProfile,
    pub matcher: RuleMatcher,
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

    // RuleMatcher::from_file verifies full ARULE §7 + matching generation!
    let matcher = RuleMatcher::from_file(gen_dir.join("rules.arule"), Some(profile.generation))?;

    Ok(LoadedGeneration {
        generation: profile.generation,
        profile,
        matcher,
    })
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

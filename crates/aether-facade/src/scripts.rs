//! Script entries of the active configuration (M4.15 T10, ADR-0023 /
//! ADR-0024).
//!
//! The entries come from the `[Script]` / `[task_local]` / `script-*` lines
//! of the compiled profile and of the active `.conf` (when that is a
//! different document). Bodies are downloaded by the control plane, kept in
//! storage with their SHA-256, refreshed on the entry's
//! `script-update-interval`, and published with the generation as
//! `scripts/<sha256>.js`.
//!
//! Downloads never run while the control-plane lock is held: the facade
//! asks [`due_downloads`] under the lock, fetches without it, then stores
//! the results with [`store_downloads`] and compiles. A compile only reads
//! stored bodies; an entry whose body was never downloaded is left out of
//! the generation (with a warning) and the rest still publish.

use std::collections::{BTreeMap, HashMap, HashSet};

use aether_ir::http::{HttpWarning, IrHttpConfig, parse_http_sections, to_http_engine_config};
use aether_ir::script::{IrScript, limits};
use aether_runtime::HttpEngineConfig;
use aether_storage::{Storage, StoredScriptFile};

use crate::control_plane_impl::ControlPlaneState;
use crate::gen_files::sha256_hex;

/// After a failed download, wait this long before trying the URL again.
pub(crate) const RETRY_AFTER_FAILURE_MS: i64 = 10 * 60 * 1000;

/// Script entries of the profile being compiled and of the active config
/// (if distinct), in that order. Names stay unique across both documents.
pub(crate) fn collect(state: &ControlPlaneState, profile_id: &str) -> Vec<IrScript> {
    let Some(store) = &state.storage else {
        return Vec::new();
    };
    let mut ids = vec![profile_id];
    if let Some(cfg) = state.active_config_id.as_deref()
        && cfg != profile_id
    {
        ids.push(cfg);
    }
    let mut out: Vec<IrScript> = Vec::new();
    for id in ids {
        let Ok(Some(sub)) = store.load_subscription(id) else {
            continue;
        };
        let Some(flavor) = aether_ir::http_flavor_of(&sub.raw_content) else {
            continue;
        };
        for mut s in parse_http_sections(&sub.raw_content, flavor).scripts {
            s.name = unique_name(&out, &s.name);
            out.push(s);
        }
    }
    out
}

fn unique_name(taken: &[IrScript], base: &str) -> String {
    let used = |n: &str| taken.iter().any(|s| s.name == n);
    if !used(base) {
        return base.to_string();
    }
    let mut i = 2u32;
    loop {
        let candidate = format!("{base} {i}");
        if !used(&candidate) {
            return candidate;
        }
        i = i.saturating_add(1);
    }
}

/// URLs whose body should be (re)downloaded now: never downloaded, or past
/// the shortest `script-update-interval` among the entries that use it.
/// After a failure a URL waits [`RETRY_AFTER_FAILURE_MS`].
pub(crate) fn due_downloads(store: &Storage, entries: &[IrScript], now_ms: i64) -> Vec<String> {
    let mut interval_s: BTreeMap<&str, u32> = BTreeMap::new();
    for e in entries.iter().filter(|e| e.enabled) {
        let i = e
            .update_interval_s
            .unwrap_or(limits::DEFAULT_UPDATE_INTERVAL_S);
        interval_s
            .entry(e.script_path.as_str())
            .and_modify(|v| *v = (*v).min(i))
            .or_insert(i);
    }
    interval_s
        .into_iter()
        .filter(|(url, interval)| match store.load_script_file(url) {
            Ok(Some(f)) => {
                let stale = now_ms >= f.fetched_at_ms.saturating_add(i64::from(*interval) * 1000);
                let backing_off = f.last_error.is_some()
                    && now_ms < f.checked_at_ms.saturating_add(RETRY_AFTER_FAILURE_MS);
                stale && !backing_off
            }
            _ => true,
        })
        .map(|(url, _)| url.to_string())
        .collect()
}

/// Stores download results: a body replaces the kept one; a failure is
/// recorded and the kept body (if any) stays in use.
pub(crate) fn store_downloads(
    store: &Storage,
    results: Vec<(String, Result<Vec<u8>, String>)>,
    now_ms: i64,
) {
    for (url, res) in results {
        match res {
            Ok(body) => {
                let _ = store.save_script_file(&StoredScriptFile {
                    url,
                    sha256: sha256_hex(&body),
                    body,
                    fetched_at_ms: now_ms,
                    checked_at_ms: now_ms,
                    last_error: None,
                });
            }
            Err(why) => {
                let _ = store.mark_script_file_failed(&url, now_ms, &why);
            }
        }
    }
}

/// The generation's script section and the bodies it references. Entries
/// without a stored body are left out, with a warning.
pub(crate) fn engine_config(
    store: &Storage,
    entries: Vec<IrScript>,
) -> (Option<HttpEngineConfig>, Vec<Vec<u8>>, Vec<HttpWarning>) {
    if entries.is_empty() {
        return (None, Vec::new(), Vec::new());
    }
    let urls: HashSet<&str> = entries.iter().map(|e| e.script_path.as_str()).collect();
    let stored: HashMap<String, StoredScriptFile> = urls
        .into_iter()
        .filter_map(|u| store.load_script_file(u).ok().flatten())
        // A body edited outside the app no longer matches its hash.
        .filter(|f| sha256_hex(&f.body) == f.sha256)
        .map(|f| (f.url.clone(), f))
        .collect();
    let cfg = IrHttpConfig {
        scripts: entries,
        ..IrHttpConfig::default()
    };
    let resolve = |u: &str| stored.get(u).map(|f| f.sha256.clone());
    let (http, warnings) = to_http_engine_config(&cfg, "profile", &resolve);
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    if let Some(h) = &http {
        for s in &h.scripts {
            if seen.insert(s.sha256.as_str())
                && let Some(f) = stored.values().find(|f| f.sha256 == s.sha256)
            {
                bodies.push(f.body.clone());
            }
        }
    }
    (http, bodies, warnings)
}

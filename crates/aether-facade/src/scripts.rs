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
use std::time::Instant;

use aether_ir::http::{
    HttpFlavor, HttpWarning, IrHttpConfig, parse_http_sections, to_http_engine_config,
};
use aether_ir::script::{IrScript, IrScriptKind, limits};
use aether_runtime::HttpEngineConfig;
use aether_script::{
    ScriptAction, ScriptEngine, ScriptFlavor, ScriptHost, ScriptInput, ScriptKind, ScriptRequest,
    ScriptResponse,
};
use aether_storage::{LogRedactor, Storage, StoredScriptFile};
use serde::{Deserialize, Serialize};

use crate::control_plane_impl::ControlPlaneState;
use crate::gen_files::sha256_hex;
use crate::{AetherError, ErrorCode, ScriptRunResult, ScriptTestInput, ScriptView};

/// After a failed download, wait this long before trying the URL again.
pub(crate) const RETRY_AFTER_FAILURE_MS: i64 = 10 * 60 * 1000;

const OVERRIDES_KEY: &str = "script_overrides_v1";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ScriptOverride {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub argument: Option<String>,
}

pub(crate) fn load_overrides(store: &Storage) -> HashMap<String, ScriptOverride> {
    store
        .get_setting(OVERRIDES_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub(crate) fn save_overrides(
    store: &Storage,
    overrides: &HashMap<String, ScriptOverride>,
) -> Result<(), AetherError> {
    let json = serde_json::to_string(overrides)
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), false))?;
    store
        .set_setting(OVERRIDES_KEY, &json)
        .map_err(|e| AetherError::new(ErrorCode::StorageError, e.to_string(), true))
}

pub(crate) fn set_enabled(
    store: &Storage,
    script_name: &str,
    enabled: bool,
) -> Result<(), AetherError> {
    let mut map = load_overrides(store);
    map.entry(script_name.to_string()).or_default().enabled = Some(enabled);
    save_overrides(store, &map)
}

pub(crate) fn set_argument(
    store: &Storage,
    script_name: &str,
    argument: Option<&str>,
) -> Result<(), AetherError> {
    let mut map = load_overrides(store);
    let cleaned = argument.map(str::trim).filter(|s| !s.is_empty());
    if let Some(arg) = cleaned {
        if arg.len() > limits::MAX_ARGUMENT_BYTES {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "script argument exceeds 4 KiB limit",
                false,
            ));
        }
        map.entry(script_name.to_string()).or_default().argument = Some(arg.to_string());
    } else if let Some(entry) = map.get_mut(script_name) {
        entry.argument = None;
    }
    save_overrides(store, &map)
}

/// Script entries of enabled modules (in `position` order), followed by the
/// profile being compiled and the active config (if distinct). Names stay
/// unique across all documents. User enable/argument overrides are applied here.
pub(crate) fn collect(state: &ControlPlaneState, profile_id: &str) -> Vec<IrScript> {
    let Some(store) = &state.storage else {
        return Vec::new();
    };
    let overrides = load_overrides(store);
    let mut out: Vec<IrScript> = Vec::new();

    // 1. Enabled modules first (ADR-0025 §4: user → modules → active config).
    for mut s in crate::modules::collect_enabled_scripts(store) {
        s.name = unique_name(&out, &s.name);
        if let Some(ov) = overrides.get(&s.name) {
            if let Some(en) = ov.enabled {
                s.enabled = en;
            }
            if let Some(arg) = &ov.argument {
                s.argument = Some(arg.clone());
            }
        }
        out.push(s);
    }

    // 2. Profile and active config.
    let mut ids = vec![profile_id];
    if let Some(cfg) = state.active_config_id.as_deref()
        && cfg != profile_id
    {
        ids.push(cfg);
    }
    for id in ids {
        let Ok(Some(sub)) = store.load_subscription(id) else {
            continue;
        };
        let Some(flavor) = aether_ir::http_flavor_of(&sub.raw_content) else {
            continue;
        };
        for mut s in parse_http_sections(&sub.raw_content, flavor).scripts {
            s.name = unique_name(&out, &s.name);
            if let Some(ov) = overrides.get(&s.name) {
                if let Some(en) = ov.enabled {
                    s.enabled = en;
                }
                if let Some(arg) = &ov.argument {
                    s.argument = Some(arg.clone());
                }
            }
            out.push(s);
        }
    }
    out
}

fn kind_label(kind: IrScriptKind) -> &'static str {
    match kind {
        IrScriptKind::HttpRequest => "http-request",
        IrScriptKind::HttpResponse => "http-response",
        IrScriptKind::Cron => "cron",
        IrScriptKind::Generic => "generic",
    }
}

fn origin_label(origin: HttpFlavor) -> &'static str {
    match origin {
        HttpFlavor::Surge => "Surge",
        HttpFlavor::QuantumultX => "Quantumult X",
        HttpFlavor::Loon => "Loon",
    }
}

fn script_flavor(origin: HttpFlavor) -> ScriptFlavor {
    match origin {
        HttpFlavor::Surge => ScriptFlavor::Surge,
        HttpFlavor::QuantumultX => ScriptFlavor::QuantumultX,
        HttpFlavor::Loon => ScriptFlavor::Loon,
    }
}

/// Builds UI views for every script in the active profile + active config.
pub(crate) fn list_views(state: &ControlPlaneState, profile_id: &str) -> Vec<ScriptView> {
    let Some(store) = &state.storage else {
        return Vec::new();
    };
    let entries = collect(state, profile_id);
    entries
        .into_iter()
        .map(|s| {
            let file = store.load_script_file(&s.script_path).ok().flatten();
            let valid_file = file
                .as_ref()
                .filter(|f| !f.body.is_empty() && sha256_hex(&f.body) == f.sha256);
            ScriptView {
                name: s.name,
                kind: kind_label(s.kind).to_string(),
                origin: origin_label(s.origin).to_string(),
                pattern: s.pattern,
                cron: s.cron,
                script_url: s.script_path,
                enabled: s.enabled,
                argument: s.argument,
                requires_body: s.requires_body,
                timeout_s: s.timeout_s.unwrap_or(limits::DEFAULT_TIMEOUT_S),
                max_size: s.max_size.unwrap_or(limits::DEFAULT_MAX_SIZE),
                downloaded: valid_file.is_some(),
                sha256: valid_file.map(|f| f.sha256.clone()),
                last_error: file.as_ref().and_then(|f| f.last_error.clone()),
                fetched_at_ms: valid_file.map_or(0, |f| f.fetched_at_ms),
            }
        })
        .collect()
}

/// Runs a stored script offline in the control plane with sample input (M4.15 T13).
pub(crate) fn dry_run(
    state: &ControlPlaneState,
    profile_id: &str,
    input: &ScriptTestInput,
) -> Result<ScriptRunResult, AetherError> {
    let Some(store) = &state.storage else {
        return Err(AetherError::new(
            ErrorCode::StorageError,
            "storage unavailable",
            false,
        ));
    };
    let entries = collect(state, profile_id);
    let Some(entry) = entries.into_iter().find(|s| s.name == input.script_name) else {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            format!("script not found: {}", input.script_name),
            false,
        ));
    };
    let Some(file) = store
        .load_script_file(&entry.script_path)
        .ok()
        .flatten()
        .filter(|f| !f.body.is_empty() && sha256_hex(&f.body) == f.sha256)
    else {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "script body not downloaded yet; refresh scripts first",
            true,
        ));
    };
    let source = String::from_utf8(file.body).map_err(|_| {
        AetherError::new(
            ErrorCode::ParseFailed,
            "script body is not valid UTF-8",
            false,
        )
    })?;

    let headers: Vec<(String, String)> = input
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();
    let method = if input.method.trim().is_empty() {
        "GET".to_string()
    } else {
        input.method.trim().to_ascii_uppercase()
    };
    let url = if input.url.trim().is_empty() {
        "https://example.com/".to_string()
    } else {
        input.url.trim().to_string()
    };
    let body_bytes = input.body.as_ref().map(|s| s.as_bytes().to_vec());
    let flavor = script_flavor(entry.origin);
    let arg = input
        .argument
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(entry.argument);

    let script_input = match entry.kind {
        IrScriptKind::HttpRequest => ScriptInput {
            name: entry.name.clone(),
            kind: ScriptKind::Request,
            flavor,
            source,
            argument: arg,
            timeout_ms: Some(entry.timeout_s.unwrap_or(limits::DEFAULT_TIMEOUT_S) * 1000),
            binary_body: entry.binary_body_mode,
            request: Some(ScriptRequest {
                url,
                method,
                headers,
                body: body_bytes,
            }),
            response: None,
        },
        IrScriptKind::HttpResponse => ScriptInput {
            name: entry.name.clone(),
            kind: ScriptKind::Response,
            flavor,
            source,
            argument: arg,
            timeout_ms: Some(entry.timeout_s.unwrap_or(limits::DEFAULT_TIMEOUT_S) * 1000),
            binary_body: entry.binary_body_mode,
            request: Some(ScriptRequest {
                url,
                method,
                headers: Vec::new(),
                body: None,
            }),
            response: Some(ScriptResponse {
                status: if input.status == 0 { 200 } else { input.status },
                headers,
                body: body_bytes,
            }),
        },
        IrScriptKind::Cron | IrScriptKind::Generic => {
            let mut si = ScriptInput::cron(entry.name.clone(), source, flavor);
            si.argument = arg;
            si.timeout_ms = Some(entry.timeout_s.unwrap_or(limits::DEFAULT_TIMEOUT_S) * 1000);
            si
        }
    };

    let engine = ScriptEngine::new(ScriptHost::offline());
    let started = Instant::now();
    let res = engine.run(script_input);
    let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    engine.shutdown();

    match res {
        Ok(out) => {
            let (outcome, summary) = match out.action {
                ScriptAction::Pass => (
                    if out.done_called { "ok" } else { "pass" }.to_string(),
                    Some("未修改请求或响应".to_string()),
                ),
                ScriptAction::Request(chg) => {
                    let mut parts = Vec::new();
                    if let Some(u) = chg.url {
                        parts.push(format!("URL → {}", LogRedactor::redact(&u)));
                    }
                    if let Some(m) = chg.method {
                        parts.push(format!("Method → {m}"));
                    }
                    if let Some(h) = chg.headers {
                        parts.push(format!("{} 个请求头", h.len()));
                    }
                    if let Some(b) = chg.body {
                        parts.push(format!("正文 {} B", b.len()));
                    }
                    ("modified".to_string(), Some(parts.join(" · ")))
                }
                ScriptAction::Response(chg) => {
                    let mut parts = Vec::new();
                    if let Some(st) = chg.status {
                        parts.push(format!("HTTP {st}"));
                    }
                    if let Some(h) = chg.headers {
                        parts.push(format!("{} 个响应头", h.len()));
                    }
                    if let Some(b) = chg.body {
                        parts.push(format!("正文 {} B", b.len()));
                    }
                    ("modified".to_string(), Some(parts.join(" · ")))
                }
                ScriptAction::Respond(syn) => (
                    "responded".to_string(),
                    Some(format!(
                        "直接响应 HTTP {}（{} B）",
                        syn.status,
                        syn.body.len()
                    )),
                ),
            };
            let logs: Vec<String> = out
                .logs
                .into_iter()
                .take(50)
                .map(|l| LogRedactor::redact(&l))
                .collect();
            Ok(ScriptRunResult {
                script_name: entry.name,
                elapsed_ms,
                outcome,
                logs,
                output_summary: summary,
            })
        }
        Err(err) => Ok(ScriptRunResult {
            script_name: entry.name,
            elapsed_ms,
            outcome: format!("error: {}", LogRedactor::redact(&err.to_string())),
            logs: Vec::new(),
            output_summary: None,
        }),
    }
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

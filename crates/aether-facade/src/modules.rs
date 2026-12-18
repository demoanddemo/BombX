//! Module control plane (M4.15 T15, ADR-0025): install, detail, argument
//! overrides, reorder, dependency download, merge into `compile_and_activate`,
//! and ADR-0018 update confirmation when MITM hostnames / scripts / locked hash
//! change.

use std::collections::{BTreeMap, HashMap, HashSet};

use aether_ir::http::{IrHttpConfig, to_http_engine_config};
use aether_ir::model::IrRule;
use aether_ir::module::{IrModule, ModuleArgKind, parse_module_with_args};
use aether_ir::script::IrScript;
use aether_runtime::HttpEngineConfig;
use aether_storage::{Storage, StoredModule, StoredScriptFile};

use crate::control_plane_impl::{ControlPlaneState, map_storage_err, now_ms_pub};
use crate::gen_files::sha256_hex;
use crate::{
    AetherError, ErrorCode, ModuleArgument, ModuleArgumentKind, ModuleDetail, ModuleSectionSummary,
    ModuleView, ProtectionItem, ProtectionReport, ProtectionStatus, RouteOutcome,
};

pub(crate) fn decode_args(json: &str) -> HashMap<String, String> {
    serde_json::from_str(json).unwrap_or_default()
}

pub(crate) fn encode_args(args: &HashMap<String, String>) -> Result<String, AetherError> {
    serde_json::to_string(args)
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), false))
}

pub(crate) fn decode_dep_hashes(json: &str) -> HashMap<String, String> {
    serde_json::from_str(json).unwrap_or_default()
}

pub(crate) fn parse_stored(m: &StoredModule) -> Result<IrModule, AetherError> {
    let args = decode_args(&m.arguments_json);
    parse_module_with_args(&m.raw_content, m.source_url.as_deref(), &args).map_err(|e| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            format!("module '{}' parse failed: {e}", m.name),
            false,
        )
    })
}

/// All `[Rule]` entries contributed by enabled modules, in `position` order.
/// Replaces the legacy 5-type line scanner while keeping rule priority identical
/// (ADR-0025 §4: user overrides → enabled modules → active `.conf` → subscription).
pub(crate) fn collect_enabled_rules(store: &Storage) -> Result<Vec<IrRule>, AetherError> {
    let mut out = Vec::new();
    for m in store.list_modules().map_err(map_storage_err)? {
        if !m.enabled {
            continue;
        }
        if let Ok(parsed) = parse_stored(&m) {
            out.extend(parsed.rules);
        }
    }
    Ok(out)
}

/// All `[Script]` entries contributed by enabled modules, in `position` order.
pub(crate) fn collect_enabled_scripts(store: &Storage) -> Vec<IrScript> {
    let mut out = Vec::new();
    let Ok(rows) = store.list_modules() else {
        return out;
    };
    for m in rows {
        if !m.enabled {
            continue;
        }
        if let Ok(parsed) = parse_stored(&m) {
            out.extend(parsed.http.scripts);
        }
    }
    out
}

/// All `[Host]` mappings contributed by enabled modules, in `position` order.
pub(crate) fn collect_enabled_hosts(store: &Storage) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(rows) = store.list_modules() else {
        return out;
    };
    for m in rows {
        if !m.enabled {
            continue;
        }
        if let Ok(parsed) = parse_stored(&m) {
            for h in parsed.hosts {
                out.push((h.host, h.value));
            }
        }
    }
    out
}

/// Compiles HTTP rewrite rules and MITM hostnames from all enabled modules in
/// `position` order. Scripts are compiled separately by `scripts::engine_config`
/// so user enable/argument overrides apply uniformly across module + config scripts.
pub(crate) fn build_enabled_http_config(
    store: &Storage,
) -> Result<(Option<HttpEngineConfig>, Vec<Vec<u8>>), AetherError> {
    let rows = store.list_modules().map_err(map_storage_err)?;
    let mut merged: Option<HttpEngineConfig> = None;
    let mut map_local_bodies: Vec<Vec<u8>> = Vec::new();

    for m in rows {
        if !m.enabled {
            continue;
        }
        let Ok(parsed) = parse_stored(&m) else {
            continue;
        };
        let mut ir_http: IrHttpConfig = parsed.http;
        // Scripts are merged via `scripts::collect` + `scripts::engine_config`.
        ir_http.scripts.clear();
        if ir_http.is_empty() {
            continue;
        }
        // Build Map Local URL -> body lookup from `script_files` cache.
        let mut map_bodies: HashMap<String, Vec<u8>> = HashMap::new();
        for r in &ir_http.rules {
            if let aether_ir::http::IrHttpAction::MapLocal(ml) = &r.action
                && let aether_ir::http::IrMapData::Url(u) = &ml.data
                && let Ok(Some(f)) = store.load_script_file(u)
                && !f.body.is_empty()
            {
                map_bodies.insert(u.clone(), f.body);
            }
        }
        let source_label = format!("模块：{}", m.name);
        let (cfg_opt, _warns) = to_http_engine_config(&ir_http, &source_label, &|url| {
            let b = map_bodies.get(url)?;
            Some(sha256_hex(b))
        });
        for b in map_bodies.into_values() {
            map_local_bodies.push(b);
        }
        merged = crate::http_rules::merge_config(merged, cfg_opt);
    }

    // Apply `-host` exclusions last so exclusions always win across merged modules.
    if let Some(cfg) = &mut merged {
        let mut pos = Vec::new();
        let mut neg = Vec::new();
        for h in cfg.mitm.hostnames.drain(..) {
            if h.starts_with('-') {
                if !neg.contains(&h) {
                    neg.push(h);
                }
            } else if !pos.contains(&h) {
                pos.push(h);
            }
        }
        pos.extend(neg);
        cfg.mitm.hostnames = pos;
    }

    Ok((merged, map_local_bodies))
}

/// Converts a stored module into [`ModuleView`].
pub(crate) fn to_view(m: &StoredModule) -> ModuleView {
    ModuleView {
        id: m.id.clone(),
        name: m.name.clone(),
        description: m.description.clone(),
        source_url: m.source_url.clone(),
        enabled: m.enabled,
        updated_at_ms: m.updated_at_ms.max(0) as u64,
    }
}

/// Builds the full [`ModuleDetail`] view for one stored module.
pub(crate) fn detail_for(store: &Storage, m: &StoredModule) -> ModuleDetail {
    let user_args = decode_args(&m.arguments_json);
    let pinned = crate::module_audit::get_locked_hash(store, &m.id);
    let audit = crate::module_audit::audit_module(Some(&m.id), &m.name, &m.raw_content, pinned);

    match parse_module_with_args(&m.raw_content, m.source_url.as_deref(), &user_args) {
        Ok(parsed) => {
            let arguments = parsed
                .arguments
                .iter()
                .map(|a| {
                    let (kind, options) = match &a.kind {
                        ModuleArgKind::Input => (ModuleArgumentKind::Input, Vec::new()),
                        ModuleArgKind::Select(opts) => (ModuleArgumentKind::Select, opts.clone()),
                        ModuleArgKind::Switch => (ModuleArgumentKind::Switch, Vec::new()),
                    };
                    let current_value = user_args
                        .get(&a.name)
                        .cloned()
                        .unwrap_or_else(|| a.default_value.clone());
                    ModuleArgument {
                        name: a.name.clone(),
                        kind,
                        default_value: a.default_value.clone(),
                        current_value,
                        options,
                        description: a.description.clone(),
                    }
                })
                .collect();

            let mut warnings: Vec<String> = parsed
                .warnings
                .iter()
                .map(|w| format!("[{}] {}", w.section, w.detail))
                .collect();
            for w in &parsed.http.warnings {
                warnings.push(format!("[{}] {}", w.section, w.detail));
            }

            let skipped_sections: Vec<String> = parsed
                .skipped_sections
                .iter()
                .map(|s| s.name.clone())
                .collect();
            let mitm_hostnames: Vec<String> = parsed
                .http
                .mitm
                .hostnames
                .iter()
                .filter(|h| !h.starts_with('-'))
                .cloned()
                .collect();
            let script_names: Vec<String> =
                parsed.http.scripts.iter().map(|s| s.name.clone()).collect();

            let summary = ModuleSectionSummary {
                rule_count: u32::try_from(parsed.rules.len()).unwrap_or(u32::MAX),
                http_rule_count: u32::try_from(parsed.http.rules.len()).unwrap_or(u32::MAX),
                script_count: u32::try_from(parsed.http.scripts.len()).unwrap_or(u32::MAX),
                mitm_host_count: u32::try_from(mitm_hostnames.len()).unwrap_or(u32::MAX),
                host_count: u32::try_from(parsed.hosts.len()).unwrap_or(u32::MAX),
                skipped_sections,
                warning_count: u32::try_from(warnings.len()).unwrap_or(u32::MAX),
            };

            ModuleDetail {
                id: m.id.clone(),
                name: m.name.clone(),
                description: m.description.clone(),
                category: parsed.metadata.category,
                format: parsed.format.as_str().to_string(),
                source_url: m.source_url.clone(),
                enabled: m.enabled,
                updated_at_ms: m.updated_at_ms.max(0) as u64,
                last_update_status: m.last_update_status.clone(),
                arguments,
                mitm_hostnames,
                script_names,
                summary,
                audit,
                warnings,
            }
        }
        Err(err) => ModuleDetail {
            id: m.id.clone(),
            name: m.name.clone(),
            description: m.description.clone(),
            category: None,
            format: m.format.clone(),
            source_url: m.source_url.clone(),
            enabled: m.enabled,
            updated_at_ms: m.updated_at_ms.max(0) as u64,
            last_update_status: m.last_update_status.clone(),
            arguments: Vec::new(),
            mitm_hostnames: Vec::new(),
            script_names: Vec::new(),
            summary: ModuleSectionSummary {
                rule_count: 0,
                http_rule_count: 0,
                script_count: 0,
                mitm_host_count: 0,
                host_count: 0,
                skipped_sections: Vec::new(),
                warning_count: 1,
            },
            audit,
            warnings: vec![err.to_string()],
        },
    }
}

/// Downloads all remote dependencies of `parsed` (script URLs + Map Local URLs)
/// without holding the control-plane lock. If any dependency fails, returns `Err`
/// so an update is never partially applied (ADR-0025 §5).
pub(crate) fn fetch_dependencies(
    parsed: &IrModule,
) -> Result<Vec<(String, String, Vec<u8>)>, AetherError> {
    let urls = parsed.dependency_urls();
    if urls.is_empty() {
        return Ok(Vec::new());
    }
    let results = crate::sub_fetch::fetch_script_bodies(urls);
    let mut out = Vec::with_capacity(results.len());
    for (url, res) in results {
        match res {
            Ok(body) => {
                let hash = sha256_hex(&body);
                out.push((url, hash, body));
            }
            Err(err) => {
                return Err(AetherError::new(
                    ErrorCode::InternalError,
                    format!("模块依赖下载失败（{url}）：{err}"),
                    true,
                ));
            }
        }
    }
    Ok(out)
}

/// Stores downloaded module dependencies into `script_files` and returns the
/// `url -> sha256` JSON map.
pub(crate) fn persist_dependencies(
    store: &Storage,
    deps: &[(String, String, Vec<u8>)],
) -> Result<String, AetherError> {
    let now = now_ms_pub();
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (url, hash, body) in deps {
        let file = StoredScriptFile {
            url: url.clone(),
            sha256: hash.clone(),
            body: body.clone(),
            fetched_at_ms: now,
            checked_at_ms: now,
            last_error: None,
        };
        store.save_script_file(&file).map_err(map_storage_err)?;
        map.insert(url.clone(), hash.clone());
    }
    serde_json::to_string(&map)
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), false))
}

/// Outcome of comparing an existing module against a candidate update (ADR-0025 §6).
pub(crate) enum UpdateDecision {
    Unchanged,
    ApplyDirectly,
    Hold { reasons: Vec<String> },
}

/// Evaluates whether a module update may apply directly or must enter
/// `PendingUpdate` (ADR-0025 §6: locked hash mismatch, new MITM hostname,
/// `skip-server-cert-verify` enabled, or added/modified script).
pub(crate) fn assess_update(
    store: &Storage,
    old: &StoredModule,
    new_raw: &str,
    new_dep_hashes: &HashMap<String, String>,
) -> Result<UpdateDecision, AetherError> {
    let args = decode_args(&old.arguments_json);
    let new_parsed =
        parse_module_with_args(new_raw, old.source_url.as_deref(), &args).map_err(|e| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                format!("更新后的模块解析失败：{e}"),
                false,
            )
        })?;
    let old_parsed = parse_module_with_args(&old.raw_content, old.source_url.as_deref(), &args);
    let old_dep_hashes = decode_dep_hashes(&old.dep_hashes_json);

    let mut reasons: Vec<String> = Vec::new();

    // 1. Locked SHA-256 hash check.
    if let Some(locked) = crate::module_audit::get_locked_hash(store, &old.id) {
        let new_hash = crate::module_audit::sha256_hex(new_raw);
        if !locked.eq_ignore_ascii_case(&new_hash) {
            reasons.push(format!(
                "模块内容 SHA-256 已变化（已锁定 {}…，新版本 {}…）",
                locked.get(..8).unwrap_or(&locked),
                new_hash.get(..8).unwrap_or(&new_hash)
            ));
        }
    }

    // 2. Compare MITM hostnames & scripts against previous version.
    if let Ok(old_m) = old_parsed {
        let old_hosts: HashSet<String> = old_m
            .http
            .mitm
            .hostnames
            .iter()
            .filter(|h| !h.starts_with('-'))
            .cloned()
            .collect();
        let added_hosts: Vec<String> = new_parsed
            .http
            .mitm
            .hostnames
            .iter()
            .filter(|h| !h.starts_with('-') && !old_hosts.contains(*h))
            .cloned()
            .collect();
        if !added_hosts.is_empty() {
            reasons.push(format!("新增 MITM 解密域名：{}", added_hosts.join("、")));
        }

        if !old_m.http.mitm.skip_server_cert_verify && new_parsed.http.mitm.skip_server_cert_verify
        {
            reasons.push("新增跳过上游 TLS 证书校验（skip-server-cert-verify）".to_string());
        }

        let old_scripts: HashMap<&str, (&IrScript, Option<&String>)> = old_m
            .http
            .scripts
            .iter()
            .map(|s| {
                (
                    s.name.as_str(),
                    (s, old_dep_hashes.get(s.script_path.as_str())),
                )
            })
            .collect();

        let mut changed_scripts: Vec<String> = Vec::new();
        for s in &new_parsed.http.scripts {
            let new_h = new_dep_hashes.get(s.script_path.as_str());
            match old_scripts.get(s.name.as_str()) {
                None => changed_scripts.push(format!("新增 {}", s.name)),
                Some((prev, prev_h)) => {
                    if prev.script_path != s.script_path
                        || prev.pattern != s.pattern
                        || prev.kind != s.kind
                        || prev.requires_body != s.requires_body
                        || prev.cron != s.cron
                        || (new_h.is_some() && new_h != *prev_h)
                    {
                        changed_scripts.push(format!("修改 {}", s.name));
                    }
                }
            }
        }
        if !changed_scripts.is_empty() {
            reasons.push(format!("脚本变化：{}", changed_scripts.join("、")));
        }
    }

    if !reasons.is_empty() {
        return Ok(UpdateDecision::Hold { reasons });
    }

    if old.raw_content == new_raw && old_dep_hashes == *new_dep_hashes {
        return Ok(UpdateDecision::Unchanged);
    }

    Ok(UpdateDecision::ApplyDirectly)
}

/// Builds a [`ProtectionReport`] for a held module update so it integrates
/// seamlessly into the M4.13 `PendingUpdate` UI.
pub(crate) fn build_hold_report(module_name: &str, reasons: &[String]) -> ProtectionReport {
    let items: Vec<ProtectionItem> = reasons
        .iter()
        .enumerate()
        .map(|(i, reason)| ProtectionItem {
            service_id: format!("module-security-{i}"),
            service_name: module_name.to_string(),
            status: ProtectionStatus::Block,
            before: RouteOutcome {
                target: Some("当前已批准版本".to_string()),
                rule: None,
                node: None,
                dns: None,
            },
            after: RouteOutcome {
                target: Some(reason.clone()),
                rule: None,
                node: None,
                dns: None,
            },
            reasons: vec![reason.clone()],
            missing: Vec::new(),
        })
        .collect();
    ProtectionReport {
        overall: ProtectionStatus::Block,
        items,
    }
}

/// Next free `position` value for a newly installed module.
pub(crate) fn next_position(store: &Storage) -> i64 {
    store
        .list_modules()
        .ok()
        .and_then(|rows| rows.iter().map(|m| m.position.saturating_add(1)).max())
        .unwrap_or(0)
}

/// Applies a module update directly to storage and recompiles the active profile.
pub(crate) fn apply_module_content(
    state: &mut ControlPlaneState,
    shared_dir: &str,
    ipc_endpoint: &str,
    module_id: &str,
    raw_content: String,
    format: String,
    dep_hashes_json: String,
) -> Result<(), AetherError> {
    let Some(store) = &state.storage else {
        return Err(AetherError::new(
            ErrorCode::StorageError,
            "no storage",
            false,
        ));
    };
    let Some(mut stored) = store.get_module(module_id).map_err(map_storage_err)? else {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            format!("module '{module_id}' not found"),
            false,
        ));
    };
    let args = decode_args(&stored.arguments_json);
    if let Ok(parsed) = parse_module_with_args(&raw_content, stored.source_url.as_deref(), &args) {
        if let Some(desc) = parsed.metadata.description {
            stored.description = desc;
        }
    }
    stored.raw_content = raw_content;
    stored.format = format;
    stored.dep_hashes_json = dep_hashes_json;
    stored.updated_at_ms = now_ms_pub();
    stored.last_update_status = Some("ok".to_string());
    store.save_module(&stored).map_err(map_storage_err)?;
    crate::guard::record_version(state, crate::guard::VersionReason::Rules);
    if let Some(pid) = state.active_profile_id.clone() {
        let _ =
            crate::control_plane_impl::compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
    }
    Ok(())
}

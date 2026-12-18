//! Secure Module Permission Audit & SHA-256 Hash Lock (PRD Phase P2).
//!
//! Pure-Rust (control-plane only):
//! - Computes cryptographic SHA-256 digest of module content
//! - Scans `.sgmodule` / Shadowrocket modules for MITM decryption, JS scripts,
//!   URL/Header/Body rewrites, DNS overrides, rules, and host mappings
//! - Classifies each capability by risk level (`high` / `medium` / `low`)
//! - Supports locking an approved SHA-256 hash in SQLite to detect silent
//!   remote tampering on future updates.

use aether_storage::Storage;
use sha2::{Digest, Sha256};

use crate::{AetherError, ErrorCode, ModuleAuditReport, ModulePermissionItem};

const HASH_LOCK_PREFIX: &str = "module_hash_lock:";

pub fn sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn get_locked_hash(store: &Storage, module_id: &str) -> Option<String> {
    store
        .get_setting(&format!("{HASH_LOCK_PREFIX}{module_id}"))
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
}

pub fn set_locked_hash(store: &Storage, module_id: &str, sha256: &str) -> Result<(), AetherError> {
    store
        .set_setting(&format!("{HASH_LOCK_PREFIX}{module_id}"), sha256)
        .map_err(|e| AetherError::new(ErrorCode::StorageError, e.to_string(), true))
}

fn push_capped(vec: &mut Vec<String>, item: String, max: usize) {
    if vec.len() < max && !item.is_empty() && !vec.contains(&item) {
        vec.push(item);
    }
}

/// Audit a module's raw `.sgmodule` / `.conf` content and optionally compare
/// against its stored SHA-256 hash lock.
pub fn audit_module(
    module_id: Option<&str>,
    name: &str,
    raw_content: &str,
    pinned_sha256: Option<String>,
) -> ModuleAuditReport {
    let digest = sha256_hex(raw_content);
    let hash_locked = pinned_sha256.is_some();
    let hash_mismatch = pinned_sha256
        .as_deref()
        .is_some_and(|p| !p.eq_ignore_ascii_case(&digest));

    let mut mitm_hosts: Vec<String> = Vec::new();
    let mut skip_cert_verify = false;
    let mut script_targets: Vec<String> = Vec::new();
    let mut script_count = 0usize;
    let mut body_rewrite_targets: Vec<String> = Vec::new();
    let mut body_rewrite_count = 0usize;
    let mut url_rewrite_targets: Vec<String> = Vec::new();
    let mut url_rewrite_count = 0usize;
    let mut header_rewrite_targets: Vec<String> = Vec::new();
    let mut header_rewrite_count = 0usize;
    let mut map_local_targets: Vec<String> = Vec::new();
    let mut map_local_count = 0usize;
    let mut dns_targets: Vec<String> = Vec::new();
    let mut rule_targets: Vec<String> = Vec::new();
    let mut rule_count = 0usize;
    let mut host_targets: Vec<String> = Vec::new();
    let mut host_count = 0usize;

    if let Ok(parsed) = aether_ir::module::parse_module(raw_content, None) {
        skip_cert_verify = parsed.http.mitm.skip_server_cert_verify;
        for h in &parsed.http.mitm.hostnames {
            if !h.starts_with('-') {
                push_capped(&mut mitm_hosts, h.clone(), 12);
            }
        }
        for s in &parsed.http.scripts {
            script_count += 1;
            let tgt = if s.script_path.is_empty() {
                s.name.clone()
            } else {
                s.script_path.clone()
            };
            push_capped(&mut script_targets, tgt, 8);
        }
        for r in &parsed.http.rules {
            match &r.action {
                aether_ir::http::IrHttpAction::Body { .. } => {
                    body_rewrite_count += 1;
                    push_capped(&mut body_rewrite_targets, r.pattern.clone(), 8);
                }
                aether_ir::http::IrHttpAction::Header { .. } => {
                    header_rewrite_count += 1;
                    push_capped(&mut header_rewrite_targets, r.pattern.clone(), 8);
                }
                aether_ir::http::IrHttpAction::MapLocal(_) => {
                    map_local_count += 1;
                    push_capped(&mut map_local_targets, r.pattern.clone(), 8);
                }
                aether_ir::http::IrHttpAction::Reject(_)
                | aether_ir::http::IrHttpAction::Redirect { .. }
                | aether_ir::http::IrHttpAction::UrlRewrite { .. } => {
                    url_rewrite_count += 1;
                    push_capped(&mut url_rewrite_targets, r.pattern.clone(), 8);
                }
            }
        }
        if let Some(dns) = &parsed.general.dns_server {
            for v in &dns.values {
                push_capped(&mut dns_targets, format!("dns-server = {v}"), 6);
            }
        }
        rule_count = parsed.rules.len();
        for r in parsed.rules.iter().take(6) {
            push_capped(&mut rule_targets, format!("{r:?}"), 6);
        }
        host_count = parsed.hosts.len();
        for h in parsed.hosts.iter().take(6) {
            push_capped(&mut host_targets, format!("{} = {}", h.host, h.value), 6);
        }
    } else {
        let mut section = String::new();
        for raw_line in raw_content.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with("//")
                || line.starts_with(';')
            {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                continue;
            }
            match section.as_str() {
                "mitm" => {
                    if let Some((k, v)) = line.split_once('=')
                        && k.trim().eq_ignore_ascii_case("hostname")
                    {
                        let cleaned = v.replace("%APPEND%", "").replace("%INSERT%", "");
                        for host in cleaned.split(',') {
                            let h = host.trim().trim_start_matches('-');
                            if !h.is_empty() {
                                push_capped(&mut mitm_hosts, h.to_string(), 10);
                            }
                        }
                    }
                }
                "script" => {
                    script_count += 1;
                    let target = line
                        .split(',')
                        .find_map(|p| {
                            let t = p.trim();
                            t.strip_prefix("script-path=").map(|u| u.trim().to_string())
                        })
                        .or_else(|| line.split('=').next().map(|s| s.trim().to_string()))
                        .unwrap_or_else(|| line.to_string());
                    push_capped(&mut script_targets, target, 8);
                }
                "body rewrite" => {
                    body_rewrite_count += 1;
                    let pat = line.split_whitespace().next().unwrap_or(line);
                    push_capped(&mut body_rewrite_targets, pat.to_string(), 8);
                }
                "url rewrite" => {
                    url_rewrite_count += 1;
                    let pat = line.split_whitespace().next().unwrap_or(line);
                    push_capped(&mut url_rewrite_targets, pat.to_string(), 8);
                }
                "header rewrite" => {
                    header_rewrite_count += 1;
                    let pat = line.split_whitespace().next().unwrap_or(line);
                    push_capped(&mut header_rewrite_targets, pat.to_string(), 8);
                }
                "map local" => {
                    map_local_count += 1;
                    let pat = line.split_whitespace().next().unwrap_or(line);
                    push_capped(&mut map_local_targets, pat.to_string(), 8);
                }
                "general" => {
                    if let Some((k, v)) = line.split_once('=') {
                        let key = k.trim().to_ascii_lowercase();
                        if key.contains("dns") || key.contains("doh") || key.contains("real-ip") {
                            push_capped(
                                &mut dns_targets,
                                format!("{} = {}", k.trim(), v.trim()),
                                6,
                            );
                        }
                    }
                }
                "rule" => {
                    rule_count += 1;
                    push_capped(&mut rule_targets, line.to_string(), 6);
                }
                "host" => {
                    host_count += 1;
                    push_capped(&mut host_targets, line.to_string(), 6);
                }
                _ => {}
            }
        }
    }

    let mut permissions: Vec<ModulePermissionItem> = Vec::new();
    let mut has_high = hash_mismatch || skip_cert_verify;
    let mut has_medium = false;

    if skip_cert_verify {
        permissions.push(ModulePermissionItem {
            kind: "mitm_skip_verify".to_string(),
            risk_level: "high".to_string(),
            summary: "跳过上游 HTTPS 证书校验（skip-server-cert-verify，高风险）".to_string(),
            targets: vec!["skip-server-cert-verify = true".to_string()],
        });
    }

    if !mitm_hosts.is_empty() {
        has_high = true;
        permissions.push(ModulePermissionItem {
            kind: "mitm_decrypt".to_string(),
            risk_level: "high".to_string(),
            summary: format!("HTTPS MITM 解密（涉及 {} 个域名模式）", mitm_hosts.len()),
            targets: mitm_hosts,
        });
    }
    if script_count > 0 {
        has_high = true;
        permissions.push(ModulePermissionItem {
            kind: "http_script".to_string(),
            risk_level: "high".to_string(),
            summary: format!("注入 {script_count} 个脚本任务（可读写请求/响应内容）"),
            targets: script_targets,
        });
    }
    if body_rewrite_count > 0 {
        has_high = true;
        permissions.push(ModulePermissionItem {
            kind: "body_rewrite".to_string(),
            risk_level: "high".to_string(),
            summary: format!("修改 HTTP 正文（{body_rewrite_count} 条正文重写）"),
            targets: body_rewrite_targets,
        });
    }
    if url_rewrite_count > 0 {
        has_medium = true;
        permissions.push(ModulePermissionItem {
            kind: "url_rewrite".to_string(),
            risk_level: "medium".to_string(),
            summary: format!("重定向或拦截 URL（{url_rewrite_count} 条 URL 重写）"),
            targets: url_rewrite_targets,
        });
    }
    if header_rewrite_count > 0 {
        has_medium = true;
        permissions.push(ModulePermissionItem {
            kind: "header_rewrite".to_string(),
            risk_level: "medium".to_string(),
            summary: format!("修改 HTTP 请求/响应头（{header_rewrite_count} 条）"),
            targets: header_rewrite_targets,
        });
    }
    if map_local_count > 0 {
        has_medium = true;
        permissions.push(ModulePermissionItem {
            kind: "map_local".to_string(),
            risk_level: "medium".to_string(),
            summary: format!("本地响应映射（{map_local_count} 条 Map Local）"),
            targets: map_local_targets,
        });
    }
    if !dns_targets.is_empty() {
        has_medium = true;
        permissions.push(ModulePermissionItem {
            kind: "dns_override".to_string(),
            risk_level: "medium".to_string(),
            summary: format!("修改 DNS 解析配置（{} 项）", dns_targets.len()),
            targets: dns_targets,
        });
    }
    if rule_count > 0 {
        permissions.push(ModulePermissionItem {
            kind: "rule_inject".to_string(),
            risk_level: "low".to_string(),
            summary: format!("添加分流规则（{rule_count} 条）"),
            targets: rule_targets,
        });
    }
    if host_count > 0 {
        permissions.push(ModulePermissionItem {
            kind: "host_mapping".to_string(),
            risk_level: "low".to_string(),
            summary: format!("自定义 Host 映射（{host_count} 条）"),
            targets: host_targets,
        });
    }

    let overall_risk = if has_high {
        "high"
    } else if has_medium {
        "medium"
    } else {
        "low"
    };

    let summary = if hash_mismatch {
        "警告：模块内容 SHA-256 与已锁定指纹不一致，可能已被远程篡改！".to_string()
    } else if permissions.is_empty() {
        "未检测到敏感权限声明（仅元信息或空模块）。".to_string()
    } else {
        match overall_risk {
            "high" => format!(
                "高风险模块：声明了 {} 项权限（含 MITM 解密 / 脚本 / 正文修改），启用前请核对来源并锁定哈希。",
                permissions.len()
            ),
            "medium" => format!(
                "中风险模块：声明了 {} 项权限（含重写或 DNS 修改）。",
                permissions.len()
            ),
            _ => format!(
                "低风险模块：仅包含分流规则或 Host 映射（{} 项权限）。",
                permissions.len()
            ),
        }
    };

    ModuleAuditReport {
        module_id: module_id.map(ToOwned::to_owned),
        name: name.to_string(),
        sha256_hex: digest,
        pinned_sha256,
        hash_locked,
        hash_mismatch,
        overall_risk: overall_risk.to_string(),
        summary,
        permissions,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn audits_high_risk_mitm_and_script_module() {
        let raw = r#"
#!name=AdBlock Pro
[MITM]
hostname = %APPEND% api.example.com, *.ads.net
[Script]
clean = type=http-response,pattern=^https://api.example.com,script-path=https://cdn.example.com/clean.js
[URL Rewrite]
^https://ads.net/banner _ reject
[Rule]
DOMAIN-SUFFIX,track.ads.net,REJECT
"#;
        let report = audit_module(Some("mod-1"), "AdBlock Pro", raw, None);
        assert_eq!(report.overall_risk, "high");
        assert_eq!(report.sha256_hex.len(), 64);
        assert!(!report.hash_locked);
        assert!(!report.hash_mismatch);
        assert!(report.permissions.iter().any(|p| p.kind == "mitm_decrypt"));
        assert!(report.permissions.iter().any(|p| p.kind == "http_script"));
        assert!(report.permissions.iter().any(|p| p.kind == "url_rewrite"));
        assert!(report.permissions.iter().any(|p| p.kind == "rule_inject"));
    }

    #[test]
    fn detects_sha256_hash_mismatch_after_tampering() {
        let orig = "[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\n";
        let orig_hash = sha256_hex(orig);
        let tampered =
            "[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\n[MITM]\nhostname = *bank.com\n";

        let report = audit_module(Some("mod-2"), "SafeRules", tampered, Some(orig_hash));
        assert!(report.hash_locked);
        assert!(report.hash_mismatch);
        assert_eq!(report.overall_risk, "high");
        assert!(report.summary.contains("篡改"));
    }
}

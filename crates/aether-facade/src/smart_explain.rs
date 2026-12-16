//! Explainable Smart Routing & Per-Domain Node Pinning (PRD Phase P2).
//!
//! Pure-Rust (control-plane only):
//! - Ranks candidate proxy nodes using probed latency & stability heuristics
//! - Produces human-readable routing explanations for any target domain
//! - Persists per-domain node pins in SQLite `settings` (`domain_pins`) and
//!   synthesizes high-priority runtime rules + single-node groups on compile.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_ir::ProfileIR;
use aether_storage::Storage;

use crate::{
    AetherError, DomainPinEntry, DomainRouteExplanation, ErrorCode, NodeRouteCandidate,
    RuleSimulationReport,
};

const DOMAIN_PINS_KEY: &str = "domain_pins";

/// Normalize user input (URL, host:port, or domain) into a lowercase bare domain.
pub fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host = if let Some((h, _)) = host_port.rsplit_once(':') {
        h
    } else {
        host_port
    };
    host.trim_matches('.').to_string()
}

pub fn load_domain_pins(store: &Storage) -> Vec<DomainPinEntry> {
    let Ok(Some(raw)) = store.get_setting(DOMAIN_PINS_KEY) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let mut parts = line.split('\t');
        let Some(domain) = parts.next() else { continue };
        let Some(node_name) = parts.next() else {
            continue;
        };
        let updated_at_ms = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        if !domain.is_empty() && !node_name.is_empty() {
            out.push(DomainPinEntry {
                domain: domain.to_string(),
                node_name: node_name.to_string(),
                updated_at_ms,
            });
        }
    }
    out
}

pub fn save_domain_pins(store: &Storage, pins: &[DomainPinEntry]) -> Result<(), AetherError> {
    let mut buf = String::new();
    for p in pins {
        buf.push_str(&p.domain);
        buf.push('\t');
        buf.push_str(&p.node_name);
        buf.push('\t');
        buf.push_str(&p.updated_at_ms.to_string());
        buf.push('\n');
    }
    store
        .set_setting(DOMAIN_PINS_KEY, &buf)
        .map_err(|e| AetherError::new(ErrorCode::StorageError, e.to_string(), true))
}

pub fn upsert_domain_pin(
    store: &Storage,
    raw_domain: &str,
    node_name: &str,
) -> Result<Vec<DomainPinEntry>, AetherError> {
    let domain = normalize_domain(raw_domain);
    let clean_node = node_name.trim();
    if domain.is_empty() || clean_node.is_empty() {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "domain and node_name must not be empty",
            false,
        ));
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut pins = load_domain_pins(store);
    if let Some(existing) = pins
        .iter_mut()
        .find(|p| p.domain.eq_ignore_ascii_case(&domain))
    {
        existing.node_name = clean_node.to_string();
        existing.updated_at_ms = now_ms;
    } else {
        pins.push(DomainPinEntry {
            domain,
            node_name: clean_node.to_string(),
            updated_at_ms: now_ms,
        });
    }
    save_domain_pins(store, &pins)?;
    Ok(pins)
}

pub fn remove_domain_pin(
    store: &Storage,
    raw_domain: &str,
) -> Result<Vec<DomainPinEntry>, AetherError> {
    let domain = normalize_domain(raw_domain);
    let mut pins = load_domain_pins(store);
    pins.retain(|p| !p.domain.eq_ignore_ascii_case(&domain));
    save_domain_pins(store, &pins)?;
    Ok(pins)
}

/// Find the most specific pin matching `domain` (exact match or parent suffix).
pub fn find_matching_pin<'a>(
    domain: &str,
    pins: &'a [DomainPinEntry],
) -> Option<&'a DomainPinEntry> {
    let mut best: Option<&DomainPinEntry> = None;
    for pin in pins {
        let matched = domain == pin.domain
            || (domain.len() > pin.domain.len()
                && domain.ends_with(&pin.domain)
                && domain
                    .as_bytes()
                    .get(domain.len() - pin.domain.len() - 1)
                    .copied()
                    == Some(b'.'));
        if matched && best.is_none_or(|b| pin.domain.len() > b.domain.len()) {
            best = Some(pin);
        }
    }
    best
}

fn score_latency(rtt: Option<u32>, is_active: bool) -> (u8, &'static str) {
    let base: u8 = match rtt {
        Some(ms) if ms <= 60 => 98,
        Some(ms) if ms <= 120 => 88,
        Some(ms) if ms <= 220 => 74,
        Some(ms) if ms <= 350 => 55,
        Some(_) => 35,
        None => 20,
    };
    let score = if is_active {
        base.saturating_add(2).min(100)
    } else {
        base
    };
    let status = match rtt {
        Some(ms) if ms <= 80 => "极速",
        Some(ms) if ms <= 180 => "流畅",
        Some(_) => "较慢",
        None => "未测速",
    };
    (score, status)
}

/// Build an explainable smart routing decision report for `raw_domain`.
pub fn explain_route(
    raw_domain: &str,
    profile: Option<&ProfileIR>,
    node_rtts: &HashMap<String, u32>,
    active_node_id: Option<&str>,
    pins: &[DomainPinEntry],
    sim: Option<&RuleSimulationReport>,
) -> DomainRouteExplanation {
    let domain = normalize_domain(raw_domain);
    let matched_rule_summary = sim
        .map(|s| format!("{} -> {}", s.matched_rule, s.final_action))
        .unwrap_or_else(|| "默认规则".to_string());

    let matched_pin = find_matching_pin(&domain, pins);
    let pinned_node = matched_pin.map(|p| p.node_name.clone());

    let Some(profile) = profile else {
        return DomainRouteExplanation {
            domain,
            recommended_node: "DIRECT".to_string(),
            pinned_node,
            reason: "当前未激活节点订阅，流量将回退至直连（DIRECT）。".to_string(),
            matched_rule_summary,
            latency_ms: None,
            candidates: Vec::new(),
        };
    };

    let mut candidates: Vec<NodeRouteCandidate> = profile
        .nodes
        .iter()
        .map(|n| {
            let rtt = node_rtts
                .get(&n.id)
                .or_else(|| node_rtts.get(&n.name))
                .copied();
            let is_active = active_node_id.is_some_and(|aid| aid == n.id || aid == n.name);
            let is_pinned = pinned_node
                .as_deref()
                .is_some_and(|pn| pn.eq_ignore_ascii_case(&n.name) || pn == n.id);
            let (mut score, mut status) = score_latency(rtt, is_active);
            if is_pinned {
                score = 100;
                status = "已固定";
            }
            let summary = match rtt {
                Some(ms) => format!("{ms} ms · {status}"),
                None => format!("未测速 · {status}"),
            };
            NodeRouteCandidate {
                node_id: n.id.clone(),
                node_name: n.name.clone(),
                latency_ms: rtt,
                score,
                status: status.to_string(),
                summary,
            }
        })
        .collect();

    // Sort: pinned first, then highest score, then lowest latency.
    candidates.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| {
                a.latency_ms
                    .unwrap_or(u32::MAX)
                    .cmp(&b.latency_ms.unwrap_or(u32::MAX))
            })
            .then_with(|| a.node_name.cmp(&b.node_name))
    });

    // Keep top 8 candidates for clean mobile UI rendering.
    candidates.truncate(8);

    // Check if rule explicitly routes DIRECT or REJECT (and not pinned).
    if pinned_node.is_none()
        && let Some(s) = sim
    {
        let upper = s.final_action.to_ascii_uppercase();
        if upper == "DIRECT" {
            return DomainRouteExplanation {
                domain,
                recommended_node: "DIRECT".to_string(),
                pinned_node: None,
                reason: format!(
                    "命中直连规则（{}），无需经过代理节点以获得最低延迟。",
                    s.matched_rule
                ),
                matched_rule_summary,
                latency_ms: None,
                candidates,
            };
        }
        if upper == "REJECT" {
            return DomainRouteExplanation {
                domain,
                recommended_node: "REJECT".to_string(),
                pinned_node: None,
                reason: format!("命中拦截规则（{}），该请求将被直接拒绝。", s.matched_rule),
                matched_rule_summary,
                latency_ms: None,
                candidates,
            };
        }
    }

    let Some(best) = candidates.first() else {
        return DomainRouteExplanation {
            domain,
            recommended_node: "DIRECT".to_string(),
            pinned_node,
            reason: "节点列表为空，当前无可用代理节点。".to_string(),
            matched_rule_summary,
            latency_ms: None,
            candidates,
        };
    };

    let reason = if let Some(pin) = matched_pin {
        match best.latency_ms {
            Some(ms) => format!(
                "已为「{}」固定专属节点「{}」（当前延迟 {} ms），绕过全局自动选优。",
                pin.domain, pin.node_name, ms
            ),
            None => format!(
                "已为「{}」固定专属节点「{}」，绕过全局自动选优（建议执行测速验证连通性）。",
                pin.domain, pin.node_name
            ),
        }
    } else if let Some(best_ms) = best.latency_ms {
        if let Some(second) = candidates.get(1)
            && let Some(second_ms) = second.latency_ms
            && second_ms > best_ms
        {
            format!(
                "推荐「{}」：实测延迟 {} ms（较次优节点「{}」快 {} ms），综合评分 {}/100。",
                best.node_name,
                best_ms,
                second.node_name,
                second_ms - best_ms,
                best.score
            )
        } else {
            format!(
                "推荐「{}」：实测延迟 {} ms，综合评分 {}/100，连接状态{}。",
                best.node_name, best_ms, best.score, best.status
            )
        }
    } else {
        format!(
            "当前默认候选「{}」（尚未测速）；点击「一键测速」可获取精准延迟对比与智能选优依据。",
            best.node_name
        )
    };

    DomainRouteExplanation {
        domain,
        recommended_node: best.node_name.clone(),
        pinned_node,
        reason,
        matched_rule_summary,
        latency_ms: best.latency_ms,
        candidates,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use aether_ir::IrNode;
    use aether_runtime::{ProtocolConfig, TransportConfig};

    fn sample_profile() -> ProfileIR {
        ProfileIR {
            nodes: vec![
                IrNode {
                    id: "n1".into(),
                    name: "JP-Tokyo-01".into(),
                    region_tag: Some("JP".into()),
                    server: "1.1.1.1".into(),
                    port: 443,
                    protocol: ProtocolConfig::Trojan {
                        password: "p".into(),
                    },
                    tls: None,
                    transport: TransportConfig::Tcp,
                    udp_enabled: true,
                    detour: None,
                },
                IrNode {
                    id: "n2".into(),
                    name: "US-West-02".into(),
                    region_tag: Some("US".into()),
                    server: "2.2.2.2".into(),
                    port: 443,
                    protocol: ProtocolConfig::Trojan {
                        password: "p".into(),
                    },
                    tls: None,
                    transport: TransportConfig::Tcp,
                    udp_enabled: true,
                    detour: None,
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn explains_fastest_node_with_delta() {
        let profile = sample_profile();
        let mut rtts = HashMap::new();
        rtts.insert("n1".into(), 42);
        rtts.insert("n2".into(), 145);

        let report = explain_route(
            "https://claude.ai/chat",
            Some(&profile),
            &rtts,
            None,
            &[],
            None,
        );
        assert_eq!(report.domain, "claude.ai");
        assert_eq!(report.recommended_node, "JP-Tokyo-01");
        assert_eq!(report.latency_ms, Some(42));
        assert!(report.reason.contains("42 ms"));
        assert!(report.reason.contains("103 ms"));
    }

    #[test]
    fn pinned_domain_overrides_latency_ranking() {
        let profile = sample_profile();
        let mut rtts = HashMap::new();
        rtts.insert("n1".into(), 42);
        rtts.insert("n2".into(), 145);
        let pins = vec![DomainPinEntry {
            domain: "claude.ai".into(),
            node_name: "US-West-02".into(),
            updated_at_ms: 1,
        }];

        let report = explain_route("api.claude.ai", Some(&profile), &rtts, None, &pins, None);
        assert_eq!(report.recommended_node, "US-West-02");
        assert_eq!(report.pinned_node.as_deref(), Some("US-West-02"));
        assert!(report.reason.contains("固定专属节点"));
    }
}

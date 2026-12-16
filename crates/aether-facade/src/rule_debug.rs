//! PRD Phase P1: Rule Debugger (multi-dimension simulator + skipped-rule trace),
//! Rule Health Audit (duplicate / shadowed / dead / unknown-target detection),
//! and Multi-Format Configuration Exporter (Surge `.conf`, Clash YAML, sing-box JSON).

use std::collections::{HashMap, HashSet};

use aether_ir::{IrNode, IrRule, ProfileIR, RuleTarget};
use aether_rules::{Network, RuleExpr, SourceRule};
use aether_runtime::{BuiltInTarget, ProtocolConfig};

use crate::{
    AetherError, ErrorCode, RoutingMode, RuleAuditIssue, RuleAuditReport, RuleSimulationReport,
};

pub struct TaggedRule {
    pub source: &'static str,
    pub rule: SourceRule,
}

fn format_source_rule(rule: &SourceRule) -> String {
    match rule {
        SourceRule::DomainExact { domain, target } => format!("DOMAIN,{domain},{target}"),
        SourceRule::DomainSuffix { suffix, target } => format!("DOMAIN-SUFFIX,{suffix},{target}"),
        SourceRule::DomainKeyword { keyword, target } => {
            format!("DOMAIN-KEYWORD,{keyword},{target}")
        }
        SourceRule::IpCidr {
            cidr,
            target,
            no_resolve,
        } => {
            if *no_resolve {
                format!("IP-CIDR,{cidr},{target},no-resolve")
            } else {
                format!("IP-CIDR,{cidr},{target}")
            }
        }
        SourceRule::GeoIp {
            code,
            target,
            no_resolve,
        } => {
            if *no_resolve {
                format!("GEOIP,{code},{target},no-resolve")
            } else {
                format!("GEOIP,{code},{target}")
            }
        }
        SourceRule::GeoSite { code, target } => format!("GEOSITE,{code},{target}"),
        SourceRule::IpAsn {
            asn,
            target,
            no_resolve,
        } => {
            if *no_resolve {
                format!("IP-ASN,{asn},{target},no-resolve")
            } else {
                format!("IP-ASN,{asn},{target}")
            }
        }
        SourceRule::RuleSet { name, target } => format!("RULE-SET,{name},{target}"),
        SourceRule::Complex { expr, target } => format!("{},{target}", format_rule_expr(expr)),
        SourceRule::Final { target } => format!("FINAL,{target}"),
        SourceRule::Unsupported { raw } => raw.clone(),
    }
}

/// Clash / mihomo spelling of a `COMPLEX` expression, without the target:
/// `AND,((DOMAIN-SUFFIX,x),(DST-PORT,443))`.
pub(crate) fn format_rule_expr(expr: &RuleExpr) -> String {
    let group = |name: &str, children: &[RuleExpr]| {
        let inner: Vec<String> = children
            .iter()
            .map(|c| format!("({})", format_rule_expr(c)))
            .collect();
        format!("{name},({})", inner.join(","))
    };
    match expr {
        RuleExpr::And(c) => group("AND", c),
        RuleExpr::Or(c) => group("OR", c),
        RuleExpr::Not(e) => group("NOT", std::slice::from_ref(e.as_ref())),
        RuleExpr::Domain(d) => format!("DOMAIN,{d}"),
        RuleExpr::DomainSuffix(d) => format!("DOMAIN-SUFFIX,{d}"),
        RuleExpr::DomainKeyword(k) => format!("DOMAIN-KEYWORD,{k}"),
        RuleExpr::DomainRegex(r) => format!("DOMAIN-REGEX,{r}"),
        RuleExpr::IpCidr { cidr, no_resolve } => {
            if *no_resolve {
                format!("IP-CIDR,{cidr},no-resolve")
            } else {
                format!("IP-CIDR,{cidr}")
            }
        }
        RuleExpr::DstPort(ranges) => {
            let parts: Vec<String> = ranges
                .iter()
                .map(|&(lo, hi)| {
                    if lo == hi {
                        lo.to_string()
                    } else {
                        format!("{lo}-{hi}")
                    }
                })
                .collect();
            format!("DST-PORT,{}", parts.join("/"))
        }
        RuleExpr::Network(n) => match n {
            Network::Tcp => "NETWORK,tcp".to_string(),
            Network::Udp => "NETWORK,udp".to_string(),
        },
        RuleExpr::ProcessName(p) => format!("PROCESS-NAME,{p}"),
        RuleExpr::UserAgent(ua) => format!("USER-AGENT,{ua}"),
    }
}

fn rule_target(rule: &SourceRule) -> Option<&str> {
    match rule {
        SourceRule::DomainExact { target, .. }
        | SourceRule::DomainSuffix { target, .. }
        | SourceRule::DomainKeyword { target, .. }
        | SourceRule::IpCidr { target, .. }
        | SourceRule::GeoIp { target, .. }
        | SourceRule::GeoSite { target, .. }
        | SourceRule::IpAsn { target, .. }
        | SourceRule::RuleSet { target, .. }
        | SourceRule::Complex { target, .. }
        | SourceRule::Final { target } => Some(target.as_str()),
        SourceRule::Unsupported { .. } => None,
    }
}

/// Extracts `(host, optional_port)` from a URL, `host:port`, or bare domain.
pub fn extract_host_port(input: &str) -> (String, Option<u16>) {
    let trimmed = input.trim();
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Some((h, p)) = host_port.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.trim_end_matches('.').to_ascii_lowercase(), Some(port));
    }
    (host_port.trim_end_matches('.').to_ascii_lowercase(), None)
}

fn ip_matches_cidr(ip_str: &str, cidr: &str) -> bool {
    let Ok(ip) = ip_str.trim().parse::<std::net::IpAddr>() else {
        return false;
    };
    let Some((net_str, prefix_str)) = cidr.trim().split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(prefix)) = (
        net_str.trim().parse::<std::net::IpAddr>(),
        prefix_str.trim().parse::<u8>(),
    ) else {
        return false;
    };
    match (ip, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn match_rule_entry(
    host: &str,
    ip: Option<&str>,
    rule: &SourceRule,
    rule_sets: &HashMap<String, Vec<SourceRule>>,
) -> Option<String> {
    match rule {
        SourceRule::DomainExact { domain, target } => {
            if !host.is_empty() && host == domain.trim().to_ascii_lowercase() {
                Some(target.clone())
            } else {
                None
            }
        }
        SourceRule::DomainSuffix { suffix, target } => {
            let s = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
            if !host.is_empty() && (host == s || host.ends_with(&format!(".{s}"))) {
                Some(target.clone())
            } else {
                None
            }
        }
        SourceRule::DomainKeyword { keyword, target } => {
            let kw = keyword.trim().to_ascii_lowercase();
            if !host.is_empty() && !kw.is_empty() && host.contains(&kw) {
                Some(target.clone())
            } else {
                None
            }
        }
        SourceRule::IpCidr { cidr, target, .. } => {
            if let Some(ip_s) = ip
                && ip_matches_cidr(ip_s, cidr)
            {
                Some(target.clone())
            } else {
                None
            }
        }
        SourceRule::RuleSet { name, target } => {
            if let Some(entries) = rule_sets.get(name) {
                for sub in entries {
                    if match_rule_entry(host, ip, sub, rule_sets).is_some() {
                        return Some(target.clone());
                    }
                }
            }
            None
        }
        SourceRule::Final { target } => Some(target.clone()),
        _ => None,
    }
}

/// Simulates a request against all active rules and produces a complete decision trace.
#[allow(clippy::too_many_arguments)]
pub fn simulate_rule(
    url_or_domain: &str,
    ip: Option<&str>,
    port: Option<u16>,
    routing_mode: RoutingMode,
    tagged_rules: &[TaggedRule],
    rule_sets: &HashMap<String, Vec<SourceRule>>,
    default_group: &str,
    active_node_name: Option<&str>,
) -> Result<RuleSimulationReport, AetherError> {
    let (host, parsed_port) = extract_host_port(url_or_domain);
    let clean_ip = ip.map(str::trim).filter(|s| !s.is_empty());
    if host.is_empty() && clean_ip.is_none() {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "please enter a URL, domain, or IP address",
            false,
        ));
    }
    let effective_port = port.or(parsed_port).unwrap_or(443);

    match routing_mode {
        RoutingMode::Direct => {
            return Ok(RuleSimulationReport {
                host,
                port: effective_port,
                matched_rule: "MODE,DIRECT (全局直连)".to_string(),
                matched_source: "全局路由模式".to_string(),
                final_action: "DIRECT".to_string(),
                resolved_node: "直连".to_string(),
                evaluated_count: 1,
                matched_index: Some(0),
                skipped_sample: Vec::new(),
            });
        }
        RoutingMode::Global => {
            return Ok(RuleSimulationReport {
                host,
                port: effective_port,
                matched_rule: format!("MODE,GLOBAL → {default_group}"),
                matched_source: "全局路由模式".to_string(),
                final_action: default_group.to_string(),
                resolved_node: active_node_name.unwrap_or("默认节点").to_string(),
                evaluated_count: 1,
                matched_index: Some(0),
                skipped_sample: Vec::new(),
            });
        }
        RoutingMode::Rule => {}
    }

    let mut skipped_sample: Vec<String> = Vec::new();
    for (idx, tr) in tagged_rules.iter().enumerate() {
        if let Some(mut action) = match_rule_entry(&host, clean_ip, &tr.rule, rule_sets) {
            if action.eq_ignore_ascii_case("PROXY") && default_group == "DIRECT" {
                action = "DIRECT".to_string();
            }
            let resolved_node = if action.eq_ignore_ascii_case("DIRECT") {
                "直连".to_string()
            } else if action.to_ascii_uppercase().starts_with("REJECT") {
                "拦截丢弃".to_string()
            } else {
                active_node_name.unwrap_or(&action).to_string()
            };
            return Ok(RuleSimulationReport {
                host,
                port: effective_port,
                matched_rule: format_source_rule(&tr.rule),
                matched_source: tr.source.to_string(),
                final_action: action,
                resolved_node,
                evaluated_count: (idx + 1) as u32,
                matched_index: Some(idx as u32),
                skipped_sample,
            });
        }
        if skipped_sample.len() < 15 {
            skipped_sample.push(format!(
                "#{} [{}] {}",
                idx + 1,
                tr.source,
                format_source_rule(&tr.rule)
            ));
        }
    }

    let resolved_node = if default_group == "DIRECT" {
        "直连".to_string()
    } else {
        active_node_name.unwrap_or(default_group).to_string()
    };
    Ok(RuleSimulationReport {
        host,
        port: effective_port,
        matched_rule: format!("FINAL,{default_group} (隐式兜底)"),
        matched_source: "引擎默认".to_string(),
        final_action: default_group.to_string(),
        resolved_node,
        evaluated_count: tagged_rules.len() as u32,
        matched_index: None,
        skipped_sample,
    })
}

/// Audits all active rules for duplicates, shadowed/unreachable rules, and unknown targets.
pub fn audit_rules(tagged_rules: &[TaggedRule], group_names: &[String]) -> RuleAuditReport {
    let mut issues: Vec<RuleAuditIssue> = Vec::new();
    let mut seen_exact: HashMap<String, u32> = HashMap::new();
    let mut seen_suffixes: Vec<(String, u32)> = Vec::new();
    let mut seen_final_at: Option<u32> = None;

    let group_set_upper: HashSet<String> =
        group_names.iter().map(|g| g.to_ascii_uppercase()).collect();

    for (idx, tr) in tagged_rules.iter().enumerate() {
        let rule_idx = idx as u32;
        let text = format_source_rule(&tr.rule);

        // 1. Dead rule after FINAL
        if let Some(final_idx) = seen_final_at {
            issues.push(RuleAuditIssue {
                rule_index: rule_idx,
                severity: "warning".to_string(),
                kind: "dead_after_final".to_string(),
                rule_text: text,
                reason: format!(
                    "位于第 #{} 条 FINAL 兜底规则之后，永远不会被命中",
                    final_idx + 1
                ),
            });
            continue;
        }

        // 2. Unknown policy target check
        if let Some(target) = rule_target(&tr.rule) {
            let tu = target.trim().to_ascii_uppercase();
            let valid_builtin = matches!(
                tu.as_str(),
                "DIRECT" | "REJECT" | "REJECT-DROP" | "BLOCK" | "PROXY"
            );
            if !valid_builtin && !group_set_upper.contains(&tu) {
                issues.push(RuleAuditIssue {
                    rule_index: rule_idx,
                    severity: "error".to_string(),
                    kind: "unknown_target".to_string(),
                    rule_text: text.clone(),
                    reason: format!("策略目标 '{target}' 未在当前策略组中定义"),
                });
            }
        }

        // 3. Duplicate & Shadowed domain rules
        match &tr.rule {
            SourceRule::DomainExact { domain, .. } => {
                let d = domain.trim().to_ascii_lowercase();
                let key = format!("D:{d}");
                if let Some(&prev) = seen_exact.get(&key) {
                    issues.push(RuleAuditIssue {
                        rule_index: rule_idx,
                        severity: "warning".to_string(),
                        kind: "duplicate".to_string(),
                        rule_text: text,
                        reason: format!("与第 #{} 条规则完全重复", prev + 1),
                    });
                } else if let Some((suf, prev)) = seen_suffixes
                    .iter()
                    .find(|(s, _)| d == *s || d.ends_with(&format!(".{s}")))
                {
                    issues.push(RuleAuditIssue {
                        rule_index: rule_idx,
                        severity: "warning".to_string(),
                        kind: "shadowed".to_string(),
                        rule_text: text,
                        reason: format!(
                            "已被第 #{} 条 DOMAIN-SUFFIX,{suf} 完全遮蔽，永远不会生效",
                            prev + 1
                        ),
                    });
                } else {
                    seen_exact.insert(key, rule_idx);
                }
            }
            SourceRule::DomainSuffix { suffix, .. } => {
                let s = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
                if let Some((prev_s, prev)) = seen_suffixes
                    .iter()
                    .find(|(ps, _)| s == *ps || s.ends_with(&format!(".{ps}")))
                {
                    let is_dup = s == *prev_s;
                    issues.push(RuleAuditIssue {
                        rule_index: rule_idx,
                        severity: "warning".to_string(),
                        kind: if is_dup { "duplicate" } else { "shadowed" }.to_string(),
                        rule_text: text,
                        reason: if is_dup {
                            format!("与第 #{} 条 DOMAIN-SUFFIX,{prev_s} 重复", prev + 1)
                        } else {
                            format!(
                                "已被第 #{} 条更宽泛的 DOMAIN-SUFFIX,{prev_s} 遮蔽",
                                prev + 1
                            )
                        },
                    });
                } else {
                    seen_suffixes.push((s, rule_idx));
                }
            }
            SourceRule::Final { .. } => {
                seen_final_at = Some(rule_idx);
            }
            _ => {}
        }
    }

    let issue_count = issues.len() as u32;
    RuleAuditReport {
        total_rules: tagged_rules.len() as u32,
        issue_count,
        issues,
    }
}

/// Exports the active profile (nodes + rules) to Surge `.conf`, Clash YAML, or sing-box JSON.
pub fn export_config_format(
    format: &str,
    profile: Option<&ProfileIR>,
    extra_rules: &[IrRule],
) -> Result<String, AetherError> {
    let nodes: &[IrNode] = profile.map_or(&[], |p| p.nodes.as_slice());
    let mut all_rules: Vec<&IrRule> = extra_rules.iter().collect();
    if let Some(p) = profile {
        all_rules.extend(p.rules.iter());
    }

    match format.trim().to_ascii_lowercase().as_str() {
        "surge" | "shadowrocket" | "conf" => Ok(export_surge_conf(nodes, &all_rules)),
        "clash" | "mihomo" | "yaml" => Ok(export_clash_yaml(nodes, &all_rules)),
        "singbox" | "sing-box" | "json" => Ok(export_singbox_json(nodes, &all_rules)),
        other => Err(AetherError::new(
            ErrorCode::InvalidArgument,
            format!("unsupported export format '{other}' (expected surge, clash, or singbox)"),
            false,
        )),
    }
}

fn target_str(t: &RuleTarget) -> String {
    match t {
        RuleTarget::BuiltIn(BuiltInTarget::Direct) => "DIRECT".to_string(),
        RuleTarget::BuiltIn(BuiltInTarget::Reject) => "REJECT".to_string(),
        RuleTarget::BuiltIn(BuiltInTarget::RejectDrop) => "REJECT-DROP".to_string(),
        RuleTarget::BuiltIn(BuiltInTarget::Dns) => "DNS".to_string(),
        RuleTarget::GroupOrNode(s) => s.clone(),
    }
}

fn export_surge_conf(nodes: &[IrNode], rules: &[&IrRule]) -> String {
    let mut out = String::from(
        "[General]\nbypass-system = true\nskip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local\ndns-server = 223.5.5.5, 1.1.1.1\n\n[Proxy]\n",
    );
    let mut node_names = Vec::new();
    for n in nodes {
        let name = n.name.replace([',', '='], "_");
        let line = match &n.protocol {
            ProtocolConfig::Shadowsocks {
                method, password, ..
            } => format!(
                "{name} = ss, {}, {}, encrypt-method={method}, password={password}",
                n.server, n.port
            ),
            ProtocolConfig::Trojan { password } => {
                let sni = n
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.as_deref())
                    .unwrap_or(&n.server);
                format!(
                    "{name} = trojan, {}, {}, password={password}, sni={sni}",
                    n.server, n.port
                )
            }
            ProtocolConfig::Vmess { uuid, security, .. } => {
                format!(
                    "{name} = vmess, {}, {}, username={uuid}, encrypt-method={security}",
                    n.server, n.port
                )
            }
            ProtocolConfig::Socks5 { username, password } => {
                let auth = match (username, password) {
                    (Some(u), Some(p)) => format!(", {u}, {p}"),
                    _ => String::new(),
                };
                format!("{name} = socks5, {}, {}{auth}", n.server, n.port)
            }
            ProtocolConfig::Http { username, password } => {
                let auth = match (username, password) {
                    (Some(u), Some(p)) => format!(", {u}, {p}"),
                    _ => String::new(),
                };
                format!("{name} = http, {}, {}{auth}", n.server, n.port)
            }
            _ => continue,
        };
        node_names.push(name);
        out.push_str(&line);
        out.push('\n');
    }

    out.push_str("\n[Proxy Group]\n");
    if node_names.is_empty() {
        out.push_str("PROXY = select, DIRECT\n");
    } else {
        out.push_str(&format!(
            "PROXY = select, {}, DIRECT\n",
            node_names.join(", ")
        ));
    }

    out.push_str("\n[Rule]\n");
    if rules.is_empty() {
        out.push_str("DOMAIN-SUFFIX,cn,DIRECT\nFINAL,PROXY\n");
    } else {
        for r in rules {
            match r {
                IrRule::DomainExact { domain, target } => {
                    out.push_str(&format!("DOMAIN,{domain},{}\n", target_str(target)));
                }
                IrRule::DomainSuffix { suffix, target } => {
                    out.push_str(&format!("DOMAIN-SUFFIX,{suffix},{}\n", target_str(target)));
                }
                IrRule::DomainKeyword { keyword, target } => {
                    out.push_str(&format!(
                        "DOMAIN-KEYWORD,{keyword},{}\n",
                        target_str(target)
                    ));
                }
                IrRule::IpCidr {
                    cidr,
                    target,
                    no_resolve,
                } => {
                    let nr = if *no_resolve { ",no-resolve" } else { "" };
                    out.push_str(&format!("IP-CIDR,{cidr},{}{nr}\n", target_str(target)));
                }
                IrRule::Final { target } => {
                    out.push_str(&format!("FINAL,{}\n", target_str(target)));
                }
                _ => {}
            }
        }
    }
    out
}

fn export_clash_yaml(nodes: &[IrNode], rules: &[&IrRule]) -> String {
    let mut out = String::from("mixed-port: 7890\nmode: rule\nproxies:\n");
    let mut names = Vec::new();
    for n in nodes {
        let safe_name = n.name.replace('"', "'");
        let entry = match &n.protocol {
            ProtocolConfig::Shadowsocks {
                method, password, ..
            } => format!(
                "  - {{name: \"{safe_name}\", type: ss, server: {}, port: {}, cipher: {method}, password: \"{password}\"}}\n",
                n.server, n.port
            ),
            ProtocolConfig::Trojan { password } => format!(
                "  - {{name: \"{safe_name}\", type: trojan, server: {}, port: {}, password: \"{password}\"}}\n",
                n.server, n.port
            ),
            ProtocolConfig::Vless { uuid, .. } => format!(
                "  - {{name: \"{safe_name}\", type: vless, server: {}, port: {}, uuid: \"{uuid}\", tls: true}}\n",
                n.server, n.port
            ),
            ProtocolConfig::Vmess {
                uuid,
                alter_id,
                security,
            } => format!(
                "  - {{name: \"{safe_name}\", type: vmess, server: {}, port: {}, uuid: \"{uuid}\", alterId: {alter_id}, cipher: {security}}}\n",
                n.server, n.port
            ),
            ProtocolConfig::Hysteria2 { password, .. } => format!(
                "  - {{name: \"{safe_name}\", type: hysteria2, server: {}, port: {}, password: \"{password}\"}}\n",
                n.server, n.port
            ),
            _ => continue,
        };
        names.push(format!("\"{safe_name}\""));
        out.push_str(&entry);
    }

    out.push_str("proxy-groups:\n");
    if names.is_empty() {
        out.push_str("  - {name: \"PROXY\", type: select, proxies: [DIRECT]}\n");
    } else {
        out.push_str(&format!(
            "  - {{name: \"PROXY\", type: select, proxies: [{}, DIRECT]}}\n",
            names.join(", ")
        ));
    }

    out.push_str("rules:\n");
    if rules.is_empty() {
        out.push_str("  - DOMAIN-SUFFIX,cn,DIRECT\n  - MATCH,PROXY\n");
    } else {
        for r in rules {
            match r {
                IrRule::DomainExact { domain, target } => {
                    out.push_str(&format!("  - DOMAIN,{domain},{}\n", target_str(target)));
                }
                IrRule::DomainSuffix { suffix, target } => {
                    out.push_str(&format!(
                        "  - DOMAIN-SUFFIX,{suffix},{}\n",
                        target_str(target)
                    ));
                }
                IrRule::DomainKeyword { keyword, target } => {
                    out.push_str(&format!(
                        "  - DOMAIN-KEYWORD,{keyword},{}\n",
                        target_str(target)
                    ));
                }
                IrRule::IpCidr {
                    cidr,
                    target,
                    no_resolve,
                } => {
                    let nr = if *no_resolve { ",no-resolve" } else { "" };
                    out.push_str(&format!("  - IP-CIDR,{cidr},{}{nr}\n", target_str(target)));
                }
                IrRule::Final { target } => {
                    out.push_str(&format!("  - MATCH,{}\n", target_str(target)));
                }
                _ => {}
            }
        }
    }
    out
}

fn export_singbox_json(nodes: &[IrNode], rules: &[&IrRule]) -> String {
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();
    for n in nodes {
        let tag = n.name.replace('"', "'");
        let obj = match &n.protocol {
            ProtocolConfig::Shadowsocks {
                method, password, ..
            } => format!(
                r#"    {{"type": "shadowsocks", "tag": "{tag}", "server": "{}", "server_port": {}, "method": "{method}", "password": "{password}"}}"#,
                n.server, n.port
            ),
            ProtocolConfig::Trojan { password } => format!(
                r#"    {{"type": "trojan", "tag": "{tag}", "server": "{}", "server_port": {}, "password": "{password}", "tls": {{"enabled": true}}}}"#,
                n.server, n.port
            ),
            ProtocolConfig::Vless { uuid, .. } => format!(
                r#"    {{"type": "vless", "tag": "{tag}", "server": "{}", "server_port": {}, "uuid": "{uuid}", "tls": {{"enabled": true}}}}"#,
                n.server, n.port
            ),
            ProtocolConfig::Hysteria2 { password, .. } => format!(
                r#"    {{"type": "hysteria2", "tag": "{tag}", "server": "{}", "server_port": {}, "password": "{password}", "tls": {{"enabled": true}}}}"#,
                n.server, n.port
            ),
            _ => continue,
        };
        tags.push(format!("\"{tag}\""));
        outbounds.push(obj);
    }

    let selector_members = if tags.is_empty() {
        "\"direct\"".to_string()
    } else {
        format!("{}, \"direct\"", tags.join(", "))
    };
    let mut all_outbounds = vec![
        format!(r#"    {{"type": "selector", "tag": "PROXY", "outbounds": [{selector_members}]}}"#),
        r#"    {"type": "direct", "tag": "direct"}"#.to_string(),
        r#"    {"type": "block", "tag": "block"}"#.to_string(),
    ];
    all_outbounds.extend(outbounds);

    let mut route_rules = Vec::new();
    for r in rules {
        match r {
            IrRule::DomainExact { domain, target } => {
                let ob = map_sb_target(target);
                route_rules.push(format!(
                    r#"      {{"domain": ["{domain}"], "outbound": "{ob}"}}"#
                ));
            }
            IrRule::DomainSuffix { suffix, target } => {
                let ob = map_sb_target(target);
                route_rules.push(format!(
                    r#"      {{"domain_suffix": ["{suffix}"], "outbound": "{ob}"}}"#
                ));
            }
            IrRule::IpCidr { cidr, target, .. } => {
                let ob = map_sb_target(target);
                route_rules.push(format!(
                    r#"      {{"ip_cidr": ["{cidr}"], "outbound": "{ob}"}}"#
                ));
            }
            _ => {}
        }
    }

    format!(
        "{{\n  \"outbounds\": [\n{}\n  ],\n  \"route\": {{\n    \"rules\": [\n{}\n    ],\n    \"final\": \"PROXY\"\n  }}\n}}\n",
        all_outbounds.join(",\n"),
        route_rules.join(",\n")
    )
}

fn map_sb_target(t: &RuleTarget) -> String {
    match t {
        RuleTarget::BuiltIn(BuiltInTarget::Direct) => "direct".to_string(),
        RuleTarget::BuiltIn(BuiltInTarget::Reject | BuiltInTarget::RejectDrop) => {
            "block".to_string()
        }
        _ => "PROXY".to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn audit_detects_shadowed_duplicate_and_dead_rules() {
        let rules = vec![
            TaggedRule {
                source: "配置",
                rule: SourceRule::DomainSuffix {
                    suffix: "google.com".into(),
                    target: "PROXY".into(),
                },
            },
            TaggedRule {
                source: "配置",
                rule: SourceRule::DomainExact {
                    domain: "mail.google.com".into(),
                    target: "DIRECT".into(),
                },
            },
            TaggedRule {
                source: "配置",
                rule: SourceRule::Final {
                    target: "PROXY".into(),
                },
            },
            TaggedRule {
                source: "配置",
                rule: SourceRule::DomainSuffix {
                    suffix: "example.com".into(),
                    target: "DIRECT".into(),
                },
            },
        ];
        let report = audit_rules(&rules, &["Proxy".to_string()]);
        assert_eq!(report.total_rules, 4);
        assert_eq!(report.issue_count, 2);
        assert_eq!(report.issues[0].kind, "shadowed");
        assert_eq!(report.issues[1].kind, "dead_after_final");
    }

    #[test]
    fn simulator_extracts_url_host_and_traces_skipped_rules() {
        let rules = vec![
            TaggedRule {
                source: "配置",
                rule: SourceRule::DomainSuffix {
                    suffix: "cn".into(),
                    target: "DIRECT".into(),
                },
            },
            TaggedRule {
                source: "配置",
                rule: SourceRule::DomainSuffix {
                    suffix: "github.com".into(),
                    target: "PROXY".into(),
                },
            },
        ];
        let rep = simulate_rule(
            "https://api.github.com:443/repos",
            None,
            None,
            RoutingMode::Rule,
            &rules,
            &HashMap::new(),
            "Proxy",
            Some("JP-01"),
        )
        .unwrap();
        assert_eq!(rep.host, "api.github.com");
        assert_eq!(rep.port, 443);
        assert_eq!(rep.final_action, "PROXY");
        assert_eq!(rep.resolved_node, "JP-01");
        assert_eq!(rep.evaluated_count, 2);
        assert_eq!(rep.skipped_sample.len(), 1);
    }
}

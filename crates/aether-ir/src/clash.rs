//! Clash / mihomo YAML subscription parser (SPEC §5.1, ADR-0005).
//!
//! Uses `yaml-rust2` DOM traversal so malformed entries inside `proxies`,
//! `proxy-groups`, or `rules` emit per-entry `ParseWarning`s without aborting
//! the rest of the document.

use std::collections::{HashMap, HashSet};

use aether_runtime::{
    GroupMember, GroupStrategy, ProtocolConfig, RealityConfig, TlsConfig, TransportConfig,
};
use yaml_rust2::{Yaml, YamlLoader};

use crate::{
    model::{
        DetectedFormat, IrError, IrGroup, IrNode, IrRule, IrSmartConfig, IrWeightRule,
        ParseOutcome, ParseWarning, ParseWarningCode, ProfileIR, WarningScope,
        parse_builtin_target, parse_policy_priority, resolve_detours,
    },
    region::extract_region_tag,
    rule_parse::parse_rule_line,
    util::{is_supported_ss_method, is_valid_host},
};

/// Parses a Clash / mihomo YAML document.
pub fn parse_clash_yaml(input: &str) -> Result<ParseOutcome, IrError> {
    let docs = YamlLoader::load_from_str(input)
        .map_err(|err| IrError::ParseFailed(format!("invalid Clash YAML: {err}")))?;
    let Some(root) = docs.first() else {
        return Err(IrError::ParseFailed("empty YAML document".to_string()));
    };
    let Some(map) = root.as_hash() else {
        return Err(IrError::ParseFailed(
            "Clash YAML root must be a mapping".to_string(),
        ));
    };

    let mut nodes: Vec<IrNode> = Vec::new();
    let mut node_indices: Vec<u32> = Vec::new();
    let mut warnings: Vec<ParseWarning> = Vec::new();
    let mut seen_dedup = HashSet::new();

    if let Some(proxies) = map_get(map, "proxies").and_then(Yaml::as_vec) {
        for (idx, item) in proxies.iter().enumerate() {
            let index = idx as u32;
            match parse_clash_proxy(item, index) {
                Ok(node) => {
                    let key = node.dedup_key();
                    if seen_dedup.insert(key) {
                        nodes.push(node);
                        node_indices.push(index);
                    } else {
                        warnings.push(ParseWarning {
                            scope: WarningScope::Node,
                            index,
                            raw_name: Some(node.name),
                            code: ParseWarningCode::DuplicateNode,
                            detail: "duplicate node skipped".to_string(),
                        });
                    }
                }
                Err(warn) => warnings.push(warn),
            }
        }
    }

    // Resolve dialer-proxy detours now that all valid nodes are known.
    resolve_detours(&mut nodes, &node_indices, &mut warnings);

    let node_name_to_id: HashMap<String, String> = nodes
        .iter()
        .map(|n| (n.name.clone(), n.id.clone()))
        .collect();

    // Parse proxy-groups in two passes so forward references between groups work.
    struct RawGroup {
        index: u32,
        name: String,
        strategy: GroupStrategy,
        raw_members: Vec<String>,
        test_url: Option<String>,
        interval_secs: Option<u32>,
        smart: Option<IrSmartConfig>,
    }

    let mut raw_groups: Vec<RawGroup> = Vec::new();
    let mut valid_group_names: HashSet<String> = HashSet::new();

    if let Some(groups_yaml) = map_get(map, "proxy-groups").and_then(Yaml::as_vec) {
        for (idx, item) in groups_yaml.iter().enumerate() {
            let index = idx as u32;
            let Some(gmap) = item.as_hash() else {
                warnings.push(ParseWarning {
                    scope: WarningScope::Group,
                    index,
                    raw_name: None,
                    code: ParseWarningCode::MissingField,
                    detail: "proxy-group entry must be a mapping".to_string(),
                });
                continue;
            };

            let raw_name = yaml_str(gmap, "name").map(str::to_string);
            let Some(name) = raw_name.clone().filter(|s| !s.trim().is_empty()) else {
                warnings.push(ParseWarning {
                    scope: WarningScope::Group,
                    index,
                    raw_name,
                    code: ParseWarningCode::MissingField,
                    detail: "proxy-group missing 'name'".to_string(),
                });
                continue;
            };

            let Some(gtype) = yaml_str(gmap, "type") else {
                warnings.push(ParseWarning {
                    scope: WarningScope::Group,
                    index,
                    raw_name: Some(name),
                    code: ParseWarningCode::MissingField,
                    detail: "proxy-group missing 'type'".to_string(),
                });
                continue;
            };

            let strategy = match gtype.to_ascii_lowercase().as_str() {
                "select" => GroupStrategy::Manual,
                "url-test" | "smart" => GroupStrategy::SmartAuto,
                "fallback" => GroupStrategy::Fallback,
                "load-balance" => GroupStrategy::LoadBalance,
                other => {
                    warnings.push(ParseWarning {
                        scope: WarningScope::Group,
                        index,
                        raw_name: Some(name),
                        code: ParseWarningCode::UnsupportedOption,
                        detail: format!("unsupported proxy-group type '{other}'"),
                    });
                    continue;
                }
            };

            let raw_members: Vec<String> = map_get(gmap, "proxies")
                .and_then(Yaml::as_vec)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Yaml::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();

            let test_url = yaml_str(gmap, "url").map(str::to_string);
            let interval_secs = yaml_u64(gmap, "interval").and_then(|v| u32::try_from(v).ok());
            let smart = gtype.eq_ignore_ascii_case("smart").then(|| {
                parse_smart_group(gmap, |detail| {
                    warnings.push(ParseWarning {
                        scope: WarningScope::Group,
                        index,
                        raw_name: Some(name.clone()),
                        code: ParseWarningCode::UnsupportedOption,
                        detail,
                    });
                })
            });

            valid_group_names.insert(name.clone());
            raw_groups.push(RawGroup {
                index,
                name,
                strategy,
                raw_members,
                test_url,
                interval_secs,
                smart,
            });
        }
    }

    let mut groups: Vec<IrGroup> = Vec::with_capacity(raw_groups.len());
    for rg in raw_groups {
        let mut members = Vec::with_capacity(rg.raw_members.len());
        for m in rg.raw_members {
            if let Some(builtin) = parse_builtin_target(&m) {
                members.push(GroupMember::BuiltIn(builtin));
            } else if let Some(node_id) = node_name_to_id.get(&m) {
                members.push(GroupMember::Node(node_id.clone()));
            } else if valid_group_names.contains(&m) {
                members.push(GroupMember::Group(m));
            } else {
                warnings.push(ParseWarning {
                    scope: WarningScope::Group,
                    index: rg.index,
                    raw_name: Some(rg.name.clone()),
                    code: ParseWarningCode::UnknownGroupMember,
                    detail: format!("group member '{m}' does not exist"),
                });
            }
        }
        groups.push(IrGroup {
            id: rg.name.clone(),
            name: rg.name,
            strategy: rg.strategy,
            members,
            test_url: rg.test_url,
            interval_secs: rg.interval_secs,
            smart: rg.smart,
        });
    }

    // Parse rules in order.
    let mut rules: Vec<IrRule> = Vec::new();
    if let Some(rules_yaml) = map_get(map, "rules").and_then(Yaml::as_vec) {
        for (idx, item) in rules_yaml.iter().enumerate() {
            let index = idx as u32;
            let Some(line) = item.as_str() else {
                warnings.push(ParseWarning {
                    scope: WarningScope::Rule,
                    index,
                    raw_name: None,
                    code: ParseWarningCode::MalformedRule,
                    detail: "rule entry must be a string".to_string(),
                });
                continue;
            };
            match parse_rule_line(line) {
                // `RULE-SET,<provider>` → the provider's URL, so the list is
                // fetched like Surge / QX remote lists (M4.14).
                Ok(IrRule::RuleSet { name, target }) => {
                    let url = map_get(map, "rule-providers")
                        .and_then(Yaml::as_hash)
                        .and_then(|p| map_get(p, &name))
                        .and_then(Yaml::as_hash)
                        .and_then(|p| yaml_str(p, "url"))
                        .map(str::to_string);
                    rules.push(IrRule::RuleSet {
                        name: url.unwrap_or(name),
                        target,
                    });
                }
                Ok(rule) => rules.push(rule),
                Err(detail) => warnings.push(ParseWarning {
                    scope: WarningScope::Rule,
                    index,
                    raw_name: None,
                    code: ParseWarningCode::MalformedRule,
                    detail,
                }),
            }
        }
    }

    Ok(ParseOutcome {
        detected_format: DetectedFormat::Clash,
        profile: ProfileIR {
            profile_id: String::new(),
            nodes,
            groups,
            rules,
            dns: crate::dns_parse::parse_clash_dns(map, &mut warnings),
        },
        warnings,
        extras: crate::model::ImportExtras::default(),
    })
}

fn parse_clash_proxy(item: &Yaml, index: u32) -> Result<IrNode, ParseWarning> {
    let Some(map) = item.as_hash() else {
        return Err(ParseWarning {
            scope: WarningScope::Node,
            index,
            raw_name: None,
            code: ParseWarningCode::MissingField,
            detail: "proxy entry must be a mapping".to_string(),
        });
    };

    let raw_name = yaml_str(map, "name").map(str::to_string);
    let warn = |code: ParseWarningCode, detail: &str| ParseWarning {
        scope: WarningScope::Node,
        index,
        raw_name: raw_name.clone(),
        code,
        detail: detail.to_string(),
    };

    let Some(ptype_raw) = yaml_str(map, "type") else {
        return Err(warn(ParseWarningCode::MissingField, "proxy missing 'type'"));
    };
    let ptype = ptype_raw.to_ascii_lowercase();

    // Check scheme/type first so unknown types like `snell` report `UnknownScheme`.
    if !matches!(
        ptype.as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "ss"
            | "shadowsocks"
            | "hysteria2"
            | "hy2"
            | "tuic"
            | "wireguard"
            | "socks5"
            | "http"
            | "anytls"
    ) {
        return Err(warn(
            ParseWarningCode::UnknownScheme,
            &format!("unsupported proxy type '{ptype}'"),
        ));
    }

    let Some(server_val) = map_get(map, "server") else {
        return Err(warn(
            ParseWarningCode::MissingField,
            "proxy missing 'server'",
        ));
    };
    let Some(server) = server_val.as_str().map(str::trim) else {
        return Err(warn(
            ParseWarningCode::InvalidAddress,
            "proxy 'server' must be a string",
        ));
    };
    if !is_valid_host(server) {
        return Err(warn(
            ParseWarningCode::InvalidAddress,
            "proxy invalid 'server' address",
        ));
    }

    let Some(port_val) = map_get(map, "port") else {
        return Err(warn(ParseWarningCode::MissingField, "proxy missing 'port'"));
    };
    let port = yaml_to_port(port_val)
        .ok_or_else(|| warn(ParseWarningCode::InvalidPort, "proxy invalid 'port'"))?;

    let protocol = match ptype.as_str() {
        "vless" => {
            let uuid = req_str(map, "uuid", &warn)?;
            ProtocolConfig::Vless {
                uuid,
                flow: yaml_str(map, "flow").map(str::to_string),
                encryption: yaml_str(map, "encryption").map(str::to_string),
                packet_encoding: yaml_str(map, "packet-encoding").map(str::to_string),
            }
        }
        "vmess" => {
            let uuid = req_str(map, "uuid", &warn)?;
            let alter_id = yaml_u64(map, "alterId")
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let security = yaml_str(map, "cipher").unwrap_or("auto").to_string();
            ProtocolConfig::Vmess {
                uuid,
                alter_id,
                security,
            }
        }
        "trojan" => {
            let password = req_str(map, "password", &warn)?;
            ProtocolConfig::Trojan { password }
        }
        "ss" | "shadowsocks" => {
            let method = req_str(map, "cipher", &warn)?;
            if !is_supported_ss_method(&method) {
                return Err(warn(
                    ParseWarningCode::UnsupportedOption,
                    &format!("unsupported shadowsocks cipher '{method}'"),
                ));
            }
            let password = req_str(map, "password", &warn)?;
            ProtocolConfig::Shadowsocks {
                method,
                password,
                plugin: yaml_str(map, "plugin").map(str::to_string),
                plugin_opts: None,
            }
        }
        "hysteria2" | "hy2" => {
            let password = req_str(map, "password", &warn)?;
            let obfs_type = match yaml_str(map, "obfs") {
                None => None,
                Some(v) if v.eq_ignore_ascii_case("none") => None,
                Some(v) if v.eq_ignore_ascii_case("salamander") => Some("salamander".to_string()),
                Some(other) => {
                    return Err(warn(
                        ParseWarningCode::UnsupportedOption,
                        &format!("unsupported hysteria2 obfs '{other}'"),
                    ));
                }
            };
            ProtocolConfig::Hysteria2 {
                password,
                obfs_type,
                obfs_password: yaml_str(map, "obfs-password").map(str::to_string),
                up_mbps: yaml_u64(map, "up").and_then(|v| u32::try_from(v).ok()),
                down_mbps: yaml_u64(map, "down").and_then(|v| u32::try_from(v).ok()),
                hop_ports: yaml_str(map, "ports").map(str::to_string),
                hop_interval_secs: yaml_u64(map, "hop-interval")
                    .and_then(|v| u32::try_from(v).ok()),
            }
        }
        "tuic" => {
            let uuid = req_str(map, "uuid", &warn)?;
            let password = req_str(map, "password", &warn)?;
            ProtocolConfig::Tuic {
                uuid,
                password,
                congestion_control: yaml_str(map, "congestion-controller").map(str::to_string),
                udp_relay_mode: yaml_str(map, "udp-relay-mode").map(str::to_string),
                zero_rtt_handshake: yaml_bool(map, "reduce-rtt").unwrap_or(false),
            }
        }
        "wireguard" => {
            let private_key = req_str(map, "private-key", &warn)?;
            let peer_public_key = req_str(map, "public-key", &warn)?;
            let mut local_addresses = Vec::new();
            if let Some(ip) = yaml_str(map, "ip") {
                local_addresses.push(ip.to_string());
            }
            if let Some(ipv6) = yaml_str(map, "ipv6") {
                local_addresses.push(ipv6.to_string());
            }
            let reserved = map_get(map, "reserved")
                .and_then(Yaml::as_vec)
                .and_then(|arr| {
                    let bytes: Vec<u8> = arr
                        .iter()
                        .filter_map(|v| v.as_i64().and_then(|n| u8::try_from(n).ok()))
                        .collect();
                    match (bytes.first(), bytes.get(1), bytes.get(2)) {
                        (Some(&a), Some(&b), Some(&c)) if bytes.len() == 3 => Some([a, b, c]),
                        _ => None,
                    }
                });
            ProtocolConfig::WireGuard {
                private_key,
                peer_public_key,
                pre_shared_key: yaml_str(map, "pre-shared-key").map(str::to_string),
                local_addresses,
                mtu: yaml_u64(map, "mtu").and_then(|v| u16::try_from(v).ok()),
                reserved,
            }
        }
        "socks5" => ProtocolConfig::Socks5 {
            username: yaml_str(map, "username").map(str::to_string),
            password: yaml_str(map, "password").map(str::to_string),
        },
        "http" => ProtocolConfig::Http {
            username: yaml_str(map, "username").map(str::to_string),
            password: yaml_str(map, "password").map(str::to_string),
        },
        "anytls" => {
            let password = req_str(map, "password", &warn)?;
            ProtocolConfig::AnyTls {
                password,
                idle_session_check_interval_secs: yaml_u64(map, "idle-session-check-interval")
                    .and_then(|v| u32::try_from(v).ok()),
                idle_session_timeout_secs: yaml_u64(map, "idle-session-timeout")
                    .and_then(|v| u32::try_from(v).ok()),
                min_idle_session: yaml_u64(map, "min-idle-session")
                    .and_then(|v| u32::try_from(v).ok()),
            }
        }
        _ => unreachable!(),
    };

    let transport = build_clash_transport(map, &ptype);
    let tls = build_clash_tls(map, &ptype);
    let udp_enabled = yaml_bool(map, "udp").unwrap_or(true);
    let detour = yaml_str(map, "dialer-proxy")
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);

    let name = raw_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));
    let region_tag = extract_region_tag(&name);

    Ok(IrNode {
        id: name.clone(),
        name,
        server: server.to_string(),
        port,
        region_tag,
        detour,
        protocol,
        transport,
        tls,
        udp_enabled,
    })
}

fn build_clash_transport(map: &yaml_rust2::yaml::Hash, ptype: &str) -> TransportConfig {
    if matches!(ptype, "hysteria2" | "hy2" | "tuic") {
        return TransportConfig::Quic;
    }
    let net = yaml_str(map, "network")
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    match net.as_str() {
        "ws" => {
            let ws_map = map_get(map, "ws-opts").and_then(Yaml::as_hash);
            let path = ws_map
                .and_then(|m| yaml_str(m, "path"))
                .unwrap_or("/")
                .to_string();
            let header_map = ws_map
                .and_then(|m| map_get(m, "headers"))
                .and_then(Yaml::as_hash);
            let host = header_map
                .and_then(|h| yaml_str(h, "Host"))
                .map(str::to_string);
            // Headers other than `Host` are kept in source order.
            let headers: Vec<(String, String)> = header_map
                .map(|h| {
                    h.iter()
                        .filter_map(|(k, v)| Some((k.as_str()?, v.as_str()?)))
                        .filter(|(k, _)| *k != "Host")
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            // mihomo spells V2Ray HTTPUpgrade as `ws-opts.v2ray-http-upgrade`.
            if ws_map
                .and_then(|m| yaml_bool(m, "v2ray-http-upgrade"))
                .unwrap_or(false)
            {
                return TransportConfig::HttpUpgrade {
                    path,
                    host,
                    headers,
                };
            }
            TransportConfig::Ws {
                path,
                host,
                headers,
                max_early_data: ws_map
                    .and_then(|m| yaml_u64(m, "max-early-data"))
                    .and_then(|v| u32::try_from(v).ok()),
                early_data_header_name: ws_map
                    .and_then(|m| yaml_str(m, "early-data-header-name"))
                    .map(str::to_string),
            }
        }
        "grpc" => {
            let grpc_map = map_get(map, "grpc-opts").and_then(Yaml::as_hash);
            TransportConfig::Grpc {
                service_name: grpc_map
                    .and_then(|m| yaml_str(m, "grpc-service-name"))
                    .unwrap_or("")
                    .to_string(),
                authority: None,
            }
        }
        "h2" => {
            let h2_map = map_get(map, "h2-opts").and_then(Yaml::as_hash);
            let path = h2_map
                .and_then(|m| yaml_str(m, "path"))
                .unwrap_or("/")
                .to_string();
            // `host` is a list in mihomo; a single string is accepted too.
            let hosts = match h2_map.and_then(|m| map_get(m, "host")) {
                Some(Yaml::Array(arr)) => arr
                    .iter()
                    .filter_map(Yaml::as_str)
                    .map(str::to_string)
                    .collect(),
                Some(Yaml::String(h)) => vec![h.clone()],
                _ => Vec::new(),
            };
            TransportConfig::H2 { path, hosts }
        }
        _ => TransportConfig::Tcp,
    }
}

fn build_clash_tls(map: &yaml_rust2::yaml::Hash, ptype: &str) -> Option<TlsConfig> {
    let default_tls = matches!(ptype, "trojan" | "hysteria2" | "hy2" | "tuic" | "anytls");
    let reality_opts = map_get(map, "reality-opts").and_then(Yaml::as_hash);
    let enabled = yaml_bool(map, "tls").unwrap_or(default_tls) || reality_opts.is_some();
    if !enabled {
        return None;
    }

    let reality = reality_opts.and_then(|r| {
        yaml_str(r, "public-key").map(|pbk| RealityConfig {
            public_key: pbk.to_string(),
            short_id: yaml_str(r, "short-id").map(str::to_string),
            spider_x: None,
        })
    });

    let alpn = map_get(map, "alpn")
        .and_then(Yaml::as_vec)
        .map(|arr| {
            arr.iter()
                .filter_map(Yaml::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    Some(TlsConfig {
        server_name: yaml_str(map, "servername")
            .or_else(|| yaml_str(map, "sni"))
            .map(str::to_string),
        alpn,
        insecure: yaml_bool(map, "skip-cert-verify").unwrap_or(false),
        fingerprint: yaml_str(map, "client-fingerprint").map(str::to_string),
        reality,
    })
}

/// Settings of a `type: smart` group (spec "smart 策略组配置项", ADR-0017).
/// Reads BombX's own keys and the mihomo (vernesong) Smart keys:
/// `policy-priority` becomes weight rules (above 1 is preferred); the
/// LightGBM keys have no equivalent and are reported through `warn`.
fn parse_smart_group(gmap: &yaml_rust2::yaml::Hash, mut warn: impl FnMut(String)) -> IrSmartConfig {
    let mut out = IrSmartConfig::default();
    let num = |key: &str| -> Option<f64> {
        map_get(gmap, key).and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_i64().map(|i| i as f64))
                .or_else(|| {
                    v.as_str()
                        .and_then(|s| s.trim().trim_end_matches(['s', 'm']).parse().ok())
                })
        })
    };
    if let Some(v) = yaml_str(gmap, "policy-priority") {
        let (rules, bad) = parse_policy_priority(v, false);
        out.weight_rules.extend(rules);
        for b in bad {
            warn(format!("smart: unreadable policy-priority entry '{b}'"));
        }
    }
    if let Some(w) = map_get(gmap, "weights").and_then(Yaml::as_hash) {
        for (k, v) in w {
            let (Some(pattern), Some(f)) = (
                k.as_str(),
                v.as_f64().or_else(|| v.as_i64().map(|i| i as f64)),
            ) else {
                continue;
            };
            if f > 0.0 {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                out.weight_rules.push(IrWeightRule {
                    pattern: pattern.to_string(),
                    weight_milli: (f * 1000.0).round().clamp(1.0, 1_000_000.0) as u32,
                });
            }
        }
    }
    match yaml_str(gmap, "site-scope")
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("host") => out.config.site_scope = aether_runtime::SiteScope::Host,
        Some("none") => out.config.site_scope = aether_runtime::SiteScope::None,
        Some("etld1") | None => {}
        Some(other) => warn(format!("smart: unknown site-scope '{other}', using etld1")),
    }
    if let Some(g) = map_get(gmap, "site-groups").and_then(Yaml::as_hash) {
        for (name, suffixes) in g {
            let Some(name) = name.as_str() else { continue };
            let list: Vec<&str> = match suffixes {
                Yaml::Array(a) => a.iter().filter_map(Yaml::as_str).collect(),
                Yaml::String(s) => vec![s.as_str()],
                _ => Vec::new(),
            };
            for suffix in list {
                out.config
                    .site_groups
                    .push(aether_runtime::RuntimeSiteGroup {
                        suffix: suffix.trim().trim_start_matches('.').to_ascii_lowercase(),
                        name: name.to_string(),
                    });
            }
        }
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        if let Some(t) = num("switch-threshold").filter(|t| (0.0..1.0).contains(t)) {
            out.config.switch_threshold_pct = (t * 100.0).round() as u8;
        }
        if let Some(d) = num("min-dwell").filter(|d| *d >= 0.0) {
            out.config.min_dwell_s = d as u32;
        }
        if let Some(p) = num("failure-penalty").filter(|p| *p >= 0.0) {
            out.config.failure_penalty_ms = p as u32;
        }
        if let Some(r) = num("max-retries").filter(|r| *r >= 0.0) {
            out.config.max_retries = r.min(5.0) as u8;
        }
    }
    if let Some(n) = yaml_bool(gmap, "notify-failover") {
        out.config.notify_failover = n;
    }
    for key in [
        "uselightgbm",
        "collectdata",
        "sample-rate",
        "strategy",
        "prefer-asn",
    ] {
        if map_get(gmap, key).is_some() {
            warn(format!(
                "smart: '{key}' (mihomo LightGBM / sampling) has no equivalent and was ignored"
            ));
        }
    }
    out
}

fn map_get<'a>(map: &'a yaml_rust2::yaml::Hash, key: &str) -> Option<&'a Yaml> {
    map.get(&Yaml::String(key.to_string()))
}

fn yaml_str<'a>(map: &'a yaml_rust2::yaml::Hash, key: &str) -> Option<&'a str> {
    map_get(map, key).and_then(Yaml::as_str)
}

fn yaml_bool(map: &yaml_rust2::yaml::Hash, key: &str) -> Option<bool> {
    map_get(map, key).and_then(Yaml::as_bool)
}

fn yaml_u64(map: &yaml_rust2::yaml::Hash, key: &str) -> Option<u64> {
    map_get(map, key)
        .and_then(Yaml::as_i64)
        .and_then(|v| u64::try_from(v).ok())
}

fn yaml_to_port(val: &Yaml) -> Option<u16> {
    if let Some(n) = val.as_i64() {
        return u16::try_from(n).ok().filter(|&p| p > 0);
    }
    if let Some(s) = val.as_str() {
        return s.trim().parse::<u16>().ok().filter(|&p| p > 0);
    }
    None
}

fn req_str(
    map: &yaml_rust2::yaml::Hash,
    key: &str,
    warn: &dyn Fn(ParseWarningCode, &str) -> ParseWarning,
) -> Result<String, ParseWarning> {
    yaml_str(map, key)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| warn(ParseWarningCode::MissingField, &format!("missing '{key}'")))
}

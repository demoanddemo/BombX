//! Shadowrocket `.conf` (INI) subscription parser (SPEC §5.1, Q7 default).

use std::collections::{HashMap, HashSet};

use aether_runtime::{
    BuiltInTarget, GroupMember, GroupStrategy, ProtocolConfig, RuntimeDnsConfig, TlsConfig,
    TransportConfig,
};

use crate::{
    model::{
        DetectedFormat, IrError, IrGroup, IrNode, IrRule, IrSmartConfig, ParseOutcome,
        ParseWarning, ParseWarningCode, ProfileIR, RuleTarget, WarningScope, parse_builtin_target,
        parse_policy_priority,
    },
    region::extract_region_tag,
    rule_parse::parse_rule_line,
    util::{is_supported_ss_method, is_valid_host, parse_port_str},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    General,
    Proxy,
    ProxyGroup,
    Rule,
    Host,
    Other,
}

/// Parses a Shadowrocket `.conf` INI document.
pub fn parse_shadowrocket_conf(input: &str) -> Result<ParseOutcome, IrError> {
    let mut section = Section::None;
    let mut proxy_lines: Vec<&str> = Vec::new();
    let mut group_lines: Vec<&str> = Vec::new();
    let mut rule_lines: Vec<&str> = Vec::new();
    let mut general_lines: Vec<&str> = Vec::new();
    let mut host_lines: Vec<&str> = Vec::new();
    let mut saw_known_section = false;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line
                .get(1..line.len().saturating_sub(1))
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            section = match name.as_str() {
                "general" => {
                    saw_known_section = true;
                    Section::General
                }
                "proxy" => {
                    saw_known_section = true;
                    Section::Proxy
                }
                "proxy group" => {
                    saw_known_section = true;
                    Section::ProxyGroup
                }
                "rule" => {
                    saw_known_section = true;
                    Section::Rule
                }
                "host" => Section::Host,
                _ => Section::Other,
            };
            continue;
        }

        match section {
            Section::General => general_lines.push(line),
            Section::Proxy => proxy_lines.push(line),
            Section::ProxyGroup => group_lines.push(line),
            Section::Rule => rule_lines.push(line),
            Section::Host => host_lines.push(line),
            Section::None | Section::Other => {}
        }
    }

    if !saw_known_section {
        return Err(IrError::ParseFailed(
            "Shadowrocket .conf missing [General]/[Proxy]/[Rule] section".to_string(),
        ));
    }

    let mut nodes: Vec<IrNode> = Vec::new();
    let mut warnings: Vec<ParseWarning> = Vec::new();
    let mut seen_dedup = HashSet::new();

    for (idx, &line) in proxy_lines.iter().enumerate() {
        let index = idx as u32;
        match parse_sr_proxy_line(line, index) {
            Ok(node) => {
                let key = node.dedup_key();
                if seen_dedup.insert(key) {
                    nodes.push(node);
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

    let node_name_to_id: HashMap<String, String> = nodes
        .iter()
        .map(|n| (n.name.clone(), n.id.clone()))
        .collect();

    // Two-pass group resolution so groups can reference sibling groups.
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

    for (idx, &line) in group_lines.iter().enumerate() {
        let index = idx as u32;
        let Some((name_raw, rhs)) = line.split_once('=') else {
            warnings.push(ParseWarning {
                scope: WarningScope::Group,
                index,
                raw_name: None,
                code: ParseWarningCode::MissingField,
                detail: "proxy group line missing '='".to_string(),
            });
            continue;
        };
        let name = name_raw.trim().to_string();
        let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
        let Some(&gtype) = parts.first().filter(|s| !s.is_empty()) else {
            warnings.push(ParseWarning {
                scope: WarningScope::Group,
                index,
                raw_name: Some(name),
                code: ParseWarningCode::MissingField,
                detail: "proxy group missing type".to_string(),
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
                    detail: format!("unsupported proxy group type '{other}'"),
                });
                continue;
            }
        };

        let is_smart = gtype.eq_ignore_ascii_case("smart");
        let mut smart = is_smart.then(IrSmartConfig::default);
        let mut raw_members = Vec::new();
        let mut test_url = None;
        let mut interval_secs = None;
        if let Some(rest) = parts.get(1..) {
            for &item in rest {
                if item.is_empty() {
                    continue;
                }
                if let Some((k, v)) = item.split_once('=') {
                    let k_lower = k.trim().to_ascii_lowercase();
                    let v = v.trim();
                    if k_lower == "url" {
                        test_url = Some(v.to_string());
                    } else if k_lower == "interval" {
                        interval_secs = v.parse::<u32>().ok();
                    } else if k_lower == "policy-priority"
                        && let Some(cfg) = smart.as_mut()
                    {
                        // Surge: the factor scales the score, below 1 is preferred.
                        let (rules, bad) = parse_policy_priority(v, true);
                        cfg.weight_rules.extend(rules);
                        for b in bad {
                            warnings.push(ParseWarning {
                                scope: WarningScope::Group,
                                index,
                                raw_name: Some(name.clone()),
                                code: ParseWarningCode::UnsupportedOption,
                                detail: format!("smart: unreadable policy-priority entry '{b}'"),
                            });
                        }
                    }
                } else {
                    raw_members.push(item.to_string());
                }
            }
        }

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

    let mut groups: Vec<IrGroup> = Vec::with_capacity(raw_groups.len());
    for rg in raw_groups {
        let mut members = Vec::with_capacity(rg.raw_members.len());
        for m in rg.raw_members {
            if let Some(b) = parse_builtin_target(&m) {
                members.push(GroupMember::BuiltIn(b));
            } else if m.eq_ignore_ascii_case("PROXY") {
                members.push(GroupMember::Group("Proxy".to_string()));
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

    // Parse [General] DNS & skip-proxy (provisional, Q7).
    let mut dns = RuntimeDnsConfig::default();
    let mut rules: Vec<IrRule> = Vec::new();
    for &line in &general_lines {
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "dns-server" {
                for server in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !server.eq_ignore_ascii_case("system") {
                        dns.direct_servers.push(server.to_string());
                    }
                }
            } else if key == "skip-proxy" {
                for entry in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if entry.contains('/') {
                        rules.push(IrRule::IpCidr {
                            cidr: entry.to_string(),
                            target: RuleTarget::BuiltIn(BuiltInTarget::Direct),
                            no_resolve: true,
                        });
                    } else if let Some(suffix) = entry.strip_prefix("*.") {
                        rules.push(IrRule::DomainSuffix {
                            suffix: suffix.to_ascii_lowercase(),
                            target: RuleTarget::BuiltIn(BuiltInTarget::Direct),
                        });
                    }
                }
            }
        }
    }

    for (idx, &line) in rule_lines.iter().enumerate() {
        let index = idx as u32;
        match parse_rule_line(line) {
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

    // [Host]: static answers and per-domain DNS servers (M4.10).
    for (idx, line) in host_lines.iter().enumerate() {
        crate::dns_parse::parse_host_line(line, idx as u32, &mut dns, &mut warnings);
    }

    let extras = crate::model::ImportExtras {
        http: crate::http::parse_http_sections(input, crate::http::HttpFlavor::Surge),
        ..crate::model::ImportExtras::default()
    };

    Ok(ParseOutcome {
        detected_format: DetectedFormat::ShadowrocketConf,
        profile: ProfileIR {
            profile_id: String::new(),
            nodes,
            groups,
            rules,
            dns,
        },
        warnings,
        extras,
    })
}

fn parse_sr_proxy_line(line: &str, index: u32) -> Result<IrNode, ParseWarning> {
    let Some((name_raw, rhs)) = line.split_once('=') else {
        return Err(ParseWarning {
            scope: WarningScope::Node,
            index,
            raw_name: None,
            code: ParseWarningCode::MissingField,
            detail: "proxy line missing '='".to_string(),
        });
    };
    let name = name_raw.trim().to_string();
    let warn = |code: ParseWarningCode, detail: &str| ParseWarning {
        scope: WarningScope::Node,
        index,
        raw_name: Some(name.clone()),
        code,
        detail: detail.to_string(),
    };

    let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
    let Some(&ptype_raw) = parts.first().filter(|s| !s.is_empty()) else {
        return Err(warn(ParseWarningCode::MissingField, "proxy missing type"));
    };
    let ptype = ptype_raw.to_ascii_lowercase();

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
            | "https"
            | "anytls"
    ) {
        return Err(warn(
            ParseWarningCode::UnknownScheme,
            &format!("unsupported proxy type '{ptype}'"),
        ));
    }

    let Some(&server) = parts.get(1).filter(|s| !s.is_empty()) else {
        return Err(warn(ParseWarningCode::MissingField, "proxy missing server"));
    };
    if !is_valid_host(server) {
        return Err(warn(
            ParseWarningCode::InvalidAddress,
            "proxy invalid server",
        ));
    }

    let Some(&port_str) = parts.get(2).filter(|s| !s.is_empty()) else {
        return Err(warn(ParseWarningCode::MissingField, "proxy missing port"));
    };
    let port = parse_port_str(port_str)
        .ok_or_else(|| warn(ParseWarningCode::InvalidPort, "proxy invalid port"))?;

    let mut kv: HashMap<String, String> = HashMap::new();
    let mut positional: Vec<String> = Vec::new();
    if let Some(rest) = parts.get(3..) {
        for &item in rest {
            if item.is_empty() {
                continue;
            }
            if let Some((k, v)) = item.split_once('=') {
                kv.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            } else {
                positional.push(item.to_string());
            }
        }
    }

    build_conf_node(name, &ptype, server, port, &kv, &positional, index)
}

/// Builds a node from a Surge / Shadowrocket-style key-value map; also used
/// by the Quantumult X and Loon parsers, which translate their own keys into
/// these names first. Extra keys understood here (not Shadowrocket syntax):
/// `reality-public-key`, `reality-short-id`, `alpn` (comma-free, `|`-separated),
/// `hop-ports`, `hop-interval`, `down-mbps`, `up-mbps`.
pub(crate) fn build_conf_node(
    name: String,
    ptype: &str,
    server: &str,
    port: u16,
    kv: &HashMap<String, String>,
    positional: &[String],
    index: u32,
) -> Result<IrNode, ParseWarning> {
    let warn = |code: ParseWarningCode, detail: &str| ParseWarning {
        scope: WarningScope::Node,
        index,
        raw_name: Some(name.clone()),
        code,
        detail: detail.to_string(),
    };
    let ptype = ptype.to_ascii_lowercase();
    let req_kv = |keys: &[&str]| -> Result<String, ParseWarning> {
        for &k in keys {
            if let Some(v) = kv.get(k).filter(|s| !s.is_empty()) {
                return Ok(v.clone());
            }
        }
        Err(warn(
            ParseWarningCode::MissingField,
            &format!("missing '{}'", keys.first().copied().unwrap_or("field")),
        ))
    };

    let protocol = match ptype.as_str() {
        "trojan" => ProtocolConfig::Trojan {
            password: req_kv(&["password"])?,
        },
        "ss" | "shadowsocks" => {
            let method = req_kv(&["encrypt-method", "method", "cipher"])?;
            if !is_supported_ss_method(&method) {
                return Err(warn(
                    ParseWarningCode::UnsupportedOption,
                    &format!("unsupported shadowsocks cipher '{method}'"),
                ));
            }
            let password = req_kv(&["password"])?;
            ProtocolConfig::Shadowsocks {
                method,
                password,
                plugin: kv.get("plugin").cloned(),
                plugin_opts: kv.get("plugin-opts").cloned(),
            }
        }
        "vless" => ProtocolConfig::Vless {
            uuid: req_kv(&["uuid", "username"])?,
            flow: kv.get("flow").cloned(),
            encryption: kv.get("encryption").cloned(),
            packet_encoding: None,
        },
        "vmess" => ProtocolConfig::Vmess {
            uuid: req_kv(&["uuid", "username"])?,
            alter_id: kv
                .get("alterid")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(0),
            security: kv
                .get("encrypt-method")
                .cloned()
                .unwrap_or_else(|| "auto".to_string()),
        },
        "hysteria2" | "hy2" => ProtocolConfig::Hysteria2 {
            password: req_kv(&["password", "auth"])?,
            obfs_type: kv.get("obfs").cloned(),
            obfs_password: kv.get("obfs-password").cloned(),
            up_mbps: kv.get("up-mbps").and_then(|v| v.parse().ok()),
            down_mbps: kv
                .get("down-mbps")
                .or_else(|| kv.get("download-bandwidth"))
                .and_then(|v| v.parse().ok()),
            hop_ports: kv.get("hop-ports").cloned(),
            hop_interval_secs: kv.get("hop-interval").and_then(|v| v.parse().ok()),
        },
        "tuic" => ProtocolConfig::Tuic {
            uuid: req_kv(&["uuid"])?,
            password: req_kv(&["password"])?,
            congestion_control: kv.get("congestion-control").cloned(),
            udp_relay_mode: kv.get("udp-relay-mode").cloned(),
            zero_rtt_handshake: false,
        },
        "wireguard" => ProtocolConfig::WireGuard {
            private_key: req_kv(&["private-key"])?,
            peer_public_key: req_kv(&["public-key"])?,
            pre_shared_key: kv.get("pre-shared-key").cloned(),
            local_addresses: Vec::new(),
            mtu: kv.get("mtu").and_then(|v| v.parse::<u16>().ok()),
            reserved: None,
        },
        "socks5" => ProtocolConfig::Socks5 {
            username: kv
                .get("username")
                .cloned()
                .or_else(|| positional.first().cloned()),
            password: kv
                .get("password")
                .cloned()
                .or_else(|| positional.get(1).cloned()),
        },
        "http" | "https" => ProtocolConfig::Http {
            username: kv
                .get("username")
                .cloned()
                .or_else(|| positional.first().cloned()),
            password: kv
                .get("password")
                .cloned()
                .or_else(|| positional.get(1).cloned()),
        },
        "anytls" => ProtocolConfig::AnyTls {
            password: req_kv(&["password"])?,
            idle_session_check_interval_secs: None,
            idle_session_timeout_secs: None,
            min_idle_session: None,
        },
        other => {
            return Err(warn(
                ParseWarningCode::UnknownScheme,
                &format!("unsupported proxy type '{other}'"),
            ));
        }
    };

    let default_tls = matches!(
        ptype.as_str(),
        "trojan" | "hysteria2" | "hy2" | "tuic" | "https" | "anytls"
    );
    let tls_enabled = kv
        .get("tls")
        .map_or(default_tls, |v| v.eq_ignore_ascii_case("true") || v == "1");
    let tls = if tls_enabled {
        Some(TlsConfig {
            server_name: kv.get("sni").cloned(),
            alpn: kv
                .get("alpn")
                .map(|v| {
                    v.split('|')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            insecure: kv
                .get("skip-cert-verify")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1"),
            fingerprint: kv.get("client-fingerprint").cloned(),
            reality: kv
                .get("reality-public-key")
                .filter(|v| !v.is_empty())
                .map(|pk| aether_runtime::RealityConfig {
                    public_key: pk.clone(),
                    short_id: kv.get("reality-short-id").cloned(),
                    spider_x: None,
                }),
        })
    } else {
        None
    };

    let transport = if matches!(ptype.as_str(), "hysteria2" | "hy2" | "tuic") {
        TransportConfig::Quic
    } else if matches!(ptype.as_str(), "vless" | "vmess" | "trojan") {
        sr_transport(kv)
    } else {
        TransportConfig::Tcp
    };

    let region_tag = extract_region_tag(&name);
    Ok(IrNode {
        id: name.clone(),
        name,
        server: server.to_string(),
        port,
        region_tag,
        detour: None,
        protocol,
        transport,
        tls,
        udp_enabled: true,
    })
}

/// Transport of a VLESS / VMess / Trojan line: Shadowrocket's
/// `obfs=websocket|grpc|h2|httpupgrade` with `obfs-host` / `obfs-uri` (or
/// `path`), or Surge's `ws=true` with `ws-path` / `ws-headers=Host:x|K:v`.
/// For gRPC the service name is `grpc-service-name`, else `obfs-uri` / `path`
/// without its leading `/`.
fn sr_transport(kv: &HashMap<String, String>) -> TransportConfig {
    let get = |k: &str| kv.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let path = get("obfs-uri").or_else(|| get("path"));
    let host = get("obfs-host").map(str::to_string);
    let obfs = get("obfs").map(str::to_ascii_lowercase);
    match obfs.as_deref() {
        Some("websocket" | "ws") => TransportConfig::Ws {
            path: path.unwrap_or("/").to_string(),
            host,
            headers: Vec::new(),
            max_early_data: None,
            early_data_header_name: None,
        },
        Some("grpc") => TransportConfig::Grpc {
            service_name: get("grpc-service-name")
                .or(path)
                .unwrap_or("")
                .trim_start_matches('/')
                .to_string(),
            authority: host,
        },
        Some("h2" | "http") => TransportConfig::H2 {
            path: path.unwrap_or("/").to_string(),
            hosts: host
                .map(|h| h.split('|').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default(),
        },
        Some("httpupgrade") => TransportConfig::HttpUpgrade {
            path: path.unwrap_or("/").to_string(),
            host,
            headers: Vec::new(),
        },
        _ if get("ws").is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1") => {
            let mut host = None;
            let mut headers = Vec::new();
            for pair in get("ws-headers").unwrap_or("").split('|') {
                if let Some((k, v)) = pair.split_once(':') {
                    let (k, v) = (k.trim(), v.trim().trim_matches('"'));
                    if k.eq_ignore_ascii_case("host") {
                        host = Some(v.to_string());
                    } else if !k.is_empty() {
                        headers.push((k.to_string(), v.to_string()));
                    }
                }
            }
            TransportConfig::Ws {
                path: get("ws-path").unwrap_or("/").to_string(),
                host,
                headers,
                max_early_data: None,
                early_data_header_name: None,
            }
        }
        _ => TransportConfig::Tcp,
    }
}

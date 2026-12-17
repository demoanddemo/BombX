//! sing-box JSON (`outbounds`, `route`) subscription parser (SPEC §5.1).

use std::collections::{HashMap, HashSet};

use aether_runtime::{
    BuiltInTarget, GroupMember, GroupStrategy, ProtocolConfig, RealityConfig, TlsConfig,
    TransportConfig,
};
use serde_json::{Map, Value};

use crate::{
    model::{
        DetectedFormat, IrError, IrGroup, IrNode, IrRule, IrRuleExpr, ParseOutcome, ParseWarning,
        ParseWarningCode, ProfileIR, RuleTarget, WarningScope, parse_builtin_target,
        resolve_detours,
    },
    region::extract_region_tag,
    rule_parse::{is_valid_cidr, parse_network, parse_ports},
    util::{is_supported_ss_method, is_valid_host},
};

/// Parses a sing-box JSON document (`{ "outbounds": [ ... ] }`).
pub fn parse_singbox(root: &Value) -> Result<ParseOutcome, IrError> {
    let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) else {
        return Err(IrError::ParseFailed(
            "sing-box document missing 'outbounds' array".to_string(),
        ));
    };

    struct RawGroup {
        index: u32,
        name: String,
        strategy: GroupStrategy,
        raw_members: Vec<String>,
        test_url: Option<String>,
        interval_secs: Option<u32>,
    }

    let mut nodes: Vec<IrNode> = Vec::new();
    let mut node_indices: Vec<u32> = Vec::new();
    let mut raw_groups: Vec<RawGroup> = Vec::new();
    let mut builtin_tags: HashMap<String, BuiltInTarget> = HashMap::new();
    let mut valid_group_names: HashSet<String> = HashSet::new();
    let mut warnings: Vec<ParseWarning> = Vec::new();
    let mut seen_dedup = HashSet::new();

    for (idx, item) in outbounds.iter().enumerate() {
        let index = idx as u32;
        let Some(obj) = item.as_object() else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name: None,
                code: ParseWarningCode::InvalidJson,
                detail: "outbound entry must be an object".to_string(),
            });
            continue;
        };

        let tag = json_str(obj, "tag").map(str::to_string);
        let Some(otype_raw) = json_str(obj, "type") else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name: tag,
                code: ParseWarningCode::MissingField,
                detail: "outbound missing 'type'".to_string(),
            });
            continue;
        };
        let otype = otype_raw.to_ascii_lowercase();

        // Built-in outbounds: neither nodes nor groups, no warnings (SPEC §5.1).
        match otype.as_str() {
            "direct" => {
                if let Some(t) = tag {
                    builtin_tags.insert(t, BuiltInTarget::Direct);
                }
                continue;
            }
            "block" => {
                if let Some(t) = tag {
                    builtin_tags.insert(t, BuiltInTarget::Reject);
                }
                continue;
            }
            "dns" => {
                if let Some(t) = tag {
                    builtin_tags.insert(t, BuiltInTarget::Dns);
                }
                continue;
            }
            "selector" | "urltest" => {
                let Some(name) = tag.filter(|s| !s.trim().is_empty()) else {
                    warnings.push(ParseWarning {
                        scope: WarningScope::Group,
                        index,
                        raw_name: None,
                        code: ParseWarningCode::MissingField,
                        detail: "sing-box group missing 'tag'".to_string(),
                    });
                    continue;
                };
                let strategy = if otype == "selector" {
                    GroupStrategy::Manual
                } else {
                    GroupStrategy::SmartAuto
                };
                let raw_members: Vec<String> = obj
                    .get("outbounds")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let test_url = json_str(obj, "url").map(str::to_string);
                let interval_secs = json_str(obj, "interval").and_then(parse_duration_secs);

                valid_group_names.insert(name.clone());
                raw_groups.push(RawGroup {
                    index,
                    name,
                    strategy,
                    raw_members,
                    test_url,
                    interval_secs,
                });
                continue;
            }
            _ => {}
        }

        match parse_singbox_node(obj, &otype, index) {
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

    // Resolve detours across all nodes.
    resolve_detours(&mut nodes, &node_indices, &mut warnings);

    let node_name_to_id: HashMap<String, String> = nodes
        .iter()
        .map(|n| (n.name.clone(), n.id.clone()))
        .collect();

    let mut groups = Vec::with_capacity(raw_groups.len());
    for rg in raw_groups {
        let mut members = Vec::with_capacity(rg.raw_members.len());
        for m in rg.raw_members {
            if let Some(&b) = builtin_tags.get(&m) {
                members.push(GroupMember::BuiltIn(b));
            } else if let Some(b) = parse_builtin_target(&m) {
                members.push(GroupMember::BuiltIn(b));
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
            smart: None,
        });
    }

    let rules = parse_route(root, &builtin_tags, &mut warnings);

    Ok(ParseOutcome {
        detected_format: DetectedFormat::SingBox,
        profile: ProfileIR {
            profile_id: String::new(),
            nodes,
            groups,
            rules,
            dns: crate::dns_parse::parse_singbox_dns(root, &mut warnings),
        },
        warnings,
        extras: crate::model::ImportExtras::default(),
    })
}

fn parse_singbox_node(
    obj: &Map<String, Value>,
    otype: &str,
    index: u32,
) -> Result<IrNode, ParseWarning> {
    let raw_name = json_str(obj, "tag").map(str::to_string);
    let warn = |code: ParseWarningCode, detail: &str| ParseWarning {
        scope: WarningScope::Node,
        index,
        raw_name: raw_name.clone(),
        code,
        detail: detail.to_string(),
    };

    if !matches!(
        otype,
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "hysteria2"
            | "tuic"
            | "wireguard"
            | "socks"
            | "http"
            | "anytls"
    ) {
        return Err(warn(
            ParseWarningCode::UnknownScheme,
            &format!("unsupported sing-box outbound type '{otype}'"),
        ));
    }

    let Some(server_val) = obj.get("server") else {
        return Err(warn(
            ParseWarningCode::MissingField,
            "outbound missing 'server'",
        ));
    };
    let Some(server) = server_val.as_str().map(str::trim) else {
        return Err(warn(
            ParseWarningCode::InvalidAddress,
            "outbound 'server' must be a string",
        ));
    };
    if !is_valid_host(server) {
        return Err(warn(
            ParseWarningCode::InvalidAddress,
            "outbound invalid 'server' address",
        ));
    }

    let Some(port_val) = obj.get("server_port") else {
        return Err(warn(
            ParseWarningCode::MissingField,
            "outbound missing 'server_port'",
        ));
    };
    let Some(port) = port_val
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p > 0)
    else {
        return Err(warn(
            ParseWarningCode::InvalidPort,
            "outbound invalid 'server_port'",
        ));
    };

    let protocol = match otype {
        "vless" => {
            let uuid = req_json_str(obj, "uuid", &warn)?;
            ProtocolConfig::Vless {
                uuid,
                flow: json_str(obj, "flow").map(str::to_string),
                encryption: None,
                packet_encoding: json_str(obj, "packet_encoding").map(str::to_string),
            }
        }
        "vmess" => {
            let uuid = req_json_str(obj, "uuid", &warn)?;
            let alter_id = obj
                .get("alter_id")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let security = json_str(obj, "security").unwrap_or("auto").to_string();
            ProtocolConfig::Vmess {
                uuid,
                alter_id,
                security,
            }
        }
        "trojan" => {
            let password = req_json_str(obj, "password", &warn)?;
            ProtocolConfig::Trojan { password }
        }
        "shadowsocks" => {
            let method = req_json_str(obj, "method", &warn)?;
            if !is_supported_ss_method(&method) {
                return Err(warn(
                    ParseWarningCode::UnsupportedOption,
                    &format!("unsupported shadowsocks cipher '{method}'"),
                ));
            }
            let password = req_json_str(obj, "password", &warn)?;
            ProtocolConfig::Shadowsocks {
                method,
                password,
                plugin: json_str(obj, "plugin").map(str::to_string),
                plugin_opts: json_str(obj, "plugin_opts").map(str::to_string),
            }
        }
        "hysteria2" => {
            let password = req_json_str(obj, "password", &warn)?;
            let (obfs_type, obfs_password) = match obj.get("obfs").and_then(Value::as_object) {
                None => (None, None),
                Some(obfs) => {
                    let ot = json_str(obfs, "type");
                    match ot {
                        None => (None, None),
                        Some(v) if v.eq_ignore_ascii_case("salamander") => (
                            Some("salamander".to_string()),
                            json_str(obfs, "password").map(str::to_string),
                        ),
                        Some(other) => {
                            return Err(warn(
                                ParseWarningCode::UnsupportedOption,
                                &format!("unsupported hysteria2 obfs '{other}'"),
                            ));
                        }
                    }
                }
            };
            ProtocolConfig::Hysteria2 {
                password,
                obfs_type,
                obfs_password,
                up_mbps: obj
                    .get("up_mbps")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
                down_mbps: obj
                    .get("down_mbps")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
                hop_ports: None,
                hop_interval_secs: None,
            }
        }
        "tuic" => {
            let uuid = req_json_str(obj, "uuid", &warn)?;
            let password = req_json_str(obj, "password", &warn)?;
            ProtocolConfig::Tuic {
                uuid,
                password,
                congestion_control: json_str(obj, "congestion_control").map(str::to_string),
                udp_relay_mode: json_str(obj, "udp_relay_mode").map(str::to_string),
                zero_rtt_handshake: obj
                    .get("zero_rtt_handshake")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            }
        }
        "wireguard" => {
            let private_key = req_json_str(obj, "private_key", &warn)?;
            let peer_public_key = req_json_str(obj, "peer_public_key", &warn)?;
            let local_addresses = obj
                .get("local_address")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            ProtocolConfig::WireGuard {
                private_key,
                peer_public_key,
                pre_shared_key: json_str(obj, "pre_shared_key").map(str::to_string),
                local_addresses,
                mtu: obj
                    .get("mtu")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok()),
                reserved: None,
            }
        }
        "socks" => ProtocolConfig::Socks5 {
            username: json_str(obj, "username").map(str::to_string),
            password: json_str(obj, "password").map(str::to_string),
        },
        "http" => ProtocolConfig::Http {
            username: json_str(obj, "username").map(str::to_string),
            password: json_str(obj, "password").map(str::to_string),
        },
        "anytls" => {
            let password = req_json_str(obj, "password", &warn)?;
            ProtocolConfig::AnyTls {
                password,
                idle_session_check_interval_secs: None,
                idle_session_timeout_secs: None,
                min_idle_session: None,
            }
        }
        _ => unreachable!(),
    };

    let transport = build_singbox_transport(obj, otype);
    let tls = build_singbox_tls(obj);
    let detour = json_str(obj, "detour")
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
        udp_enabled: true,
    })
}

fn build_singbox_transport(obj: &Map<String, Value>, otype: &str) -> TransportConfig {
    if matches!(otype, "hysteria2" | "tuic") {
        return TransportConfig::Quic;
    }
    let Some(tr) = obj.get("transport").and_then(Value::as_object) else {
        return TransportConfig::Tcp;
    };
    let kind = json_str(tr, "type").unwrap_or("tcp").to_ascii_lowercase();
    match kind.as_str() {
        "ws" => TransportConfig::Ws {
            path: json_str(tr, "path").unwrap_or("/").to_string(),
            host: tr
                .get("headers")
                .and_then(Value::as_object)
                .and_then(|h| json_str(h, "Host"))
                .map(str::to_string),
            headers: Vec::new(),
            max_early_data: tr
                .get("max_early_data")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok()),
            early_data_header_name: json_str(tr, "early_data_header_name").map(str::to_string),
        },
        "grpc" => TransportConfig::Grpc {
            service_name: json_str(tr, "service_name").unwrap_or("").to_string(),
            authority: None,
        },
        "httpupgrade" => {
            // `headers` values are a string or a list of strings; `Host`
            // there stands in for a missing `host`.
            let mut host = json_str(tr, "host").map(str::to_string);
            let mut headers = Vec::new();
            if let Some(h) = tr.get("headers").and_then(Value::as_object) {
                for (k, v) in h {
                    let value = match v {
                        Value::String(s) => Some(s.clone()),
                        Value::Array(a) => a.iter().find_map(Value::as_str).map(str::to_string),
                        _ => None,
                    };
                    let Some(value) = value else { continue };
                    if k.eq_ignore_ascii_case("host") {
                        if host.is_none() {
                            host = Some(value);
                        }
                    } else {
                        headers.push((k.clone(), value));
                    }
                }
            }
            TransportConfig::HttpUpgrade {
                path: json_str(tr, "path").unwrap_or("/").to_string(),
                host,
                headers,
            }
        }
        "http" => TransportConfig::H2 {
            path: json_str(tr, "path").unwrap_or("/").to_string(),
            // A list in sing-box; a single string is accepted too.
            hosts: match tr.get("host") {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                Some(Value::String(h)) => vec![h.clone()],
                _ => Vec::new(),
            },
        },
        "quic" => TransportConfig::Quic,
        _ => TransportConfig::Tcp,
    }
}

fn build_singbox_tls(obj: &Map<String, Value>) -> Option<TlsConfig> {
    let tls = obj.get("tls").and_then(Value::as_object)?;
    if !tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return None;
    }

    let fingerprint = tls
        .get("utls")
        .and_then(Value::as_object)
        .filter(|u| u.get("enabled").and_then(Value::as_bool).unwrap_or(false))
        .and_then(|u| json_str(u, "fingerprint"))
        .map(str::to_string);

    let reality = tls
        .get("reality")
        .and_then(Value::as_object)
        .filter(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(false))
        .and_then(|r| {
            json_str(r, "public_key").map(|pbk| RealityConfig {
                public_key: pbk.to_string(),
                short_id: json_str(r, "short_id").map(str::to_string),
                spider_x: None,
            })
        });

    let alpn = tls
        .get("alpn")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    Some(TlsConfig {
        server_name: json_str(tls, "server_name").map(str::to_string),
        alpn,
        insecure: tls
            .get("insecure")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        fingerprint,
        reality,
    })
}

fn json_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn req_json_str(
    obj: &Map<String, Value>,
    key: &str,
    warn: &dyn Fn(ParseWarningCode, &str) -> ParseWarning,
) -> Result<String, ParseWarning> {
    json_str(obj, key)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| warn(ParseWarningCode::MissingField, &format!("missing '{key}'")))
}

fn parse_duration_secs(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(m) = s.strip_suffix('m') {
        return m.parse::<u32>().ok().map(|v| v.saturating_mul(60));
    }
    if let Some(h) = s.strip_suffix('h') {
        return h.parse::<u32>().ok().map(|v| v.saturating_mul(3600));
    }
    if let Some(sec) = s.strip_suffix('s') {
        return sec.parse::<u32>().ok();
    }
    s.parse::<u32>().ok()
}

/// `route.rules` + `route.final` (M4.6). Field semantics follow the sing-box
/// route-rule docs: destination fields (`domain*`, `ip_cidr`) are OR-ed,
/// `port` / `port_range` are OR-ed, `network` and `process_name` are their
/// own groups, and the groups are AND-ed; `invert` negates the whole rule.
/// `ip_cidr` never triggers resolution in sing-box, so it maps to
/// `no-resolve`. Conditions the compiler cannot express (`geoip`, `rule_set`,
/// `source_*`, ...) keep the rule as `Unsupported`.
fn parse_route(
    root: &Value,
    builtin_tags: &HashMap<String, BuiltInTarget>,
    warnings: &mut Vec<ParseWarning>,
) -> Vec<IrRule> {
    let mut rules = Vec::new();
    let Some(route) = root.get("route").and_then(Value::as_object) else {
        return rules;
    };
    let target_of = |tag: &str| -> RuleTarget {
        if let Some(&b) = builtin_tags.get(tag) {
            RuleTarget::BuiltIn(b)
        } else if let Some(b) = parse_builtin_target(tag) {
            RuleTarget::BuiltIn(b)
        } else {
            RuleTarget::GroupOrNode(tag.to_string())
        }
    };
    if let Some(list) = route.get("rules").and_then(Value::as_array) {
        for (idx, item) in list.iter().enumerate() {
            let malformed = |detail: String| ParseWarning {
                scope: WarningScope::Rule,
                index: idx as u32,
                raw_name: None,
                code: ParseWarningCode::MalformedRule,
                detail,
            };
            let Some(obj) = item.as_object() else {
                warnings.push(malformed("route rule must be an object".to_string()));
                continue;
            };
            let target = match json_str(obj, "action").unwrap_or("route") {
                "route" => match json_str(obj, "outbound") {
                    Some(tag) if !tag.trim().is_empty() => target_of(tag.trim()),
                    _ => {
                        warnings.push(malformed("route rule missing 'outbound'".to_string()));
                        continue;
                    }
                },
                "reject" => RuleTarget::BuiltIn(BuiltInTarget::Reject),
                _ => {
                    // sniff / resolve / hijack-dns / ...: not a routing decision.
                    rules.push(IrRule::Unsupported {
                        raw: item.to_string(),
                        target: None,
                    });
                    continue;
                }
            };
            match singbox_rule_expr(obj, 0) {
                Ok(Some(expr)) => rules.push(IrRule::Complex { expr, target }),
                Ok(None) => rules.push(IrRule::Unsupported {
                    raw: item.to_string(),
                    target: Some(target),
                }),
                Err(detail) => warnings.push(malformed(detail)),
            }
        }
    }
    if let Some(tag) = json_str(route, "final")
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        rules.push(IrRule::Final {
            target: target_of(tag),
        });
    }
    rules
}

/// Fields of a default sing-box route rule this parser understands; any
/// other key (except the action ones) makes the rule unsupported.
const SINGBOX_KNOWN_KEYS: &[&str] = &[
    "type",
    "mode",
    "rules",
    "invert",
    "action",
    "outbound",
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "ip_cidr",
    "port",
    "port_range",
    "network",
    "process_name",
];

fn singbox_strings(v: &Value) -> Result<Vec<String>, String> {
    match v {
        Value::String(s) => Ok(vec![s.trim().to_string()]),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(|s| s.trim().to_string())
                    .ok_or_else(|| "expected a string".to_string())
            })
            .collect(),
        _ => Err("expected a string or an array of strings".to_string()),
    }
}

fn any_of(mut items: Vec<IrRuleExpr>) -> Option<IrRuleExpr> {
    match items.len() {
        0 => None,
        1 => items.pop(),
        _ => Some(IrRuleExpr::Or(items)),
    }
}

fn singbox_rule_expr(obj: &Map<String, Value>, depth: usize) -> Result<Option<IrRuleExpr>, String> {
    if depth > 8 {
        return Err("logical rule nested too deeply".to_string());
    }
    if obj
        .keys()
        .any(|k| !SINGBOX_KNOWN_KEYS.contains(&k.as_str()))
    {
        return Ok(None);
    }
    let invert = obj.get("invert").and_then(Value::as_bool).unwrap_or(false);
    let expr = if json_str(obj, "type") == Some("logical") {
        let and = match json_str(obj, "mode") {
            Some("and") => true,
            Some("or") => false,
            _ => return Err("logical rule needs mode 'and' or 'or'".to_string()),
        };
        let Some(children) = obj.get("rules").and_then(Value::as_array) else {
            return Err("logical rule missing 'rules'".to_string());
        };
        let mut out = Vec::with_capacity(children.len());
        for c in children {
            let Some(co) = c.as_object() else {
                return Err("logical sub-rule must be an object".to_string());
            };
            match singbox_rule_expr(co, depth + 1)? {
                Some(e) => out.push(e),
                None => return Ok(None),
            }
        }
        if out.is_empty() {
            return Err("logical rule has no sub-rules".to_string());
        }
        if and {
            IrRuleExpr::And(out)
        } else {
            IrRuleExpr::Or(out)
        }
    } else {
        let field = |k: &str| obj.get(k).map(singbox_strings).transpose();
        let mut dest = Vec::new();
        for d in field("domain")?.unwrap_or_default() {
            dest.push(IrRuleExpr::Domain(d.to_ascii_lowercase()));
        }
        for d in field("domain_suffix")?.unwrap_or_default() {
            dest.push(IrRuleExpr::DomainSuffix(
                d.trim_start_matches('.').to_ascii_lowercase(),
            ));
        }
        for d in field("domain_keyword")?.unwrap_or_default() {
            dest.push(IrRuleExpr::DomainKeyword(d.to_ascii_lowercase()));
        }
        for d in field("domain_regex")?.unwrap_or_default() {
            dest.push(IrRuleExpr::DomainRegex(d));
        }
        for c in field("ip_cidr")?.unwrap_or_default() {
            // sing-box also accepts a bare address.
            let cidr = if c.contains('/') {
                c
            } else if c.contains(':') {
                format!("{c}/128")
            } else {
                format!("{c}/32")
            };
            if !is_valid_cidr(&cidr, false) {
                return Err(format!("invalid ip_cidr '{cidr}'"));
            }
            dest.push(IrRuleExpr::IpCidr {
                cidr,
                no_resolve: true,
            });
        }
        let mut ports = Vec::new();
        match obj.get("port") {
            None => {}
            Some(Value::Number(n)) => ports.push(n.to_string()),
            Some(Value::Array(a)) => {
                for p in a {
                    match p {
                        Value::Number(n) => ports.push(n.to_string()),
                        _ => return Err("port must be a number".to_string()),
                    }
                }
            }
            Some(_) => return Err("port must be a number or an array".to_string()),
        }
        for r in field("port_range")?.unwrap_or_default() {
            // `1000:2000`, `:3000`, `4000:`
            let fixed = match r.split_once(':') {
                Some(("", hi)) => format!("0:{hi}"),
                Some((lo, "")) => format!("{lo}:65535"),
                _ => r,
            };
            ports.push(fixed);
        }
        let port_expr = if ports.is_empty() {
            None
        } else {
            Some(IrRuleExpr::DstPort(parse_ports(&ports.join("/"))?))
        };
        let mut nets = Vec::new();
        for n in field("network")?.unwrap_or_default() {
            nets.push(IrRuleExpr::Network(parse_network(&n)?));
        }
        let procs: Vec<IrRuleExpr> = field("process_name")?
            .unwrap_or_default()
            .into_iter()
            .map(IrRuleExpr::ProcessName)
            .collect();

        let mut groups: Vec<IrRuleExpr> = Vec::new();
        groups.extend(any_of(dest));
        groups.extend(port_expr);
        groups.extend(any_of(nets));
        groups.extend(any_of(procs));
        match groups.len() {
            0 => return Err("route rule has no conditions".to_string()),
            1 => groups
                .pop()
                .ok_or_else(|| "route rule has no conditions".to_string())?,
            _ => IrRuleExpr::And(groups),
        }
    };
    Ok(Some(if invert {
        IrRuleExpr::Not(Box::new(expr))
    } else {
        expr
    }))
}

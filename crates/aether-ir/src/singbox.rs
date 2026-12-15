//! sing-box JSON (`outbounds`) subscription parser (SPEC §5.1).

use std::collections::{HashMap, HashSet};

use aether_runtime::{
    BuiltInTarget, GroupMember, GroupStrategy, ProtocolConfig, RealityConfig, TlsConfig,
    TransportConfig,
};
use serde_json::{Map, Value};

use crate::{
    model::{
        DetectedFormat, IrError, IrGroup, IrNode, ParseOutcome, ParseWarning, ParseWarningCode,
        ProfileIR, WarningScope, parse_builtin_target, resolve_detours,
    },
    region::extract_region_tag,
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
        });
    }

    Ok(ParseOutcome {
        detected_format: DetectedFormat::SingBox,
        profile: ProfileIR {
            profile_id: String::new(),
            nodes,
            groups,
            rules: Vec::new(),
            dns: Default::default(),
        },
        warnings,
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
        "httpupgrade" => TransportConfig::HttpUpgrade {
            path: json_str(tr, "path").unwrap_or("/").to_string(),
            host: json_str(tr, "host").map(str::to_string),
            headers: Vec::new(),
        },
        "http" => TransportConfig::H2 {
            path: json_str(tr, "path").unwrap_or("/").to_string(),
            hosts: tr
                .get("host")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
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

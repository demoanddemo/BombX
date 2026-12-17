//! URI list subscription parser (SPEC §5.1).
//!
//! Supports `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`,
//! `tuic://`, `wireguard://`, `socks5://`, `http://`, `https://`, `anytls://`.

use std::collections::HashSet;

use aether_runtime::{ProtocolConfig, RealityConfig, TlsConfig, TransportConfig};

use crate::{
    model::{
        DetectedFormat, IrError, IrNode, ParseOutcome, ParseWarning, ParseWarningCode, ProfileIR,
        WarningScope,
    },
    region::extract_region_tag,
    util::{
        HostPortError, decode_base64_flexible, is_supported_ss_method, is_valid_host,
        parse_port_str, parse_query_params, percent_decode, query_get, split_host_port,
    },
};

struct EntryFailure {
    code: ParseWarningCode,
    raw_name: Option<String>,
    detail: String,
}

impl EntryFailure {
    fn new(code: ParseWarningCode, raw_name: Option<String>, detail: impl Into<String>) -> Self {
        Self {
            code,
            raw_name,
            detail: detail.into(),
        }
    }
}

/// Parses a plain-text URI list (one URI per non-empty, non-`#` line).
pub fn parse_uri_list(input: &str) -> Result<ParseOutcome, IrError> {
    let lines: Vec<&str> = input
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    if lines.is_empty() || !lines.iter().any(|l| l.contains("://")) {
        return Err(IrError::ParseFailed(
            "input does not contain any proxy URIs".to_string(),
        ));
    }

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();

    for (idx, &line) in lines.iter().enumerate() {
        let index = idx as u32;
        match parse_single_uri(line, index) {
            Ok(node) => {
                let key = node.dedup_key();
                if seen.insert(key) {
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
            Err(fail) => {
                warnings.push(ParseWarning {
                    scope: WarningScope::Node,
                    index,
                    raw_name: fail.raw_name,
                    code: fail.code,
                    detail: fail.detail,
                });
            }
        }
    }

    Ok(ParseOutcome {
        detected_format: DetectedFormat::UriList,
        profile: ProfileIR {
            profile_id: String::new(),
            nodes,
            groups: Vec::new(),
            rules: Vec::new(),
            dns: Default::default(),
        },
        warnings,
        extras: crate::model::ImportExtras::default(),
    })
}

fn parse_single_uri(line: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let Some((scheme_raw, rest)) = line.split_once("://") else {
        return Err(EntryFailure::new(
            ParseWarningCode::UnknownScheme,
            None,
            "missing URI scheme",
        ));
    };

    let scheme = scheme_raw.to_ascii_lowercase();
    match scheme.as_str() {
        "vless" => parse_vless(rest, index),
        "vmess" => parse_vmess(rest, index),
        "trojan" => parse_trojan(rest, index),
        "ss" => parse_ss(rest, index),
        "hysteria2" | "hy2" => parse_hysteria2(rest, index),
        "tuic" => parse_tuic(rest, index),
        "wireguard" | "wg" => parse_wireguard(rest, index),
        "socks5" | "socks" => parse_socks5(rest, index),
        "http" => parse_http(rest, index, false),
        "https" => parse_http(rest, index, true),
        "anytls" => parse_anytls(rest, index),
        _ => Err(EntryFailure::new(
            ParseWarningCode::UnknownScheme,
            extract_fragment_name(rest),
            format!("unsupported URI scheme '{scheme}'"),
        )),
    }
}

struct SplitUri<'a> {
    userinfo: Option<&'a str>,
    authority: &'a str,
    query: &'a str,
    name: Option<String>,
}

fn split_standard_uri(rest: &str) -> SplitUri<'_> {
    let (without_frag, name) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(percent_decode(frag))),
        None => (rest, None),
    };
    let (before_query, query) = match without_frag.split_once('?') {
        Some((before, q)) => (before, q),
        None => (without_frag, ""),
    };
    // Strip optional trailing slash before `?` (e.g. `hysteria2://auth@host:port/?...`).
    let before_path = before_query
        .split_once('/')
        .map_or(before_query, |(a, _)| a);
    let (userinfo, authority) = match before_path.rsplit_once('@') {
        Some((u, a)) => (Some(u), a),
        None => (None, before_path),
    };
    SplitUri {
        userinfo,
        authority,
        query,
        name,
    }
}

fn extract_fragment_name(rest: &str) -> Option<String> {
    rest.split_once('#').map(|(_, f)| percent_decode(f))
}

fn map_host_port_err(err: HostPortError, name: Option<String>) -> EntryFailure {
    match err {
        HostPortError::InvalidAddress => EntryFailure::new(
            ParseWarningCode::InvalidAddress,
            name,
            "invalid host address",
        ),
        HostPortError::InvalidPort => {
            EntryFailure::new(ParseWarningCode::InvalidPort, name, "invalid port")
        }
    }
}

fn build_transport(params: &[(String, String)]) -> TransportConfig {
    let kind = query_get(params, "type")
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    match kind.as_str() {
        "ws" | "websocket" => TransportConfig::Ws {
            path: query_get(params, "path").unwrap_or("/").to_string(),
            host: query_get(params, "host").map(str::to_string),
            headers: Vec::new(),
            max_early_data: None,
            early_data_header_name: None,
        },
        "grpc" => TransportConfig::Grpc {
            service_name: query_get(params, "serviceName")
                .or_else(|| query_get(params, "service_name"))
                .unwrap_or("")
                .to_string(),
            authority: query_get(params, "authority").map(str::to_string),
        },
        "httpupgrade" => TransportConfig::HttpUpgrade {
            path: query_get(params, "path").unwrap_or("/").to_string(),
            host: query_get(params, "host").map(str::to_string),
            headers: Vec::new(),
        },
        "h2" | "http" => TransportConfig::H2 {
            path: query_get(params, "path").unwrap_or("/").to_string(),
            hosts: query_get(params, "host")
                .map(|h| h.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default(),
        },
        "quic" => TransportConfig::Quic,
        _ => TransportConfig::Tcp,
    }
}

fn parse_bool_flag(params: &[(String, String)], keys: &[&str]) -> bool {
    for &k in keys {
        if let Some(v) = query_get(params, k) {
            return matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
    }
    false
}

fn build_tls(params: &[(String, String)], default_enabled: bool) -> Option<TlsConfig> {
    let security = query_get(params, "security").map(str::to_ascii_lowercase);
    let enabled = match security.as_deref() {
        Some("none") => false,
        Some("tls" | "reality" | "xtls") => true,
        _ => default_enabled,
    };
    if !enabled {
        return None;
    }

    let reality = if security.as_deref() == Some("reality") || query_get(params, "pbk").is_some() {
        query_get(params, "pbk").map(|pbk| RealityConfig {
            public_key: pbk.to_string(),
            short_id: query_get(params, "sid").map(str::to_string),
            spider_x: query_get(params, "spx").map(str::to_string),
        })
    } else {
        None
    };

    let alpn = query_get(params, "alpn")
        .map(|a| {
            a.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    Some(TlsConfig {
        server_name: query_get(params, "sni")
            .or_else(|| query_get(params, "peer"))
            .map(str::to_string),
        alpn,
        insecure: parse_bool_flag(params, &["allowInsecure", "allow_insecure", "insecure"]),
        fingerprint: query_get(params, "fp").map(str::to_string),
        reality,
    })
}

fn make_node(
    index: u32,
    name: Option<String>,
    server: String,
    port: u16,
    protocol: ProtocolConfig,
    transport: TransportConfig,
    tls: Option<TlsConfig>,
) -> IrNode {
    let display_name = name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));
    let region_tag = extract_region_tag(&display_name);
    IrNode {
        id: format!("uri-{index}"),
        name: display_name,
        server,
        port,
        region_tag,
        detour: None,
        protocol,
        transport,
        tls,
        udp_enabled: true,
    }
}

fn parse_vless(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let parts = split_standard_uri(rest);
    let uuid = parts
        .userinfo
        .map(percent_decode)
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(|| {
            EntryFailure::new(
                ParseWarningCode::MissingField,
                parts.name.clone(),
                "vless missing uuid",
            )
        })?;
    let (server, port) =
        split_host_port(parts.authority).map_err(|e| map_host_port_err(e, parts.name.clone()))?;
    let params = parse_query_params(parts.query);

    let protocol = ProtocolConfig::Vless {
        uuid,
        flow: query_get(&params, "flow").map(str::to_string),
        encryption: query_get(&params, "encryption").map(str::to_string),
        packet_encoding: query_get(&params, "packetEncoding").map(str::to_string),
    };
    let transport = build_transport(&params);
    let tls = build_tls(&params, false);
    Ok(make_node(
        index, parts.name, server, port, protocol, transport, tls,
    ))
}

fn parse_vmess(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let b64_part = rest.split_once('#').map_or(rest, |(a, _)| a).trim();
    let decoded_bytes = decode_base64_flexible(b64_part).ok_or_else(|| {
        EntryFailure::new(
            ParseWarningCode::InvalidBase64,
            None,
            "vmess payload is not valid base64",
        )
    })?;
    let json_val: serde_json::Value = serde_json::from_slice(&decoded_bytes).map_err(|_| {
        EntryFailure::new(
            ParseWarningCode::InvalidJson,
            None,
            "vmess payload is not valid JSON",
        )
    })?;
    let obj = json_val.as_object().ok_or_else(|| {
        EntryFailure::new(
            ParseWarningCode::InvalidJson,
            None,
            "vmess payload must be a JSON object",
        )
    })?;

    let name = obj
        .get("ps")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);

    let server = obj
        .get("add")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            EntryFailure::new(
                ParseWarningCode::MissingField,
                name.clone(),
                "vmess missing server address",
            )
        })?;
    if !is_valid_host(server) {
        return Err(EntryFailure::new(
            ParseWarningCode::InvalidAddress,
            name,
            "vmess invalid server address",
        ));
    }

    let port = match obj.get("port") {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&p| p > 0),
        Some(serde_json::Value::String(s)) => parse_port_str(s),
        _ => None,
    }
    .ok_or_else(|| {
        EntryFailure::new(
            ParseWarningCode::InvalidPort,
            name.clone(),
            "vmess invalid port",
        )
    })?;

    let uuid = obj
        .get("id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            EntryFailure::new(
                ParseWarningCode::MissingField,
                name.clone(),
                "vmess missing uuid",
            )
        })?
        .to_string();

    let alter_id = match obj.get("aid") {
        Some(serde_json::Value::Number(n)) => {
            n.as_u64().and_then(|v| u16::try_from(v).ok()).unwrap_or(0)
        }
        Some(serde_json::Value::String(s)) => s.trim().parse::<u16>().unwrap_or(0),
        _ => 0,
    };

    let security = obj
        .get("scy")
        .or_else(|| obj.get("security"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_string();

    let net = obj
        .get("net")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let path = obj
        .get("path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("/")
        .to_string();
    let host = obj
        .get("host")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let transport = match net.as_str() {
        "ws" | "websocket" => TransportConfig::Ws {
            path,
            host,
            headers: Vec::new(),
            max_early_data: None,
            early_data_header_name: None,
        },
        // v2rayN: `path` is the service name; an absent path means none
        // (not "/", which would be taken as a full request path).
        "grpc" => TransportConfig::Grpc {
            service_name: obj
                .get("path")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string(),
            authority: host,
        },
        "httpupgrade" => TransportConfig::HttpUpgrade {
            path,
            host,
            headers: Vec::new(),
        },
        "h2" | "http" => TransportConfig::H2 {
            path,
            hosts: host
                .map(|h| h.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default(),
        },
        "quic" => TransportConfig::Quic,
        _ => TransportConfig::Tcp,
    };

    let tls_flag = obj
        .get("tls")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("tls"));
    let tls = if tls_flag {
        Some(TlsConfig {
            server_name: obj
                .get("sni")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            alpn: obj
                .get("alpn")
                .and_then(serde_json::Value::as_str)
                .map(|a| {
                    a.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            insecure: false,
            fingerprint: obj
                .get("fp")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            reality: None,
        })
    } else {
        None
    };

    Ok(make_node(
        index,
        name,
        server.to_string(),
        port,
        ProtocolConfig::Vmess {
            uuid,
            alter_id,
            security,
        },
        transport,
        tls,
    ))
}

fn parse_trojan(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let parts = split_standard_uri(rest);
    let password = parts
        .userinfo
        .map(percent_decode)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            EntryFailure::new(
                ParseWarningCode::MissingField,
                parts.name.clone(),
                "trojan missing password",
            )
        })?;
    let (server, port) =
        split_host_port(parts.authority).map_err(|e| map_host_port_err(e, parts.name.clone()))?;
    let params = parse_query_params(parts.query);

    let transport = build_transport(&params);
    let tls = build_tls(&params, true);
    Ok(make_node(
        index,
        parts.name,
        server,
        port,
        ProtocolConfig::Trojan { password },
        transport,
        tls,
    ))
}

fn parse_ss(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let (without_frag, name) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(percent_decode(frag))),
        None => (rest, None),
    };
    let (before_query, query) = match without_frag.split_once('?') {
        Some((before, q)) => (before, q),
        None => (without_frag, ""),
    };
    let before_path = before_query
        .split_once('/')
        .map_or(before_query, |(a, _)| a);

    let (method, password, server, port) =
        if let Some((userinfo, authority)) = before_path.rsplit_once('@') {
            let (server, port) =
                split_host_port(authority).map_err(|e| map_host_port_err(e, name.clone()))?;
            let decoded_ui = percent_decode(userinfo);
            let (m, p) = if let Some((m, p)) = decoded_ui.split_once(':') {
                (m.to_string(), p.to_string())
            } else {
                let bytes = decode_base64_flexible(userinfo).ok_or_else(|| {
                    EntryFailure::new(
                        ParseWarningCode::InvalidBase64,
                        name.clone(),
                        "ss userinfo is not valid base64",
                    )
                })?;
                let text = String::from_utf8(bytes).map_err(|_| {
                    EntryFailure::new(
                        ParseWarningCode::InvalidBase64,
                        name.clone(),
                        "ss userinfo is not valid UTF-8",
                    )
                })?;
                let Some((m, p)) = text.split_once(':') else {
                    return Err(EntryFailure::new(
                        ParseWarningCode::MissingField,
                        name,
                        "ss userinfo missing method:password",
                    ));
                };
                (m.to_string(), p.to_string())
            };
            (m, p, server, port)
        } else {
            // Legacy format: ss://<base64(method:password@host:port)>
            let bytes = decode_base64_flexible(before_path).ok_or_else(|| {
                EntryFailure::new(
                    ParseWarningCode::InvalidBase64,
                    name.clone(),
                    "legacy ss URI is not valid base64",
                )
            })?;
            let text = String::from_utf8(bytes).map_err(|_| {
                EntryFailure::new(
                    ParseWarningCode::InvalidBase64,
                    name.clone(),
                    "legacy ss URI is not valid UTF-8",
                )
            })?;
            let Some((cred, authority)) = text.rsplit_once('@') else {
                return Err(EntryFailure::new(
                    ParseWarningCode::MissingField,
                    name,
                    "legacy ss URI missing '@'",
                ));
            };
            let Some((m, p)) = cred.split_once(':') else {
                return Err(EntryFailure::new(
                    ParseWarningCode::MissingField,
                    name,
                    "legacy ss URI missing method:password",
                ));
            };
            let (server, port) =
                split_host_port(authority).map_err(|e| map_host_port_err(e, name.clone()))?;
            (m.to_string(), p.to_string(), server, port)
        };

    if method.trim().is_empty() || password.is_empty() {
        return Err(EntryFailure::new(
            ParseWarningCode::MissingField,
            name,
            "ss missing method or password",
        ));
    }
    if !is_supported_ss_method(&method) {
        return Err(EntryFailure::new(
            ParseWarningCode::UnsupportedOption,
            name,
            format!("unsupported shadowsocks cipher '{method}'"),
        ));
    }

    let params = parse_query_params(query);
    let (plugin, plugin_opts) = match query_get(&params, "plugin") {
        Some(raw) => match raw.split_once(';') {
            Some((p, o)) => (Some(p.to_string()), Some(o.to_string())),
            None => (Some(raw.to_string()), None),
        },
        None => (None, None),
    };

    Ok(make_node(
        index,
        name,
        server,
        port,
        ProtocolConfig::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        },
        TransportConfig::Tcp,
        None,
    ))
}

fn parse_hysteria2(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let parts = split_standard_uri(rest);
    let password = parts
        .userinfo
        .map(percent_decode)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            EntryFailure::new(
                ParseWarningCode::MissingField,
                parts.name.clone(),
                "hysteria2 missing password",
            )
        })?;
    let (server, port) =
        split_host_port(parts.authority).map_err(|e| map_host_port_err(e, parts.name.clone()))?;
    let params = parse_query_params(parts.query);

    let obfs_type = match query_get(&params, "obfs") {
        None => None,
        Some(v) if v.eq_ignore_ascii_case("none") => None,
        Some(v) if v.eq_ignore_ascii_case("salamander") => Some("salamander".to_string()),
        Some(other) => {
            return Err(EntryFailure::new(
                ParseWarningCode::UnsupportedOption,
                parts.name,
                format!("unsupported hysteria2 obfs '{other}'"),
            ));
        }
    };
    let obfs_password = query_get(&params, "obfs-password").map(str::to_string);
    let up_mbps = query_get(&params, "upmbps").and_then(|v| v.parse::<u32>().ok());
    let down_mbps = query_get(&params, "downmbps").and_then(|v| v.parse::<u32>().ok());
    let hop_ports = query_get(&params, "mport").map(str::to_string);
    let tls = build_tls(&params, true);

    Ok(make_node(
        index,
        parts.name,
        server,
        port,
        ProtocolConfig::Hysteria2 {
            password,
            obfs_type,
            obfs_password,
            up_mbps,
            down_mbps,
            hop_ports,
            hop_interval_secs: None,
        },
        TransportConfig::Quic,
        tls,
    ))
}

fn parse_tuic(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let parts = split_standard_uri(rest);
    let ui = parts.userinfo.ok_or_else(|| {
        EntryFailure::new(
            ParseWarningCode::MissingField,
            parts.name.clone(),
            "tuic missing uuid:password",
        )
    })?;
    let Some((raw_uuid, raw_pass)) = ui.split_once(':') else {
        return Err(EntryFailure::new(
            ParseWarningCode::MissingField,
            parts.name,
            "tuic missing password",
        ));
    };
    let uuid = percent_decode(raw_uuid);
    let password = percent_decode(raw_pass);
    if uuid.trim().is_empty() || password.is_empty() {
        return Err(EntryFailure::new(
            ParseWarningCode::MissingField,
            parts.name,
            "tuic missing uuid or password",
        ));
    }

    let (server, port) =
        split_host_port(parts.authority).map_err(|e| map_host_port_err(e, parts.name.clone()))?;
    let params = parse_query_params(parts.query);
    let tls = build_tls(&params, true);

    Ok(make_node(
        index,
        parts.name,
        server,
        port,
        ProtocolConfig::Tuic {
            uuid,
            password,
            congestion_control: query_get(&params, "congestion_control").map(str::to_string),
            udp_relay_mode: query_get(&params, "udp_relay_mode").map(str::to_string),
            zero_rtt_handshake: parse_bool_flag(&params, &["reduce_rtt", "zero_rtt_handshake"]),
        },
        TransportConfig::Quic,
        tls,
    ))
}

fn parse_wireguard(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let parts = split_standard_uri(rest);
    let private_key = parts
        .userinfo
        .map(percent_decode)
        .filter(|k| !k.trim().is_empty())
        .ok_or_else(|| {
            EntryFailure::new(
                ParseWarningCode::MissingField,
                parts.name.clone(),
                "wireguard missing private key",
            )
        })?;
    let (server, port) =
        split_host_port(parts.authority).map_err(|e| map_host_port_err(e, parts.name.clone()))?;
    let params = parse_query_params(parts.query);

    let peer_public_key = query_get(&params, "publickey")
        .or_else(|| query_get(&params, "public_key"))
        .ok_or_else(|| {
            EntryFailure::new(
                ParseWarningCode::MissingField,
                parts.name.clone(),
                "wireguard missing peer publickey",
            )
        })?
        .to_string();

    let pre_shared_key = query_get(&params, "presharedkey")
        .or_else(|| query_get(&params, "psk"))
        .map(str::to_string);
    let local_addresses = query_get(&params, "address")
        .map(|a| {
            a.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mtu = query_get(&params, "mtu").and_then(|v| v.parse::<u16>().ok());
    let reserved = query_get(&params, "reserved").and_then(|r| {
        let nums: Vec<u8> = r
            .split(',')
            .filter_map(|x| x.trim().parse::<u8>().ok())
            .collect();
        match (nums.first(), nums.get(1), nums.get(2)) {
            (Some(&a), Some(&b), Some(&c)) if nums.len() == 3 => Some([a, b, c]),
            _ => None,
        }
    });

    Ok(make_node(
        index,
        parts.name,
        server,
        port,
        ProtocolConfig::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
        },
        TransportConfig::Tcp,
        None,
    ))
}

fn parse_optional_user_pass(userinfo: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(ui) = userinfo.filter(|u| !u.is_empty()) else {
        return (None, None);
    };
    match ui.split_once(':') {
        Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
        None => (Some(percent_decode(ui)), None),
    }
}

fn parse_socks5(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let parts = split_standard_uri(rest);
    let (server, port) =
        split_host_port(parts.authority).map_err(|e| map_host_port_err(e, parts.name.clone()))?;
    let (username, password) = parse_optional_user_pass(parts.userinfo);
    Ok(make_node(
        index,
        parts.name,
        server,
        port,
        ProtocolConfig::Socks5 { username, password },
        TransportConfig::Tcp,
        None,
    ))
}

fn parse_http(rest: &str, index: u32, with_tls: bool) -> Result<IrNode, EntryFailure> {
    let parts = split_standard_uri(rest);
    let (server, port) =
        split_host_port(parts.authority).map_err(|e| map_host_port_err(e, parts.name.clone()))?;
    let (username, password) = parse_optional_user_pass(parts.userinfo);
    let params = parse_query_params(parts.query);
    let tls = build_tls(&params, with_tls);
    Ok(make_node(
        index,
        parts.name,
        server,
        port,
        ProtocolConfig::Http { username, password },
        TransportConfig::Tcp,
        tls,
    ))
}

fn parse_anytls(rest: &str, index: u32) -> Result<IrNode, EntryFailure> {
    let parts = split_standard_uri(rest);
    let password = parts
        .userinfo
        .map(percent_decode)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            EntryFailure::new(
                ParseWarningCode::MissingField,
                parts.name.clone(),
                "anytls missing password",
            )
        })?;
    let (server, port) =
        split_host_port(parts.authority).map_err(|e| map_host_port_err(e, parts.name.clone()))?;
    let params = parse_query_params(parts.query);
    let tls = build_tls(&params, true);

    Ok(make_node(
        index,
        parts.name,
        server,
        port,
        ProtocolConfig::AnyTls {
            password,
            idle_session_check_interval_secs: None,
            idle_session_timeout_secs: None,
            min_idle_session: None,
        },
        TransportConfig::Tcp,
        tls,
    ))
}

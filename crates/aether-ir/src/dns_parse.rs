//! DNS sections of imported configs (M4.10, ADR-0016): hosts, per-domain
//! upstreams, Fake-IP range and filter.
//!
//! Domain patterns are normalised to the runtime syntax: `example.com`
//! exact, `+.example.com` itself and subdomains, `*.example.com` subdomains
//! only. Keys that need data the DNS path does not have (`geosite:`,
//! `rule-set:`) are skipped with a warning.

use std::net::IpAddr;

use aether_runtime::{RuntimeDnsConfig, RuntimeDnsPolicy, RuntimeHostEntry};
use serde_json::{Map, Value};
use yaml_rust2::Yaml;

use crate::model::{ParseWarning, ParseWarningCode, WarningScope};

fn warn(warnings: &mut Vec<ParseWarning>, index: u32, code: ParseWarningCode, detail: String) {
    warnings.push(ParseWarning {
        scope: WarningScope::Rule,
        index,
        raw_name: None,
        code,
        detail,
    });
}

/// Normalises a domain pattern; `None` for keys the DNS path cannot use.
fn normalize_pattern(raw: &str) -> Option<String> {
    let p = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || p.contains(':') || p.contains('/') || p.contains(' ') {
        return None;
    }
    // Clash `.example.com` = itself and subdomains.
    if let Some(rest) = p.strip_prefix('.') {
        return Some(format!("+.{rest}"));
    }
    Some(p)
}

/// `true` when `s` is a DNS upstream string the engine understands.
fn is_server(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("system") {
        return false;
    }
    for scheme in ["https://", "tls://", "quic://", "udp://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            return !rest.is_empty();
        }
    }
    s.parse::<IpAddr>().is_ok() || s.parse::<std::net::SocketAddr>().is_ok()
}

/// Keeps the servers the engine can use; Clash `#proxy` style suffixes and
/// unknown schemes (`dhcp://`, `tcp://`, …) are dropped.
fn usable_servers(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    raw.into_iter()
        .map(|s| s.split('#').next().unwrap_or_default().trim().to_string())
        .filter(|s| is_server(s))
        .collect()
}

fn yaml_strings(v: &Yaml) -> Vec<String> {
    match v {
        Yaml::String(s) => s.split(',').map(|x| x.trim().to_string()).collect(),
        Yaml::Array(items) => items
            .iter()
            .filter_map(Yaml::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn yaml_get<'a>(map: &'a yaml_rust2::yaml::Hash, key: &str) -> Option<&'a Yaml> {
    map.get(&Yaml::String(key.to_string()))
}

/// Clash / mihomo: top-level `hosts:` and the `dns:` section.
pub fn parse_clash_dns(
    root: &yaml_rust2::yaml::Hash,
    warnings: &mut Vec<ParseWarning>,
) -> RuntimeDnsConfig {
    let mut dns = RuntimeDnsConfig::default();

    if let Some(hosts) = yaml_get(root, "hosts").and_then(Yaml::as_hash) {
        for (idx, (k, v)) in hosts.iter().enumerate() {
            let Some(key) = k.as_str() else { continue };
            let ip = yaml_strings(v)
                .into_iter()
                .find(|s| s.parse::<IpAddr>().is_ok());
            match (normalize_pattern(key), ip) {
                (Some(pattern), Some(ip)) => dns.hosts.push(RuntimeHostEntry { pattern, ip }),
                _ => warn(
                    warnings,
                    idx as u32,
                    ParseWarningCode::UnsupportedOption,
                    format!("hosts entry '{key}' skipped (needs a domain and an IP address)"),
                ),
            }
        }
    }

    let Some(section) = yaml_get(root, "dns").and_then(Yaml::as_hash) else {
        return dns;
    };
    if let Some(Yaml::Boolean(ipv6)) = yaml_get(section, "ipv6") {
        dns.ipv6_enabled = *ipv6;
    }
    if let Some(mode) = yaml_get(section, "enhanced-mode").and_then(Yaml::as_str) {
        dns.fake_ip_enabled = mode.eq_ignore_ascii_case("fake-ip");
    }
    if let Some(n) = yaml_get(section, "nameserver") {
        dns.direct_servers = usable_servers(yaml_strings(n));
    }
    if let Some(f) = yaml_get(section, "fallback") {
        dns.proxy_servers = usable_servers(yaml_strings(f));
    }
    if let Some(range) = yaml_get(section, "fake-ip-range").and_then(Yaml::as_str) {
        dns.fake_ip_range = Some(range.trim().to_string());
    }
    if let Some(filter) = yaml_get(section, "fake-ip-filter") {
        for (idx, raw) in yaml_strings(filter).into_iter().enumerate() {
            match normalize_pattern(&raw) {
                Some(p) => dns.fake_ip_filter.push(p),
                None => warn(
                    warnings,
                    idx as u32,
                    ParseWarningCode::UnsupportedOption,
                    format!("fake-ip-filter '{raw}' skipped (only domain patterns are supported)"),
                ),
            }
        }
    }
    if let Some(policy) = yaml_get(section, "nameserver-policy").and_then(Yaml::as_hash) {
        for (idx, (k, v)) in policy.iter().enumerate() {
            let Some(keys) = k.as_str() else { continue };
            let servers = usable_servers(yaml_strings(v));
            if servers.is_empty() {
                warn(
                    warnings,
                    idx as u32,
                    ParseWarningCode::UnsupportedOption,
                    format!("nameserver-policy '{keys}' skipped (no usable DNS server)"),
                );
                continue;
            }
            for key in keys.split(',') {
                match normalize_pattern(key) {
                    Some(pattern) => dns.nameserver_policy.push(RuntimeDnsPolicy {
                        pattern,
                        servers: servers.clone(),
                    }),
                    None => warn(
                        warnings,
                        idx as u32,
                        ParseWarningCode::UnsupportedOption,
                        format!(
                            "nameserver-policy key '{}' skipped (geosite / rule-set keys are not supported yet)",
                            key.trim()
                        ),
                    ),
                }
            }
        }
    }
    dns
}

/// One Surge / Shadowrocket `[Host]` line: `domain = ip`,
/// `domain = server:1.2.3.4[, server:…]`, or an alias (skipped).
pub fn parse_host_line(
    line: &str,
    index: u32,
    dns: &mut RuntimeDnsConfig,
    warnings: &mut Vec<ParseWarning>,
) {
    let Some((key, value)) = line.split_once('=') else {
        return;
    };
    let Some(pattern) = normalize_pattern(key) else {
        warn(
            warnings,
            index,
            ParseWarningCode::UnsupportedOption,
            format!("[Host] '{}' skipped", key.trim()),
        );
        return;
    };
    let value = value.trim();
    if value.to_ascii_lowercase().starts_with("server:") {
        let servers = usable_servers(value.split(',').filter_map(|part| {
            let part = part.trim();
            part.get(..7)
                .filter(|p| p.eq_ignore_ascii_case("server:"))
                .and_then(|_| part.get(7..))
                .map(str::to_string)
        }));
        if servers.is_empty() {
            warn(
                warnings,
                index,
                ParseWarningCode::UnsupportedOption,
                format!("[Host] '{pattern}' skipped (no usable DNS server)"),
            );
        } else {
            dns.nameserver_policy
                .push(RuntimeDnsPolicy { pattern, servers });
        }
        return;
    }
    match value.split(',').next().map(str::trim) {
        Some(ip) if ip.parse::<IpAddr>().is_ok() => dns.hosts.push(RuntimeHostEntry {
            pattern,
            ip: ip.to_string(),
        }),
        _ => warn(
            warnings,
            index,
            ParseWarningCode::UnsupportedOption,
            format!("[Host] '{pattern}' skipped (aliases to another name are not supported)"),
        ),
    }
}

fn json_strings(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    match obj.get(key) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// One sing-box DNS server as an engine upstream string (legacy `address`
/// or 1.12 `type` + `server` + `server_port`).
fn singbox_server(obj: &Map<String, Value>) -> Option<String> {
    if let Some(addr) = obj.get("address").and_then(Value::as_str) {
        let addr = addr.trim();
        return is_server(addr).then(|| addr.to_string());
    }
    let kind = obj.get("type").and_then(Value::as_str)?;
    let host = obj.get("server").and_then(Value::as_str)?.trim();
    let port = obj.get("server_port").and_then(Value::as_u64);
    let with_port = |default: u64| match port {
        Some(p) if p != default => {
            if host.contains(':') {
                format!("[{host}]:{p}")
            } else {
                format!("{host}:{p}")
            }
        }
        _ => host.to_string(),
    };
    let s = match kind {
        "udp" => with_port(53),
        "tls" => format!("tls://{}", with_port(853)),
        "quic" => format!("quic://{}", with_port(853)),
        "https" => {
            let path = obj
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("/dns-query");
            format!("https://{}{path}", with_port(443))
        }
        _ => return None,
    };
    is_server(&s).then_some(s)
}

/// sing-box `dns`: `servers`, `rules` with `domain` / `domain_suffix`,
/// `fakeip.inet4_range`, and 1.12 `hosts` servers' `predefined`.
pub fn parse_singbox_dns(root: &Value, warnings: &mut Vec<ParseWarning>) -> RuntimeDnsConfig {
    let mut dns = RuntimeDnsConfig::default();
    let Some(section) = root.get("dns").and_then(Value::as_object) else {
        return dns;
    };

    let mut by_tag: Vec<(String, String)> = Vec::new();
    let mut fakeip_tags: Vec<String> = Vec::new();
    let mut first_server: Option<String> = None;
    for srv in section
        .get("servers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(obj) = srv.as_object() else { continue };
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let kind = obj.get("type").and_then(Value::as_str).unwrap_or_default();
        let legacy_addr = obj
            .get("address")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if kind == "fakeip" || legacy_addr == "fakeip" {
            fakeip_tags.push(tag);
            if let Some(r) = obj.get("inet4_range").and_then(Value::as_str) {
                dns.fake_ip_range = Some(r.to_string());
            }
            continue;
        }
        if kind == "hosts" {
            if let Some(pre) = obj.get("predefined").and_then(Value::as_object) {
                for (domain, ips) in pre {
                    let ip = match ips {
                        Value::String(s) => Some(s.clone()),
                        Value::Array(a) => a
                            .iter()
                            .filter_map(Value::as_str)
                            .next()
                            .map(str::to_string),
                        _ => None,
                    };
                    if let (Some(pattern), Some(ip)) = (
                        normalize_pattern(domain),
                        ip.filter(|i| i.parse::<IpAddr>().is_ok()),
                    ) {
                        dns.hosts.push(RuntimeHostEntry { pattern, ip });
                    }
                }
            }
            continue;
        }
        if let Some(s) = singbox_server(obj) {
            first_server.get_or_insert_with(|| s.clone());
            by_tag.push((tag, s));
        }
    }
    if let Some(range) = section
        .get("fakeip")
        .and_then(Value::as_object)
        .filter(|f| f.get("enabled").and_then(Value::as_bool) != Some(false))
        .and_then(|f| f.get("inet4_range"))
        .and_then(Value::as_str)
    {
        dns.fake_ip_range = Some(range.to_string());
    }
    let server_for = |tag: &str| {
        by_tag
            .iter()
            .find(|(t, _)| t == tag)
            .map(|(_, s)| s.clone())
    };

    let final_tag = section.get("final").and_then(Value::as_str);
    if let Some(s) = final_tag.and_then(server_for).or(first_server) {
        dns.direct_servers.push(s);
    }

    for (idx, rule) in section
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(obj) = rule.as_object() else {
            continue;
        };
        let Some(tag) = obj.get("server").and_then(Value::as_str) else {
            continue;
        };
        let domains = json_strings(obj, "domain");
        let suffixes = json_strings(obj, "domain_suffix");
        if fakeip_tags.iter().any(|t| t == tag) {
            continue;
        }
        let Some(server) = server_for(tag) else {
            warn(
                warnings,
                idx as u32,
                ParseWarningCode::UnsupportedOption,
                format!("dns rule to server '{tag}' skipped (server type not supported)"),
            );
            continue;
        };
        let others = obj
            .keys()
            .any(|k| !matches!(k.as_str(), "server" | "domain" | "domain_suffix" | "action"));
        if others || (domains.is_empty() && suffixes.is_empty()) {
            warn(
                warnings,
                idx as u32,
                ParseWarningCode::UnsupportedOption,
                format!(
                    "dns rule {idx} skipped (only domain / domain_suffix matches are supported)"
                ),
            );
            continue;
        }
        for d in domains {
            if let Some(pattern) = normalize_pattern(&d) {
                dns.nameserver_policy.push(RuntimeDnsPolicy {
                    pattern,
                    servers: vec![server.clone()],
                });
            }
        }
        for s in suffixes {
            let s = s.trim().trim_start_matches('.');
            if let Some(pattern) = normalize_pattern(&format!("+.{s}")) {
                dns.nameserver_policy.push(RuntimeDnsPolicy {
                    pattern,
                    servers: vec![server.clone()],
                });
            }
        }
    }
    dns
}

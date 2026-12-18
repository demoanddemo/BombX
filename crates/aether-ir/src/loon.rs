//! Loon `.conf` parser (M4.14 T2).
//!
//! Loon looks like Surge but writes node credentials as positional, quoted
//! fields (`Name = trojan,host,443,"password",tls-name=x`). Sections read:
//! `[General]` (`dns-server`, `doh-server`, `skip-proxy`, `bypass-tun`),
//! `[Host]`, `[Proxy]`, `[Remote Proxy]`, `[Remote Filter]`, `[Proxy Group]`,
//! `[Rule]`, `[Remote Rule]`. Rewrite, script, plugin and MITM sections are
//! skipped and reported (Q24).
//!
//! Rule order (provisional, Q30): `[Rule]` without its `FINAL`, then
//! `[Remote Rule]` (as `RULE-SET` entries), then `FINAL`.
//!
//! Warning indices: nodes count `[Proxy]` lines; groups count
//! `[Proxy Group]` lines; rules count `[Rule]` lines, then continue through
//! `[Remote Rule]`.

use std::collections::{HashMap, HashSet};

use aether_runtime::{BuiltInTarget, GroupStrategy, RuntimeDnsConfig};

use crate::conf_common::{
    RawGroup, name_matcher, note_skipped, parse_remote_nodes, push_node, resolve_groups,
    split_quoted, split_sections, truthy,
};
use crate::model::{
    DetectedFormat, ImportExtras, IrError, IrNetworkMatch, IrNetworkPolicy, IrNode, IrRule,
    ParseOutcome, ParseWarning, ParseWarningCode, ProfileIR, RemoteResource, RuleTarget,
    WarningScope,
};
use crate::rule_parse::parse_rule_line;
use crate::shadowrocket::build_conf_node;
use crate::util::{is_valid_host, parse_port_str};

// M4.15 T16: Rewrite, Remote Rewrite, Script, Remote Script, Plugin, and MITM
// are now imported into `extras.http` / `extras.remote_modules`.
const SKIPPED: &[(&str, &str)] = &[];

const NODE_TYPES: &[&str] = &[
    "shadowsocks",
    "shadowsocksr",
    "vmess",
    "vless",
    "trojan",
    "hysteria2",
    "http",
    "https",
    "socks5",
    "wireguard",
];

/// True when the document is Loon rather than Surge / Shadowrocket: it has
/// a Loon-only section, or a `[Proxy]` line with a quoted positional
/// credential.
#[must_use]
pub fn looks_like_loon(input: &str) -> bool {
    let sections = split_sections(input);
    if sections.iter().any(|s| {
        matches!(
            s.name.as_str(),
            "remote proxy" | "remote filter" | "remote rule" | "plugin"
        )
    }) {
        return true;
    }
    sections.iter().filter(|s| s.name == "proxy").any(|s| {
        s.lines.iter().any(|l| {
            l.split_once('=').is_some_and(|(_, rhs)| {
                rhs.split(',')
                    .skip(3)
                    .any(|p| !p.contains('=') && p.trim().starts_with('"'))
            })
        })
    })
}

/// `[Remote Proxy]` URLs of a Loon document (enabled entries only).
#[must_use]
pub fn remote_urls(input: &str) -> Vec<RemoteResource> {
    split_sections(input)
        .into_iter()
        .filter(|s| s.name == "remote proxy")
        .flat_map(|s| s.lines.into_iter().filter_map(remote_proxy_line))
        .collect()
}

fn remote_proxy_line(line: &str) -> Option<RemoteResource> {
    let (name, rhs) = line.split_once('=')?;
    let mut parts = rhs.split(',').map(str::trim);
    let url = parts.next()?.to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return None;
    }
    for p in parts {
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case("enabled")
            && !truthy(v.trim())
        {
            return None;
        }
    }
    Some(RemoteResource {
        url,
        tag: Some(name.trim().to_string()),
    })
}

/// Parses one Loon node line. `None` if it is not a node line.
pub(crate) fn parse_node_line(line: &str, index: u32) -> Option<Result<IrNode, ParseWarning>> {
    let (name, rhs) = line.split_once('=')?;
    let name = name.trim().trim_matches('"').to_string();
    let parts = split_quoted(rhs);
    let ptype = parts.first()?.to_ascii_lowercase();
    if !NODE_TYPES.contains(&ptype.as_str()) {
        return None;
    }
    let warn = |code: ParseWarningCode, detail: &str| ParseWarning {
        scope: WarningScope::Node,
        index,
        raw_name: Some(name.clone()),
        code,
        detail: detail.to_string(),
    };
    if ptype == "shadowsocksr" {
        return Some(Err(warn(
            ParseWarningCode::UnsupportedOption,
            "ShadowsocksR is not supported",
        )));
    }
    if ptype == "wireguard" {
        return Some(Err(warn(
            ParseWarningCode::UnsupportedOption,
            "Loon WireGuard lines are not supported yet",
        )));
    }
    let Some(server) = parts.get(1).filter(|s| !s.is_empty()) else {
        return Some(Err(warn(
            ParseWarningCode::MissingField,
            "proxy missing server",
        )));
    };
    if !is_valid_host(server) {
        return Some(Err(warn(
            ParseWarningCode::InvalidAddress,
            "proxy invalid server",
        )));
    }
    let Some(port) = parts.get(2).and_then(|p| parse_port_str(p)) else {
        return Some(Err(warn(
            ParseWarningCode::InvalidPort,
            "proxy invalid port",
        )));
    };
    let mut kv: HashMap<String, String> = HashMap::new();
    let mut positional: Vec<String> = Vec::new();
    for item in parts.iter().skip(3) {
        match item.split_once('=') {
            Some((k, v)) if !item.starts_with('"') => {
                kv.insert(
                    k.trim().to_ascii_lowercase(),
                    v.trim().trim_matches('"').to_string(),
                );
            }
            _ => positional.push(item.clone()),
        }
    }
    let pos = |i: usize| positional.get(i).filter(|s| !s.is_empty()).cloned();
    let get = |k: &str| kv.get(k).filter(|v| !v.is_empty()).cloned();
    let mut m: HashMap<String, String> = HashMap::new();
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            m.insert(k.to_string(), v);
        }
    };
    match ptype.as_str() {
        "shadowsocks" => {
            put("encrypt-method", pos(0));
            put("password", pos(1));
            if let Some(o) = get("obfs-name") {
                let mut opts = format!("obfs={o}");
                if let Some(h) = get("obfs-host") {
                    opts.push_str(&format!(";obfs-host={h}"));
                }
                put("plugin", Some("obfs".into()));
                put("plugin-opts", Some(opts));
            }
        }
        "vmess" => {
            put("encrypt-method", pos(0));
            put("uuid", pos(1));
            put("alterid", get("alterid"));
        }
        "vless" => {
            put("uuid", pos(0));
            put("flow", get("flow"));
            put("reality-public-key", get("public-key"));
            put("reality-short-id", get("short-id"));
        }
        "trojan" | "hysteria2" => put("password", pos(0)),
        _ => {
            // http / https / socks5: optional user, password
            put("username", pos(0));
            put("password", pos(1));
        }
    }
    put("sni", get("tls-name").or_else(|| get("sni")));
    if get("skip-cert-verify").is_some_and(|v| truthy(&v)) {
        put("skip-cert-verify", Some("true".into()));
    }
    if get("over-tls").is_some_and(|v| truthy(&v)) || get("public-key").is_some() {
        put("tls", Some("true".into()));
    }
    put("alpn", get("alpn").map(|a| a.replace(',', "|")));
    match get("transport").map(|t| t.to_ascii_lowercase()).as_deref() {
        Some("ws") => {
            put("obfs", Some("websocket".into()));
            put("obfs-uri", get("path"));
            put("obfs-host", get("host"));
        }
        Some("grpc") => {
            put("obfs", Some("grpc".into()));
            put(
                "grpc-service-name",
                get("service-name").or_else(|| get("path")),
            );
            put("obfs-host", get("host"));
        }
        Some("http") => {
            return Some(Err(warn(
                ParseWarningCode::UnsupportedOption,
                "HTTP header obfuscation is not supported",
            )));
        }
        _ => {}
    }
    if ptype == "hysteria2" {
        if let Some(v) = get("salamander-password") {
            put("obfs", Some("salamander".into()));
            put("obfs-password", Some(v));
        }
        put("down-mbps", get("download-bandwidth"));
    }
    let udp_off = get("udp").is_some_and(|v| !truthy(&v));
    Some(
        build_conf_node(name, &ptype, server, port, &m, &[], index).map(|mut n| {
            if udp_off {
                n.udp_enabled = false;
            }
            n
        }),
    )
}

/// Parses a Loon document. `remote` maps `[Remote Proxy]` URLs to fetched
/// bodies; missing entries are skipped (the facade fetches).
pub fn parse_loon_conf(
    input: &str,
    remote: &HashMap<String, String>,
) -> Result<ParseOutcome, IrError> {
    let sections = split_sections(input);
    let lines_of = |name: &str| -> Vec<&str> {
        sections
            .iter()
            .filter(|s| s.name == name)
            .flat_map(|s| s.lines.iter().copied())
            .collect()
    };
    let mut warnings: Vec<ParseWarning> = Vec::new();
    let mut extras = ImportExtras::default();
    for sec in &sections {
        if let Some((_, display)) = SKIPPED.iter().find(|(n, _)| *n == sec.name) {
            note_skipped(&mut extras.skipped_sections, display, sec.lines.len());
        }
    }

    // M4.15 T16: parse `[Rewrite]`, `[Script]`, `[MITM]` into HTTP IR.
    extras.http = crate::http::parse_http_sections(input, crate::http::HttpFlavor::Loon);

    // M4.15 T16: `[Plugin]`, `[Remote Rewrite]`, `[Remote Script]` become remote modules.
    for sec_name in ["plugin", "remote rewrite", "remote script"] {
        for line in lines_of(sec_name) {
            // Supports both `url, enabled=true, tag=Name` and `Name = url, enabled=true`.
            let (explicit_name, rhs) = match line.split_once('=') {
                Some((lhs, rest))
                    if !lhs.trim().starts_with("http://")
                        && !lhs.trim().starts_with("https://")
                        && (rest.trim().starts_with("http://")
                            || rest.trim().starts_with("https://")) =>
                {
                    (Some(lhs.trim().to_string()), rest.trim())
                }
                _ => (None, line),
            };
            let items = split_quoted(rhs);
            let Some(url) = items.first().map(|s| s.trim()).filter(|u| !u.is_empty()) else {
                continue;
            };
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                continue;
            }
            let mut tag = explicit_name;
            let mut enabled = true;
            for item in items.iter().skip(1) {
                if let Some((k, v)) = item.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if key == "tag" && !val.is_empty() && tag.is_none() {
                        tag = Some(val.to_string());
                    } else if key == "enabled" || key == "enable" {
                        enabled = truthy(val);
                    }
                }
            }
            extras.remote_modules.push(crate::model::RemoteModuleRef {
                url: url.to_string(),
                name: tag,
                enabled,
                format: crate::module::ModuleFormat::Loon,
            });
        }
    }

    let mut nodes: Vec<IrNode> = Vec::new();
    let mut seen = HashSet::new();
    let mut names = HashSet::new();
    for (i, line) in lines_of("proxy").into_iter().enumerate() {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        match parse_node_line(line, index) {
            Some(Ok(node)) => {
                push_node(
                    &mut nodes,
                    &mut seen,
                    &mut names,
                    &mut warnings,
                    node,
                    index,
                );
            }
            Some(Err(w)) => warnings.push(w),
            None => warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name: line.split_once('=').map(|(n, _)| n.trim().to_string()),
                code: ParseWarningCode::UnknownScheme,
                detail: "unsupported proxy type".to_string(),
            }),
        }
    }

    // Remote node lists: their names expand to all their nodes in groups.
    let mut expand: HashMap<String, Vec<String>> = HashMap::new();
    for line in lines_of("remote proxy") {
        let Some(res) = remote_proxy_line(line) else {
            continue;
        };
        let mut list = Vec::new();
        if let Some(body) = remote.get(&res.url) {
            for node in parse_remote_nodes(body, &parse_node_line) {
                if let Some(n) =
                    push_node(&mut nodes, &mut seen, &mut names, &mut Vec::new(), node, 0)
                {
                    list.push(n);
                }
            }
        }
        if let Some(tag) = &res.tag {
            expand.insert(tag.clone(), list);
        }
        extras.remote_proxies.push(res);
    }

    // [Remote Filter]: `Name = [Sub, ...,] NameRegex, FilterKey = "re"`.
    for line in lines_of("remote filter") {
        let Some((fname, rhs)) = line.split_once('=') else {
            continue;
        };
        let parts = split_quoted(rhs);
        let mut sources: Vec<String> = Vec::new();
        let mut kind = None;
        let mut key = None;
        for p in &parts {
            if let Some((k, v)) = p.split_once('=') {
                if k.trim().eq_ignore_ascii_case("filterkey") {
                    key = Some(v.trim().trim_matches('"').to_string());
                }
            } else if p.eq_ignore_ascii_case("NameRegex") || p.eq_ignore_ascii_case("NameKeyword") {
                kind = Some(p.to_ascii_lowercase());
            } else {
                sources.push(p.clone());
            }
        }
        let pool: Vec<String> = if sources.is_empty() {
            nodes.iter().map(|n| n.name.clone()).collect()
        } else {
            sources
                .iter()
                .flat_map(|s| expand.get(s).cloned().unwrap_or_default())
                .collect()
        };
        let matched: Vec<String> = match (kind.as_deref(), key) {
            (Some("nameregex"), Some(re)) => {
                let hit = name_matcher(&re);
                pool.into_iter().filter(|n| hit(n)).collect()
            }
            (Some("namekeyword"), Some(words)) => {
                let words: Vec<String> = words
                    .split(['|', ','])
                    .map(|w| w.trim().to_lowercase())
                    .filter(|w| !w.is_empty())
                    .collect();
                pool.into_iter()
                    .filter(|n| {
                        let l = n.to_lowercase();
                        words.iter().any(|w| l.contains(w))
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        expand.insert(fname.trim().to_string(), matched);
    }

    // [Proxy Group]
    let mut raw_groups: Vec<RawGroup> = Vec::new();
    for (i, line) in lines_of("proxy group").into_iter().enumerate() {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        let Some((name, rhs)) = line.split_once('=') else {
            warnings.push(ParseWarning {
                scope: WarningScope::Group,
                index,
                raw_name: None,
                code: ParseWarningCode::MissingField,
                detail: "proxy group line missing '='".into(),
            });
            continue;
        };
        let name = name.trim().to_string();
        let parts = split_quoted(rhs);
        let gtype = parts
            .first()
            .map(|t| t.to_ascii_lowercase())
            .unwrap_or_default();
        let strategy = match gtype.as_str() {
            "select" | "ssid" => GroupStrategy::Manual,
            "url-test" => GroupStrategy::SmartAuto,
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
        let mut members = Vec::new();
        let mut test_url = None;
        let mut interval_secs = None;
        for item in parts.iter().skip(1) {
            match item.split_once('=') {
                Some((k, v)) => {
                    let k = k.trim().trim_matches('"');
                    let v = v.trim().trim_matches('"');
                    match k.to_ascii_lowercase().as_str() {
                        "url" => test_url = Some(v.to_string()),
                        "interval" => interval_secs = v.parse().ok(),
                        "img-url" | "tolerance" | "max-timeout" | "algorithm" => {}
                        "default" if gtype == "ssid" => members.insert(0, v.to_string()),
                        _ if gtype == "ssid" => {
                            let matcher = if k.eq_ignore_ascii_case("cellular") {
                                IrNetworkMatch::Cellular
                            } else {
                                IrNetworkMatch::Wifi(k.to_string())
                            };
                            extras.network_policies.push(IrNetworkPolicy {
                                matcher,
                                group: name.clone(),
                                member: v.to_string(),
                            });
                            members.push(v.to_string());
                        }
                        _ => {}
                    }
                }
                None => members.push(item.clone()),
            }
        }
        raw_groups.push(RawGroup {
            index,
            name,
            strategy,
            members,
            extra_nodes: Vec::new(),
            test_url,
            interval_secs,
        });
    }
    let groups = resolve_groups(raw_groups, &nodes, &expand, &mut warnings);

    // [General] and [Host]
    let mut dns = RuntimeDnsConfig::default();
    let mut rules: Vec<IrRule> = Vec::new();
    for line in lines_of("general") {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "dns-server" | "doh-server" | "doq-server" => {
                for s in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !s.eq_ignore_ascii_case("system") {
                        dns.direct_servers.push(s.to_string());
                    }
                }
            }
            "skip-proxy" | "bypass-tun" => {
                for entry in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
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
            _ => {}
        }
    }
    for (i, line) in lines_of("host").into_iter().enumerate() {
        crate::dns_parse::parse_host_line(
            line,
            u32::try_from(i).unwrap_or(u32::MAX),
            &mut dns,
            &mut warnings,
        );
    }

    // [Rule] then [Remote Rule], FINAL last.
    let mut final_rule = None;
    let local = lines_of("rule");
    let local_len = local.len();
    for (i, line) in local.into_iter().enumerate() {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        match parse_rule_line(line) {
            Ok(r @ IrRule::Final { .. }) => final_rule = Some(r),
            Ok(r) => rules.push(r),
            Err(detail) => warnings.push(ParseWarning {
                scope: WarningScope::Rule,
                index,
                raw_name: None,
                code: ParseWarningCode::MalformedRule,
                detail,
            }),
        }
    }
    for (i, line) in lines_of("remote rule").into_iter().enumerate() {
        let index = u32::try_from(local_len + i).unwrap_or(u32::MAX);
        let mut parts = line.split(',').map(str::trim);
        let url = parts.next().unwrap_or("");
        let mut policy = None;
        let mut enabled = true;
        for p in parts {
            if let Some((k, v)) = p.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "policy" => policy = Some(v.trim().to_string()),
                    "enabled" => enabled = truthy(v.trim()),
                    _ => {}
                }
            }
        }
        if !enabled {
            continue;
        }
        match (url.contains("://"), policy) {
            (true, Some(p)) => rules.push(IrRule::RuleSet {
                name: url.to_string(),
                target: crate::rule_parse::parse_target(&p),
            }),
            _ => warnings.push(ParseWarning {
                scope: WarningScope::Rule,
                index,
                raw_name: None,
                code: ParseWarningCode::MalformedRule,
                detail: "remote rule needs a URL and policy=".into(),
            }),
        }
    }
    if let Some(f) = final_rule {
        rules.push(f);
    }

    Ok(ParseOutcome {
        detected_format: DetectedFormat::Loon,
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

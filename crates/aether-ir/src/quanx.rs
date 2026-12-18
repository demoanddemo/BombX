//! Quantumult X `.conf` parser (M4.14 T1).
//!
//! Sections read: `[general]` (`excluded_routes`, `dns_exclusion_list`),
//! `[dns]`, `[policy]`, `[server_local]`, `[server_remote]`,
//! `[filter_local]`, `[filter_remote]`. Rewrite, MITM, task and HTTP backend
//! sections are skipped and reported (Q24).
//!
//! Rule order (provisional, Q30): `[filter_local]` without its `final`, then
//! `[filter_remote]` (as `RULE-SET` entries), then `final`.
//!
//! Warning indices: nodes count `[server_local]` lines; groups count
//! `[policy]` lines; rules count `[filter_local]` lines, then continue
//! through `[filter_remote]`.

use std::collections::{HashMap, HashSet};

use aether_runtime::{BuiltInTarget, GroupStrategy, RuntimeDnsConfig};

use crate::conf_common::{
    RawGroup, builtin, name_matcher, note_skipped, parse_remote_nodes, push_node, resolve_groups,
    split_quoted, split_sections, truthy,
};
use crate::model::{
    DetectedFormat, ImportExtras, IrError, IrNetworkMatch, IrNetworkPolicy, IrNode, IrRule,
    IrRuleExpr, ParseOutcome, ParseWarning, ParseWarningCode, ProfileIR, RemoteResource,
    RuleTarget, WarningScope,
};
use crate::rule_parse::parse_rule_line;
use crate::shadowrocket::build_conf_node;
use crate::util::split_host_port;

const SERVER_TYPES: &[&str] = &[
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "http",
    "socks5",
    "hysteria2",
    "anytls",
    "mieru",
];

const SKIPPED: &[(&str, &str)] = &[("http_backend", "http_backend")];

/// True when the document has a Quantumult X section header.
#[must_use]
pub fn looks_like_quanx(input: &str) -> bool {
    input.lines().any(|l| {
        let t = l.trim().to_ascii_lowercase();
        matches!(
            t.as_str(),
            "[server_local]"
                | "[server_remote]"
                | "[policy]"
                | "[filter_local]"
                | "[filter_remote]"
        )
    })
}

/// `[server_remote]` URLs of a Quantumult X document (enabled entries only).
#[must_use]
pub fn remote_urls(input: &str) -> Vec<RemoteResource> {
    let mut out = Vec::new();
    for sec in split_sections(input) {
        if sec.name == "server_remote" {
            for line in sec.lines {
                if let Some(r) = remote_line(line) {
                    out.push(r);
                }
            }
        }
    }
    out
}

fn remote_line(line: &str) -> Option<RemoteResource> {
    let mut parts = line.split(',').map(str::trim);
    let url = parts.next()?.to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return None;
    }
    let mut tag = None;
    for p in parts {
        if let Some((k, v)) = p.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "tag" => tag = Some(v.trim().to_string()),
                "enabled" if !truthy(v.trim()) => return None,
                _ => {}
            }
        }
    }
    Some(RemoteResource { url, tag })
}

/// Parses one `[server_local]` line. `None` if it is not a server line.
pub(crate) fn parse_server_line(line: &str, index: u32) -> Option<Result<IrNode, ParseWarning>> {
    let (head, rest) = line.split_once(',').unwrap_or((line, ""));
    let (ptype, addr) = head.split_once('=')?;
    let ptype = ptype.trim().to_ascii_lowercase();
    if !SERVER_TYPES.contains(&ptype.as_str()) {
        return None;
    }
    let mut kv: HashMap<String, String> = HashMap::new();
    for item in rest.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((k, v)) = item.split_once('=') {
            kv.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let name = kv
        .get("tag")
        .cloned()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| addr.trim().to_string());
    let warn = |code: ParseWarningCode, detail: &str| ParseWarning {
        scope: WarningScope::Node,
        index,
        raw_name: Some(name.clone()),
        code,
        detail: detail.to_string(),
    };
    let (server, port) = match split_host_port(addr) {
        Ok(v) => v,
        Err(crate::util::HostPortError::InvalidPort) => {
            return Some(Err(warn(ParseWarningCode::InvalidPort, "invalid port")));
        }
        Err(crate::util::HostPortError::InvalidAddress) => {
            return Some(Err(warn(
                ParseWarningCode::InvalidAddress,
                "invalid server",
            )));
        }
    };
    if ptype == "mieru" {
        return Some(Err(warn(
            ParseWarningCode::UnknownScheme,
            "unsupported proxy type 'mieru'",
        )));
    }
    if kv.contains_key("ssr-protocol") {
        return Some(Err(warn(
            ParseWarningCode::UnsupportedOption,
            "ShadowsocksR is not supported",
        )));
    }

    // Translate QX keys into the shared Surge / Shadowrocket names.
    let mut m: HashMap<String, String> = HashMap::new();
    let get = |k: &str| kv.get(k).filter(|v| !v.is_empty()).cloned();
    if let Some(v) = get("password") {
        if matches!(ptype.as_str(), "vmess" | "vless") {
            m.insert("uuid".into(), v);
        } else {
            m.insert("password".into(), v);
        }
    }
    if let Some(v) = get("username") {
        m.insert("username".into(), v);
    }
    if let Some(v) = get("method") {
        m.insert("encrypt-method".into(), v);
    }
    if let Some(v) = get("vless-flow") {
        m.insert("flow".into(), v);
    }
    if kv.get("aead").is_some_and(|v| !truthy(v)) {
        m.insert("alterid".into(), "1".into());
    }
    if let Some(v) = get("tls-host") {
        m.insert("sni".into(), v);
    }
    // QX: certificate verification is off unless `tls-verification=true`.
    let verify = kv.get("tls-verification").is_some_and(|v| truthy(v));
    m.insert(
        "skip-cert-verify".into(),
        if verify { "false" } else { "true" }.into(),
    );
    if let Some(v) = get("reality-base64-pubkey") {
        m.insert("reality-public-key".into(), v);
        m.insert("tls".into(), "true".into());
    }
    if let Some(v) = get("reality-hex-shortid") {
        m.insert("reality-short-id".into(), v);
    }
    if kv.get("over-tls").is_some_and(|v| truthy(v)) {
        m.insert("tls".into(), "true".into());
    }
    let obfs = get("obfs").map(|o| o.to_ascii_lowercase());
    let mut ptype_out = ptype.clone();
    match (ptype.as_str(), obfs.as_deref()) {
        ("shadowsocks", Some(o @ ("http" | "tls"))) => {
            let mut opts = format!("obfs={o}");
            if let Some(h) = get("obfs-host") {
                opts.push_str(&format!(";obfs-host={h}"));
            }
            m.insert("plugin".into(), "obfs".into());
            m.insert("plugin-opts".into(), opts);
        }
        ("shadowsocks", Some(o @ ("ws" | "wss"))) => {
            let mut opts = "mode=websocket".to_string();
            if let Some(h) = get("obfs-host") {
                opts.push_str(&format!(";host={h}"));
            }
            if let Some(p) = get("obfs-uri") {
                opts.push_str(&format!(";path={p}"));
            }
            if o == "wss" {
                opts.push_str(";tls");
            }
            m.insert("plugin".into(), "v2ray-plugin".into());
            m.insert("plugin-opts".into(), opts);
        }
        ("shadowsocks", Some(other)) => {
            return Some(Err(warn(
                ParseWarningCode::UnsupportedOption,
                &format!("unsupported shadowsocks obfs '{other}'"),
            )));
        }
        (_, Some(o @ ("ws" | "wss"))) => {
            m.insert("obfs".into(), "websocket".into());
            if let Some(h) = get("obfs-host") {
                m.insert("obfs-host".into(), h);
            }
            if let Some(p) = get("obfs-uri") {
                m.insert("obfs-uri".into(), p);
            }
            if o == "wss" {
                m.insert("tls".into(), "true".into());
                if !m.contains_key("sni")
                    && let Some(h) = get("obfs-host")
                {
                    m.insert("sni".into(), h);
                }
            } else if ptype == "trojan" {
                m.insert("tls".into(), "false".into());
            }
        }
        (_, Some("over-tls")) => {
            m.insert("tls".into(), "true".into());
            if !m.contains_key("sni")
                && let Some(h) = get("obfs-host")
            {
                m.insert("sni".into(), h);
            }
        }
        (_, Some("http")) => {
            return Some(Err(warn(
                ParseWarningCode::UnsupportedOption,
                "HTTP header obfuscation is not supported",
            )));
        }
        _ => {}
    }
    if ptype == "http" && m.get("tls").is_some_and(|v| truthy(v)) {
        ptype_out = "https".into();
    }
    if ptype == "hysteria2" {
        if let Some(v) = get("salamander-password") {
            m.insert("obfs".into(), "salamander".into());
            m.insert("obfs-password".into(), v);
        }
        if let Some(v) = get("port-hopping") {
            m.insert("hop-ports".into(), v);
        }
        if let Some(v) = get("port-hopping-interval") {
            m.insert("hop-interval".into(), v);
        }
        if let Some(v) = get("download-bandwidth") {
            m.insert("down-mbps".into(), v);
        }
    }
    let udp_off = kv.get("udp-relay").is_some_and(|v| !truthy(v));
    Some(
        build_conf_node(name, &ptype_out, &server, port, &m, &[], index).map(|mut n| {
            if udp_off {
                n.udp_enabled = false;
            }
            n
        }),
    )
}

/// Parses a Quantumult X document. `remote` maps `[server_remote]` URLs to
/// their fetched bodies; missing entries are skipped (the facade fetches).
pub fn parse_quanx_conf(
    input: &str,
    remote: &HashMap<String, String>,
) -> Result<ParseOutcome, IrError> {
    let sections = split_sections(input);
    if !sections.iter().any(|s| {
        matches!(
            s.name.as_str(),
            "server_local" | "server_remote" | "policy" | "filter_local" | "filter_remote"
        )
    }) {
        return Err(IrError::ParseFailed(
            "Quantumult X .conf has no known section".to_string(),
        ));
    }

    let mut warnings: Vec<ParseWarning> = Vec::new();
    let mut extras = ImportExtras::default();
    let mut nodes: Vec<IrNode> = Vec::new();
    let mut seen = HashSet::new();
    let mut names = HashSet::new();
    // Node names per `[server_remote]` tag, for `resource-tag-regex`.
    let mut by_resource: Vec<(String, Vec<String>)> = Vec::new();
    let mut dns = RuntimeDnsConfig::default();
    let mut prefix_rules: Vec<IrRule> = Vec::new();

    let lines_of = |name: &str| -> Vec<&str> {
        sections
            .iter()
            .filter(|s| s.name == name)
            .flat_map(|s| s.lines.iter().copied())
            .collect()
    };

    for sec in &sections {
        if let Some((_, display)) = SKIPPED.iter().find(|(n, _)| *n == sec.name) {
            note_skipped(&mut extras.skipped_sections, display, sec.lines.len());
        }
    }

    // M4.15 T16: parse `[rewrite_local]`, `[task_local]`, `[mitm]` into HTTP IR.
    extras.http = crate::http::parse_http_sections(input, crate::http::HttpFlavor::QuantumultX);

    // M4.15 T16: `[rewrite_remote]` lines become remote modules.
    for line in lines_of("rewrite_remote") {
        let items = split_quoted(line);
        let Some(url) = items.first().map(|s| s.trim()).filter(|u| !u.is_empty()) else {
            continue;
        };
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        let mut tag: Option<String> = None;
        let mut enabled = true;
        for item in items.iter().skip(1) {
            if let Some((k, v)) = item.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if key == "tag" && !val.is_empty() {
                    tag = Some(val.to_string());
                } else if key == "enabled" {
                    enabled = truthy(val);
                }
            }
        }
        extras.remote_modules.push(crate::model::RemoteModuleRef {
            url: url.to_string(),
            name: tag,
            enabled,
            format: crate::module::ModuleFormat::QuantumultX,
        });
    }

    for (i, line) in lines_of("server_local").into_iter().enumerate() {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        match parse_server_line(line, index) {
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
                raw_name: None,
                code: ParseWarningCode::UnknownScheme,
                detail: "not a server line".to_string(),
            }),
        }
    }

    for line in lines_of("server_remote") {
        let Some(res) = remote_line(line) else {
            continue;
        };
        let tag = res.tag.clone().unwrap_or_else(|| res.url.clone());
        let mut list = Vec::new();
        if let Some(body) = remote.get(&res.url) {
            for node in parse_remote_nodes(body, &parse_server_line) {
                if let Some(n) =
                    push_node(&mut nodes, &mut seen, &mut names, &mut Vec::new(), node, 0)
                {
                    list.push(n);
                }
            }
        }
        by_resource.push((tag, list));
        extras.remote_proxies.push(res);
    }

    // [policy]
    let mut raw_groups: Vec<RawGroup> = Vec::new();
    for (i, line) in lines_of("policy").into_iter().enumerate() {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        let gwarn = |code, detail: String, name: Option<String>| ParseWarning {
            scope: WarningScope::Group,
            index,
            raw_name: name,
            code,
            detail,
        };
        let Some((gtype, rest)) = line.split_once('=') else {
            warnings.push(gwarn(
                ParseWarningCode::MissingField,
                "policy line missing '='".into(),
                None,
            ));
            continue;
        };
        let gtype = gtype.trim().to_ascii_lowercase();
        let mut items = rest.split(',').map(str::trim).filter(|s| !s.is_empty());
        let Some(name) = items.next().map(str::to_string) else {
            warnings.push(gwarn(
                ParseWarningCode::MissingField,
                "policy missing name".into(),
                None,
            ));
            continue;
        };
        let strategy = match gtype.as_str() {
            "static" | "ssid" => GroupStrategy::Manual,
            "available" => GroupStrategy::Fallback,
            "round-robin" | "dest-hash" => GroupStrategy::LoadBalance,
            "url-latency-benchmark" => GroupStrategy::SmartAuto,
            other => {
                warnings.push(gwarn(
                    ParseWarningCode::UnsupportedOption,
                    format!("unsupported policy type '{other}'"),
                    Some(name),
                ));
                continue;
            }
        };
        let mut members = Vec::new();
        let mut extra_nodes = Vec::new();
        let mut interval_secs = None;
        for item in items {
            let kv = item.split_once('=').or_else(|| {
                // `ssid` entries may be written `name:policy`.
                (gtype == "ssid").then(|| item.split_once(':')).flatten()
            });
            match kv {
                Some((k, v)) => {
                    let (k, v) = (k.trim(), v.trim());
                    match k.to_ascii_lowercase().as_str() {
                        "server-tag-regex" => {
                            let hit = name_matcher(v);
                            extra_nodes.extend(
                                nodes
                                    .iter()
                                    .filter(|n| hit(&n.name))
                                    .map(|n| n.name.clone()),
                            );
                        }
                        "resource-tag-regex" => {
                            let hit = name_matcher(v);
                            for (tag, list) in &by_resource {
                                if hit(tag) {
                                    extra_nodes.extend(list.iter().cloned());
                                }
                            }
                        }
                        "check-interval" => interval_secs = v.parse().ok(),
                        "img-url" | "tolerance" | "alive-checking" => {}
                        _ if gtype == "ssid" => {
                            let matcher = if k.eq_ignore_ascii_case("cellular") {
                                IrNetworkMatch::Cellular
                            } else {
                                IrNetworkMatch::Wifi(k.to_string())
                            };
                            extras.network_policies.push(IrNetworkPolicy {
                                matcher,
                                group: name.clone(),
                                member: proxy_alias(v),
                            });
                            members.push(proxy_alias(v));
                        }
                        _ => {}
                    }
                }
                None => members.push(proxy_alias(item)),
            }
        }
        raw_groups.push(RawGroup {
            index,
            name,
            strategy,
            members,
            extra_nodes,
            test_url: None,
            interval_secs,
        });
    }

    // [filter_local] and [filter_remote]
    let mut rules: Vec<IrRule> = Vec::new();
    let mut final_rule: Option<IrRule> = None;
    let local = lines_of("filter_local");
    let local_len = local.len();
    for (i, line) in local.into_iter().enumerate() {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        match translate_filter(line) {
            Ok(rule @ IrRule::Final { .. }) => final_rule = Some(rule),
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
    let group_names: HashSet<String> = raw_groups.iter().map(|g| g.name.clone()).collect();
    for (i, line) in lines_of("filter_remote").into_iter().enumerate() {
        let index = u32::try_from(local_len + i).unwrap_or(u32::MAX);
        let mut parts = line.split(',').map(str::trim);
        let Some(url) = parts.next().filter(|u| u.contains("://")) else {
            warnings.push(ParseWarning {
                scope: WarningScope::Rule,
                index,
                raw_name: None,
                code: ParseWarningCode::MalformedRule,
                detail: "remote filter without URL".to_string(),
            });
            continue;
        };
        let mut tag = None;
        let mut force = None;
        let mut enabled = true;
        for p in parts {
            if let Some((k, v)) = p.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "tag" => tag = Some(v.trim().to_string()),
                    "force-policy" => force = Some(v.trim().to_string()),
                    "enabled" => enabled = truthy(v.trim()),
                    _ => {}
                }
            }
        }
        if !enabled {
            continue;
        }
        let target = force
            .or_else(|| tag.filter(|t| group_names.contains(t)))
            .map(|t| target_of(&proxy_alias(&t)));
        match target {
            Some(target) => rules.push(IrRule::RuleSet {
                name: url.to_string(),
                target,
            }),
            None => warnings.push(ParseWarning {
                scope: WarningScope::Rule,
                index,
                raw_name: None,
                code: ParseWarningCode::UnsupportedOption,
                detail: "remote filter needs force-policy (or a tag naming a policy)".into(),
            }),
        }
    }
    if let Some(f) = final_rule {
        rules.push(f);
    }

    // `proxy` is QX's built-in "the server or policy picked on the main
    // screen": model it as a select group of every policy and node.
    let uses_proxy = raw_groups
        .iter()
        .any(|g| g.members.iter().any(|m| m == PROXY_GROUP))
        || rules.iter().any(|r| rule_targets(r, PROXY_GROUP));
    if uses_proxy && !group_names.contains(PROXY_GROUP) {
        let mut members: Vec<String> = raw_groups.iter().map(|g| g.name.clone()).collect();
        members.extend(nodes.iter().map(|n| n.name.clone()));
        members.push("DIRECT".to_string());
        raw_groups.insert(
            0,
            RawGroup {
                index: u32::MAX,
                name: PROXY_GROUP.to_string(),
                strategy: GroupStrategy::Manual,
                members,
                extra_nodes: Vec::new(),
                test_url: None,
                interval_secs: None,
            },
        );
    }
    let groups = resolve_groups(raw_groups, &nodes, &HashMap::new(), &mut warnings);

    // [general]
    for line in lines_of("general") {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "excluded_routes" => {
                for cidr in v.split(',').map(str::trim).filter(|s| s.contains('/')) {
                    prefix_rules.push(IrRule::IpCidr {
                        cidr: cidr.to_string(),
                        target: RuleTarget::BuiltIn(BuiltInTarget::Direct),
                        no_resolve: true,
                    });
                }
            }
            "dns_exclusion_list" => {
                for d in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    dns.fake_ip_filter.push(qx_pattern(d));
                }
            }
            _ => {}
        }
    }

    // [dns]
    for line in lines_of("dns") {
        let (k, v) = line.split_once('=').unwrap_or((line, ""));
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "no-ipv6" => dns.ipv6_enabled = false,
            "server" | "doh-server" | "doq-server" => {
                for entry in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if let Some((pattern, server)) = slash_pair(entry) {
                        if server.eq_ignore_ascii_case("system") {
                            continue;
                        }
                        let pattern = qx_pattern(pattern);
                        match dns
                            .nameserver_policy
                            .iter_mut()
                            .find(|p| p.pattern == pattern)
                        {
                            Some(p) => p.servers.push(server.to_string()),
                            None => dns
                                .nameserver_policy
                                .push(aether_runtime::RuntimeDnsPolicy {
                                    pattern,
                                    servers: vec![server.to_string()],
                                }),
                        }
                    } else if !entry.eq_ignore_ascii_case("system") {
                        dns.direct_servers.push(entry.to_string());
                    }
                }
            }
            "address" => {
                if let Some((pattern, ip)) = slash_pair(v)
                    && ip.parse::<std::net::IpAddr>().is_ok()
                {
                    dns.hosts.push(aether_runtime::RuntimeHostEntry {
                        pattern: qx_pattern(pattern),
                        ip: ip.to_string(),
                    });
                }
            }
            _ => {}
        }
    }

    prefix_rules.extend(rules);
    Ok(ParseOutcome {
        detected_format: DetectedFormat::QuantumultX,
        profile: ProfileIR {
            profile_id: String::new(),
            nodes,
            groups,
            rules: prefix_rules,
            dns,
        },
        warnings,
        extras,
    })
}

const PROXY_GROUP: &str = "Proxy";

/// QX policy name → IR name: `proxy` → the synthesized `Proxy` group,
/// built-ins upper-cased (`direct` → `DIRECT`, `reject-200` → `REJECT`).
fn proxy_alias(name: &str) -> String {
    let t = name.trim();
    if t.eq_ignore_ascii_case("proxy") {
        return PROXY_GROUP.to_string();
    }
    match builtin(t) {
        Some(BuiltInTarget::Direct) => "DIRECT".to_string(),
        Some(BuiltInTarget::RejectDrop) => "REJECT-DROP".to_string(),
        Some(BuiltInTarget::Reject) => "REJECT".to_string(),
        Some(BuiltInTarget::Dns) => "DNS".to_string(),
        None => t.to_string(),
    }
}

fn target_of(name: &str) -> RuleTarget {
    builtin(name).map_or_else(
        || RuleTarget::GroupOrNode(name.to_string()),
        RuleTarget::BuiltIn,
    )
}

fn rule_targets(rule: &IrRule, name: &str) -> bool {
    let t = match rule {
        IrRule::DomainExact { target, .. }
        | IrRule::DomainSuffix { target, .. }
        | IrRule::DomainKeyword { target, .. }
        | IrRule::IpCidr { target, .. }
        | IrRule::GeoIp { target, .. }
        | IrRule::GeoSite { target, .. }
        | IrRule::IpAsn { target, .. }
        | IrRule::RuleSet { target, .. }
        | IrRule::ProcessName { target, .. }
        | IrRule::Final { target }
        | IrRule::Complex { target, .. } => Some(target),
        IrRule::Unsupported { target, .. } => target.as_ref(),
    };
    matches!(t, Some(RuleTarget::GroupOrNode(n)) if n == name)
}

/// `/pattern/value` → `(pattern, value)`.
fn slash_pair(s: &str) -> Option<(&str, &str)> {
    let rest = s.strip_prefix('/')?;
    let (pattern, value) = rest.split_once('/')?;
    Some((pattern.trim(), value.trim()))
}

/// QX domain pattern → the runtime's syntax: `*.x` stays, a leading `.` or
/// a bare name covers the name and its subdomains (`+.x`).
fn qx_pattern(p: &str) -> String {
    let p = p.trim().to_ascii_lowercase();
    if p.starts_with("*.") || p.starts_with("+.") {
        p
    } else if let Some(rest) = p.strip_prefix('.') {
        format!("+.{rest}")
    } else {
        format!("+.{p}")
    }
}

/// One `[filter_local]` line → IR rule via the Surge syntax.
fn translate_filter(line: &str) -> Result<IrRule, String> {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    let kind = parts
        .first()
        .map(|k| k.to_ascii_lowercase())
        .unwrap_or_default();
    if kind == "final" {
        let policy = parts
            .get(1)
            .filter(|p| !p.is_empty())
            .ok_or("final without policy")?;
        return Ok(IrRule::Final {
            target: target_of(&proxy_alias(policy)),
        });
    }
    let value = parts
        .get(1)
        .filter(|v| !v.is_empty())
        .ok_or("rule without value")?;
    let policy = parts
        .get(2)
        .filter(|p| !p.is_empty())
        .ok_or("rule without policy")?;
    let target = target_of(&proxy_alias(policy));
    let no_resolve = parts
        .get(3..)
        .is_some_and(|o| o.iter().any(|x| x.eq_ignore_ascii_case("no-resolve")));
    if kind == "host-wildcard" {
        let mut re = String::from("^");
        for ch in value.to_ascii_lowercase().chars() {
            match ch {
                '*' => re.push_str(".*"),
                '?' => re.push('.'),
                c if c.is_ascii_alphanumeric() || c == '-' => re.push(c),
                c => {
                    re.push('\\');
                    re.push(c);
                }
            }
        }
        re.push('$');
        return Ok(IrRule::Complex {
            expr: IrRuleExpr::DomainRegex(re),
            target,
        });
    }
    let surge_kind = match kind.as_str() {
        "host" => "DOMAIN",
        "host-suffix" => "DOMAIN-SUFFIX",
        "host-keyword" => "DOMAIN-KEYWORD",
        "ip-cidr" => "IP-CIDR",
        "ip6-cidr" => "IP-CIDR6",
        "geoip" => "GEOIP",
        "ip-asn" => "IP-ASN",
        "user-agent" => "USER-AGENT",
        other => return Err(format!("unsupported filter type '{other}'")),
    };
    let target_text = match &target {
        RuleTarget::BuiltIn(BuiltInTarget::Direct) => "DIRECT".to_string(),
        RuleTarget::BuiltIn(BuiltInTarget::RejectDrop) => "REJECT-DROP".to_string(),
        RuleTarget::BuiltIn(_) => "REJECT".to_string(),
        RuleTarget::GroupOrNode(n) => n.clone(),
    };
    let mut surge = format!("{surge_kind},{value},{target_text}");
    if no_resolve {
        surge.push_str(",no-resolve");
    }
    parse_rule_line(&surge)
}

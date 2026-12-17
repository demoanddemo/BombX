//! Profile export to other clients' formats (M4.14 T4).
//!
//! One writer per format; each emits nodes, policy groups, rules and DNS in
//! the syntax this crate's own parsers read back, so "import → export →
//! import" keeps nodes, groups and rule order (round-trip tests in
//! `tests/export_roundtrip.rs`). Whatever a format cannot express is left
//! out and named in [`ExportOutput::unsupported`] (in Chinese, for the UI).
//!
//! `include_secrets = false` replaces passwords, UUIDs and keys with
//! [`SECRET_PLACEHOLDER`] (the "share copy", Q25).

use std::collections::HashMap;

use aether_runtime::{
    BuiltInTarget, GroupMember, GroupStrategy, ProtocolConfig, RuntimeDnsConfig, TlsConfig,
    TransportConfig,
};
use serde_json::{Map, Value, json};
use yaml_rust2::{Yaml, YamlEmitter, yaml::Hash as YHash};

use crate::model::{IrGroup, IrNetwork, IrNode, IrRule, IrRuleExpr, ProfileIR, RuleTarget};

/// Replaces every credential in the share copy.
pub const SECRET_PLACEHOLDER: &str = "REPLACE_ME";

/// Target format of an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportFormat {
    /// Clash / mihomo YAML.
    Clash,
    /// sing-box JSON.
    SingBox,
    /// Surge `.conf`.
    Surge,
    /// Shadowrocket `.conf`.
    Shadowrocket,
    /// Quantumult X `.conf`.
    QuantumultX,
    /// Loon `.conf`.
    Loon,
}

impl ExportFormat {
    /// Suggested file name.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Clash => "BombX-clash.yaml",
            Self::SingBox => "BombX-sing-box.json",
            Self::Surge => "BombX-surge.conf",
            Self::Shadowrocket => "BombX-shadowrocket.conf",
            Self::QuantumultX => "BombX-quantumult-x.conf",
            Self::Loon => "BombX-loon.conf",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Clash => "Clash",
            Self::SingBox => "sing-box",
            Self::Surge => "Surge",
            Self::Shadowrocket => "Shadowrocket",
            Self::QuantumultX => "Quantumult X",
            Self::Loon => "Loon",
        }
    }
}

/// Result of an export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOutput {
    pub text: String,
    /// What was left out, one line each (deduplicated, in order).
    pub unsupported: Vec<String>,
}

/// Exports `profile` (nodes, groups, rules in priority order, DNS).
#[must_use]
pub fn export_profile(
    profile: &ProfileIR,
    format: ExportFormat,
    include_secrets: bool,
) -> ExportOutput {
    let mut cx = Cx::new(profile, format, include_secrets);
    let text = match format {
        ExportFormat::Clash => clash(&mut cx),
        ExportFormat::SingBox => singbox(&mut cx),
        ExportFormat::Surge | ExportFormat::Shadowrocket => surge_like(&mut cx),
        ExportFormat::QuantumultX => quanx(&mut cx),
        ExportFormat::Loon => loon(&mut cx),
    };
    ExportOutput {
        text,
        unsupported: cx.unsupported,
    }
}

// ---------------------------------------------------------------------------
// Shared context
// ---------------------------------------------------------------------------

struct Cx<'a> {
    profile: &'a ProfileIR,
    format: ExportFormat,
    secrets: bool,
    /// Node id → exported name (INI formats replace `,` and `=`).
    names: HashMap<String, String>,
    /// Node ids that were written (others are skipped from groups too).
    written: std::collections::HashSet<String>,
    unsupported: Vec<String>,
}

impl<'a> Cx<'a> {
    fn new(profile: &'a ProfileIR, format: ExportFormat, secrets: bool) -> Self {
        let ini = !matches!(format, ExportFormat::Clash | ExportFormat::SingBox);
        let mut names = HashMap::new();
        for n in &profile.nodes {
            let name = if ini {
                n.name.replace([',', '=', '"'], "_").trim().to_string()
            } else {
                n.name.clone()
            };
            names.insert(n.id.clone(), name);
        }
        for g in &profile.groups {
            if ini {
                names
                    .entry(g.name.clone())
                    .or_insert_with(|| g.name.replace([',', '=', '"'], "_"));
            }
        }
        Self {
            profile,
            format,
            secrets,
            names,
            written: std::collections::HashSet::new(),
            unsupported: Vec::new(),
        }
    }

    fn sec(&self, s: &str) -> String {
        if self.secrets {
            s.to_string()
        } else {
            SECRET_PLACEHOLDER.to_string()
        }
    }

    fn note(&mut self, msg: String) {
        if !self.unsupported.contains(&msg) {
            self.unsupported.push(msg);
        }
    }

    fn skip_node(&mut self, n: &IrNode, why: &str) {
        let label = self.format.label();
        self.note(format!("节点「{}」：{label} 不支持{why}，未导出", n.name));
    }

    fn node_name(&self, id: &str) -> String {
        self.names
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    fn group_name(&self, name: &str) -> String {
        self.names
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }

    /// Group members as exported names; nodes that were not written are
    /// dropped. `builtin` names DIRECT / REJECT in the target syntax.
    fn members(
        &self,
        g: &IrGroup,
        builtin: fn(BuiltInTarget) -> Option<&'static str>,
    ) -> Vec<String> {
        let mut out = Vec::new();
        for m in &g.members {
            match m {
                GroupMember::Node(id) if self.written.contains(id) => out.push(self.node_name(id)),
                GroupMember::Node(_) => {}
                GroupMember::Group(name) => out.push(self.group_name(name)),
                GroupMember::BuiltIn(b) => {
                    if let Some(s) = builtin(*b) {
                        out.push(s.to_string());
                    }
                }
            }
        }
        out
    }

    fn target(&self, t: &RuleTarget, builtin: fn(BuiltInTarget) -> Option<&'static str>) -> String {
        match t {
            RuleTarget::BuiltIn(b) => builtin(*b).unwrap_or("REJECT").to_string(),
            RuleTarget::GroupOrNode(n) => {
                // Rules may target a node by id or name.
                if let Some(node) = self
                    .profile
                    .nodes
                    .iter()
                    .find(|x| &x.id == n || &x.name == n)
                {
                    self.node_name(&node.id)
                } else {
                    self.group_name(n)
                }
            }
        }
    }

    fn group_notes(&mut self, g: &IrGroup) {
        if g.smart.is_some() {
            let label = self.format.label();
            self.note(format!(
                "策略组「{}」：智能选路设置 {label} 不支持，已导出为自动测速组",
                g.name
            ));
        }
    }
}

const fn surge_builtin(b: BuiltInTarget) -> Option<&'static str> {
    match b {
        BuiltInTarget::Direct => Some("DIRECT"),
        BuiltInTarget::Reject => Some("REJECT"),
        BuiltInTarget::RejectDrop => Some("REJECT-DROP"),
        BuiltInTarget::Dns => None,
    }
}

const fn qx_builtin(b: BuiltInTarget) -> Option<&'static str> {
    match b {
        BuiltInTarget::Direct => Some("direct"),
        BuiltInTarget::Reject | BuiltInTarget::RejectDrop => Some("reject"),
        BuiltInTarget::Dns => None,
    }
}

const fn sb_builtin(b: BuiltInTarget) -> Option<&'static str> {
    match b {
        BuiltInTarget::Direct => Some("direct"),
        BuiltInTarget::Reject | BuiltInTarget::RejectDrop => Some("block"),
        BuiltInTarget::Dns => None,
    }
}

fn rule_kind_label(r: &IrRule) -> &'static str {
    match r {
        IrRule::DomainExact { .. } => "DOMAIN",
        IrRule::DomainSuffix { .. } => "DOMAIN-SUFFIX",
        IrRule::DomainKeyword { .. } => "DOMAIN-KEYWORD",
        IrRule::IpCidr { .. } => "IP-CIDR",
        IrRule::GeoIp { .. } => "GEOIP",
        IrRule::GeoSite { .. } => "GEOSITE",
        IrRule::IpAsn { .. } => "IP-ASN",
        IrRule::RuleSet { .. } => "RULE-SET",
        IrRule::ProcessName { .. } => "PROCESS-NAME",
        IrRule::Final { .. } => "FINAL",
        IrRule::Unsupported { .. } => "无法识别的规则",
        IrRule::Complex { expr, .. } => match expr {
            IrRuleExpr::And(_) | IrRuleExpr::Or(_) | IrRuleExpr::Not(_) => "组合规则",
            IrRuleExpr::Domain(_)
            | IrRuleExpr::DomainSuffix(_)
            | IrRuleExpr::DomainKeyword(_)
            | IrRuleExpr::DomainRegex(_) => "DOMAIN-REGEX",
            IrRuleExpr::IpCidr { .. } => "IP-CIDR",
            IrRuleExpr::DstPort(_) => "DEST-PORT",
            IrRuleExpr::Network(_) => "NETWORK",
            IrRuleExpr::ProcessName(_) => "PROCESS-NAME",
            IrRuleExpr::UserAgent(_) => "USER-AGENT",
        },
    }
}

fn is_v6(cidr: &str) -> bool {
    cidr.contains(':')
}

/// Surge / Clash text of a rule condition (no target).
fn expr_text(e: &IrRuleExpr, clash: bool) -> String {
    match e {
        IrRuleExpr::And(v) | IrRuleExpr::Or(v) => {
            let kind = if matches!(e, IrRuleExpr::And(_)) {
                "AND"
            } else {
                "OR"
            };
            let inner: Vec<String> = v
                .iter()
                .map(|x| format!("({})", expr_text(x, clash)))
                .collect();
            format!("{kind},({})", inner.join(","))
        }
        IrRuleExpr::Not(x) => format!("NOT,(({}))", expr_text(x, clash)),
        IrRuleExpr::Domain(d) => format!("DOMAIN,{d}"),
        IrRuleExpr::DomainSuffix(d) => format!("DOMAIN-SUFFIX,{d}"),
        IrRuleExpr::DomainKeyword(d) => format!("DOMAIN-KEYWORD,{d}"),
        IrRuleExpr::DomainRegex(d) => format!("DOMAIN-REGEX,{d}"),
        IrRuleExpr::IpCidr { cidr, no_resolve } => {
            let kind = if is_v6(cidr) { "IP-CIDR6" } else { "IP-CIDR" };
            if *no_resolve {
                format!("{kind},{cidr},no-resolve")
            } else {
                format!("{kind},{cidr}")
            }
        }
        IrRuleExpr::DstPort(ranges) => {
            let kind = if clash { "DST-PORT" } else { "DEST-PORT" };
            let parts: Vec<String> = ranges
                .iter()
                .map(|(lo, hi)| {
                    if lo == hi {
                        lo.to_string()
                    } else {
                        format!("{lo}-{hi}")
                    }
                })
                .collect();
            format!("{kind},{}", parts.join("/"))
        }
        IrRuleExpr::Network(IrNetwork::Tcp) => "NETWORK,tcp".to_string(),
        IrRuleExpr::Network(IrNetwork::Udp) => "NETWORK,udp".to_string(),
        IrRuleExpr::ProcessName(p) => format!("PROCESS-NAME,{p}"),
        IrRuleExpr::UserAgent(u) => format!("USER-AGENT,{u}"),
    }
}

fn expr_has_regex(e: &IrRuleExpr) -> bool {
    match e {
        IrRuleExpr::And(v) | IrRuleExpr::Or(v) => v.iter().any(expr_has_regex),
        IrRuleExpr::Not(x) => expr_has_regex(x),
        IrRuleExpr::DomainRegex(_) => true,
        _ => false,
    }
}

/// Surge-family rule line (Surge, Shadowrocket, Loon, Clash with `clash`).
/// `None` = the format cannot express it.
fn surge_rule(cx: &Cx<'_>, r: &IrRule, clash: bool) -> Option<String> {
    let t = |t: &RuleTarget| cx.target(t, surge_builtin);
    let nr = |b: bool| if b { ",no-resolve" } else { "" };
    let loon = cx.format == ExportFormat::Loon;
    let surge = cx.format == ExportFormat::Surge;
    Some(match r {
        IrRule::DomainExact { domain, target } => format!("DOMAIN,{domain},{}", t(target)),
        IrRule::DomainSuffix { suffix, target } => format!("DOMAIN-SUFFIX,{suffix},{}", t(target)),
        IrRule::DomainKeyword { keyword, target } => {
            format!("DOMAIN-KEYWORD,{keyword},{}", t(target))
        }
        IrRule::IpCidr {
            cidr,
            target,
            no_resolve,
        } => {
            let kind = if is_v6(cidr) { "IP-CIDR6" } else { "IP-CIDR" };
            format!("{kind},{cidr},{}{}", t(target), nr(*no_resolve))
        }
        IrRule::GeoIp {
            code,
            target,
            no_resolve,
        } => format!("GEOIP,{code},{}{}", t(target), nr(*no_resolve)),
        IrRule::GeoSite { code, target } if clash => format!("GEOSITE,{code},{}", t(target)),
        IrRule::GeoSite { .. } => return None,
        IrRule::IpAsn {
            asn,
            target,
            no_resolve,
        } => format!("IP-ASN,{asn},{}{}", t(target), nr(*no_resolve)),
        IrRule::RuleSet { name, target } if clash => {
            format!("RULE-SET,{},{}", clash_provider_name(name), t(target))
        }
        IrRule::RuleSet { name, target } => format!("RULE-SET,{name},{}", t(target)),
        IrRule::ProcessName { name, target } if clash || surge => {
            format!("PROCESS-NAME,{name},{}", t(target))
        }
        IrRule::ProcessName { .. } => return None,
        IrRule::Final { target } if clash => format!("MATCH,{}", t(target)),
        IrRule::Final { target } => format!("FINAL,{}", t(target)),
        IrRule::Complex { expr, target } => {
            if loon && !matches!(expr, IrRuleExpr::DstPort(_) | IrRuleExpr::UserAgent(_)) {
                return None;
            }
            if surge && expr_has_regex(expr) {
                // Surge has DOMAIN-WILDCARD, not DOMAIN-REGEX.
                return None;
            }
            format!("{},{}", expr_text(expr, clash), t(target))
        }
        IrRule::Unsupported { .. } => return None,
    })
}

fn note_rule(cx: &mut Cx<'_>, r: &IrRule) {
    let label = cx.format.label();
    let kind = rule_kind_label(r);
    cx.note(format!("{label} 不支持的 {kind} 规则未导出"));
}

/// Stable rule-provider name for a remote list URL.
fn clash_provider_name(url: &str) -> String {
    let base = url
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or("list")
        .split(['?', '#'])
        .next()
        .unwrap_or("list");
    let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
    let clean: String = stem
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // A short hash keeps names unique when two URLs end the same way.
    let mut h: u32 = 2_166_136_261;
    for b in url.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    format!("{clean}-{:04x}", h & 0xffff)
}

// ---------------------------------------------------------------------------
// Clash / mihomo
// ---------------------------------------------------------------------------

fn ys(s: &str) -> Yaml {
    Yaml::String(s.to_string())
}

fn yput(h: &mut YHash, k: &str, v: Yaml) {
    h.insert(ys(k), v);
}

#[allow(clippy::too_many_lines)]
fn clash_node(cx: &mut Cx<'_>, n: &IrNode) -> Option<Yaml> {
    let mut h = YHash::new();
    yput(&mut h, "name", ys(&cx.node_name(&n.id)));
    let (ty, tls_default) = match &n.protocol {
        ProtocolConfig::Shadowsocks {
            method,
            password,
            plugin,
            ..
        } => {
            if plugin.is_some() {
                cx.skip_node(n, "导出 Shadowsocks 插件");
                return None;
            }
            yput(&mut h, "cipher", ys(method));
            yput(&mut h, "password", ys(&cx.sec(password)));
            ("ss", false)
        }
        ProtocolConfig::Vmess {
            uuid,
            alter_id,
            security,
        } => {
            yput(&mut h, "uuid", ys(&cx.sec(uuid)));
            yput(&mut h, "alterId", Yaml::Integer(i64::from(*alter_id)));
            yput(&mut h, "cipher", ys(security));
            ("vmess", false)
        }
        ProtocolConfig::Vless { uuid, flow, .. } => {
            yput(&mut h, "uuid", ys(&cx.sec(uuid)));
            if let Some(f) = flow {
                yput(&mut h, "flow", ys(f));
            }
            ("vless", false)
        }
        ProtocolConfig::Trojan { password } => {
            yput(&mut h, "password", ys(&cx.sec(password)));
            ("trojan", true)
        }
        ProtocolConfig::Hysteria2 {
            password,
            obfs_type,
            obfs_password,
            up_mbps,
            down_mbps,
            hop_ports,
            hop_interval_secs,
        } => {
            yput(&mut h, "password", ys(&cx.sec(password)));
            if let Some(o) = obfs_type {
                yput(&mut h, "obfs", ys(o));
            }
            if let Some(p) = obfs_password {
                yput(&mut h, "obfs-password", ys(&cx.sec(p)));
            }
            if let Some(v) = up_mbps {
                yput(&mut h, "up", Yaml::Integer(i64::from(*v)));
            }
            if let Some(v) = down_mbps {
                yput(&mut h, "down", Yaml::Integer(i64::from(*v)));
            }
            if let Some(v) = hop_ports {
                yput(&mut h, "ports", ys(v));
            }
            if let Some(v) = hop_interval_secs {
                yput(&mut h, "hop-interval", Yaml::Integer(i64::from(*v)));
            }
            ("hysteria2", true)
        }
        ProtocolConfig::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake,
        } => {
            yput(&mut h, "uuid", ys(&cx.sec(uuid)));
            yput(&mut h, "password", ys(&cx.sec(password)));
            if let Some(v) = congestion_control {
                yput(&mut h, "congestion-controller", ys(v));
            }
            if let Some(v) = udp_relay_mode {
                yput(&mut h, "udp-relay-mode", ys(v));
            }
            if *zero_rtt_handshake {
                yput(&mut h, "reduce-rtt", Yaml::Boolean(true));
            }
            ("tuic", true)
        }
        ProtocolConfig::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
        } => {
            yput(&mut h, "private-key", ys(&cx.sec(private_key)));
            yput(&mut h, "public-key", ys(peer_public_key));
            if let Some(p) = pre_shared_key {
                yput(&mut h, "pre-shared-key", ys(&cx.sec(p)));
            }
            for a in local_addresses {
                let key = if a.contains(':') { "ipv6" } else { "ip" };
                yput(&mut h, key, ys(a));
            }
            if let Some(m) = mtu {
                yput(&mut h, "mtu", Yaml::Integer(i64::from(*m)));
            }
            if let Some(r) = reserved {
                yput(
                    &mut h,
                    "reserved",
                    Yaml::Array(r.iter().map(|b| Yaml::Integer(i64::from(*b))).collect()),
                );
            }
            ("wireguard", false)
        }
        ProtocolConfig::Socks5 { username, password }
        | ProtocolConfig::Http { username, password } => {
            if let Some(u) = username {
                yput(&mut h, "username", ys(u));
            }
            if let Some(p) = password {
                yput(&mut h, "password", ys(&cx.sec(p)));
            }
            (
                if matches!(n.protocol, ProtocolConfig::Socks5 { .. }) {
                    "socks5"
                } else {
                    "http"
                },
                false,
            )
        }
        ProtocolConfig::AnyTls { password, .. } => {
            yput(&mut h, "password", ys(&cx.sec(password)));
            ("anytls", true)
        }
    };
    // `type`, `server`, `port` right after the name reads better.
    let mut out = YHash::new();
    yput(&mut out, "name", ys(&cx.node_name(&n.id)));
    yput(&mut out, "type", ys(ty));
    yput(&mut out, "server", ys(&n.server));
    yput(&mut out, "port", Yaml::Integer(i64::from(n.port)));
    for (k, v) in h {
        if k.as_str() != Some("name") {
            out.insert(k, v);
        }
    }
    match &n.tls {
        Some(t) => {
            if !tls_default {
                yput(&mut out, "tls", Yaml::Boolean(true));
            }
            if let Some(sni) = &t.server_name {
                let key = if matches!(ty, "vmess" | "vless") {
                    "servername"
                } else {
                    "sni"
                };
                yput(&mut out, key, ys(sni));
            }
            if t.insecure {
                yput(&mut out, "skip-cert-verify", Yaml::Boolean(true));
            }
            if !t.alpn.is_empty() {
                yput(
                    &mut out,
                    "alpn",
                    Yaml::Array(t.alpn.iter().map(|a| ys(a)).collect()),
                );
            }
            if let Some(fp) = &t.fingerprint {
                yput(&mut out, "client-fingerprint", ys(fp));
            }
            if let Some(r) = &t.reality {
                let mut ro = YHash::new();
                yput(&mut ro, "public-key", ys(&r.public_key));
                if let Some(s) = &r.short_id {
                    yput(&mut ro, "short-id", ys(s));
                }
                yput(&mut out, "reality-opts", Yaml::Hash(ro));
            }
        }
        None if tls_default => {
            cx.skip_node(n, "关闭 TLS 的这类节点");
            return None;
        }
        None => {}
    }
    match &n.transport {
        TransportConfig::Tcp | TransportConfig::Quic => {}
        TransportConfig::Ws {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            yput(&mut out, "network", ys("ws"));
            let mut ws = YHash::new();
            yput(&mut ws, "path", ys(path));
            let mut hd = YHash::new();
            if let Some(hst) = host {
                yput(&mut hd, "Host", ys(hst));
            }
            for (k, v) in headers {
                yput(&mut hd, k, ys(v));
            }
            if !hd.is_empty() {
                yput(&mut ws, "headers", Yaml::Hash(hd));
            }
            if let Some(m) = max_early_data {
                yput(&mut ws, "max-early-data", Yaml::Integer(i64::from(*m)));
            }
            if let Some(e) = early_data_header_name {
                yput(&mut ws, "early-data-header-name", ys(e));
            }
            yput(&mut out, "ws-opts", Yaml::Hash(ws));
        }
        TransportConfig::HttpUpgrade {
            path,
            host,
            headers,
        } => {
            yput(&mut out, "network", ys("ws"));
            let mut ws = YHash::new();
            yput(&mut ws, "path", ys(path));
            let mut hd = YHash::new();
            if let Some(hst) = host {
                yput(&mut hd, "Host", ys(hst));
            }
            for (k, v) in headers {
                yput(&mut hd, k, ys(v));
            }
            if !hd.is_empty() {
                yput(&mut ws, "headers", Yaml::Hash(hd));
            }
            yput(&mut ws, "v2ray-http-upgrade", Yaml::Boolean(true));
            yput(&mut out, "ws-opts", Yaml::Hash(ws));
        }
        TransportConfig::Grpc { service_name, .. } => {
            yput(&mut out, "network", ys("grpc"));
            let mut g = YHash::new();
            yput(&mut g, "grpc-service-name", ys(service_name));
            yput(&mut out, "grpc-opts", Yaml::Hash(g));
        }
        TransportConfig::H2 { path, hosts } => {
            yput(&mut out, "network", ys("h2"));
            let mut g = YHash::new();
            yput(&mut g, "path", ys(path));
            if !hosts.is_empty() {
                yput(
                    &mut g,
                    "host",
                    Yaml::Array(hosts.iter().map(|x| ys(x)).collect()),
                );
            }
            yput(&mut out, "h2-opts", Yaml::Hash(g));
        }
    }
    if !n.udp_enabled {
        yput(&mut out, "udp", Yaml::Boolean(false));
    }
    if let Some(d) = &n.detour {
        yput(&mut out, "dialer-proxy", ys(&cx.node_name(d)));
    }
    Some(Yaml::Hash(out))
}

fn clash(cx: &mut Cx<'_>) -> String {
    let p = cx.profile;
    let mut root = YHash::new();
    yput(&mut root, "mixed-port", Yaml::Integer(7890));
    yput(&mut root, "mode", ys("rule"));

    let mut proxies = Vec::new();
    for n in &p.nodes {
        if let Some(y) = clash_node(cx, n) {
            cx.written.insert(n.id.clone());
            proxies.push(y);
        }
    }
    yput(&mut root, "proxies", Yaml::Array(proxies));

    let mut groups = Vec::new();
    for g in &p.groups {
        cx.group_notes(g);
        let mut h = YHash::new();
        yput(&mut h, "name", ys(&cx.group_name(&g.name)));
        let ty = match g.strategy {
            GroupStrategy::Manual => "select",
            GroupStrategy::SmartAuto => "url-test",
            GroupStrategy::Fallback => "fallback",
            GroupStrategy::LoadBalance => "load-balance",
        };
        yput(&mut h, "type", ys(ty));
        let members = cx.members(g, surge_builtin);
        yput(
            &mut h,
            "proxies",
            Yaml::Array(members.iter().map(|m| ys(m)).collect()),
        );
        if g.strategy != GroupStrategy::Manual {
            yput(
                &mut h,
                "url",
                ys(g.test_url
                    .as_deref()
                    .unwrap_or("http://www.gstatic.com/generate_204")),
            );
            yput(
                &mut h,
                "interval",
                Yaml::Integer(i64::from(g.interval_secs.unwrap_or(300))),
            );
        }
        groups.push(Yaml::Hash(h));
    }
    yput(&mut root, "proxy-groups", Yaml::Array(groups));

    let mut providers = YHash::new();
    let mut rules = Vec::new();
    for r in &p.rules {
        match surge_rule(cx, r, true) {
            Some(line) => {
                if let IrRule::RuleSet { name, .. } = r {
                    if name.contains("://") {
                        let mut pr = YHash::new();
                        yput(&mut pr, "type", ys("http"));
                        yput(&mut pr, "behavior", ys("classical"));
                        yput(&mut pr, "format", ys("text"));
                        yput(&mut pr, "url", ys(name));
                        yput(
                            &mut pr,
                            "path",
                            ys(&format!("./rules/{}.list", clash_provider_name(name))),
                        );
                        yput(&mut pr, "interval", Yaml::Integer(86_400));
                        yput(&mut providers, &clash_provider_name(name), Yaml::Hash(pr));
                    } else {
                        note_rule(cx, r);
                        continue;
                    }
                }
                rules.push(ys(&line));
            }
            None => note_rule(cx, r),
        }
    }
    if !providers.is_empty() {
        yput(&mut root, "rule-providers", Yaml::Hash(providers));
    }
    clash_dns(&p.dns, &mut root);
    yput(&mut root, "rules", Yaml::Array(rules));

    let mut out = String::new();
    let mut em = YamlEmitter::new(&mut out);
    if em.dump(&Yaml::Hash(root)).is_err() {
        return String::new();
    }
    let body = out.strip_prefix("---\n").unwrap_or(&out).to_string();
    format!("# Exported by BombX\n{body}\n")
}

/// Runtime pattern (`+.x`, `*.x`, `x`) → Clash / mihomo pattern.
fn clash_pattern(p: &str) -> String {
    p.to_string()
}

fn clash_dns(d: &RuntimeDnsConfig, root: &mut YHash) {
    let mut dns = YHash::new();
    yput(&mut dns, "enable", Yaml::Boolean(true));
    yput(&mut dns, "ipv6", Yaml::Boolean(d.ipv6_enabled));
    if d.fake_ip_enabled {
        yput(&mut dns, "enhanced-mode", ys("fake-ip"));
        if let Some(r) = &d.fake_ip_range {
            yput(&mut dns, "fake-ip-range", ys(r));
        }
        if !d.fake_ip_filter.is_empty() {
            yput(
                &mut dns,
                "fake-ip-filter",
                Yaml::Array(
                    d.fake_ip_filter
                        .iter()
                        .map(|x| ys(&clash_pattern(x)))
                        .collect(),
                ),
            );
        }
    }
    if !d.direct_servers.is_empty() {
        yput(
            &mut dns,
            "nameserver",
            Yaml::Array(d.direct_servers.iter().map(|x| ys(x)).collect()),
        );
    }
    if !d.proxy_servers.is_empty() {
        yput(
            &mut dns,
            "proxy-server-nameserver",
            Yaml::Array(d.proxy_servers.iter().map(|x| ys(x)).collect()),
        );
    }
    if !d.nameserver_policy.is_empty() {
        let mut np = YHash::new();
        for pol in &d.nameserver_policy {
            let v = if pol.servers.len() == 1 {
                ys(pol.servers.first().map_or("", String::as_str))
            } else {
                Yaml::Array(pol.servers.iter().map(|x| ys(x)).collect())
            };
            yput(&mut np, &clash_pattern(&pol.pattern), v);
        }
        yput(&mut dns, "nameserver-policy", Yaml::Hash(np));
    }
    yput(root, "dns", Yaml::Hash(dns));
    if !d.hosts.is_empty() {
        let mut h = YHash::new();
        for e in &d.hosts {
            yput(&mut h, &clash_pattern(&e.pattern), ys(&e.ip));
        }
        yput(root, "hosts", Yaml::Hash(h));
    }
}

// ---------------------------------------------------------------------------
// sing-box
// ---------------------------------------------------------------------------

fn sb_tls(t: &TlsConfig) -> Value {
    let mut m = Map::new();
    m.insert("enabled".into(), json!(true));
    if let Some(s) = &t.server_name {
        m.insert("server_name".into(), json!(s));
    }
    if t.insecure {
        m.insert("insecure".into(), json!(true));
    }
    if !t.alpn.is_empty() {
        m.insert("alpn".into(), json!(t.alpn));
    }
    if let Some(fp) = &t.fingerprint {
        m.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    if let Some(r) = &t.reality {
        let mut rm = Map::new();
        rm.insert("enabled".into(), json!(true));
        rm.insert("public_key".into(), json!(r.public_key));
        if let Some(s) = &r.short_id {
            rm.insert("short_id".into(), json!(s));
        }
        m.insert("reality".into(), Value::Object(rm));
    }
    Value::Object(m)
}

fn sb_transport(t: &TransportConfig) -> Option<Value> {
    let hdrs = |host: &Option<String>, headers: &[(String, String)]| {
        let mut h = Map::new();
        if let Some(x) = host {
            h.insert("Host".into(), json!(x));
        }
        for (k, v) in headers {
            h.insert(k.clone(), json!(v));
        }
        h
    };
    match t {
        TransportConfig::Tcp | TransportConfig::Quic => None,
        TransportConfig::Ws {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let mut m = Map::new();
            m.insert("type".into(), json!("ws"));
            m.insert("path".into(), json!(path));
            let h = hdrs(host, headers);
            if !h.is_empty() {
                m.insert("headers".into(), Value::Object(h));
            }
            if let Some(v) = max_early_data {
                m.insert("max_early_data".into(), json!(v));
            }
            if let Some(v) = early_data_header_name {
                m.insert("early_data_header_name".into(), json!(v));
            }
            Some(Value::Object(m))
        }
        TransportConfig::HttpUpgrade {
            path,
            host,
            headers,
        } => {
            let mut m = Map::new();
            m.insert("type".into(), json!("httpupgrade"));
            m.insert("path".into(), json!(path));
            if let Some(x) = host {
                m.insert("host".into(), json!(x));
            }
            let h = hdrs(&None, headers);
            if !h.is_empty() {
                m.insert("headers".into(), Value::Object(h));
            }
            Some(Value::Object(m))
        }
        TransportConfig::Grpc { service_name, .. } => {
            Some(json!({"type": "grpc", "service_name": service_name}))
        }
        TransportConfig::H2 { path, hosts } => {
            Some(json!({"type": "http", "path": path, "host": hosts}))
        }
    }
}

fn singbox_node(cx: &mut Cx<'_>, n: &IrNode) -> Option<Value> {
    let mut m = Map::new();
    let mut put = |k: &str, v: Value| {
        m.insert(k.to_string(), v);
    };
    let tag = cx.node_name(&n.id);
    let ty = match &n.protocol {
        ProtocolConfig::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        } => {
            put("method", json!(method));
            put("password", json!(cx.sec(password)));
            if let Some(p) = plugin {
                put("plugin", json!(p));
            }
            if let Some(p) = plugin_opts {
                put("plugin_opts", json!(p));
            }
            "shadowsocks"
        }
        ProtocolConfig::Vmess {
            uuid,
            alter_id,
            security,
        } => {
            put("uuid", json!(cx.sec(uuid)));
            put("alter_id", json!(alter_id));
            put("security", json!(security));
            "vmess"
        }
        ProtocolConfig::Vless {
            uuid,
            flow,
            packet_encoding,
            ..
        } => {
            put("uuid", json!(cx.sec(uuid)));
            if let Some(f) = flow {
                put("flow", json!(f));
            }
            if let Some(p) = packet_encoding {
                put("packet_encoding", json!(p));
            }
            "vless"
        }
        ProtocolConfig::Trojan { password } => {
            put("password", json!(cx.sec(password)));
            "trojan"
        }
        ProtocolConfig::Hysteria2 {
            password,
            obfs_type,
            obfs_password,
            up_mbps,
            down_mbps,
            hop_ports,
            ..
        } => {
            put("password", json!(cx.sec(password)));
            if let Some(o) = obfs_type {
                put(
                    "obfs",
                    json!({"type": o, "password": cx.sec(obfs_password.as_deref().unwrap_or(""))}),
                );
            }
            if let Some(v) = up_mbps {
                put("up_mbps", json!(v));
            }
            if let Some(v) = down_mbps {
                put("down_mbps", json!(v));
            }
            if hop_ports.is_some() {
                cx.note(format!(
                    "节点「{}」：端口跳跃 sing-box 写法不同，未导出该项",
                    n.name
                ));
            }
            "hysteria2"
        }
        ProtocolConfig::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake,
        } => {
            put("uuid", json!(cx.sec(uuid)));
            put("password", json!(cx.sec(password)));
            if let Some(v) = congestion_control {
                put("congestion_control", json!(v));
            }
            if let Some(v) = udp_relay_mode {
                put("udp_relay_mode", json!(v));
            }
            if *zero_rtt_handshake {
                put("zero_rtt_handshake", json!(true));
            }
            "tuic"
        }
        ProtocolConfig::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
        } => {
            put("private_key", json!(cx.sec(private_key)));
            put("peer_public_key", json!(peer_public_key));
            if let Some(p) = pre_shared_key {
                put("pre_shared_key", json!(cx.sec(p)));
            }
            put("local_address", json!(local_addresses));
            if let Some(v) = mtu {
                put("mtu", json!(v));
            }
            if let Some(r) = reserved {
                put("reserved", json!(r));
            }
            "wireguard"
        }
        ProtocolConfig::Socks5 { username, password }
        | ProtocolConfig::Http { username, password } => {
            if let Some(u) = username {
                put("username", json!(u));
            }
            if let Some(p) = password {
                put("password", json!(cx.sec(p)));
            }
            if matches!(n.protocol, ProtocolConfig::Socks5 { .. }) {
                "socks"
            } else {
                "http"
            }
        }
        ProtocolConfig::AnyTls { password, .. } => {
            put("password", json!(cx.sec(password)));
            "anytls"
        }
    };
    let mut out = Map::new();
    out.insert("type".into(), json!(ty));
    out.insert("tag".into(), json!(tag));
    out.insert("server".into(), json!(n.server));
    out.insert("server_port".into(), json!(n.port));
    out.extend(m);
    if let Some(t) = &n.tls {
        out.insert("tls".into(), sb_tls(t));
    }
    if let Some(t) = sb_transport(&n.transport) {
        out.insert("transport".into(), t);
    }
    if let Some(d) = &n.detour {
        out.insert("detour".into(), json!(cx.node_name(d)));
    }
    Some(Value::Object(out))
}

fn sb_expr(e: &IrRuleExpr) -> Option<Value> {
    Some(match e {
        IrRuleExpr::And(v) | IrRuleExpr::Or(v) => {
            let rules: Option<Vec<Value>> = v.iter().map(sb_expr).collect();
            json!({"type": "logical", "mode": if matches!(e, IrRuleExpr::And(_)) { "and" } else { "or" }, "rules": rules?})
        }
        IrRuleExpr::Not(x) => {
            let mut inner = sb_expr(x)?;
            if let Some(o) = inner.as_object_mut() {
                o.insert("invert".into(), json!(true));
            }
            inner
        }
        IrRuleExpr::Domain(d) => json!({"domain": [d]}),
        IrRuleExpr::DomainSuffix(d) => json!({"domain_suffix": [d]}),
        IrRuleExpr::DomainKeyword(d) => json!({"domain_keyword": [d]}),
        IrRuleExpr::DomainRegex(d) => json!({"domain_regex": [d]}),
        IrRuleExpr::IpCidr { cidr, .. } => json!({"ip_cidr": [cidr]}),
        IrRuleExpr::DstPort(r) => {
            let single: Vec<u16> = r.iter().filter(|(a, b)| a == b).map(|(a, _)| *a).collect();
            let ranges: Vec<String> = r
                .iter()
                .filter(|(a, b)| a != b)
                .map(|(a, b)| format!("{a}:{b}"))
                .collect();
            let mut m = Map::new();
            if !single.is_empty() {
                m.insert("port".into(), json!(single));
            }
            if !ranges.is_empty() {
                m.insert("port_range".into(), json!(ranges));
            }
            Value::Object(m)
        }
        IrRuleExpr::Network(IrNetwork::Tcp) => json!({"network": ["tcp"]}),
        IrRuleExpr::Network(IrNetwork::Udp) => json!({"network": ["udp"]}),
        IrRuleExpr::ProcessName(p) => json!({"process_name": [p]}),
        IrRuleExpr::UserAgent(_) => return None,
    })
}

fn singbox(cx: &mut Cx<'_>) -> String {
    let p = cx.profile;
    let mut nodes = Vec::new();
    for n in &p.nodes {
        if let Some(v) = singbox_node(cx, n) {
            cx.written.insert(n.id.clone());
            nodes.push(v);
        }
    }
    let mut outbounds = Vec::new();
    for g in &p.groups {
        cx.group_notes(g);
        let members = cx.members(g, sb_builtin);
        let tag = cx.group_name(&g.name);
        let v = match g.strategy {
            GroupStrategy::Manual => json!({"type": "selector", "tag": tag, "outbounds": members}),
            s => {
                if s != GroupStrategy::SmartAuto {
                    cx.note(format!(
                        "策略组「{}」：sing-box 没有故障转移 / 负载均衡组，已导出为自动测速组",
                        g.name
                    ));
                }
                let mut m = Map::new();
                m.insert("type".into(), json!("urltest"));
                m.insert("tag".into(), json!(tag));
                m.insert("outbounds".into(), json!(members));
                if let Some(u) = &g.test_url {
                    m.insert("url".into(), json!(u));
                }
                if let Some(i) = g.interval_secs {
                    m.insert("interval".into(), json!(format!("{i}s")));
                }
                Value::Object(m)
            }
        };
        outbounds.push(v);
    }
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    outbounds.push(json!({"type": "block", "tag": "block"}));
    outbounds.extend(nodes);

    let mut rules = Vec::new();
    let mut final_tag = None;
    for r in &p.rules {
        let t = |t: &RuleTarget| cx.target(t, sb_builtin);
        let v = match r {
            IrRule::DomainExact { domain, target } => {
                Some((json!({"domain": [domain]}), t(target)))
            }
            IrRule::DomainSuffix { suffix, target } => {
                Some((json!({"domain_suffix": [suffix]}), t(target)))
            }
            IrRule::DomainKeyword { keyword, target } => {
                Some((json!({"domain_keyword": [keyword]}), t(target)))
            }
            IrRule::IpCidr { cidr, target, .. } => Some((json!({"ip_cidr": [cidr]}), t(target))),
            IrRule::ProcessName { name, target } => {
                Some((json!({"process_name": [name]}), t(target)))
            }
            IrRule::Complex { expr, target } => sb_expr(expr).map(|v| (v, t(target))),
            IrRule::Final { target } => {
                final_tag = Some(t(target));
                continue;
            }
            _ => None,
        };
        match v {
            Some((mut v, ob)) => {
                if let Some(o) = v.as_object_mut() {
                    o.insert("outbound".into(), json!(ob));
                }
                rules.push(v);
            }
            None => note_rule(cx, r),
        }
    }
    let mut route = Map::new();
    route.insert("rules".into(), json!(rules));
    if let Some(f) = final_tag {
        route.insert("final".into(), json!(f));
    }
    let d = &p.dns;
    let mut servers = Vec::new();
    let mut dns = Map::new();
    if let Some(first) = d.direct_servers.first() {
        servers.push(json!({"tag": "dns-direct", "address": first}));
        dns.insert("final".into(), json!("dns-direct"));
        if d.direct_servers.len() > 1 {
            cx.note("sing-box 只导出第一个 DNS 服务器".to_string());
        }
    }
    let mut dns_rules = Vec::new();
    for (i, pol) in d.nameserver_policy.iter().enumerate() {
        let tag = format!("policy-{i}");
        if let Some(s) = pol.servers.first() {
            servers.push(json!({"tag": tag, "address": s}));
        }
        let (key, val) = match pol.pattern.strip_prefix("+.") {
            Some(x) => ("domain_suffix", x.to_string()),
            None => ("domain", pol.pattern.trim_start_matches("*.").to_string()),
        };
        dns_rules.push(json!({key: [val], "server": tag}));
    }
    if !d.hosts.is_empty() {
        let mut pre = Map::new();
        for h in &d.hosts {
            pre.insert(h.pattern.clone(), json!(h.ip));
        }
        servers.push(json!({"type": "hosts", "tag": "hosts", "predefined": Value::Object(pre)}));
    }
    dns.insert("servers".into(), json!(servers));
    dns.insert("rules".into(), json!(dns_rules));
    let root = json!({
        "dns": Value::Object(dns),
        "outbounds": outbounds,
        "route": Value::Object(route),
    });
    serde_json::to_string_pretty(&root).unwrap_or_default() + "\n"
}

// ---------------------------------------------------------------------------
// Surge / Shadowrocket
// ---------------------------------------------------------------------------

fn surge_transport(t: &TransportConfig, sr: bool) -> Result<String, &'static str> {
    match t {
        TransportConfig::Tcp | TransportConfig::Quic => Ok(String::new()),
        TransportConfig::Ws {
            path,
            host,
            headers,
            ..
        } if !sr => {
            let mut h: Vec<String> = host.iter().map(|x| format!("Host:{x}")).collect();
            h.extend(headers.iter().map(|(k, v)| format!("{k}:{v}")));
            let hs = if h.is_empty() {
                String::new()
            } else {
                format!(", ws-headers={}", h.join("|"))
            };
            Ok(format!(", ws=true, ws-path={path}{hs}"))
        }
        TransportConfig::Ws { path, host, .. } => Ok(format!(
            ", obfs=websocket, obfs-uri={path}{}",
            host.as_ref()
                .map(|h| format!(", obfs-host={h}"))
                .unwrap_or_default()
        )),
        TransportConfig::Grpc { service_name, .. } if sr => {
            Ok(format!(", obfs=grpc, obfs-uri={service_name}"))
        }
        TransportConfig::H2 { path, hosts } if sr => Ok(format!(
            ", obfs=h2, obfs-uri={path}{}",
            if hosts.is_empty() {
                String::new()
            } else {
                format!(", obfs-host={}", hosts.join("|"))
            }
        )),
        TransportConfig::HttpUpgrade { path, host, .. } if sr => Ok(format!(
            ", obfs=httpupgrade, obfs-uri={path}{}",
            host.as_ref()
                .map(|h| format!(", obfs-host={h}"))
                .unwrap_or_default()
        )),
        TransportConfig::Grpc { .. } => Err("gRPC 传输"),
        TransportConfig::H2 { .. } => Err("HTTP/2 传输"),
        TransportConfig::HttpUpgrade { .. } => Err("HTTPUpgrade 传输"),
    }
}

fn surge_tls(t: Option<&TlsConfig>, default_on: bool) -> String {
    let mut s = String::new();
    match t {
        Some(t) => {
            if !default_on {
                s.push_str(", tls=true");
            }
            if let Some(sni) = &t.server_name {
                s.push_str(&format!(", sni={sni}"));
            }
            if t.insecure {
                s.push_str(", skip-cert-verify=true");
            }
        }
        None if default_on => s.push_str(", tls=false"),
        None => {}
    }
    s
}

fn surge_node(cx: &mut Cx<'_>, n: &IrNode) -> Option<String> {
    let sr = cx.format == ExportFormat::Shadowrocket;
    let name = cx.node_name(&n.id);
    let tr = match surge_transport(&n.transport, sr) {
        Ok(t) => t,
        Err(why) => {
            cx.skip_node(n, why);
            return None;
        }
    };
    let tls = n.tls.as_ref();
    let head = |ty: &str| format!("{name} = {ty}, {}, {}", n.server, n.port);
    let line = match &n.protocol {
        ProtocolConfig::Shadowsocks {
            method,
            password,
            plugin,
            ..
        } => {
            if plugin.is_some() {
                cx.skip_node(n, "导出 Shadowsocks 插件");
                return None;
            }
            format!(
                "{}, encrypt-method={method}, password={}",
                head("ss"),
                cx.sec(password)
            )
        }
        ProtocolConfig::Vmess {
            uuid,
            alter_id,
            security,
        } => format!(
            "{}, username={}, encrypt-method={security}{}{}{tr}",
            head("vmess"),
            cx.sec(uuid),
            if *alter_id > 0 {
                format!(", alterId={alter_id}")
            } else {
                String::new()
            },
            surge_tls(tls, false)
        ),
        ProtocolConfig::Vless { uuid, flow, .. } if sr => {
            let mut s = format!("{}, uuid={}", head("vless"), cx.sec(uuid));
            if let Some(f) = flow {
                s.push_str(&format!(", flow={f}"));
            }
            s.push_str(&surge_tls(tls, false));
            s.push_str(&tr);
            s
        }
        ProtocolConfig::Vless { .. } => {
            cx.skip_node(n, " VLESS");
            return None;
        }
        ProtocolConfig::Trojan { password } => {
            format!(
                "{}, password={}{}{tr}",
                head("trojan"),
                cx.sec(password),
                surge_tls(tls, true)
            )
        }
        ProtocolConfig::Hysteria2 {
            password,
            down_mbps,
            obfs_type,
            obfs_password,
            hop_ports,
            ..
        } => {
            let mut s = format!(
                "{}, password={}{}",
                head("hysteria2"),
                cx.sec(password),
                surge_tls(tls, true)
            );
            if let Some(d) = down_mbps {
                s.push_str(&format!(", download-bandwidth={d}"));
            }
            if let Some(o) = obfs_type {
                if sr {
                    s.push_str(&format!(
                        ", obfs={o}, obfs-password={}",
                        cx.sec(obfs_password.as_deref().unwrap_or(""))
                    ));
                } else {
                    cx.skip_node(n, " Hysteria2 混淆");
                    return None;
                }
            }
            if hop_ports.is_some() {
                let label = cx.format.label();
                cx.note(format!(
                    "节点「{}」：端口跳跃 {label} 写法不同，未导出该项",
                    n.name
                ));
            }
            s
        }
        ProtocolConfig::Tuic { uuid, password, .. } => format!(
            "{}, uuid={}, password={}{}",
            head("tuic"),
            cx.sec(uuid),
            cx.sec(password),
            surge_tls(tls, true)
        ),
        ProtocolConfig::Socks5 { username, password }
        | ProtocolConfig::Http { username, password } => {
            let https = matches!(n.protocol, ProtocolConfig::Http { .. }) && tls.is_some();
            let ty = match (&n.protocol, https) {
                (ProtocolConfig::Socks5 { .. }, _) => "socks5",
                (_, true) => "https",
                _ => "http",
            };
            let mut s = head(ty);
            if let (Some(u), Some(p)) = (username, password) {
                s.push_str(&format!(", {u}, {}", cx.sec(p)));
            }
            if https {
                if let Some(sni) = tls.and_then(|t| t.server_name.as_ref()) {
                    s.push_str(&format!(", sni={sni}"));
                }
            } else {
                s.push_str(&surge_tls(tls, false));
            }
            s
        }
        ProtocolConfig::WireGuard { .. } => {
            cx.skip_node(n, "按行写 WireGuard（需要单独的 WireGuard 段）");
            return None;
        }
        ProtocolConfig::AnyTls { password, .. } if sr => {
            format!(
                "{}, password={}{}",
                head("anytls"),
                cx.sec(password),
                surge_tls(tls, true)
            )
        }
        ProtocolConfig::AnyTls { .. } => {
            cx.skip_node(n, " AnyTLS");
            return None;
        }
    };
    if tls.and_then(|t| t.reality.as_ref()).is_some() {
        cx.skip_node(n, " REALITY");
        return None;
    }
    let udp = if n.udp_enabled {
        ""
    } else {
        ", udp-relay=false"
    };
    Some(format!("{line}{udp}"))
}

fn ini_groups(cx: &mut Cx<'_>, builtin: fn(BuiltInTarget) -> Option<&'static str>) -> Vec<String> {
    let p = cx.profile;
    let mut out = Vec::new();
    for g in &p.groups {
        cx.group_notes(g);
        let ty = match g.strategy {
            GroupStrategy::Manual => "select",
            GroupStrategy::SmartAuto => "url-test",
            GroupStrategy::Fallback => "fallback",
            GroupStrategy::LoadBalance => "load-balance",
        };
        let mut members = cx.members(g, builtin);
        if members.is_empty() {
            members.push(
                builtin(BuiltInTarget::Direct)
                    .unwrap_or("DIRECT")
                    .to_string(),
            );
        }
        let mut line = format!("{} = {ty}, {}", cx.group_name(&g.name), members.join(", "));
        if g.strategy != GroupStrategy::Manual {
            line.push_str(&format!(
                ", url={}, interval={}",
                g.test_url
                    .as_deref()
                    .unwrap_or("http://www.gstatic.com/generate_204"),
                g.interval_secs.unwrap_or(300)
            ));
        }
        out.push(line);
    }
    out
}

fn surge_like(cx: &mut Cx<'_>) -> String {
    let p = cx.profile;
    let mut out = String::from("# Exported by BombX\n[General]\n");
    if !p.dns.direct_servers.is_empty() {
        out.push_str(&format!(
            "dns-server = {}\n",
            p.dns.direct_servers.join(", ")
        ));
    }
    if !p.dns.ipv6_enabled {
        out.push_str("ipv6 = false\n");
    }
    out.push_str("\n[Proxy]\n");
    for n in &p.nodes {
        if let Some(line) = surge_node(cx, n) {
            cx.written.insert(n.id.clone());
            out.push_str(&line);
            out.push('\n');
        }
    }
    out.push_str("\n[Proxy Group]\n");
    for line in ini_groups(cx, surge_builtin) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("\n[Rule]\n");
    for r in &p.rules {
        match surge_rule(cx, r, false) {
            Some(line) => {
                out.push_str(&line);
                out.push('\n');
            }
            None => note_rule(cx, r),
        }
    }
    ini_hosts(cx, &mut out, true);
    out
}

/// `[Host]`: static answers and per-domain servers (Surge / SR / Loon).
fn ini_hosts(cx: &Cx<'_>, out: &mut String, per_domain_servers: bool) {
    let d = &cx.profile.dns;
    if d.hosts.is_empty() && (d.nameserver_policy.is_empty() || !per_domain_servers) {
        return;
    }
    out.push_str("\n[Host]\n");
    for h in &d.hosts {
        out.push_str(&format!("{} = {}\n", host_pattern(&h.pattern), h.ip));
    }
    if per_domain_servers {
        for pol in &d.nameserver_policy {
            out.push_str(&format!(
                "{} = server:{}\n",
                host_pattern(&pol.pattern),
                pol.servers.join(",")
            ));
        }
    }
}

/// Runtime pattern → Surge `[Host]` pattern (`+.x` → `*.x` plus the name;
/// Surge `*.x` covers subdomains only, so `+.` is written as `x` when exact
/// matching is what the source had).
fn host_pattern(p: &str) -> String {
    match p.strip_prefix("+.") {
        Some(x) => format!("*.{x}"),
        None => p.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Quantumult X
// ---------------------------------------------------------------------------

fn qx_node(cx: &mut Cx<'_>, n: &IrNode) -> Option<String> {
    let name = cx.node_name(&n.id);
    let addr = if n.server.contains(':') {
        format!("[{}]:{}", n.server, n.port)
    } else {
        format!("{}:{}", n.server, n.port)
    };
    let tls = n.tls.as_ref();
    let mut parts: Vec<String> = Vec::new();
    let ty = match &n.protocol {
        ProtocolConfig::Shadowsocks {
            method,
            password,
            plugin,
            ..
        } => {
            if plugin.is_some() {
                cx.skip_node(n, "导出 Shadowsocks 插件");
                return None;
            }
            parts.push(format!("method={method}"));
            parts.push(format!("password={}", cx.sec(password)));
            "shadowsocks"
        }
        ProtocolConfig::Vmess {
            uuid,
            alter_id,
            security,
        } => {
            parts.push(format!("method={security}"));
            parts.push(format!("password={}", cx.sec(uuid)));
            if *alter_id > 0 {
                parts.push("aead=false".into());
            }
            "vmess"
        }
        ProtocolConfig::Vless { uuid, flow, .. } => {
            parts.push("method=none".into());
            parts.push(format!("password={}", cx.sec(uuid)));
            if let Some(f) = flow {
                parts.push(format!("vless-flow={f}"));
            }
            "vless"
        }
        ProtocolConfig::Trojan { password } => {
            parts.push(format!("password={}", cx.sec(password)));
            "trojan"
        }
        ProtocolConfig::Hysteria2 {
            password,
            obfs_type,
            obfs_password,
            hop_ports,
            hop_interval_secs,
            down_mbps,
            ..
        } => {
            parts.push(format!("password={}", cx.sec(password)));
            if obfs_type.as_deref() == Some("salamander") {
                parts.push(format!(
                    "salamander-password={}",
                    cx.sec(obfs_password.as_deref().unwrap_or(""))
                ));
            }
            if let Some(h) = hop_ports {
                parts.push(format!("port-hopping={h}"));
            }
            if let Some(h) = hop_interval_secs {
                parts.push(format!("port-hopping-interval={h}"));
            }
            if let Some(d) = down_mbps {
                parts.push(format!("download-bandwidth={d}"));
            }
            "hysteria2"
        }
        ProtocolConfig::Socks5 { username, password }
        | ProtocolConfig::Http { username, password } => {
            if let Some(u) = username {
                parts.push(format!("username={u}"));
            }
            if let Some(p) = password {
                parts.push(format!("password={}", cx.sec(p)));
            }
            if matches!(n.protocol, ProtocolConfig::Socks5 { .. }) {
                "socks5"
            } else {
                "http"
            }
        }
        ProtocolConfig::AnyTls { password, .. } => {
            parts.push(format!("password={}", cx.sec(password)));
            "anytls"
        }
        ProtocolConfig::Tuic { .. } => {
            cx.skip_node(n, " TUIC");
            return None;
        }
        ProtocolConfig::WireGuard { .. } => {
            cx.skip_node(n, " WireGuard");
            return None;
        }
    };
    let quic = matches!(n.protocol, ProtocolConfig::Hysteria2 { .. });
    match (&n.transport, tls) {
        (TransportConfig::Ws { path, host, .. }, t) => {
            parts.push(format!("obfs={}", if t.is_some() { "wss" } else { "ws" }));
            if let Some(h) = host {
                parts.push(format!("obfs-host={h}"));
            }
            parts.push(format!("obfs-uri={path}"));
        }
        (TransportConfig::Tcp | TransportConfig::Quic, Some(_)) if !quic => {
            if ty == "shadowsocks" {
                cx.skip_node(n, " Shadowsocks over TLS");
                return None;
            }
            parts.push(if matches!(ty, "vmess" | "vless") {
                "obfs=over-tls".into()
            } else {
                "over-tls=true".into()
            });
        }
        (TransportConfig::Tcp | TransportConfig::Quic, _) => {}
        (TransportConfig::Grpc { .. }, _) => {
            cx.skip_node(n, " gRPC 传输");
            return None;
        }
        (TransportConfig::H2 { .. }, _) => {
            cx.skip_node(n, " HTTP/2 传输");
            return None;
        }
        (TransportConfig::HttpUpgrade { .. }, _) => {
            cx.skip_node(n, " HTTPUpgrade 传输");
            return None;
        }
    }
    if let Some(t) = tls {
        if let Some(sni) = &t.server_name {
            parts.push(format!("tls-host={sni}"));
        }
        // QX skips certificate checks unless told otherwise.
        if !t.insecure {
            parts.push("tls-verification=true".into());
        }
        if let Some(r) = &t.reality {
            parts.push(format!("reality-base64-pubkey={}", r.public_key));
            if let Some(s) = &r.short_id {
                parts.push(format!("reality-hex-shortid={s}"));
            }
        }
    } else if ty == "trojan" {
        cx.skip_node(n, "关闭 TLS 的 Trojan");
        return None;
    }
    if !n.udp_enabled {
        parts.push("udp-relay=false".into());
    } else if !matches!(ty, "http" | "anytls") {
        parts.push("udp-relay=true".into());
    }
    parts.push(format!("tag={name}"));
    Some(format!("{ty}={addr}, {}", parts.join(", ")))
}

fn qx_rule(cx: &Cx<'_>, r: &IrRule) -> Option<String> {
    let t = |t: &RuleTarget| cx.target(t, qx_builtin);
    let nr = |b: bool| if b { ", no-resolve" } else { "" };
    Some(match r {
        IrRule::DomainExact { domain, target } => format!("host, {domain}, {}", t(target)),
        IrRule::DomainSuffix { suffix, target } => format!("host-suffix, {suffix}, {}", t(target)),
        IrRule::DomainKeyword { keyword, target } => {
            format!("host-keyword, {keyword}, {}", t(target))
        }
        IrRule::IpCidr {
            cidr,
            target,
            no_resolve,
        } => {
            let kind = if is_v6(cidr) { "ip6-cidr" } else { "ip-cidr" };
            format!("{kind}, {cidr}, {}{}", t(target), nr(*no_resolve))
        }
        IrRule::GeoIp { code, target, .. } => {
            format!("geoip, {}, {}", code.to_ascii_lowercase(), t(target))
        }
        IrRule::IpAsn { asn, target, .. } => format!("ip-asn, {asn}, {}", t(target)),
        IrRule::Complex {
            expr: IrRuleExpr::UserAgent(u),
            target,
        } => format!("user-agent, {u}, {}", t(target)),
        IrRule::Final { target } => format!("final, {}", t(target)),
        _ => return None,
    })
}

fn quanx(cx: &mut Cx<'_>) -> String {
    let p = cx.profile;
    let mut servers = Vec::new();
    for n in &p.nodes {
        if let Some(line) = qx_node(cx, n) {
            cx.written.insert(n.id.clone());
            servers.push(line);
        }
    }
    let mut policies = Vec::new();
    for g in &p.groups {
        cx.group_notes(g);
        let ty = match g.strategy {
            GroupStrategy::Manual => "static",
            GroupStrategy::SmartAuto => "url-latency-benchmark",
            GroupStrategy::Fallback => "available",
            GroupStrategy::LoadBalance => "round-robin",
        };
        let mut members = cx.members(g, qx_builtin);
        if members.is_empty() {
            members.push("direct".into());
        }
        let mut line = format!("{ty}={}, {}", cx.group_name(&g.name), members.join(", "));
        if g.strategy == GroupStrategy::SmartAuto
            && let Some(i) = g.interval_secs
        {
            line.push_str(&format!(", check-interval={i}"));
        }
        policies.push(line);
    }
    let mut local = Vec::new();
    let mut remote = Vec::new();
    let mut final_line = None;
    for r in &p.rules {
        match r {
            IrRule::RuleSet { name, target } if name.contains("://") => {
                remote.push(format!(
                    "{name}, tag={}, force-policy={}, enabled=true",
                    clash_provider_name(name),
                    cx.target(target, qx_builtin)
                ));
            }
            IrRule::Final { .. } => final_line = qx_rule(cx, r),
            _ => match qx_rule(cx, r) {
                Some(l) => local.push(l),
                None => note_rule(cx, r),
            },
        }
    }
    if let Some(f) = final_line {
        local.push(f);
    }
    let d = &p.dns;
    let mut dns = Vec::new();
    if !d.ipv6_enabled {
        dns.push("no-ipv6".to_string());
    }
    for s in &d.direct_servers {
        if s.starts_with("https://") {
            dns.push(format!("doh-server = {s}"));
        } else if s.starts_with("quic://") {
            dns.push(format!("doq-server = {s}"));
        } else {
            dns.push(format!("server = {s}"));
        }
    }
    for pol in &d.nameserver_policy {
        for s in &pol.servers {
            dns.push(format!("server = /{}/{s}", qx_pattern_out(&pol.pattern)));
        }
    }
    for h in &d.hosts {
        dns.push(format!(
            "address = /{}/{}",
            qx_pattern_out(&h.pattern),
            h.ip
        ));
    }
    let mut out = String::from("# Exported by BombX\n[general]\n");
    if !d.fake_ip_filter.is_empty() {
        let list: Vec<String> = d.fake_ip_filter.iter().map(|x| qx_pattern_out(x)).collect();
        out.push_str(&format!("dns_exclusion_list = {}\n", list.join(", ")));
    }
    let section = |out: &mut String, name: &str, lines: &[String]| {
        out.push_str(&format!("\n[{name}]\n"));
        for l in lines {
            out.push_str(l);
            out.push('\n');
        }
    };
    section(&mut out, "dns", &dns);
    section(&mut out, "policy", &policies);
    section(&mut out, "server_local", &servers);
    section(&mut out, "filter_remote", &remote);
    section(&mut out, "filter_local", &local);
    out
}

/// Runtime pattern → QX: `+.x` → `x` (QX patterns cover subdomains).
fn qx_pattern_out(p: &str) -> String {
    p.strip_prefix("+.").unwrap_or(p).to_string()
}

// ---------------------------------------------------------------------------
// Loon
// ---------------------------------------------------------------------------

fn loon_node(cx: &mut Cx<'_>, n: &IrNode) -> Option<String> {
    let name = cx.node_name(&n.id);
    let q = |s: String| format!("\"{s}\"");
    let tls = n.tls.as_ref();
    let mut parts: Vec<String> = Vec::new();
    let ty = match &n.protocol {
        ProtocolConfig::Shadowsocks {
            method,
            password,
            plugin,
            ..
        } => {
            if plugin.is_some() {
                cx.skip_node(n, "导出 Shadowsocks 插件");
                return None;
            }
            parts.push(method.clone());
            parts.push(q(cx.sec(password)));
            "Shadowsocks"
        }
        ProtocolConfig::Vmess {
            uuid,
            alter_id,
            security,
        } => {
            parts.push(security.clone());
            parts.push(q(cx.sec(uuid)));
            if *alter_id > 0 {
                parts.push(format!("alterId={alter_id}"));
            }
            "vmess"
        }
        ProtocolConfig::Vless { uuid, flow, .. } => {
            parts.push(q(cx.sec(uuid)));
            if let Some(f) = flow {
                parts.push(format!("flow={f}"));
            }
            "vless"
        }
        ProtocolConfig::Trojan { password } => {
            parts.push(q(cx.sec(password)));
            "trojan"
        }
        ProtocolConfig::Hysteria2 {
            password,
            obfs_type,
            obfs_password,
            down_mbps,
            ..
        } => {
            parts.push(q(cx.sec(password)));
            if obfs_type.as_deref() == Some("salamander") {
                parts.push(format!(
                    "salamander-password={}",
                    cx.sec(obfs_password.as_deref().unwrap_or(""))
                ));
            }
            if let Some(d) = down_mbps {
                parts.push(format!("download-bandwidth={d}"));
            }
            "Hysteria2"
        }
        ProtocolConfig::Socks5 { username, password }
        | ProtocolConfig::Http { username, password } => {
            if let (Some(u), Some(p)) = (username, password) {
                parts.push(u.clone());
                parts.push(q(cx.sec(p)));
            }
            match (&n.protocol, tls.is_some()) {
                (ProtocolConfig::Socks5 { .. }, _) => "socks5",
                (_, true) => "https",
                _ => "http",
            }
        }
        ProtocolConfig::Tuic { .. } => {
            cx.skip_node(n, " TUIC");
            return None;
        }
        ProtocolConfig::WireGuard { .. } => {
            cx.skip_node(n, "按行写 WireGuard");
            return None;
        }
        ProtocolConfig::AnyTls { .. } => {
            cx.skip_node(n, " AnyTLS");
            return None;
        }
    };
    match &n.transport {
        TransportConfig::Tcp | TransportConfig::Quic => {}
        TransportConfig::Ws { path, host, .. } => {
            parts.push("transport=ws".into());
            parts.push(format!("path={path}"));
            if let Some(h) = host {
                parts.push(format!("host={h}"));
            }
        }
        TransportConfig::Grpc { service_name, .. } => {
            parts.push("transport=grpc".into());
            parts.push(format!("service-name={service_name}"));
        }
        TransportConfig::H2 { .. } => {
            cx.skip_node(n, " HTTP/2 传输");
            return None;
        }
        TransportConfig::HttpUpgrade { .. } => {
            cx.skip_node(n, " HTTPUpgrade 传输");
            return None;
        }
    }
    let default_tls = matches!(ty, "trojan" | "Hysteria2" | "https");
    if let Some(t) = tls {
        if !default_tls {
            parts.push("over-tls=true".into());
        }
        if let Some(s) = &t.server_name {
            parts.push(format!("tls-name={s}"));
        }
        if t.insecure {
            parts.push("skip-cert-verify=true".into());
        }
        if let Some(r) = &t.reality {
            parts.push(format!("public-key={}", r.public_key));
            if let Some(s) = &r.short_id {
                parts.push(format!("short-id={s}"));
            }
        }
    } else if default_tls {
        cx.skip_node(n, "关闭 TLS 的这类节点");
        return None;
    }
    parts.push(format!("udp={}", n.udp_enabled));
    Some(format!(
        "{name} = {ty},{},{},{}",
        n.server,
        n.port,
        parts.join(",")
    ))
}

fn loon(cx: &mut Cx<'_>) -> String {
    let p = cx.profile;
    let mut out = String::from("# Exported by BombX\n[General]\n");
    if !p.dns.direct_servers.is_empty() {
        let plain: Vec<&str> = p
            .dns
            .direct_servers
            .iter()
            .filter(|s| !s.contains("://"))
            .map(String::as_str)
            .collect();
        let doh: Vec<&str> = p
            .dns
            .direct_servers
            .iter()
            .filter(|s| s.starts_with("https://"))
            .map(String::as_str)
            .collect();
        if !plain.is_empty() {
            out.push_str(&format!("dns-server = {}\n", plain.join(",")));
        }
        if !doh.is_empty() {
            out.push_str(&format!("doh-server = {}\n", doh.join(",")));
        }
    }
    out.push_str("\n[Proxy]\n");
    for n in &p.nodes {
        if let Some(line) = loon_node(cx, n) {
            cx.written.insert(n.id.clone());
            out.push_str(&line);
            out.push('\n');
        }
    }
    out.push_str("\n[Proxy Group]\n");
    for line in ini_groups(cx, surge_builtin) {
        out.push_str(&line.replace(", ", ","));
        out.push('\n');
    }
    let mut local = Vec::new();
    let mut remote = Vec::new();
    let mut final_line = None;
    for r in &p.rules {
        match r {
            IrRule::RuleSet { name, target } if name.contains("://") => {
                remote.push(format!(
                    "{name}, policy={}, tag={}, enabled=true",
                    cx.target(target, surge_builtin),
                    clash_provider_name(name)
                ));
            }
            IrRule::Final { .. } => final_line = surge_rule(cx, r, false),
            _ => match surge_rule(cx, r, false) {
                Some(l) if !matches!(r, IrRule::RuleSet { .. }) => local.push(l),
                _ => note_rule(cx, r),
            },
        }
    }
    if let Some(f) = final_line {
        local.push(f);
    }
    out.push_str("\n[Rule]\n");
    for l in &local {
        out.push_str(l);
        out.push('\n');
    }
    out.push_str("\n[Remote Rule]\n");
    for l in &remote {
        out.push_str(l);
        out.push('\n');
    }
    ini_hosts(cx, &mut out, false);
    if !p.dns.nameserver_policy.is_empty() {
        cx.note("按域名指定 DNS 服务器 Loon 写法不同，未导出".to_string());
    }
    out
}

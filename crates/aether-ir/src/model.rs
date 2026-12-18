//! Canonical Intermediate Representation (`ProfileIR`), warnings, deduplication,
//! and detour cycle detection (SPEC §5.1).

use std::collections::{HashMap, HashSet};

use aether_runtime::{
    BuiltInTarget, GroupMember, GroupStrategy, ProtocolConfig, ProtocolKind, RuntimeDnsConfig,
    RuntimeGroup, RuntimeNode, RuntimeProfile, TlsConfig, TransportConfig,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Detected subscription input format (matches `test-fixtures/subscriptions/manifest.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetectedFormat {
    UriList,
    Clash,
    ShadowrocketConf,
    Sip008,
    SingBox,
    /// Quantumult X `.conf` (M4.14).
    QuantumultX,
    /// Loon `.conf` (M4.14).
    Loon,
}

/// Which list inside the source document a warning refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WarningScope {
    Node,
    Group,
    Rule,
}

/// Machine-readable reason for skipping a single entry during import.
/// Mirrors `aether_facade::ParseWarningCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ParseWarningCode {
    UnknownScheme,
    MissingField,
    InvalidPort,
    InvalidAddress,
    InvalidBase64,
    InvalidJson,
    UnsupportedOption,
    DuplicateNode,
    UnknownDetourTarget,
    UnknownGroupMember,
    MalformedRule,
}

/// Per-entry non-fatal diagnostic emitted during parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseWarning {
    pub scope: WarningScope,
    pub index: u32,
    pub raw_name: Option<String>,
    pub code: ParseWarningCode,
    /// Redacted human-readable detail (never includes credentials).
    pub detail: String,
}

/// Fatal errors for whole-document parse failure or invalid graph compilation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IrError {
    #[error("failed to parse subscription document: {0}")]
    ParseFailed(String),

    #[error("circular detour detected: {cycle}")]
    CircularDetour { cycle: String },

    #[error("runtime encode error: {0}")]
    RuntimeEncode(String),

    /// Policy groups reference each other in a cycle and none of them can
    /// reach a node or built-in target (M4.13 T6, ADR-0018 §6).
    #[error("policy groups reference each other with no usable exit: {cycle}")]
    DeadGroupCycle { cycle: String },
}

/// Rule match target in the canonical IR.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleTarget {
    BuiltIn(BuiltInTarget),
    GroupOrNode(String),
}

/// Canonical IR rule entry (order = priority, SPEC §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrRule {
    DomainExact {
        domain: String,
        target: RuleTarget,
    },
    DomainSuffix {
        suffix: String,
        target: RuleTarget,
    },
    DomainKeyword {
        keyword: String,
        target: RuleTarget,
    },
    IpCidr {
        cidr: String,
        target: RuleTarget,
        no_resolve: bool,
    },
    GeoIp {
        code: String,
        target: RuleTarget,
        no_resolve: bool,
    },
    GeoSite {
        code: String,
        target: RuleTarget,
    },
    /// `IP-ASN,<asn>,<target>[,no-resolve]`; expanded at compile time from a
    /// user-supplied ASN database (Q1).
    IpAsn {
        asn: u32,
        target: RuleTarget,
        no_resolve: bool,
    },
    RuleSet {
        name: String,
        target: RuleTarget,
    },
    ProcessName {
        name: String,
        target: RuleTarget,
    },
    Final {
        target: RuleTarget,
    },
    /// Preserved verbatim so the compiler can emit `UnsupportedRuleType` (SPEC §5.1).
    Unsupported {
        raw: String,
        target: Option<RuleTarget>,
    },
    /// `AND` / `OR` / `NOT`, `DST-PORT`, `NETWORK`, `DOMAIN-REGEX`,
    /// `USER-AGENT` (top level or nested), compiled into the `rules.arule` v2
    /// `COMPLEX` section (ADR-0012). Appended last so existing serialized
    /// variant indices stay stable.
    Complex {
        expr: IrRuleExpr,
        target: RuleTarget,
    },
}

/// Transport for `NETWORK` conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IrNetwork {
    Tcp,
    Udp,
}

/// Boolean expression of an [`IrRule::Complex`] rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrRuleExpr {
    And(Vec<IrRuleExpr>),
    Or(Vec<IrRuleExpr>),
    Not(Box<IrRuleExpr>),
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(String),
    IpCidr {
        cidr: String,
        no_resolve: bool,
    },
    /// Inclusive `(lo, hi)` ranges.
    DstPort(Vec<(u16, u16)>),
    Network(IrNetwork),
    ProcessName(String),
    UserAgent(String),
}

/// Canonical IR node entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrNode {
    pub id: String,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub region_tag: Option<String>,
    /// Target node name/id for chained proxy (`dialer-proxy` / `detour`).
    pub detour: Option<String>,
    pub protocol: ProtocolConfig,
    pub transport: TransportConfig,
    pub tls: Option<TlsConfig>,
    pub udp_enabled: bool,
}

impl IrNode {
    /// Coarse protocol family of this node.
    #[must_use]
    pub const fn protocol_kind(&self) -> ProtocolKind {
        self.protocol.kind()
    }

    /// Deduplication key per SPEC §5.1: `(protocol, server.to_ascii_lowercase(), port, credential)`.
    #[must_use]
    pub fn dedup_key(&self) -> (ProtocolKind, String, u16, String) {
        let cred = match &self.protocol {
            ProtocolConfig::Vless { uuid, .. } | ProtocolConfig::Vmess { uuid, .. } => uuid.clone(),
            ProtocolConfig::Trojan { password }
            | ProtocolConfig::Hysteria2 { password, .. }
            | ProtocolConfig::AnyTls { password, .. } => password.clone(),
            ProtocolConfig::Shadowsocks {
                method, password, ..
            } => format!("{method}:{password}"),
            ProtocolConfig::Tuic { uuid, password, .. } => format!("{uuid}:{password}"),
            ProtocolConfig::WireGuard {
                private_key,
                peer_public_key,
                ..
            } => format!("{private_key}:{peer_public_key}"),
            ProtocolConfig::Socks5 { username, password }
            | ProtocolConfig::Http { username, password } => {
                format!(
                    "{}:{}",
                    username.as_deref().unwrap_or(""),
                    password.as_deref().unwrap_or("")
                )
            }
        };
        (
            self.protocol_kind(),
            self.server.to_ascii_lowercase(),
            self.port,
            cred,
        )
    }
}

/// Canonical IR policy group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrGroup {
    pub id: String,
    pub name: String,
    pub strategy: GroupStrategy,
    pub members: Vec<GroupMember>,
    pub test_url: Option<String>,
    pub interval_secs: Option<u32>,
    /// Smart routing settings (ADR-0017); `None` = classic group.
    #[serde(default)]
    pub smart: Option<IrSmartConfig>,
}

/// Preference weight for nodes whose name matches `pattern`
/// (case-insensitive regex; plain text if it is not a valid regex).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrWeightRule {
    pub pattern: String,
    /// 1000 = 1.0; higher is preferred.
    pub weight_milli: u32,
}

/// IR form of a smart group's settings: the runtime settings plus weight
/// rules by node name, resolved to node ids when compiling `runtime.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IrSmartConfig {
    pub config: aether_runtime::RuntimeSmartConfig,
    #[serde(default)]
    pub weight_rules: Vec<IrWeightRule>,
}

impl IrSmartConfig {
    /// Runtime settings with `weight_rules` resolved against `nodes`
    /// (`(id, name)`); the first matching rule wins, explicit node weights
    /// in `config` come first.
    #[must_use]
    pub fn resolve(&self, nodes: &[(&str, &str)]) -> aether_runtime::RuntimeSmartConfig {
        let mut out = self.config.clone();
        let rules: Vec<(Option<regex_lite::Regex>, String, u32)> = self
            .weight_rules
            .iter()
            .map(|r| {
                let re = regex_lite::RegexBuilder::new(&r.pattern)
                    .case_insensitive(true)
                    .build()
                    .ok();
                (re, r.pattern.to_lowercase(), r.weight_milli)
            })
            .collect();
        for (id, name) in nodes {
            if out.node_weights.iter().any(|w| w.node_id == *id) {
                continue;
            }
            let lower = name.to_lowercase();
            let hit = rules.iter().find(|(re, plain, _)| match re {
                Some(re) => re.is_match(name),
                None => lower.contains(plain.as_str()),
            });
            if let Some((_, _, w)) = hit {
                out.node_weights.push(aether_runtime::RuntimeNodeWeight {
                    node_id: (*id).to_string(),
                    weight_milli: *w,
                });
            }
        }
        out
    }
}

/// Parses a Surge / mihomo `policy-priority` value such as
/// `"Premium:0.9;SG:1.3"` into weight rules. `inverse` = the factor scales
/// the cost (Surge: below 1 is preferred), so the weight is `1 / factor`;
/// otherwise the factor is the weight (mihomo: above 1 is preferred).
/// Returns the rules and the entries that could not be read.
#[must_use]
pub fn parse_policy_priority(value: &str, inverse: bool) -> (Vec<IrWeightRule>, Vec<String>) {
    let mut rules = Vec::new();
    let mut bad = Vec::new();
    for part in value.trim_matches('"').split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((pattern, factor)) = part.rsplit_once(':') else {
            bad.push(part.to_string());
            continue;
        };
        match factor.trim().parse::<f64>() {
            Ok(f) if f.is_finite() && f > 0.0 => {
                let w = if inverse { 1.0 / f } else { f };
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let weight_milli = (w * 1000.0).round().clamp(1.0, 1_000_000.0) as u32;
                rules.push(IrWeightRule {
                    pattern: pattern.trim().to_string(),
                    weight_milli,
                });
            }
            _ => bad.push(part.to_string()),
        }
    }
    (rules, bad)
}

/// Parsed canonical profile IR.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProfileIR {
    pub profile_id: String,
    pub nodes: Vec<IrNode>,
    pub groups: Vec<IrGroup>,
    pub rules: Vec<IrRule>,
    pub dns: RuntimeDnsConfig,
}

/// Full result returned by [`crate::parse_subscription`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseOutcome {
    pub detected_format: DetectedFormat,
    pub profile: ProfileIR,
    pub warnings: Vec<ParseWarning>,
    /// What the document holds besides nodes, groups and rules (M4.14).
    pub extras: ImportExtras,
}

/// Parts of an imported document that are not nodes, groups or rules
/// (M4.14 / M4.15 T16): skipped sections, remote node lists, HTTP / MITM /
/// script sections, and remote rewrite / plugin references.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportExtras {
    /// Sections skipped on purpose, in document order, with how many
    /// non-comment lines each had (Q24; in M4.15 T16 only truly unsupported
    /// sections remain).
    pub skipped_sections: Vec<SkippedSection>,
    /// Remote node lists (`[server_remote]`, `[Remote Proxy]`).
    pub remote_proxies: Vec<RemoteResource>,
    /// Per-network policy choices found in the document (QX `ssid=` and
    /// Loon `ssid` groups), applied by the Wi-Fi policy feature.
    pub network_policies: Vec<IrNetworkPolicy>,
    /// M4.15 T16: HTTP rewrites, scripts, and MITM parsed from the config itself.
    pub http: crate::http::IrHttpConfig,
    /// M4.15 T16: Remote rewrite / script / plugin URLs to import as modules
    /// (QX `[rewrite_remote]`, Loon `[Remote Rewrite]` / `[Remote Script]` / `[Plugin]`).
    pub remote_modules: Vec<RemoteModuleRef>,
}

/// A remote rewrite / script / plugin reference inside a QX or Loon config (M4.15 T16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteModuleRef {
    pub url: String,
    pub name: Option<String>,
    pub enabled: bool,
    pub format: crate::module::ModuleFormat,
}

/// A section skipped during import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedSection {
    pub name: String,
    pub lines: u32,
}

/// A remote node list referenced by a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteResource {
    pub url: String,
    pub tag: Option<String>,
}

/// Network condition of an [`IrNetworkPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrNetworkMatch {
    Wifi(String),
    AnyWifi,
    Cellular,
}

/// "On this network, group `group` uses member `member`" (from an imported
/// per-SSID policy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrNetworkPolicy {
    pub matcher: IrNetworkMatch,
    pub group: String,
    pub member: String,
}

/// Checks the node `detour` directed graph for cycles.
///
/// Returns `Err(IrError::CircularDetour { cycle })` with the full cycle path
/// (e.g. `Hop A → Hop B → Hop C → Hop A`) if any cycle exists.
pub fn check_detour_cycles(nodes: &[IrNode]) -> Result<(), IrError> {
    // Map both id and name to index in `nodes` so detours referencing either work.
    let mut name_to_idx: HashMap<&str, usize> = HashMap::with_capacity(nodes.len() * 2);
    for (idx, node) in nodes.iter().enumerate() {
        name_to_idx.insert(node.id.as_str(), idx);
        name_to_idx.insert(node.name.as_str(), idx);
    }

    // 0 = unvisited, 1 = visiting (on current stack), 2 = visited (clean)
    let mut state = vec![0u8; nodes.len()];
    let mut stack: Vec<usize> = Vec::new();

    for start in 0..nodes.len() {
        if state.get(start).copied().unwrap_or(2) != 0 {
            continue;
        }
        stack.clear();
        let mut cur = start;
        loop {
            if let Some(slot) = state.get_mut(cur) {
                *slot = 1;
            }
            stack.push(cur);

            let next_opt = nodes
                .get(cur)
                .and_then(|n| n.detour.as_deref())
                .and_then(|target| name_to_idx.get(target).copied());

            let Some(next) = next_opt else {
                break;
            };

            match state.get(next).copied().unwrap_or(2) {
                0 => {
                    cur = next;
                }
                1 => {
                    // Found a cycle starting at `next` in `stack`.
                    let pos = stack.iter().position(|&idx| idx == next).unwrap_or(0);
                    let mut names: Vec<&str> = Vec::new();
                    if let Some(cycle_slice) = stack.get(pos..) {
                        for &idx in cycle_slice {
                            if let Some(n) = nodes.get(idx) {
                                names.push(n.name.as_str());
                            }
                        }
                    }
                    if let Some(n) = nodes.get(next) {
                        names.push(n.name.as_str());
                    }
                    return Err(IrError::CircularDetour {
                        cycle: names.join(" → "),
                    });
                }
                _ => break,
            }
        }
        for &idx in &stack {
            if let Some(slot) = state.get_mut(idx) {
                *slot = 2;
            }
        }
    }

    Ok(())
}

/// Resolves node `detour` names to existing node IDs, clearing unknown targets and
/// emitting `UnknownDetourTarget` warnings (SPEC §5.1).
pub fn resolve_detours(
    nodes: &mut [IrNode],
    source_indices: &[u32],
    warnings: &mut Vec<ParseWarning>,
) {
    let mut name_to_id: HashMap<String, String> = HashMap::with_capacity(nodes.len() * 2);
    for node in nodes.iter() {
        name_to_id.insert(node.id.clone(), node.id.clone());
        name_to_id.insert(node.name.clone(), node.id.clone());
    }

    for (pos, node) in nodes.iter_mut().enumerate() {
        let Some(target) = node.detour.clone() else {
            continue;
        };
        if let Some(resolved_id) = name_to_id.get(&target) {
            node.detour = Some(resolved_id.clone());
        } else {
            node.detour = None;
            let idx = source_indices.get(pos).copied().unwrap_or(pos as u32);
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index: idx,
                raw_name: Some(node.name.clone()),
                code: ParseWarningCode::UnknownDetourTarget,
                detail: format!("detour target '{target}' does not exist"),
            });
        }
    }
}

/// Converts a validated [`ProfileIR`] into a [`RuntimeProfile`] ready for
/// `aether_runtime::encode_runtime_profile`.
///
/// Runs [`check_detour_cycles`] first and returns [`IrError::CircularDetour`] on cycle,
/// then rejects policy-group cycles with no usable exit ([`IrError::DeadGroupCycle`]).
pub fn to_runtime_profile(ir: &ProfileIR, generation: u64) -> Result<RuntimeProfile, IrError> {
    check_detour_cycles(&ir.nodes)?;
    if let Some(cycle) = crate::group_graph::analyze_groups(&ir.groups, &ir.nodes)
        .dead_cycles
        .into_iter()
        .next()
    {
        let mut names = cycle;
        if let Some(first) = names.first().cloned() {
            names.push(first);
        }
        return Err(IrError::DeadGroupCycle {
            cycle: names.join(" → "),
        });
    }

    let mut known_ids: HashSet<&str> = HashSet::with_capacity(ir.nodes.len());
    let mut name_to_id: HashMap<&str, &str> = HashMap::with_capacity(ir.nodes.len() * 2);
    for n in &ir.nodes {
        known_ids.insert(n.id.as_str());
        name_to_id.insert(n.id.as_str(), n.id.as_str());
        name_to_id.insert(n.name.as_str(), n.id.as_str());
    }

    let nodes = ir
        .nodes
        .iter()
        .map(|n| {
            let detour_node_id = n
                .detour
                .as_deref()
                .and_then(|d| name_to_id.get(d).copied())
                .filter(|id| known_ids.contains(id))
                .map(str::to_string);
            RuntimeNode {
                id: n.id.clone(),
                name: n.name.clone(),
                server: n.server.clone(),
                port: n.port,
                region_tag: n.region_tag.clone(),
                detour_node_id,
                protocol: n.protocol.clone(),
                transport: n.transport.clone(),
                tls: n.tls.clone(),
                udp_enabled: n.udp_enabled,
            }
        })
        .collect();

    let node_names: Vec<(&str, &str)> = ir
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.name.as_str()))
        .collect();
    let groups: Vec<RuntimeGroup> = ir
        .groups
        .iter()
        .map(|g| RuntimeGroup {
            id: g.id.clone(),
            name: g.name.clone(),
            strategy: g.strategy,
            members: g.members.clone(),
            test_url: g.test_url.clone(),
            interval_secs: g.interval_secs,
            smart: g.smart.as_ref().map(|s| s.resolve(&node_names)),
        })
        .collect();

    let default_group_id = groups.first().map(|g| g.id.clone());

    Ok(RuntimeProfile {
        generation,
        profile_id: ir.profile_id.clone(),
        nodes,
        groups,
        default_group_id,
        dns: ir.dns.clone(),
        network_policies: Vec::new(),
        http: None,
        fuse: None,
    })
}

/// Parses a built-in target name (Clash / sing-box / Shadowrocket).
#[must_use]
pub fn parse_builtin_target(name: &str) -> Option<BuiltInTarget> {
    match name.trim().to_ascii_uppercase().as_str() {
        "DIRECT" => Some(BuiltInTarget::Direct),
        "REJECT" | "BLOCK" => Some(BuiltInTarget::Reject),
        "REJECT-DROP" => Some(BuiltInTarget::RejectDrop),
        "DNS" => Some(BuiltInTarget::Dns),
        _ => None,
    }
}

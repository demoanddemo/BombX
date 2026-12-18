//! Update guardrails (M4.13, ADR-0018): config history with offline restore,
//! protected services, candidate preview and held updates.

use crate::control_plane_impl::{ControlPlaneState, map_storage_err, now_ms_pub};
use crate::{AetherError, ConfigVersionView, ErrorCode};

/// Versions kept (provisional, Q22).
pub const MAX_VERSIONS: usize = 10;
/// Total payload size kept (provisional, Q22).
pub const MAX_VERSION_BYTES: u64 = 8 * 1024 * 1024;
/// Quick successive instant edits within this window merge into one version (Q21 (b)).
pub const MERGE_WINDOW_MS: i64 = 60_000;
/// Settings key holding the id of the version in effect (not part of snapshots).
const ACTIVE_VERSION_KEY: &str = "config_version_active";

/// Settings keys that are configuration and so travel with a snapshot.
/// Preferences (takeover mode, probe method, auto-update interval, local
/// proxy), AI credentials, GEO bookkeeping, update reports and the history's
/// own bookkeeping stay out.
pub fn is_config_setting(key: &str) -> bool {
    matches!(
        key,
        "active_config_id"
            | "active_profile_id"
            | "default_profile_id"
            | "routing_mode"
            | "fake_ip_range"
            | "smart_upgraded_groups"
            | "smart_site_pins"
            | "domain_pins"
            | "mitm_enabled"
            | "mitm_hostnames"
            | "mitm_skip_verify"
    ) || key.starts_with("sub_opts:")
        || key.starts_with("ruleset:")
        || key.starts_with("module_hash_lock:")
}

/// Why a version was recorded. Instant edits merge within [`MERGE_WINDOW_MS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionReason {
    Subscription,
    Config,
    Ai,
    Smart,
    Rules,
    Selection,
    Restore,
    Other,
}

impl VersionReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::Subscription => "subscription",
            Self::Config => "config",
            Self::Ai => "ai",
            Self::Smart => "smart",
            Self::Rules => "rules",
            Self::Selection => "selection",
            Self::Restore => "restore",
            Self::Other => "other",
        }
    }

    fn merges(self) -> bool {
        matches!(self, Self::Rules | Self::Selection | Self::Other)
    }
}

fn snapshot_summary(snap: &aether_storage::ConfigSnapshot) -> String {
    let nodes: usize = snap
        .subscriptions
        .iter()
        .filter_map(|s| aether_ir::parse_subscription(&s.raw_content).ok())
        .map(|o| o.profile.nodes.len())
        .sum();
    format!(
        "{} 个订阅或配置，{} 个节点，{} 条自定义规则，{} 个模块",
        snap.subscriptions.len(),
        nodes,
        snap.user_rules.len(),
        snap.modules.len()
    )
}

/// Records the current inputs as a version (skipped when nothing changed
/// since the newest version). Best effort: history problems never fail the
/// change that triggered them.
pub fn record_version(state: &ControlPlaneState, reason: VersionReason) {
    let _ = try_record_version(state, reason);
}

fn try_record_version(
    state: &ControlPlaneState,
    reason: VersionReason,
) -> Result<Option<i64>, AetherError> {
    let Some(store) = &state.storage else {
        return Ok(None);
    };
    let snap = store
        .capture_config_snapshot(&is_config_setting)
        .map_err(map_storage_err)?;
    let payload = serde_json::to_string(&snap)
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
    let now = now_ms_pub();
    let rows = store.list_config_versions().map_err(map_storage_err)?;
    let id = if let Some(newest) = rows.first() {
        let same = store
            .load_config_version(newest.id)
            .map_err(map_storage_err)?
            .is_some_and(|p| p == payload);
        if same && reason != VersionReason::Restore {
            return Ok(Some(newest.id));
        }
        if reason.merges()
            && newest.reason == reason.code()
            && now.saturating_sub(newest.created_at_ms) < MERGE_WINDOW_MS
        {
            store
                .update_config_version(newest.id, now, &snapshot_summary(&snap), &payload)
                .map_err(map_storage_err)?;
            newest.id
        } else {
            store
                .insert_config_version(now, reason.code(), &snapshot_summary(&snap), &payload)
                .map_err(map_storage_err)?
        }
    } else {
        store
            .insert_config_version(now, reason.code(), &snapshot_summary(&snap), &payload)
            .map_err(map_storage_err)?
    };
    store
        .set_setting(ACTIVE_VERSION_KEY, &id.to_string())
        .map_err(map_storage_err)?;
    prune_versions(state, id)?;
    Ok(Some(id))
}

/// Drops the oldest versions beyond [`MAX_VERSIONS`] / [`MAX_VERSION_BYTES`];
/// the active version is never dropped.
fn prune_versions(state: &ControlPlaneState, active: i64) -> Result<(), AetherError> {
    let Some(store) = &state.storage else {
        return Ok(());
    };
    let rows = store.list_config_versions().map_err(map_storage_err)?;
    let mut kept = 0usize;
    let mut bytes = 0u64;
    for row in rows {
        let over =
            kept >= MAX_VERSIONS || bytes.saturating_add(row.payload_bytes) > MAX_VERSION_BYTES;
        if over && row.id != active && kept > 0 {
            store
                .delete_config_version(row.id)
                .map_err(map_storage_err)?;
            continue;
        }
        kept += 1;
        bytes = bytes.saturating_add(row.payload_bytes);
    }
    Ok(())
}

pub fn active_version_id(state: &ControlPlaneState) -> Option<i64> {
    state
        .storage
        .as_ref()
        .and_then(|s| s.get_setting(ACTIVE_VERSION_KEY).ok().flatten())
        .and_then(|v| v.parse().ok())
}

pub fn list_versions(state: &ControlPlaneState) -> Result<Vec<ConfigVersionView>, AetherError> {
    let Some(store) = &state.storage else {
        return Ok(Vec::new());
    };
    let active = active_version_id(state);
    Ok(store
        .list_config_versions()
        .map_err(map_storage_err)?
        .into_iter()
        .map(|r| ConfigVersionView {
            id: r.id.to_string(),
            created_at_ms: r.created_at_ms.max(0) as u64,
            reason: r.reason,
            summary: r.summary,
            is_active: Some(r.id) == active,
        })
        .collect())
}

/// Writes version `id`'s inputs back into storage. The caller rebuilds the
/// in-memory state and recompiles.
pub fn write_back_version(state: &mut ControlPlaneState, id: &str) -> Result<(), AetherError> {
    let parsed: i64 = id.trim().parse().map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            format!("unknown version '{id}'"),
            false,
        )
    })?;
    let Some(store) = state.storage.as_mut() else {
        return Err(AetherError::new(
            ErrorCode::StorageError,
            "no storage",
            false,
        ));
    };
    let Some(payload) = store.load_config_version(parsed).map_err(map_storage_err)? else {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            format!("unknown version '{id}'"),
            false,
        ));
    };
    let snap: aether_storage::ConfigSnapshot = serde_json::from_str(&payload).map_err(|e| {
        AetherError::new(
            ErrorCode::StorageError,
            format!("version {id} is damaged and cannot be restored: {e}"),
            false,
        )
    })?;
    store
        .restore_config_snapshot(&snap, &is_config_setting)
        .map_err(map_storage_err)
}

// ---------------------------------------------------------------------------
// Protected services: evaluation and verdicts (T3 / T4)
// ---------------------------------------------------------------------------

use crate::{
    NodeRef, ProtectedService, ProtectionItem, ProtectionReport, ProtectionStatus, RouteOutcome,
};
use aether_rules::{Action, MatchDecision, MatchInput, RuleMatcher, SourceRule};
use std::collections::HashMap;
use std::net::IpAddr;

/// Protected services kept (provisional, Q22).
pub const MAX_PROTECTED_SERVICES: usize = 50;
/// Rule text when no rule matched.
pub const DEFAULT_RULE: &str = "默认（兜底）";
/// DNS outcome for an IP-literal target.
pub const DNS_NONE: &str = "无需解析";
/// DNS outcome when neither hosts nor a per-domain policy applies.
pub const DNS_DEFAULT: &str = "default";
/// DNS outcome when a hosts entry answers.
pub const DNS_HOSTS: &str = "hosts";

/// Outcome of the first-match engine for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteHit {
    /// Decided: winning priority (`NO_PRIORITY` = default) and action.
    Known { priority: u32, action: Action },
    /// A rule at `priority` needs the destination IP, which is not known.
    NeedIp { priority: u32 },
    /// Decided, but a rule at or before the hit tests a field that is
    /// often unknown at match time (process name / User-Agent).
    Approximate { priority: u32, approx_at: u32 },
}

/// Runs the compiled matcher exactly as the data plane does.
/// `approx` = rule indices compiled with an `ApproximateMatch` warning.
pub fn route_hit(matcher: &RuleMatcher, input: &MatchInput<'_>, approx: &[u32]) -> RouteHit {
    let hit = match matcher.decide_input(input) {
        MatchDecision::Decided(h) => h,
        MatchDecision::NeedResolve(_) => {
            return RouteHit::NeedIp {
                priority: matcher.header().first_resolving_ip_priority,
            };
        }
    };
    if let Some(&a) = approx.iter().filter(|&&a| a <= hit.priority).min() {
        return RouteHit::Approximate {
            priority: hit.priority,
            approx_at: a,
        };
    }
    RouteHit::Known {
        priority: hit.priority,
        action: hit.action,
    }
}

/// What a protected service's connection uses, as far as it is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEval {
    /// No node: direct, reject, unknown route or an empty group.
    None,
    /// The group's selection is the built-in direct exit.
    Direct,
    Known(NodeRef),
    /// The group picks per connection (smart, fallback, load balance).
    Dynamic(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eval {
    pub outcome: RouteOutcome,
    pub node: NodeEval,
    pub missing: Vec<String>,
}

fn same_target(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn dns_allowed(dns: &str, allowed: &[String]) -> bool {
    if allowed.is_empty() || dns == DNS_NONE {
        return true;
    }
    dns.split(", ").all(|d| {
        allowed
            .iter()
            .any(|a| a.trim().eq_ignore_ascii_case(d.trim()))
    })
}

fn node_label(n: &NodeEval) -> String {
    match n {
        NodeEval::None => "无".to_string(),
        NodeEval::Direct => "直连".to_string(),
        NodeEval::Known(r) => r.node_name.clone(),
        NodeEval::Dynamic(g) => format!("由「{g}」自动挑选"),
    }
}

fn opt_label(v: &Option<String>) -> String {
    v.clone().unwrap_or_else(|| "未知".to_string())
}

/// Compares one service under the old and new version (ADR-0018 §3):
/// known violation → block; otherwise missing evidence on either side →
/// unknown; otherwise changed / unchanged by exit, node and DNS.
/// Protection applies to the new version only.
pub fn judge(svc: &ProtectedService, before: &Eval, after: &Eval) -> ProtectionItem {
    let mut reasons = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut violated = false;

    if let Some(t) = &after.outcome.target
        && !svc.allowed_targets.is_empty()
        && !svc.allowed_targets.iter().any(|a| same_target(a, t))
    {
        violated = true;
        reasons.push(format!(
            "出口会变成「{t}」，不在允许的范围（{}）",
            svc.allowed_targets.join("、")
        ));
    }
    if let Some(d) = &after.outcome.dns
        && !dns_allowed(d, &svc.allowed_dns)
    {
        violated = true;
        reasons.push(format!(
            "域名解析会走「{d}」，不在允许的范围（{}）",
            svc.allowed_dns.join("、")
        ));
    }
    let mut pin_unknown = false;
    if let Some(pin) = &svc.pinned_node
        && after.outcome.target.is_some()
    {
        match &after.node {
            NodeEval::Known(r) if r == pin => {}
            NodeEval::Dynamic(g) => {
                pin_unknown = true;
                missing.push(format!(
                    "「{g}」每次连接自己挑节点，无法确认会用固定的节点「{}」",
                    pin.node_name
                ));
            }
            other => {
                violated = true;
                reasons.push(format!(
                    "固定节点「{}」不会再被使用（新版本：{}）",
                    pin.node_name,
                    node_label(other)
                ));
            }
        }
    }

    let status = if violated {
        ProtectionStatus::Block
    } else {
        let unknown = pin_unknown
            || after.outcome.target.is_none()
            || after.outcome.dns.is_none()
            || before.outcome.target.is_none()
            || before.outcome.dns.is_none();
        if unknown {
            for m in after.missing.iter().chain(before.missing.iter()) {
                if !missing.contains(m) {
                    missing.push(m.clone());
                }
            }
            if missing.is_empty() {
                missing.push("缺少判断所需的信息".to_string());
            }
            ProtectionStatus::Unknown
        } else {
            let (bt, at) = (
                before.outcome.target.clone().unwrap_or_default(),
                after.outcome.target.clone().unwrap_or_default(),
            );
            if !same_target(&bt, &at) {
                reasons.push(format!("出口：{bt} → {at}"));
            }
            if before.node != after.node {
                reasons.push(format!(
                    "节点：{} → {}",
                    node_label(&before.node),
                    node_label(&after.node)
                ));
            }
            if before.outcome.dns != after.outcome.dns {
                reasons.push(format!(
                    "域名解析：{} → {}",
                    opt_label(&before.outcome.dns),
                    opt_label(&after.outcome.dns)
                ));
            }
            if reasons.is_empty() {
                ProtectionStatus::Unchanged
            } else {
                ProtectionStatus::Changed
            }
        }
    };
    if status != ProtectionStatus::Unknown && !violated {
        missing.clear();
    }
    ProtectionItem {
        service_id: svc.id.clone(),
        service_name: svc.name.clone(),
        status,
        before: before.outcome.clone(),
        after: after.outcome.clone(),
        reasons,
        missing,
    }
}

/// Most severe status of `items`; `Unchanged` when empty.
pub fn overall(items: &[ProtectionItem]) -> ProtectionStatus {
    items
        .iter()
        .map(|i| i.status)
        .min()
        .unwrap_or(ProtectionStatus::Unchanged)
}

/// One config version, compiled for evaluation (never published).
pub struct Plan {
    matcher: Option<RuleMatcher>,
    rules: Vec<crate::rule_debug::TaggedRule>,
    approx: Vec<u32>,
    groups: Vec<aether_ir::IrGroup>,
    nodes: Vec<aether_ir::IrNode>,
    /// node id → owning profile id
    owners: HashMap<String, String>,
    selections: HashMap<String, String>,
    dns: aether_runtime::RuntimeDnsConfig,
}

/// Compiles the state's effective config the way `compile_and_activate`
/// does, without publishing. `extra_rules` = previewed user rules.
pub fn build_plan(
    state: &mut ControlPlaneState,
    extra_rules: &[SourceRule],
) -> Result<Plan, AetherError> {
    use crate::control_plane_impl::{
        build_effective_profile, build_tagged_rules, compile_tagged_rules, map_ir_err,
    };
    let Some(pid) = state
        .active_profile_id
        .clone()
        .or_else(|| state.active_config_id.clone())
    else {
        return Ok(Plan {
            matcher: None,
            rules: Vec::new(),
            approx: Vec::new(),
            groups: Vec::new(),
            nodes: Vec::new(),
            owners: HashMap::new(),
            selections: state.selections.clone(),
            dns: Default::default(),
        });
    };
    let (profile, pins, _) = build_effective_profile(state, &pid)?;
    // A candidate the compiler would refuse (dead group cycle, detour cycle)
    // fails here, before anything is held or applied.
    aether_ir::compile_runtime_bin(&profile, 0).map_err(map_ir_err)?;
    let group_names: Vec<String> = profile.groups.iter().map(|g| g.name.clone()).collect();
    let rules = build_tagged_rules(state, &profile, &pid, pins, &group_names, extra_rules)?;
    let (out, _) = compile_tagged_rules(state, &rules, group_names, 0)?;
    let approx = out
        .warnings
        .iter()
        .filter(|w| w.code == aether_rules::CompileWarningCode::ApproximateMatch)
        .map(|w| w.rule_index)
        .collect();
    let matcher = RuleMatcher::from_bytes(out.bytes, None)
        .map_err(|e| AetherError::new(ErrorCode::CompileFailed, e.to_string(), false))?;

    let mut order: Vec<&String> = Vec::new();
    order.push(&pid);
    if let Some(a) = state.active_profile_id.as_ref() {
        order.push(a);
    }
    let mut rest: Vec<&String> = state.profiles.keys().collect();
    rest.sort();
    order.extend(rest);
    let mut owners = HashMap::new();
    for p in order {
        if let Some(prof) = state.profiles.get(p) {
            for n in &prof.nodes {
                owners.entry(n.id.clone()).or_insert_with(|| p.clone());
            }
        }
    }
    Ok(Plan {
        matcher: Some(matcher),
        rules,
        approx,
        groups: profile.groups,
        nodes: profile.nodes,
        owners,
        selections: state.selections.clone(),
        dns: profile.dns,
    })
}

fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    let pat = pattern.trim().trim_end_matches('.');
    if host.is_empty() || pat.is_empty() {
        return false;
    }
    let ends_with_label = |suffix: &str| {
        let h = host.to_ascii_lowercase();
        let s = suffix.to_ascii_lowercase();
        h.len() > s.len() && h.ends_with(&format!(".{s}"))
    };
    if let Some(suffix) = pat.strip_prefix("+.") {
        host.eq_ignore_ascii_case(suffix) || ends_with_label(suffix)
    } else if let Some(suffix) = pat.strip_prefix("*.") {
        ends_with_label(suffix)
    } else {
        host.eq_ignore_ascii_case(pat)
    }
}

/// `(host, ip literal, port)` of a service target.
fn parse_target(svc: &ProtectedService) -> (Option<String>, Option<IpAddr>, u16) {
    let raw = svc.target.trim();
    let default_port = if raw.to_ascii_lowercase().starts_with("http://") {
        80
    } else {
        443
    };
    if let Ok(ip) = raw.trim_matches(['[', ']']).parse::<IpAddr>() {
        return (None, Some(ip), svc.port.unwrap_or(default_port));
    }
    let (host, port) = crate::rule_debug::extract_host_port(raw);
    let port = svc.port.or(port).unwrap_or(default_port);
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) => (None, Some(ip), port),
        Err(_) if host.is_empty() => (None, None, port),
        Err(_) => (Some(host), None, port),
    }
}

impl Plan {
    fn rule_text(&self, priority: u32) -> String {
        match self.rules.get(priority as usize) {
            Some(r) => format!(
                "第 {} 条（{}）{}",
                priority.saturating_add(1),
                r.source,
                crate::rule_debug::format_source_rule(&r.rule)
            ),
            None => DEFAULT_RULE.to_string(),
        }
    }

    fn node_ref(&self, node_id_or_name: &str) -> Option<NodeRef> {
        let n = self
            .nodes
            .iter()
            .find(|n| n.id == node_id_or_name)
            .or_else(|| self.nodes.iter().find(|n| n.name == node_id_or_name))?;
        Some(NodeRef {
            profile_id: self.owners.get(&n.id).cloned().unwrap_or_default(),
            node_name: n.name.clone(),
        })
    }

    /// Follows a group to the node in use, as the data plane does
    /// (selection by id or name, else the first member; nested groups
    /// up to four hops).
    fn resolve_group(&self, group_idx: usize) -> NodeEval {
        use aether_runtime::{BuiltInTarget, GroupMember, GroupStrategy};
        let mut idx = group_idx;
        for _hop in 0..4 {
            let Some(g) = self.groups.get(idx) else {
                return NodeEval::Direct;
            };
            if g.smart.is_some()
                || matches!(
                    g.strategy,
                    GroupStrategy::SmartAuto | GroupStrategy::Fallback | GroupStrategy::LoadBalance
                )
            {
                return NodeEval::Dynamic(g.name.clone());
            }
            let selected = self
                .selections
                .get(&g.id)
                .or_else(|| self.selections.get(&g.name))
                .cloned()
                .or_else(|| {
                    g.members.iter().find_map(|m| match m {
                        GroupMember::Node(id) | GroupMember::Group(id) => Some(id.clone()),
                        GroupMember::BuiltIn(BuiltInTarget::Direct) => Some("DIRECT".to_string()),
                        _ => None,
                    })
                });
            let Some(sel) = selected else {
                return NodeEval::None;
            };
            if sel.eq_ignore_ascii_case("DIRECT") {
                return NodeEval::Direct;
            }
            if let Some(r) = self.node_ref(&sel) {
                return NodeEval::Known(r);
            }
            match self
                .groups
                .iter()
                .position(|x| x.id.eq_ignore_ascii_case(&sel) || x.name.eq_ignore_ascii_case(&sel))
            {
                Some(next) if next != idx => idx = next,
                _ => return NodeEval::None,
            }
        }
        NodeEval::None
    }

    fn dns_outcome(&self, host: Option<&str>) -> String {
        let Some(h) = host else {
            return DNS_NONE.to_string();
        };
        if self
            .dns
            .hosts
            .iter()
            .any(|e| dns_pattern_matches(&e.pattern, h))
        {
            return DNS_HOSTS.to_string();
        }
        if let Some(p) = self
            .dns
            .nameserver_policy
            .iter()
            .find(|p| dns_pattern_matches(&p.pattern, h))
        {
            return p.servers.join(", ");
        }
        DNS_DEFAULT.to_string()
    }

    /// Where `svc` goes under this version.
    pub fn evaluate(&self, svc: &ProtectedService) -> Eval {
        let (host, literal, port) = parse_target(svc);
        let dns = self.dns_outcome(host.as_deref());
        let Some(matcher) = &self.matcher else {
            return Eval {
                outcome: RouteOutcome {
                    target: None,
                    rule: None,
                    node: None,
                    dns: Some(dns),
                },
                node: NodeEval::None,
                missing: vec!["这一版没有生效的订阅或配置".to_string()],
            };
        };
        let ip = svc
            .ip
            .as_deref()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .or(literal)
            .or_else(|| {
                let h = host.as_deref()?;
                self.dns
                    .hosts
                    .iter()
                    .find(|e| dns_pattern_matches(&e.pattern, h))
                    .and_then(|e| e.ip.parse().ok())
            });
        let input = MatchInput {
            host: host.as_deref(),
            dst_ip: ip,
            dst_port: Some(port),
            network: Some(if svc.udp {
                aether_rules::Network::Udp
            } else {
                aether_rules::Network::Tcp
            }),
            process: None,
            user_agent: None,
        };
        let mut missing = Vec::new();
        let (target, rule, node) = match route_hit(matcher, &input, &self.approx) {
            RouteHit::NeedIp { priority } => {
                missing.push(format!(
                    "目标的 IP 地址（{} 要看 IP）",
                    self.rule_text(priority)
                ));
                (None, Some(self.rule_text(priority)), NodeEval::None)
            }
            RouteHit::Approximate {
                priority,
                approx_at,
            } => {
                missing.push(format!(
                    "进程名或 User-Agent（{} 要看它们，连接时常常拿不到）",
                    self.rule_text(approx_at)
                ));
                (None, Some(self.rule_text(priority)), NodeEval::None)
            }
            RouteHit::Known { priority, action } => {
                let rule = Some(self.rule_text(priority));
                match action {
                    Action::Direct => (Some("DIRECT".to_string()), rule, NodeEval::None),
                    Action::Reject => (Some("REJECT".to_string()), rule, NodeEval::None),
                    Action::RejectDrop => (Some("REJECT-DROP".to_string()), rule, NodeEval::None),
                    Action::ProxyGroup(i) => {
                        let name = self
                            .groups
                            .get(i as usize)
                            .map_or_else(|| "DIRECT".to_string(), |g| g.name.clone());
                        (Some(name), rule, self.resolve_group(i as usize))
                    }
                }
            }
        };
        let node_text = match &node {
            NodeEval::None => None,
            other => Some(node_label(other)),
        };
        Eval {
            outcome: RouteOutcome {
                target,
                rule,
                node: node_text,
                dns: Some(dns),
            },
            node,
            missing,
        }
    }
}

/// Compares every protected service between two versions.
pub fn compare(services: &[ProtectedService], before: &Plan, after: &Plan) -> ProtectionReport {
    let items: Vec<ProtectionItem> = services
        .iter()
        .map(|s| judge(s, &before.evaluate(s), &after.evaluate(s)))
        .collect();
    ProtectionReport {
        overall: overall(&items),
        items,
    }
}

pub fn list_services(state: &ControlPlaneState) -> Result<Vec<ProtectedService>, AetherError> {
    let Some(store) = &state.storage else {
        return Ok(Vec::new());
    };
    Ok(store
        .list_protected_services()
        .map_err(map_storage_err)?
        .into_iter()
        .filter_map(|(_, json)| serde_json::from_str(&json).ok())
        .collect())
}

fn invalid(msg: impl Into<String>) -> AetherError {
    AetherError::new(ErrorCode::InvalidArgument, msg.into(), false)
}

pub fn save_service(
    state: &ControlPlaneState,
    mut svc: ProtectedService,
) -> Result<ProtectedService, AetherError> {
    let Some(store) = &state.storage else {
        return Err(AetherError::new(
            ErrorCode::StorageError,
            "no storage",
            false,
        ));
    };
    svc.name = svc.name.trim().to_string();
    svc.target = svc.target.trim().to_string();
    if svc.name.is_empty() {
        return Err(invalid("请给保护项起个名字"));
    }
    if svc.target.is_empty() {
        return Err(invalid("请填写要保护的网址或域名"));
    }
    if let Some(ip) = svc.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if ip.parse::<IpAddr>().is_err() {
            return Err(invalid(format!("「{ip}」不是有效的 IP 地址")));
        }
        svc.ip = Some(ip.to_string());
    } else {
        svc.ip = None;
    }
    if svc.port == Some(0) {
        return Err(invalid("端口不能是 0"));
    }
    svc.allowed_targets = svc
        .allowed_targets
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    svc.allowed_dns = svc
        .allowed_dns
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let existing = list_services(state)?;
    if svc.id.trim().is_empty() {
        if existing.len() >= MAX_PROTECTED_SERVICES {
            return Err(invalid(format!(
                "最多只能保护 {MAX_PROTECTED_SERVICES} 个服务"
            )));
        }
        svc.id = format!("ps-{}", now_ms_pub());
        let mut n = 0u32;
        while existing.iter().any(|e| e.id == svc.id) {
            n = n.saturating_add(1);
            svc.id = format!("ps-{}-{n}", now_ms_pub());
        }
    } else if !existing.iter().any(|e| e.id == svc.id) {
        return Err(invalid(format!("找不到保护项 '{}'", svc.id)));
    }
    let json = serde_json::to_string(&svc)
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
    store
        .save_protected_service(&svc.id, &json)
        .map_err(map_storage_err)?;
    Ok(svc)
}

pub fn delete_service(state: &ControlPlaneState, id: &str) -> Result<(), AetherError> {
    let Some(store) = &state.storage else {
        return Err(AetherError::new(
            ErrorCode::StorageError,
            "no storage",
            false,
        ));
    };
    if !store
        .delete_protected_service(id)
        .map_err(map_storage_err)?
    {
        return Err(invalid(format!("找不到保护项 '{id}'")));
    }
    Ok(())
}

/// Self-check of the version in effect: each protected service against its
/// own constraints (`before` = `after` = the current version).
pub fn check_protected(state: &mut ControlPlaneState) -> Result<ProtectionReport, AetherError> {
    let services = list_services(state)?;
    if services.is_empty() {
        return Ok(ProtectionReport {
            overall: ProtectionStatus::Unchanged,
            items: Vec::new(),
        });
    }
    let plan = build_plan(state, &[])?;
    Ok(compare(&services, &plan, &plan))
}

// ---------------------------------------------------------------------------
// Candidate preview and held updates (T5)
// ---------------------------------------------------------------------------

use crate::PendingUpdate;
use serde::{Deserialize, Serialize};

/// What a held update would do when applied (control-plane SQLite only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PendingChange {
    Subscription {
        existing_profile_id: Option<String>,
        url: String,
        name_override: Option<String>,
        user_agent: Option<String>,
        body: String,
        suggested_name: Option<String>,
        upload_bytes: Option<u64>,
        download_bytes: Option<u64>,
        total_bytes: Option<u64>,
        expire_unix: Option<u64>,
        /// `encode_sub_options` form.
        options: Option<String>,
    },
    ConfigRaw {
        profile_id: String,
        raw: String,
    },
    ActivateConfig {
        profile_id: String,
    },
    AiRules {
        rules: Vec<String>,
    },
    /// M4.15 T15 (ADR-0025): module update held because it adds MITM hostnames,
    /// adds/changes scripts, enables skip-server-cert-verify, or mismatches a locked hash.
    ModuleUpdate {
        module_id: String,
        raw_content: String,
        format: String,
        dep_hashes_json: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingRecord {
    view: PendingUpdate,
    change: PendingChange,
}

/// Identifies the version in effect, including in-place merges of instant
/// edits (a merge rewrites the row's time).
pub fn version_token(state: &ControlPlaneState) -> String {
    let Some(active) = active_version_id(state) else {
        return "none".to_string();
    };
    let created = state
        .storage
        .as_ref()
        .and_then(|s| s.list_config_versions().ok())
        .and_then(|rows| rows.into_iter().find(|r| r.id == active))
        .map_or(0, |r| r.created_at_ms);
    format!("{active}@{created}")
}

struct MemState {
    profiles: HashMap<String, aether_ir::ProfileIR>,
    active_profile_id: Option<String>,
    active_config_id: Option<String>,
    routing_mode: crate::RoutingMode,
}

impl MemState {
    fn take(state: &ControlPlaneState) -> Self {
        Self {
            profiles: state.profiles.clone(),
            active_profile_id: state.active_profile_id.clone(),
            active_config_id: state.active_config_id.clone(),
            routing_mode: state.routing_mode,
        }
    }

    fn restore(self, state: &mut ControlPlaneState) {
        state.profiles = self.profiles;
        state.active_profile_id = self.active_profile_id;
        state.active_config_id = self.active_config_id;
        state.routing_mode = self.routing_mode;
    }
}

/// Previews a change: the current version against the current state with
/// `mutate` applied in memory (nothing is written or published).
/// `None` when no service is protected (the change applies as before).
pub fn preview(
    state: &mut ControlPlaneState,
    extra_rules: &[SourceRule],
    mutate: impl FnOnce(&mut ControlPlaneState),
) -> Result<Option<ProtectionReport>, AetherError> {
    let services = list_services(state)?;
    if services.is_empty() {
        return Ok(None);
    }
    // A current version that cannot be evaluated makes every item unknown
    // instead of blocking all updates on an error.
    let before = build_plan(state, &[]).unwrap_or_else(|_| Plan {
        matcher: None,
        rules: Vec::new(),
        approx: Vec::new(),
        groups: Vec::new(),
        nodes: Vec::new(),
        owners: HashMap::new(),
        selections: HashMap::new(),
        dns: Default::default(),
    });
    let saved = MemState::take(state);
    mutate(state);
    let after = build_plan(state, extra_rules);
    saved.restore(state);
    Ok(Some(compare(&services, &before, &after?)))
}

/// Block and unknown are held; changed and unchanged apply.
pub fn is_held(report: &ProtectionReport) -> bool {
    report.overall <= ProtectionStatus::Unknown
}

/// The error a manual entry returns when its change was held.
pub fn held_error(pending: &PendingUpdate) -> AetherError {
    let names: Vec<&str> = pending
        .report
        .items
        .iter()
        .filter(|i| i.status <= ProtectionStatus::Unknown)
        .map(|i| i.service_name.as_str())
        .collect();
    let verdict = if pending.report.overall == ProtectionStatus::Block {
        "会违反保护设置"
    } else {
        "无法确认是否安全"
    };
    AetherError::new(
        ErrorCode::InvalidArgument,
        format!(
            "这次改动已暂缓，没有生效：{verdict}（{}）。请到「待处理更新」查看后决定。",
            names.join("、")
        ),
        true,
    )
}

/// Stores a held change; an older one from the same source is replaced.
pub fn hold(
    state: &ControlPlaneState,
    source_kind: &str,
    source_key: &str,
    source_name: &str,
    report: ProtectionReport,
    change: PendingChange,
) -> Result<PendingUpdate, AetherError> {
    let Some(store) = &state.storage else {
        return Err(AetherError::new(
            ErrorCode::StorageError,
            "no storage",
            false,
        ));
    };
    let now = now_ms_pub();
    let view = PendingUpdate {
        id: format!("pu-{now}"),
        source_kind: source_kind.to_string(),
        source_name: source_name.to_string(),
        created_at_ms: now.max(0) as u64,
        base_version_id: version_token(state),
        report,
    };
    let rec = PendingRecord {
        view: view.clone(),
        change,
    };
    let json = serde_json::to_string(&rec)
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
    store
        .save_pending_update(&view.id, source_key, &json)
        .map_err(map_storage_err)?;
    Ok(view)
}

fn records(state: &ControlPlaneState) -> Result<Vec<PendingRecord>, AetherError> {
    let Some(store) = &state.storage else {
        return Ok(Vec::new());
    };
    let token = version_token(state);
    let mut out = Vec::new();
    for (id, json) in store.list_pending_updates().map_err(map_storage_err)? {
        match serde_json::from_str::<PendingRecord>(&json) {
            // Previewed against another version: no longer valid.
            Ok(r) if r.view.base_version_id == token => out.push(r),
            _ => {
                let _ = store.delete_pending_update(&id);
            }
        }
    }
    Ok(out)
}

/// Held updates that are still valid, newest first (stale ones are dropped).
pub fn list_pending(state: &ControlPlaneState) -> Result<Vec<PendingUpdate>, AetherError> {
    Ok(records(state)?.into_iter().map(|r| r.view).collect())
}

/// The change of held update `id`, if it may be applied now.
pub fn pending_change(
    state: &ControlPlaneState,
    id: &str,
    override_block: bool,
) -> Result<PendingChange, AetherError> {
    let known = state
        .storage
        .as_ref()
        .and_then(|s| s.list_pending_updates().ok())
        .is_some_and(|rows| rows.iter().any(|(rid, _)| rid == id));
    let Some(rec) = records(state)?.into_iter().find(|r| r.view.id == id) else {
        return Err(if known {
            invalid("预览已过期，请重新检查")
        } else {
            invalid(format!("找不到待处理更新 '{id}'"))
        });
    };
    if rec.view.report.overall == ProtectionStatus::Block && !override_block {
        return Err(invalid("这次更新会违反保护设置，需要再次确认才能应用"));
    }
    Ok(rec.change)
}

pub fn discard_pending(state: &ControlPlaneState, id: &str) -> Result<(), AetherError> {
    let Some(store) = &state.storage else {
        return Err(AetherError::new(
            ErrorCode::StorageError,
            "no storage",
            false,
        ));
    };
    if !store.delete_pending_update(id).map_err(map_storage_err)? {
        return Err(invalid(format!("找不到待处理更新 '{id}'")));
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use aether_rules::{CompileOptions, Network, RuleExpr, compile_rules};
    use serde_json::Value;

    const KIT: &str = "kit";

    fn svc(routes: &[&str], dns: &[&str], node: Option<&str>) -> ProtectedService {
        ProtectedService {
            id: "t".into(),
            name: "t".into(),
            target: "x.example".into(),
            ip: None,
            port: None,
            udp: false,
            allowed_targets: routes.iter().map(|s| s.to_string()).collect(),
            pinned_node: node.map(|n| NodeRef {
                profile_id: KIT.into(),
                node_name: n.into(),
            }),
            allowed_dns: dns.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn builtin(route: &str) -> Option<&'static str> {
        match route {
            "direct" => Some("DIRECT"),
            "reject" => Some("REJECT"),
            _ => None,
        }
    }

    fn to_source(rule: &Value, target: String) -> SourceRule {
        let v = rule["value"].as_str().map(str::to_string);
        match rule["kind"].as_str().unwrap() {
            "domain" => SourceRule::DomainExact {
                domain: v.unwrap(),
                target,
            },
            "suffix" => SourceRule::DomainSuffix {
                suffix: v.unwrap(),
                target,
            },
            "keyword" => SourceRule::DomainKeyword {
                keyword: v.unwrap(),
                target,
            },
            "cidr" => SourceRule::IpCidr {
                cidr: v.unwrap(),
                target,
                no_resolve: false,
            },
            "port" => {
                let p = rule["value"]
                    .as_u64()
                    .or_else(|| rule["value"].as_str().and_then(|s| s.parse().ok()))
                    .unwrap() as u16;
                SourceRule::Complex {
                    expr: RuleExpr::DstPort(vec![(p, p)]),
                    target,
                }
            }
            "transport" => SourceRule::Complex {
                expr: RuleExpr::Network(if v.as_deref() == Some("udp") {
                    Network::Udp
                } else {
                    Network::Tcp
                }),
                target,
            },
            other => panic!("unknown kit rule kind {other}"),
        }
    }

    /// Kit rule list → source rules (+ FINAL) → real compiler and matcher.
    fn kit_side(cfg: &Value, sample: &Value) -> Eval {
        let rules = cfg["rules"].as_array().unwrap();
        let default = cfg["default"].as_str().unwrap();
        let mut groups: Vec<String> = Vec::new();
        let mut name_of = |route: &str| -> String {
            if let Some(b) = builtin(route) {
                return b.to_string();
            }
            if !groups.iter().any(|g| g == route) {
                groups.push(route.to_string());
            }
            route.to_string()
        };
        let mut src: Vec<SourceRule> = rules
            .iter()
            .map(|r| {
                let t = name_of(r["route"].as_str().unwrap());
                to_source(r, t)
            })
            .collect();
        src.push(SourceRule::Final {
            target: name_of(default),
        });
        let out = compile_rules(
            &src,
            &CompileOptions {
                generation: 1,
                groups: groups.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        let matcher = RuleMatcher::from_bytes(out.bytes, None).unwrap();
        let ip: Option<IpAddr> = sample["ip"].as_str().map(|s| s.parse().unwrap());
        let input = MatchInput {
            host: sample["host"].as_str(),
            dst_ip: ip,
            dst_port: sample["port"].as_u64().map(|p| p as u16),
            network: Some(if sample["transport"] == "udp" {
                Network::Udp
            } else {
                Network::Tcp
            }),
            process: None,
            user_agent: None,
        };
        let rule_id = |p: u32| -> String {
            rules
                .get(p as usize)
                .and_then(|r| r["id"].as_str())
                .unwrap_or("default")
                .to_string()
        };
        let dns = match cfg["dns"].as_str().unwrap() {
            "snapshot" => sample["dnsSnapshot"].as_str().map(str::to_string),
            other => Some(other.to_string()),
        };
        let selected = cfg["selected"].as_str();
        let (target, rule, node, missing) = match route_hit(&matcher, &input, &[]) {
            RouteHit::NeedIp { priority } => (
                None,
                Some(rule_id(priority)),
                NodeEval::None,
                vec!["ip".to_string()],
            ),
            RouteHit::Approximate { .. } => panic!("kit has no approximate rules"),
            RouteHit::Known { priority, action } => {
                let (t, n) = match action {
                    Action::Direct => ("direct".to_string(), NodeEval::None),
                    Action::Reject | Action::RejectDrop => ("reject".to_string(), NodeEval::None),
                    Action::ProxyGroup(i) => (
                        groups[i as usize].clone(),
                        selected.map_or(NodeEval::None, |s| {
                            NodeEval::Known(NodeRef {
                                profile_id: KIT.into(),
                                node_name: s.into(),
                            })
                        }),
                    ),
                };
                (Some(t), Some(rule_id(priority)), n, Vec::new())
            }
        };
        let mut missing = missing;
        if dns.is_none() {
            missing.push("dns".into());
        }
        Eval {
            outcome: RouteOutcome {
                target,
                rule,
                node: match &node {
                    NodeEval::Known(r) => Some(r.node_name.clone()),
                    _ => None,
                },
                dns,
            },
            node,
            missing,
        }
    }

    fn kit_status(s: ProtectionStatus) -> &'static str {
        match s {
            ProtectionStatus::Block => "BLOCK",
            ProtectionStatus::Unknown => "UNKNOWN",
            ProtectionStatus::Changed => "CHANGED",
            ProtectionStatus::Unchanged => "UNCHANGED",
        }
    }

    fn outcome_json(o: &RouteOutcome) -> Value {
        serde_json::json!({"route": o.target, "rule": o.rule, "dns": o.dns, "node": o.node})
    }

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-fixtures/guard")
            .join(name);
        std::fs::read_to_string(path).unwrap()
    }

    fn protect_of(v: &Value) -> ProtectedService {
        let strs = |k: &str| -> Vec<&str> {
            v[k].as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect()
        };
        svc(&strs("routes"), &strs("dns"), v["node"].as_str())
    }

    #[test]
    fn kit_vectors_match() {
        let expected: HashMap<String, Value> = fixture("expected.jsonl")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                (v["id"].as_str().unwrap().to_string(), v)
            })
            .collect();
        let mut n = 0;
        let mut failures = Vec::new();
        for line in fixture("inputs.jsonl")
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            let input: Value = serde_json::from_str(line).unwrap();
            let id = input["id"].as_str().unwrap();
            let before = kit_side(&input["current"], &input["sample"]);
            let after = kit_side(&input["candidate"], &input["sample"]);
            let item = judge(&protect_of(&input["protect"]), &before, &after);
            let exp = &expected[id];
            let got = serde_json::json!({
                "before": outcome_json(&item.before),
                "after": outcome_json(&item.after),
                "status": kit_status(item.status),
                "eligible": matches!(item.status, ProtectionStatus::Changed | ProtectionStatus::Unchanged),
            });
            for k in ["before", "after", "status", "eligible"] {
                if got[k] != exp[k] {
                    failures.push(format!("{id} {k}: got {} want {}", got[k], exp[k]));
                }
            }
            n += 1;
        }
        assert_eq!(n, 50);
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    fn side(rules: &str, default: &str, dns: Option<&str>, selected: Option<&str>) -> Value {
        serde_json::json!({
            "rules": serde_json::from_str::<Value>(rules).unwrap(),
            "default": default,
            "dns": dns.unwrap_or("snapshot"),
            "selected": selected,
        })
    }

    fn sample(host: &str, ip: Option<&str>, snap: Option<&str>) -> Value {
        serde_json::json!({"host": host, "ip": ip, "port": 443, "transport": "tcp", "dnsSnapshot": snap})
    }

    // Independent edge cases (kit CONTRACT "独立验收"), beyond the 50 vectors.

    #[test]
    fn edge_ipv4_sample_never_matches_ipv6_cidr() {
        let rules = r#"[{"id":"r1","kind":"cidr","value":"2001:db8::/32","route":"reject"},
                        {"id":"r2","kind":"domain","value":"work.example","route":"work"}]"#;
        let s = sample("work.example", Some("192.0.2.9"), Some("internal"));
        let b = kit_side(&side(rules, "direct", Some("internal"), None), &s);
        let item = judge(&svc(&["work"], &["internal"], None), &b, &b);
        assert_eq!(item.status, ProtectionStatus::Unchanged);
        assert_eq!(item.after.rule.as_deref(), Some("r2"));
    }

    #[test]
    fn edge_several_missing_pieces_are_all_reported() {
        let rules = r#"[{"id":"r1","kind":"cidr","value":"198.51.100.0/24","route":"reject"},
                        {"id":"r2","kind":"domain","value":"work.example","route":"work"}]"#;
        let s = sample("work.example", None, None);
        let b = kit_side(&side(r#"[]"#, "work", Some("internal"), None), &s);
        let a = kit_side(&side(rules, "direct", None, None), &s);
        let item = judge(&svc(&["work"], &["internal"], None), &b, &a);
        assert_eq!(item.status, ProtectionStatus::Unknown);
        assert_eq!(item.after.rule.as_deref(), Some("r1"));
        assert!(item.missing.contains(&"ip".to_string()));
        assert!(item.missing.contains(&"dns".to_string()));
    }

    #[test]
    fn edge_same_node_name_from_another_subscription_blocks() {
        let pin = NodeRef {
            profile_id: "sub-a".into(),
            node_name: "HK 01".into(),
        };
        let mut service = svc(&["work"], &[], None);
        service.pinned_node = Some(pin.clone());
        let mk = |profile: &str| Eval {
            outcome: RouteOutcome {
                target: Some("work".into()),
                rule: Some("r1".into()),
                node: Some("HK 01".into()),
                dns: Some("default".into()),
            },
            node: NodeEval::Known(NodeRef {
                profile_id: profile.into(),
                node_name: "HK 01".into(),
            }),
            missing: Vec::new(),
        };
        assert_eq!(
            judge(&service, &mk("sub-a"), &mk("sub-a")).status,
            ProtectionStatus::Unchanged
        );
        assert_eq!(
            judge(&service, &mk("sub-a"), &mk("sub-b")).status,
            ProtectionStatus::Block
        );
    }

    #[test]
    fn edge_reordered_rules_change_the_first_match() {
        let before = r#"[{"id":"r1","kind":"domain","value":"work.example","route":"work"},
                         {"id":"r2","kind":"suffix","value":"example","route":"reject"}]"#;
        let after = r#"[{"id":"r2","kind":"suffix","value":"example","route":"reject"},
                        {"id":"r1","kind":"domain","value":"work.example","route":"work"}]"#;
        let s = sample("work.example", Some("192.0.2.1"), Some("internal"));
        let b = kit_side(&side(before, "direct", Some("internal"), None), &s);
        let a = kit_side(&side(after, "direct", Some("internal"), None), &s);
        let item = judge(&svc(&["work"], &["internal"], None), &b, &a);
        assert_eq!(item.status, ProtectionStatus::Block);
        assert_eq!(item.after.rule.as_deref(), Some("r2"));
    }

    #[test]
    fn edge_direct_mode_overrides_protected_rule() {
        // Direct mode compiles to a single FINAL DIRECT (build_tagged_rules).
        let before = r#"[{"id":"r1","kind":"domain","value":"work.example","route":"work"}]"#;
        let s = sample("work.example", Some("2001:db8::5"), Some("internal"));
        let b = kit_side(&side(before, "direct", Some("internal"), None), &s);
        let a = kit_side(&side("[]", "direct", Some("internal"), None), &s);
        let item = judge(&svc(&["work"], &["internal"], None), &b, &a);
        assert_eq!(item.status, ProtectionStatus::Block);
        assert_eq!(item.after.rule.as_deref(), Some("default"));
    }

    #[test]
    fn edge_pin_behind_a_smart_group_is_unknown_not_blocked() {
        let mut service = svc(&["work"], &[], None);
        service.pinned_node = Some(NodeRef {
            profile_id: "sub".into(),
            node_name: "JP 1".into(),
        });
        let e = |node: NodeEval| Eval {
            outcome: RouteOutcome {
                target: Some("work".into()),
                rule: Some("r1".into()),
                node: None,
                dns: Some("default".into()),
            },
            node,
            missing: Vec::new(),
        };
        let before = e(NodeEval::Known(service.pinned_node.clone().unwrap()));
        let after = e(NodeEval::Dynamic("work".into()));
        let item = judge(&service, &before, &after);
        assert_eq!(item.status, ProtectionStatus::Unknown);
        assert_eq!(item.missing.len(), 1);
    }

    #[test]
    fn edge_overall_takes_the_most_severe_and_is_deterministic() {
        let s = sample("work.example", Some("192.0.2.1"), Some("internal"));
        let rules = r#"[{"id":"r1","kind":"domain","value":"work.example","route":"work"}]"#;
        let b = kit_side(&side(rules, "direct", Some("internal"), None), &s);
        let a = kit_side(&side("[]", "direct", Some("internal"), None), &s);
        let ok = judge(&svc(&["work"], &[], None), &b, &b);
        let changed = judge(&svc(&["work", "direct"], &[], None), &b, &a);
        let blocked = judge(&svc(&["work"], &[], None), &b, &a);
        assert_eq!(overall(&[]), ProtectionStatus::Unchanged);
        assert_eq!(
            overall(&[ok.clone(), changed.clone()]),
            ProtectionStatus::Changed
        );
        assert_eq!(
            overall(&[ok.clone(), blocked.clone(), changed]),
            ProtectionStatus::Block
        );
        assert_eq!(judge(&svc(&["work"], &[], None), &b, &a), blocked);
    }

    #[test]
    fn dns_patterns_follow_the_engine() {
        assert!(dns_pattern_matches("+.corp.example", "corp.example"));
        assert!(dns_pattern_matches("+.corp.example", "a.corp.example"));
        assert!(!dns_pattern_matches("*.corp.example", "corp.example"));
        assert!(dns_pattern_matches("*.corp.example", "A.Corp.Example"));
        assert!(!dns_pattern_matches("corp.example", "xcorp.example"));
        assert!(dns_allowed(
            "10.0.0.1, 10.0.0.2",
            &["10.0.0.2".into(), "10.0.0.1".into()]
        ));
        assert!(!dns_allowed("10.0.0.1, 8.8.8.8", &["10.0.0.1".into()]));
        assert!(dns_allowed(DNS_NONE, &["10.0.0.1".into()]));
    }
}

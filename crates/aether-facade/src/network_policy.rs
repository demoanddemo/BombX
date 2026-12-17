//! Per-network policies (M4.14 T5, ADR-0019): stored as JSON in the
//! `settings` table, resolved against the effective profile and compiled into
//! `runtime.bin` (schema 4). The data plane applies them on Wi-Fi changes.

use aether_ir::{ImportExtras, IrNetworkMatch, ProfileIR};
use aether_runtime::GroupMember;
use aether_runtime::{NetworkMatch as RtMatch, NetworkMode as RtMode, RuntimeNetworkPolicy};
use aether_storage::Storage;

use crate::{
    AetherError, ErrorCode, NetworkMatch, NetworkPolicy, NetworkRouteMode, NetworkSelection,
};

const KEY: &str = "network_policies";
/// More than this many policies is a mistake, not a use case.
pub const MAX_POLICIES: usize = 64;

#[derive(serde::Serialize, serde::Deserialize)]
struct Stored {
    id: String,
    name: String,
    enabled: bool,
    matcher: NetworkMatch,
    mode: Option<NetworkRouteMode>,
    selections: Vec<NetworkSelection>,
    disconnect_vpn: bool,
}

fn storage_err(e: impl std::fmt::Display) -> AetherError {
    AetherError::new(ErrorCode::InternalError, e.to_string(), false)
}

fn invalid(msg: impl Into<String>) -> AetherError {
    AetherError::new(ErrorCode::InvalidArgument, msg, false)
}

/// Stored policies, in order. A corrupt value reads as none.
#[must_use]
pub fn load(store: &Storage) -> Vec<NetworkPolicy> {
    let Some(text) = store.get_setting(KEY).ok().flatten() else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<Stored>>(&text)
        .unwrap_or_default()
        .into_iter()
        .map(|s| NetworkPolicy {
            id: s.id,
            name: s.name,
            enabled: s.enabled,
            matcher: s.matcher,
            mode: s.mode,
            selections: s.selections,
            disconnect_vpn: s.disconnect_vpn,
            issues: Vec::new(),
        })
        .collect()
}

pub fn store_all(store: &Storage, policies: &[NetworkPolicy]) -> Result<(), AetherError> {
    let stored: Vec<Stored> = policies
        .iter()
        .map(|p| Stored {
            id: p.id.clone(),
            name: p.name.clone(),
            enabled: p.enabled,
            matcher: p.matcher.clone(),
            mode: p.mode.clone(),
            selections: p.selections.clone(),
            disconnect_vpn: p.disconnect_vpn,
        })
        .collect();
    let text = serde_json::to_string(&stored).map_err(storage_err)?;
    store.set_setting(KEY, &text).map_err(storage_err)
}

/// Default display name for a matcher.
#[must_use]
pub fn default_name(m: &NetworkMatch) -> String {
    match m {
        NetworkMatch::Wifi { ssid } => format!("Wi-Fi「{ssid}」"),
        NetworkMatch::AnyWifi => "任意 Wi-Fi".to_string(),
        NetworkMatch::Cellular => "蜂窝网络".to_string(),
    }
}

/// Validates and normalizes a policy before it is saved.
pub fn normalize(mut p: NetworkPolicy) -> Result<NetworkPolicy, AetherError> {
    if let NetworkMatch::Wifi { ssid } = &mut p.matcher {
        *ssid = ssid.trim().to_string();
        if ssid.is_empty() {
            return Err(invalid("请填写 Wi-Fi 名称"));
        }
    }
    if p.disconnect_vpn && !matches!(p.matcher, NetworkMatch::Wifi { .. }) {
        return Err(invalid("只有指定名称的 Wi-Fi 能设为断开 VPN"));
    }
    if let Some(NetworkRouteMode::Global { group }) = &mut p.mode {
        *group = group.trim().to_string();
        if group.is_empty() {
            return Err(invalid("全局模式需要选一个策略组"));
        }
    }
    p.selections
        .retain(|s| !s.group.trim().is_empty() && !s.target.trim().is_empty());
    for s in &mut p.selections {
        s.group = s.group.trim().to_string();
        s.target = s.target.trim().to_string();
    }
    if !p.disconnect_vpn && p.mode.is_none() && p.selections.is_empty() {
        return Err(invalid(
            "这条规则什么也没改：请选模式、策略组选择或断开 VPN",
        ));
    }
    p.name = p.name.trim().to_string();
    if p.name.is_empty() {
        p.name = default_name(&p.matcher);
    }
    p.issues.clear();
    Ok(p)
}

fn group_id(profile: &ProfileIR, name: &str) -> Option<String> {
    profile
        .groups
        .iter()
        .find(|g| g.name == name || g.id == name)
        .or_else(|| {
            profile
                .groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case(name))
        })
        .map(|g| g.id.clone())
}

/// What a selection target resolves to: a node id, a group id or `DIRECT`.
fn target_id(profile: &ProfileIR, name: &str) -> Option<String> {
    if name.eq_ignore_ascii_case("DIRECT") {
        return Some("DIRECT".to_string());
    }
    profile
        .nodes
        .iter()
        .find(|n| n.name == name || n.id == name)
        .map(|n| n.id.clone())
        .or_else(|| group_id(profile, name))
}

/// Resolves one policy against `profile`. Missing groups / targets are
/// dropped and described in the returned issues.
fn resolve_one(profile: &ProfileIR, p: &NetworkPolicy) -> (RuntimeNetworkPolicy, Vec<String>) {
    let mut issues = Vec::new();
    let matcher = match &p.matcher {
        NetworkMatch::Wifi { ssid } => RtMatch::Wifi(ssid.clone()),
        NetworkMatch::AnyWifi => RtMatch::AnyWifi,
        NetworkMatch::Cellular => RtMatch::Cellular,
    };
    let mode = match &p.mode {
        None => None,
        Some(NetworkRouteMode::Rule) => Some(RtMode::Rule),
        Some(NetworkRouteMode::Direct) => Some(RtMode::Direct),
        Some(NetworkRouteMode::Global { group }) => match group_id(profile, group) {
            Some(id) => Some(RtMode::Global(id)),
            None => {
                issues.push(format!("找不到策略组「{group}」，全局模式不生效"));
                None
            }
        },
    };
    let mut selections = Vec::new();
    for s in &p.selections {
        let Some(gid) = group_id(profile, &s.group) else {
            issues.push(format!("找不到策略组「{}」", s.group));
            continue;
        };
        let Some(tid) = target_id(profile, &s.target) else {
            issues.push(format!("策略组「{}」里没有「{}」", s.group, s.target));
            continue;
        };
        // A selection must name a member of the group.
        let member = profile
            .groups
            .iter()
            .find(|g| g.id == gid)
            .is_some_and(|g| {
                g.members.iter().any(|m| match m {
                    GroupMember::Node(id) | GroupMember::Group(id) => *id == tid,
                    GroupMember::BuiltIn(b) => {
                        tid == "DIRECT" && *b == aether_runtime::BuiltInTarget::Direct
                    }
                })
            });
        if !member {
            issues.push(format!("策略组「{}」里没有「{}」", s.group, s.target));
            continue;
        }
        selections.push((gid, tid));
    }
    (
        RuntimeNetworkPolicy {
            name: p.name.clone(),
            matcher,
            mode,
            selections,
        },
        issues,
    )
}

/// The policies compiled into `runtime.bin`: enabled, and with something
/// left to change after resolution. VPN-off-only policies are left to the
/// system (on-demand rules).
#[must_use]
pub fn compile(profile: &ProfileIR, policies: &[NetworkPolicy]) -> Vec<RuntimeNetworkPolicy> {
    policies
        .iter()
        .filter(|p| p.enabled && !p.disconnect_vpn)
        .map(|p| resolve_one(profile, p).0)
        .filter(|r| r.mode.is_some() || !r.selections.is_empty())
        .collect()
}

/// Fills `issues` for display.
pub fn annotate(profile: Option<&ProfileIR>, policies: &mut [NetworkPolicy]) {
    for p in policies {
        p.issues = match profile {
            Some(profile) if !p.disconnect_vpn => resolve_one(profile, p).1,
            _ => Vec::new(),
        };
    }
}

/// Wi-Fi names on which the VPN should be off (enabled policies only).
#[must_use]
pub fn vpn_off_ssids(policies: &[NetworkPolicy]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in policies {
        if let (true, true, NetworkMatch::Wifi { ssid }) = (p.enabled, p.disconnect_vpn, &p.matcher)
            && !out.contains(ssid)
        {
            out.push(ssid.clone());
        }
    }
    out
}

/// Adds the policies an import carried (Quantumult X `ssid` policies) unless
/// an equal matcher + selection is already stored. Returns how many were added.
pub fn merge_imported(store: &Storage, extras: &ImportExtras) -> Result<u32, AetherError> {
    if extras.network_policies.is_empty() {
        return Ok(0);
    }
    let mut all = load(store);
    let mut added = 0u32;
    for ip in &extras.network_policies {
        let matcher = match &ip.matcher {
            IrNetworkMatch::Wifi(ssid) => NetworkMatch::Wifi { ssid: ssid.clone() },
            IrNetworkMatch::AnyWifi => NetworkMatch::AnyWifi,
            IrNetworkMatch::Cellular => NetworkMatch::Cellular,
        };
        let sel = NetworkSelection {
            group: ip.group.clone(),
            target: ip.member.clone(),
        };
        // One policy per matcher: selections of the same network go together.
        if let Some(existing) = all
            .iter_mut()
            .find(|p| p.matcher == matcher && !p.disconnect_vpn)
        {
            if existing.selections.iter().any(|s| s.group == sel.group) {
                continue;
            }
            existing.selections.push(sel);
            added += 1;
            continue;
        }
        if all.len() >= MAX_POLICIES {
            break;
        }
        all.push(NetworkPolicy {
            id: new_id(&all),
            name: default_name(&matcher),
            enabled: true,
            matcher,
            mode: None,
            selections: vec![sel],
            disconnect_vpn: false,
            issues: Vec::new(),
        });
        added += 1;
    }
    if added > 0 {
        store_all(store, &all)?;
    }
    Ok(added)
}

/// A new id unique among `existing`.
#[must_use]
pub fn new_id(existing: &[NetworkPolicy]) -> String {
    let mut n = existing.len() + 1;
    loop {
        let id = format!("np-{n}");
        if !existing.iter().any(|p| p.id == id) {
            return id;
        }
        n += 1;
    }
}

fn network_label(kind: &str, ssid: Option<&str>) -> String {
    match (kind, ssid) {
        (_, Some(name)) => format!("Wi-Fi「{name}」"),
        ("cellular", None) => "蜂窝网络".to_string(),
        ("wifi", None) => "Wi-Fi".to_string(),
        _ => "Wi-Fi 或有线".to_string(),
    }
}

/// Reads `shared/state/network_history.json` written by the tunnel (Q34).
pub(crate) fn history(shared_dir: &std::path::Path) -> crate::NetworkHistoryView {
    use aether_runtime::network_history::{NETWORK_HISTORY_FILE, NetworkHistoryFile};
    let file: NetworkHistoryFile = std::fs::read(shared_dir.join(NETWORK_HISTORY_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let cur = file.current.as_ref();
    crate::NetworkHistoryView {
        current_network: cur.map(|c| network_label(&c.kind, c.ssid.as_deref())),
        current_wifi: cur.and_then(|c| c.ssid.clone()),
        active_policy: cur.and_then(|c| c.policy.clone()),
        since_ms: cur.map_or(0, |c| c.since_ms),
        recent_wifi: file
            .wifi
            .into_iter()
            .map(|w| crate::SeenWifiView {
                ssid: w.ssid,
                last_seen_ms: w.last_seen_ms,
                times: w.times,
            })
            .collect(),
        events: file
            .events
            .into_iter()
            .map(|e| crate::NetworkEventView {
                t_ms: e.t_ms,
                is_policy_change: e.kind == "policy",
                network: network_label(&e.network_kind, e.ssid.as_deref()),
                ssid: e.ssid,
                policy: e.policy,
            })
            .collect(),
    }
}

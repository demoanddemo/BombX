//! Smart group settings kept by the control plane (M4.12, ADR-0017):
//! one-tap upgrades of `url-test` / `fallback` groups and per-site pins
//! inside smart groups (spec S5). Both live in the `settings` table and are
//! applied to the profile right before `runtime.bin` is compiled, so they
//! survive subscription updates.

use aether_ir::{IrSmartConfig, ProfileIR};
use aether_runtime::{GroupStrategy, RuntimeSmartPin};
use aether_storage::Storage;

use crate::{AetherError, ErrorCode};

const UPGRADED_KEY: &str = "smart_upgraded_groups";
const PINS_KEY: &str = "smart_site_pins";

/// A site pinned to a node inside a smart group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartSitePin {
    pub group: String,
    pub site: String,
    pub node_name: String,
    pub strict: bool,
}

fn storage_err(e: impl std::fmt::Display) -> AetherError {
    AetherError::new(ErrorCode::InternalError, e.to_string(), false)
}

fn invalid(msg: impl Into<String>) -> AetherError {
    AetherError::new(ErrorCode::InvalidArgument, msg, false)
}

/// Group names upgraded to smart.
#[must_use]
pub fn upgraded_groups(store: &Storage) -> Vec<String> {
    store
        .get_setting(UPGRADED_KEY)
        .ok()
        .flatten()
        .map(|s| {
            s.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn save_upgraded(store: &Storage, names: &[String]) -> Result<(), AetherError> {
    store
        .set_setting(UPGRADED_KEY, &names.join("\n"))
        .map_err(storage_err)
}

/// Whether a group can be upgraded: an automatic group without smart settings.
#[must_use]
pub fn can_upgrade(strategy: GroupStrategy, has_smart: bool) -> bool {
    !has_smart && matches!(strategy, GroupStrategy::SmartAuto | GroupStrategy::Fallback)
}

/// Groups of `profile` that could be upgraded and are not yet.
#[must_use]
pub fn upgrade_candidates(store: Option<&Storage>, profile: &ProfileIR) -> Vec<String> {
    let done = store.map(upgraded_groups).unwrap_or_default();
    profile
        .groups
        .iter()
        .filter(|g| can_upgrade(g.strategy, g.smart.is_some()) && !done.contains(&g.name))
        .map(|g| g.name.clone())
        .collect()
}

/// Upgrades `group` (looked up by name or id in `profile`) to smart.
pub fn upgrade(store: &Storage, profile: &ProfileIR, group: &str) -> Result<String, AetherError> {
    let g = profile
        .groups
        .iter()
        .find(|g| g.name == group || g.id == group)
        .ok_or_else(|| invalid(format!("group '{group}' does not exist")))?;
    if g.smart.is_some() {
        return Ok(g.name.clone());
    }
    if !can_upgrade(g.strategy, false) {
        return Err(invalid(format!(
            "group '{}' is not an automatic (url-test / fallback) group",
            g.name
        )));
    }
    let mut names = upgraded_groups(store);
    if !names.contains(&g.name) {
        names.push(g.name.clone());
        save_upgraded(store, &names)?;
    }
    Ok(g.name.clone())
}

/// Undoes an upgrade (the group goes back to its imported behaviour).
pub fn revert(store: &Storage, group: &str) -> Result<(), AetherError> {
    let mut names = upgraded_groups(store);
    names.retain(|n| n != group);
    save_upgraded(store, &names)
}

/// Normalised site key for a pin: a bare lowercase host or service key.
#[must_use]
pub fn normalize_site(raw: &str) -> String {
    let s = raw.trim();
    if s.starts_with('@') {
        return s.to_ascii_lowercase();
    }
    crate::smart_explain::normalize_domain(s)
}

/// All smart site pins.
#[must_use]
pub fn list_pins(store: &Storage) -> Vec<SmartSitePin> {
    let Ok(Some(raw)) = store.get_setting(PINS_KEY) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| {
            let mut p = line.split('\t');
            let group = p.next()?.to_string();
            let site = p.next()?.to_string();
            let node_name = p.next()?.to_string();
            let strict = p.next() == Some("1");
            (!group.is_empty() && !site.is_empty() && !node_name.is_empty()).then_some(
                SmartSitePin {
                    group,
                    site,
                    node_name,
                    strict,
                },
            )
        })
        .collect()
}

fn save_pins(store: &Storage, pins: &[SmartSitePin]) -> Result<(), AetherError> {
    let raw: Vec<String> = pins
        .iter()
        .map(|p| {
            format!(
                "{}\t{}\t{}\t{}",
                p.group,
                p.site,
                p.node_name,
                if p.strict { "1" } else { "0" }
            )
        })
        .collect();
    store
        .set_setting(PINS_KEY, &raw.join("\n"))
        .map_err(storage_err)
}

/// Pins `site` to `node` in `group` (replaces an existing pin for the site).
pub fn pin(
    store: &Storage,
    group: &str,
    site: &str,
    node_name: &str,
    strict: bool,
) -> Result<SmartSitePin, AetherError> {
    let site = normalize_site(site);
    if site.is_empty() || group.trim().is_empty() || node_name.trim().is_empty() {
        return Err(invalid("group, site and node must not be empty"));
    }
    if [group, &site, node_name]
        .iter()
        .any(|s| s.contains(['\t', '\n']))
    {
        return Err(invalid("names must not contain tabs or line breaks"));
    }
    let mut pins = list_pins(store);
    pins.retain(|p| !(p.group == group && p.site == site));
    let entry = SmartSitePin {
        group: group.to_string(),
        site,
        node_name: node_name.to_string(),
        strict,
    };
    pins.push(entry.clone());
    save_pins(store, &pins)?;
    Ok(entry)
}

/// Removes the pin of `site` in `group`.
pub fn unpin(store: &Storage, group: &str, site: &str) -> Result<(), AetherError> {
    let site = normalize_site(site);
    let mut pins = list_pins(store);
    pins.retain(|p| !(p.group == group && p.site == site));
    save_pins(store, &pins)
}

/// Applies upgrades and pins to `profile` before compiling `runtime.bin`.
pub fn apply(store: &Storage, profile: &mut ProfileIR) {
    let upgraded = upgraded_groups(store);
    let pins = list_pins(store);
    let nodes: Vec<(String, String)> = profile
        .nodes
        .iter()
        .map(|n| (n.id.clone(), n.name.clone()))
        .collect();
    for g in &mut profile.groups {
        if g.smart.is_none() && upgraded.contains(&g.name) && can_upgrade(g.strategy, false) {
            g.strategy = GroupStrategy::SmartAuto;
            g.smart = Some(IrSmartConfig::default());
        }
        let Some(cfg) = g.smart.as_mut() else {
            continue;
        };
        for p in pins.iter().filter(|p| p.group == g.name || p.group == g.id) {
            let Some((id, _)) = nodes
                .iter()
                .find(|(id, name)| *name == p.node_name || *id == p.node_name)
            else {
                continue;
            };
            cfg.config.pins.retain(|x| x.site != p.site);
            cfg.config.pins.push(RuntimeSmartPin {
                site: p.site.clone(),
                node_id: id.clone(),
                strict: p.strict,
            });
        }
    }
}

//! Per-network overrides (M4.14 T6, ADR-0019).
//!
//! The shell reports the current network (`notify_network_changed` says
//! Wi-Fi or cellular, `notify_wifi` the Wi-Fi name). The first policy of the
//! current generation that matches decides, for new connections only:
//! - a forced mode: everything DIRECT, or everything to one group;
//! - group selections laid over the manual ones in [`SelectionStore`].
//!
//! Evaluation is lazy: the route entry asks [`NetworkPolicyState::apply`],
//! which re-evaluates only when the network or the generation changed (one
//! read lock otherwise). Existing connections are never touched.

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

use aether_runtime::{NetworkMatch, NetworkMode, RuntimeNetworkPolicy, RuntimeProfile};

use crate::generation::{LoadedGeneration, SelectionStore};

/// What the current network policy forces at route entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeOverride {
    /// Every new connection goes DIRECT.
    Direct,
    /// Every new connection goes to the group at this index.
    Global(u32),
}

/// The policy in effect, as seen by the route entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveOverride {
    /// Policy name, for the decision chain ("Wi-Fi 规则「名」").
    pub name: String,
    pub mode: Option<ModeOverride>,
}

impl ActiveOverride {
    /// Label put at the head of the decision chain.
    #[must_use]
    pub fn label(&self) -> String {
        format!("网络规则「{}」", self.name)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Network {
    /// `None` until the shell reported a path.
    cellular: Option<bool>,
    ssid: Option<String>,
}

#[derive(Debug, Default)]
struct Inner {
    network: Network,
    /// Bumped whenever `network` changes.
    epoch: u64,
    /// `(generation, epoch)` the cached result belongs to.
    evaluated: Option<(u64, u64)>,
    active: Option<ActiveOverride>,
}

/// Current network and the override derived from it.
#[derive(Debug, Default)]
pub struct NetworkPolicyState {
    inner: RwLock<Inner>,
}

/// A change of the policy in effect, for the persistent log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySwitch {
    pub from: Option<String>,
    pub to: Option<String>,
}

type SwitchHook = Box<dyn Fn(&PolicySwitch) + Send + Sync>;
static SWITCH_HOOK: OnceLock<SwitchHook> = OnceLock::new();

/// Installs the callback told about policy switches (once per process; the
/// persistent log uses it). Called outside any lock.
pub fn set_switch_hook(hook: SwitchHook) {
    let _ = SWITCH_HOOK.set(hook);
}

impl NetworkPolicyState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The process-wide state the TUN pump and the local proxy consult.
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<NetworkPolicyState> = OnceLock::new();
        GLOBAL.get_or_init(Self::new)
    }

    fn update(&self, f: impl FnOnce(&mut Network)) {
        if let Ok(mut g) = self.inner.write() {
            let before = g.network.clone();
            f(&mut g.network);
            if g.network != before {
                g.epoch = g.epoch.wrapping_add(1);
            }
        }
    }

    /// Wi-Fi or cellular (from the path monitor). Leaving Wi-Fi forgets the SSID.
    pub fn set_cellular(&self, cellular: bool) {
        self.update(|n| {
            n.cellular = Some(cellular);
            if cellular {
                n.ssid = None;
            }
        });
    }

    /// The Wi-Fi name, `None` when unknown or not on Wi-Fi. A name implies Wi-Fi.
    pub fn set_wifi(&self, ssid: Option<String>) {
        let ssid = ssid.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        self.update(|n| {
            if ssid.is_some() {
                n.cellular = Some(false);
            }
            n.ssid = ssid;
        });
    }

    /// The override for new connections of `loaded`. Refreshes the selection
    /// overlay in `selections` when the result changes.
    pub fn apply(
        &self,
        loaded: &LoadedGeneration,
        selections: &SelectionStore,
    ) -> Option<ActiveOverride> {
        if let Ok(g) = self.inner.read() {
            let key = (loaded.generation, g.epoch);
            if g.evaluated == Some(key) {
                if selections.overlay_key() != Some(key) {
                    // Another store asked first: give this one the same overlay.
                    let overlay = first_match(&loaded.profile.network_policies, &g.network)
                        .map(|p| resolve(&loaded.profile, p).1)
                        .unwrap_or_default();
                    selections.set_overlay(key, overlay);
                }
                return g.active.clone();
            }
        }
        let (switch, active) = {
            let Ok(mut g) = self.inner.write() else {
                return None;
            };
            let key = (loaded.generation, g.epoch);
            let hit = first_match(&loaded.profile.network_policies, &g.network);
            let (active, overlay) = match hit {
                Some(p) => {
                    let (a, o) = resolve(&loaded.profile, p);
                    (Some(a), o)
                }
                None => (None, HashMap::new()),
            };
            selections.set_overlay(key, overlay);
            let from = g.active.as_ref().map(|a| a.name.clone());
            let to = active.as_ref().map(|a| a.name.clone());
            g.evaluated = Some(key);
            g.active = active.clone();
            ((from != to).then_some(PolicySwitch { from, to }), active)
        };
        if let (Some(sw), Some(hook)) = (switch, SWITCH_HOOK.get()) {
            hook(&sw);
        }
        active
    }

    /// Name of the policy last applied, if any (status display).
    #[must_use]
    pub fn active_name(&self) -> Option<String> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.active.as_ref().map(|a| a.name.clone()))
    }
}

fn matches(m: &NetworkMatch, n: &Network) -> bool {
    match m {
        NetworkMatch::Cellular => n.cellular == Some(true),
        NetworkMatch::AnyWifi => n.cellular == Some(false),
        NetworkMatch::Wifi(ssid) => n.cellular == Some(false) && n.ssid.as_deref() == Some(ssid),
    }
}

fn first_match<'a>(
    policies: &'a [RuntimeNetworkPolicy],
    n: &Network,
) -> Option<&'a RuntimeNetworkPolicy> {
    policies.iter().find(|p| matches(&p.matcher, n))
}

fn resolve(
    profile: &RuntimeProfile,
    p: &RuntimeNetworkPolicy,
) -> (ActiveOverride, HashMap<String, String>) {
    let mode = match &p.mode {
        None | Some(NetworkMode::Rule) => None,
        Some(NetworkMode::Direct) => Some(ModeOverride::Direct),
        Some(NetworkMode::Global(gid)) => profile
            .groups
            .iter()
            .position(|g| g.id == *gid)
            .and_then(|i| u32::try_from(i).ok())
            .map(ModeOverride::Global),
    };
    let overlay = p.selections.iter().cloned().collect();
    (
        ActiveOverride {
            name: p.name.clone(),
            mode,
        },
        overlay,
    )
}

//! The data plane's single [`SmartCore`]: installed per generation, fed by
//! [`super::outbound::SmartGroupOutbound`], persisted to
//! `shared/state/smart_stats.bin` (ADR-0017 §3) and driven by platform events.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use aether_runtime::{GroupMember, GroupStrategy, RuntimeProfile};

use super::NetKind;
use super::clock::{Clock, SystemClock};
use super::core::{ProbeTask, SmartConfig, SmartCore};
use super::probe;
use super::stats::StatsTable;
use crate::generation::LoadedGeneration;
use crate::outbound::{Outbound, OutboundRegistry};

/// File name under `shared/state/`.
pub const STATS_FILE: &str = "smart_stats.bin";

struct Installed {
    generation: u64,
    registry: Arc<OutboundRegistry>,
    /// node id -> (server, port, display name)
    nodes: std::collections::HashMap<String, (String, u16, String)>,
    /// group id -> smart
    smart_groups: std::collections::HashSet<String>,
}

/// Process-wide smart routing state.
pub struct SmartRuntime {
    core: Mutex<SmartCore>,
    installed: Mutex<Option<Installed>>,
    stats_path: Mutex<Option<PathBuf>>,
    clock: Arc<dyn Clock>,
}

impl SmartRuntime {
    fn new() -> Self {
        Self {
            core: Mutex::new(SmartCore::new()),
            installed: Mutex::new(None),
            stats_path: Mutex::new(None),
            clock: Arc::new(SystemClock),
        }
    }

    /// The tunnel's instance.
    pub fn global() -> &'static SmartRuntime {
        static G: OnceLock<SmartRuntime> = OnceLock::new();
        G.get_or_init(SmartRuntime::new)
    }

    #[must_use]
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Runs `f` with the core locked (`None` if the lock is poisoned).
    pub fn with_core<R>(&self, f: impl FnOnce(&mut SmartCore) -> R) -> Option<R> {
        self.core.lock().ok().map(|mut c| f(&mut c))
    }

    /// Loads persisted stats from `shared_dir/state/` (once, at tunnel start).
    pub fn init_persistence(&self, shared_dir: &Path) {
        let path = shared_dir.join("state").join(STATS_FILE);
        let stats = std::fs::read(&path)
            .map(|b| StatsTable::decode(&b))
            .unwrap_or_default();
        let now = self.now_ms();
        if let Ok(mut c) = self.core.lock() {
            *c = SmartCore::with_stats(
                if stats.is_empty() {
                    StatsTable::new()
                } else {
                    stats
                },
                now,
            );
        }
        if let Ok(mut p) = self.stats_path.lock() {
            *p = Some(path);
        }
        if let Ok(mut i) = self.installed.lock() {
            *i = None;
        }
    }

    /// Smart config of a runtime group (ADR-0017 §2; `runtime.bin` v3 adds
    /// the full settings, older fields map here).
    fn config_for(g: &aether_runtime::RuntimeGroup) -> Option<SmartConfig> {
        let rc = g.smart.as_ref()?;
        Some(smart_config_from_runtime(g.test_url.as_deref(), rc))
    }

    /// Installs the smart groups of `loaded` if it is a new generation.
    pub fn ensure_installed(&self, loaded: &LoadedGeneration) {
        if let Ok(i) = self.installed.lock()
            && i.as_ref()
                .is_some_and(|i| i.generation == loaded.generation)
        {
            return;
        }
        let registry = Arc::new(OutboundRegistry::from_runtime_profile(&loaded.profile));
        self.install_profile(loaded.generation, &loaded.profile, registry);
    }

    /// Installs a profile with an already-built registry.
    pub fn install_profile(
        &self,
        generation: u64,
        profile: &RuntimeProfile,
        registry: Arc<OutboundRegistry>,
    ) {
        let mut groups = Vec::new();
        for g in &profile.groups {
            if g.strategy != GroupStrategy::SmartAuto {
                continue;
            }
            // Classic url-test groups (`smart: None`) keep their behaviour.
            let Some(cfg) = Self::config_for(g) else {
                continue;
            };
            let members: Vec<String> = g
                .members
                .iter()
                .filter_map(|m| match m {
                    GroupMember::Node(id) if registry.get(id).is_some() => Some(id.clone()),
                    _ => None,
                })
                .collect();
            if members.is_empty() {
                continue;
            }
            groups.push((g.id.clone(), members, cfg));
        }
        let nodes = profile
            .nodes
            .iter()
            .map(|n| (n.id.clone(), (n.server.clone(), n.port, n.name.clone())))
            .collect();
        self.install_raw(generation, registry, nodes, groups);
    }

    /// Installs smart groups directly (`nodes`: id -> (server, port, name)).
    /// Used by [`Self::install_profile`] and by tests with mock outbounds.
    pub fn install_raw(
        &self,
        generation: u64,
        registry: Arc<OutboundRegistry>,
        nodes: std::collections::HashMap<String, (String, u16, String)>,
        groups: Vec<(String, Vec<String>, SmartConfig)>,
    ) {
        let smart_groups = groups.iter().map(|g| g.0.clone()).collect();
        if let Ok(mut c) = self.core.lock() {
            c.set_groups(groups);
        }
        if let Ok(mut i) = self.installed.lock() {
            *i = Some(Installed {
                generation,
                registry,
                nodes,
                smart_groups,
            });
        }
    }

    #[must_use]
    pub fn is_smart_group(&self, group_id: &str) -> bool {
        self.installed.lock().ok().is_some_and(|i| {
            i.as_ref()
                .is_some_and(|i| i.smart_groups.contains(group_id))
        })
    }

    /// Outbound of a node of the installed generation.
    #[must_use]
    pub fn outbound(&self, node: &str) -> Option<Arc<dyn Outbound>> {
        self.installed.lock().ok()?.as_ref()?.registry.get(node)
    }

    /// Display name of a node.
    #[must_use]
    pub fn node_name(&self, node: &str) -> String {
        self.installed
            .lock()
            .ok()
            .and_then(|i| {
                i.as_ref()
                    .and_then(|i| i.nodes.get(node).map(|n| n.2.clone()))
            })
            .unwrap_or_else(|| node.to_string())
    }

    fn node_server(&self, node: &str) -> Option<(String, u16)> {
        let i = self.installed.lock().ok()?;
        i.as_ref()?.nodes.get(node).map(|n| (n.0.clone(), n.1))
    }

    /// Runs probe tasks in the background and reports the results.
    pub fn spawn_probes(&'static self, tasks: Vec<ProbeTask>) {
        if tasks.is_empty() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        for t in tasks {
            let (Some(ob), Some((server, port))) =
                (self.outbound(&t.node), self.node_server(&t.node))
            else {
                continue;
            };
            handle.spawn(async move {
                let r = probe::probe(&ob, &server, port, &t.test_url).await;
                let now = self.now_ms();
                self.with_core(|c| c.record_probe(&t.node, r.ok(), r.handshake_ms, r.full_ms, now));
            });
        }
    }

    /// Manual probe of one node (unlimited budget): returns the result.
    pub async fn probe_node(
        &'static self,
        node: &str,
        test_url: Option<&str>,
    ) -> Option<probe::ProbeResult> {
        let ob = self.outbound(node)?;
        let (server, port) = self.node_server(node)?;
        let url =
            test_url.map_or_else(|| super::core::DEFAULT_TEST_URL.to_string(), str::to_string);
        let r = probe::probe(&ob, &server, port, &url).await;
        let now = self.now_ms();
        self.with_core(|c| c.record_probe(node, r.ok(), r.handshake_ms, r.full_ms, now));
        Some(r)
    }

    /// Writes stats if due (or `force`), off the async threads.
    pub fn maybe_flush(&self, force: bool) {
        let now = self.now_ms();
        let bytes = self
            .with_core(|c| (force || c.flush_due(now)).then(|| c.take_flush(now)))
            .flatten();
        let Some(bytes) = bytes else { return };
        let Some(path) = self.stats_path.lock().ok().and_then(|p| p.clone()) else {
            return;
        };
        let write = move || {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let tmp = path.with_extension("bin.tmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn_blocking(write);
            }
            Err(_) => write(),
        }
    }

    /// User traffic: run any probes it unlocks and flush if due.
    pub fn note_traffic(&'static self) {
        let now = self.now_ms();
        let tasks = self.with_core(|c| c.note_traffic(now)).unwrap_or_default();
        self.spawn_probes(tasks);
        self.maybe_flush(false);
    }

    // --- Control-plane requests (IPC v1.4) ---

    /// Answers the smart-routing IPC requests; `None` for any other request.
    pub async fn handle_ipc(
        &'static self,
        req: &aether_ipc::IpcRequest,
    ) -> Option<aether_ipc::IpcResponse> {
        use aether_ipc::{IpcRequest, IpcResponse, IpcSmartChoice, IpcSmartGroupStatus};
        match req {
            IpcRequest::GetSmartStatus { group_id } => {
                let now = self.now_ms();
                let groups = self
                    .with_core(|c| {
                        c.group_ids()
                            .into_iter()
                            .filter(|g| group_id.as_ref().is_none_or(|want| want == g))
                            .filter_map(|g| c.group_status(&g, now))
                            .map(|st| IpcSmartGroupStatus {
                                group_id: st.group,
                                choices: st
                                    .choices
                                    .into_iter()
                                    .take(aether_ipc::SMART_STATUS_CHOICES_MAX)
                                    .map(|(site_key, node_id)| IpcSmartChoice { site_key, node_id })
                                    .collect(),
                                nodes: st.nodes.iter().map(node_stats_to_ipc).collect(),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Some(IpcResponse::SmartStatus { groups })
            }
            IpcRequest::GetNodeStats { node_id, site } => {
                let now = self.now_ms();
                let known = self.outbound(node_id).is_some();
                let stats = known
                    .then(|| {
                        self.with_core(|c| {
                            node_stats_to_ipc(&c.node_summary(node_id, site.as_deref(), now))
                        })
                    })
                    .flatten();
                Some(IpcResponse::NodeStats { stats })
            }
            IpcRequest::ProbeNode { node_id, test_url } => {
                let r = self
                    .probe_node(node_id, test_url.as_deref())
                    .await
                    .unwrap_or_default();
                Some(IpcResponse::ProbeResult {
                    node_id: node_id.clone(),
                    handshake_ms: r.handshake_ms,
                    full_ms: r.full_ms,
                })
            }
            _ => None,
        }
    }

    // --- Platform events (S7) ---

    pub fn network_changed(&'static self, net: NetKind) {
        let now = self.now_ms();
        let tasks = self
            .with_core(|c| c.on_network_change(net, now))
            .unwrap_or_default();
        crate::transport::h2pool::H2Pool::global().close_idle();
        self.spawn_probes(tasks);
    }

    pub fn sleep(&self) {
        let now = self.now_ms();
        self.with_core(|c| c.sleep(now));
        self.maybe_flush(true);
    }

    pub fn wake(&'static self) {
        let now = self.now_ms();
        let tasks = self.with_core(|c| c.wake(now)).unwrap_or_default();
        if !tasks.is_empty() {
            crate::transport::h2pool::H2Pool::global().close_idle();
        }
        self.spawn_probes(tasks);
    }

    pub fn set_power(&self, low_power: bool, low_data: bool) {
        self.with_core(|c| c.set_power(low_power, low_data));
    }
}

/// Wire form of a node summary.
#[must_use]
pub fn node_stats_to_ipc(n: &super::core::NodeSummary) -> aether_ipc::IpcSmartNodeStats {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let ms = |v: f64| {
        if v.is_finite() {
            v.clamp(0.0, f64::from(u32::MAX - 1)).round() as u32
        } else {
            u32::MAX
        }
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let permille = (n.success_rate.clamp(0.0, 1.0) * 1000.0).round() as u16;
    aether_ipc::IpcSmartNodeStats {
        node_id: n.node.clone(),
        health: n.health.as_str().to_string(),
        cost: ms(n.cost),
        connect_ms: n.connect_ms.map_or(u32::MAX, ms),
        ttfb_ms: n.ttfb_ms.map_or(u32::MAX, ms),
        success_permille: permille,
        samples: n.samples,
        last_sample_ms: n.last_sample_ms,
    }
}

/// Engine settings from `runtime.bin` (ADR-0017 §2).
#[must_use]
pub fn smart_config_from_runtime(
    test_url: Option<&str>,
    rc: &aether_runtime::RuntimeSmartConfig,
) -> SmartConfig {
    use super::core::{PinMode, SmartPin};
    use super::site_key::SiteScope;
    let mut cfg = SmartConfig::default();
    if let Some(u) = test_url.filter(|u| !u.is_empty()) {
        cfg.test_url = u.to_string();
    }
    cfg.site_scope = match rc.site_scope {
        aether_runtime::SiteScope::Etld1 => SiteScope::Etld1,
        aether_runtime::SiteScope::Host => SiteScope::Host,
        aether_runtime::SiteScope::None => SiteScope::None,
    };
    cfg.site_groups = rc
        .site_groups
        .iter()
        .map(|g| (g.suffix.clone(), g.name.clone()))
        .collect();
    cfg.weights = rc
        .node_weights
        .iter()
        .filter(|w| w.weight_milli > 0)
        .map(|w| (w.node_id.clone(), f64::from(w.weight_milli) / 1000.0))
        .collect();
    cfg.switch_threshold = f64::from(rc.switch_threshold_pct.min(99)) / 100.0;
    cfg.min_dwell_ms = u64::from(rc.min_dwell_s) * 1000;
    cfg.failure_penalty_ms = f64::from(rc.failure_penalty_ms);
    cfg.max_retries = rc.max_retries;
    cfg.pins = rc
        .pins
        .iter()
        .map(|p| SmartPin {
            site: p.site.clone(),
            node: p.node_id.clone(),
            mode: if p.strict {
                PinMode::Strict
            } else {
                PinMode::Prefer
            },
        })
        .collect();
    cfg.notify_failover = rc.notify_failover;
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `RuntimeSmartConfig::default()` restates the spec defaults; they
    /// must equal `limits::SMART_*`.
    #[test]
    fn runtime_defaults_match_limits() {
        let cfg = smart_config_from_runtime(None, &aether_runtime::RuntimeSmartConfig::default());
        let def = SmartConfig::default();
        assert!((cfg.switch_threshold - def.switch_threshold).abs() < 1e-9);
        assert_eq!(cfg.min_dwell_ms, def.min_dwell_ms);
        assert!((cfg.failure_penalty_ms - def.failure_penalty_ms).abs() < 1e-9);
        assert_eq!(cfg.max_retries, def.max_retries);
        assert_eq!(cfg.test_url, def.test_url);
        assert_eq!(cfg.site_scope, def.site_scope);
    }
}

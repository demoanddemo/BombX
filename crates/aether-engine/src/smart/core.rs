//! `SmartCore`: selection, debounce, blame, probes and events (S3–S8).

use std::collections::{HashMap, VecDeque};

use super::NetKind;
use super::health::{Health, NodeHealth, Transition};
use super::retry::{FailPhase, connect_timeout_ms};
use super::scheduler::{self, Conditions, ProbeMode};
use super::score::{CostInput, cost};
use super::site_key::{NODE_WIDE, SiteScope, site_key};
use super::stats::{Sample, StatsTable};
use crate::limits;

/// Default probe URL (spec S10 / `test-url`).
pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
/// Fallback probe URL when the default is unreachable (provisional, Q17).
pub const FALLBACK_TEST_URL: &str = "http://cp.cloudflare.com/generate_204";

/// Pin mode (spec "固定节点").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PinMode {
    /// Always the pinned node; when it is dead, only report it.
    Strict,
    /// The pinned node while it works, otherwise the best one.
    #[default]
    Prefer,
}

/// A site pinned to a node. `site` is a domain suffix (`github.com` also
/// matches `api.github.com`) or a site key such as `@youtube`.
#[derive(Debug, Clone, PartialEq)]
pub struct SmartPin {
    pub site: String,
    pub node: String,
    pub mode: PinMode,
}

/// Per-group settings (`runtime.bin` `RuntimeSmartConfig`, ADR-0017 §2).
#[derive(Debug, Clone, PartialEq)]
pub struct SmartConfig {
    pub test_url: String,
    pub site_scope: SiteScope,
    /// User site groups `(domain suffix, group name)`.
    pub site_groups: Vec<(String, String)>,
    /// Node weight by node id (default 1).
    pub weights: Vec<(String, f64)>,
    pub switch_threshold: f64,
    pub min_dwell_ms: u64,
    pub failure_penalty_ms: f64,
    pub max_retries: u8,
    pub pins: Vec<SmartPin>,
    pub notify_failover: bool,
}

impl Default for SmartConfig {
    fn default() -> Self {
        Self {
            test_url: DEFAULT_TEST_URL.to_string(),
            site_scope: SiteScope::Etld1,
            site_groups: Vec::new(),
            weights: Vec::new(),
            switch_threshold: limits::SMART_SWITCH_THRESHOLD,
            min_dwell_ms: limits::SMART_MIN_DWELL_MS,
            failure_penalty_ms: limits::SMART_FAILURE_PENALTY_MS,
            max_retries: limits::SMART_MAX_RETRIES,
            pins: Vec::new(),
            notify_failover: false,
        }
    }
}

/// Why a node was chosen (decision record reason codes, S8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectReason {
    Best,
    Pinned,
    Failover,
    OnlyAvailable,
    AllDeadFallback,
    /// A node the site has not used yet, tried once (exploration).
    Explore,
}

impl SelectReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Best => "best",
            Self::Pinned => "pinned",
            Self::Failover => "failover",
            Self::OnlyAvailable => "only_available",
            Self::AllDeadFallback => "all_dead_fallback",
            Self::Explore => "explore",
        }
    }
}

/// One candidate as seen at selection time.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub node: String,
    /// Expected cost in ms (`INFINITY` = not selectable).
    pub cost: f64,
    pub health: Health,
    pub samples: u32,
    /// Latency (connect + first byte) of the stat used, ms.
    pub latency_ms: Option<f64>,
    /// Laplace success rate of the stat used.
    pub success_rate: f64,
}

/// Result of [`SmartCore::select`].
#[derive(Debug, Clone, PartialEq)]
pub struct Selection {
    pub group: String,
    pub site: String,
    /// Chosen node first, then the retry order (at most `1 + max_retries`).
    pub order: Vec<String>,
    pub reason: SelectReason,
    pub candidates: Vec<Candidate>,
    /// Adaptive connect timeout per node in `order`, ms.
    pub timeouts_ms: Vec<u64>,
}

/// Why a probe is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    Recovery,
    Refresh,
    NetworkChange,
    Manual,
}

/// An active probe the data plane should run and report back with
/// [`SmartCore::record_probe`].
#[derive(Debug, Clone, PartialEq)]
pub struct ProbeTask {
    pub node: String,
    pub test_url: String,
    pub kind: ProbeKind,
}

/// Events for the UI (IPC, bounded).
#[derive(Debug, Clone, PartialEq)]
pub enum SmartEvent {
    HealthChanged {
        node: String,
        from: Health,
        to: Health,
    },
    Failover {
        group: String,
        site: String,
        from: String,
        to: String,
        reason: SelectReason,
        /// Whether a user notification should be shown (group setting + 10 min throttle).
        notify: bool,
    },
}

const EVENT_CAP: usize = 64;

#[derive(Debug, Clone, Default)]
struct SiteChoice {
    node: String,
    last_switch_ms: u64,
    /// Current node failed: next selection switches immediately.
    failed: bool,
}

#[derive(Debug, Clone)]
struct Group {
    members: Vec<String>,
    cfg: SmartConfig,
    choices: HashMap<String, SiteChoice>,
    last_round_ms: Option<u64>,
    last_notify_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct RecentFailure {
    at_ms: u64,
    node: String,
    site: String,
    fed_to_health: bool,
}

/// Per-node summary for `smart_status` / `node_stats` (S10).
#[derive(Debug, Clone, PartialEq)]
pub struct NodeSummary {
    pub node: String,
    pub health: Health,
    pub cost: f64,
    pub connect_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub success_rate: f64,
    pub samples: u32,
    pub last_sample_ms: u64,
}

/// Status of one smart group.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupStatus {
    pub group: String,
    /// `(site, node)` choices currently remembered.
    pub choices: Vec<(String, String)>,
    pub nodes: Vec<NodeSummary>,
}

/// All smart-routing state of the tunnel.
#[derive(Debug, Default)]
pub struct SmartCore {
    stats: StatsTable,
    health: HashMap<String, NodeHealth>,
    groups: HashMap<String, Group>,
    recent_failures: VecDeque<RecentFailure>,
    /// Last success per site, any node (site-vs-node blame).
    site_success_ms: HashMap<String, u64>,
    events: VecDeque<SmartEvent>,
    conditions: Conditions,
    last_traffic_ms: Option<u64>,
    slept_at_ms: Option<u64>,
    dirty: bool,
    last_flush_ms: u64,
    /// Probes run so far, by kind (test and diagnostics counter).
    pub probes_sent: u64,
    /// Ordinary selections counted for exploration.
    explore_tick: u64,
    /// (group, site, node) explorations whose result is pending.
    exploring: VecDeque<(String, String, String)>,
}

impl SmartCore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            stats: StatsTable::new(),
            ..Self::default()
        }
    }

    /// Restores persisted statistics.
    #[must_use]
    pub fn with_stats(stats: StatsTable, now_ms: u64) -> Self {
        Self {
            stats,
            last_flush_ms: now_ms,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn stats(&self) -> &StatsTable {
        &self.stats
    }

    /// Installs the smart groups of a new generation. Choices of groups that
    /// keep their id survive.
    pub fn set_groups(&mut self, groups: Vec<(String, Vec<String>, SmartConfig)>) {
        let mut next = HashMap::new();
        for (id, members, cfg) in groups {
            let mut g = self.groups.remove(&id).unwrap_or(Group {
                members: Vec::new(),
                cfg: SmartConfig::default(),
                choices: HashMap::new(),
                last_round_ms: None,
                last_notify_ms: None,
            });
            g.choices.retain(|_, c| members.contains(&c.node));
            g.members = members;
            g.cfg = cfg;
            next.insert(id, g);
        }
        self.groups = next;
    }

    #[must_use]
    pub fn has_group(&self, group: &str) -> bool {
        self.groups.contains_key(group)
    }

    #[must_use]
    pub fn health_of(&self, node: &str) -> Health {
        self.health.get(node).map_or(Health::Healthy, |h| h.state)
    }

    fn push_event(&mut self, e: SmartEvent) {
        if self.events.len() >= EVENT_CAP {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn note_transition(&mut self, node: &str, t: Option<Transition>) {
        if let Some(t) = t {
            self.dirty = true;
            self.push_event(SmartEvent::HealthChanged {
                node: node.to_string(),
                from: t.from,
                to: t.to,
            });
        }
    }

    /// Takes the pending events.
    pub fn drain_events(&mut self) -> Vec<SmartEvent> {
        self.events.drain(..).collect()
    }

    fn weight(cfg: &SmartConfig, node: &str) -> f64 {
        cfg.weights
            .iter()
            .find(|(n, _)| n == node)
            .map_or(1.0, |(_, w)| *w)
    }

    fn candidates(&self, g: &Group, site: &str, now_ms: u64) -> Vec<Candidate> {
        let flow = self.stats.site_flow_bytes(site);
        g.members
            .iter()
            .map(|node| {
                let site_stat = (site != NODE_WIDE)
                    .then(|| self.stats.get(node, site, now_ms))
                    .flatten();
                let node_stat = self.stats.get(node, NODE_WIDE, now_ms);
                let health = self.health_of(node);
                let c = cost(&CostInput {
                    site: site_stat,
                    node: node_stat,
                    health,
                    weight: Self::weight(&g.cfg, node),
                    failure_penalty_ms: g.cfg.failure_penalty_ms,
                    site_flow_bytes: flow,
                });
                let used = site_stat.filter(|s| s.samples > 0).or(node_stat);
                Candidate {
                    node: node.clone(),
                    cost: c,
                    health,
                    samples: site_stat.map_or(0, |s| s.samples),
                    latency_ms: used.and_then(|s| s.latency_ms()),
                    success_rate: used.map_or(0.5, |s| s.success_rate()),
                }
            })
            .collect()
    }

    fn pin_for<'a>(cfg: &'a SmartConfig, host: Option<&str>, site: &str) -> Option<&'a SmartPin> {
        let host = host.map(|h| h.trim_end_matches('.').to_ascii_lowercase());
        cfg.pins.iter().find(|p| {
            p.site == site
                || host.as_deref().is_some_and(|h| {
                    h == p.site
                        || (h.ends_with(&p.site) && h[..h.len() - p.site.len()].ends_with('.'))
                })
        })
    }

    fn timeout_for(&self, node: &str, now_ms: u64) -> u64 {
        connect_timeout_ms(
            self.stats
                .get(node, NODE_WIDE, now_ms)
                .and_then(|s| s.connect_p95_ms()),
        )
    }

    /// Chooses nodes for a new connection of `group` to `host`.
    pub fn select(&mut self, group: &str, host: Option<&str>, now_ms: u64) -> Option<Selection> {
        let g = self.groups.get(group)?;
        if g.members.is_empty() {
            return None;
        }
        let site = site_key(host, g.cfg.site_scope, &g.cfg.site_groups);
        let mut cands = self.candidates(g, &site, now_ms);
        let mut ranked: Vec<&Candidate> = cands.iter().filter(|c| c.cost.is_finite()).collect();
        ranked.sort_by(|a, b| a.cost.total_cmp(&b.cost));
        let max_len = 1 + usize::from(g.cfg.max_retries);
        let pin = Self::pin_for(&g.cfg, host, &site).cloned();
        let prev = g.choices.get(&site).cloned();

        let (chosen, reason) = if let Some(p) = pin.as_ref().filter(|p| g.members.contains(&p.node))
        {
            let usable = self.health_of(&p.node).selectable();
            match (p.mode, usable) {
                (PinMode::Strict, _) | (PinMode::Prefer, true) => {
                    (p.node.clone(), SelectReason::Pinned)
                }
                (PinMode::Prefer, false) => match ranked.first() {
                    Some(c) => (c.node.clone(), SelectReason::Failover),
                    None => (
                        self.fallback_node(&g.members),
                        SelectReason::AllDeadFallback,
                    ),
                },
            }
        } else if ranked.is_empty() {
            (
                self.fallback_node(&g.members),
                SelectReason::AllDeadFallback,
            )
        } else {
            let best = ranked[0];
            let only = ranked.len() == 1;
            match prev.as_ref() {
                Some(cur) if !cur.failed => {
                    match ranked.iter().find(|c| c.node == cur.node) {
                        Some(cur_c) => {
                            let lead = best.cost < cur_c.cost * (1.0 - g.cfg.switch_threshold);
                            let dwell_ok =
                                now_ms.saturating_sub(cur.last_switch_ms) >= g.cfg.min_dwell_ms;
                            if best.node != cur.node && lead && dwell_ok {
                                (best.node.clone(), SelectReason::Best)
                            } else {
                                (
                                    cur.node.clone(),
                                    if only {
                                        SelectReason::OnlyAvailable
                                    } else {
                                        SelectReason::Best
                                    },
                                )
                            }
                        }
                        // Current node no longer selectable.
                        None => (best.node.clone(), SelectReason::Failover),
                    }
                }
                Some(_) => (best.node.clone(), SelectReason::Failover),
                None => (
                    best.node.clone(),
                    if only {
                        SelectReason::OnlyAvailable
                    } else {
                        SelectReason::Best
                    },
                ),
            }
        };

        // Exploration: now and then try a healthy node this site has never
        // used, keeping the usual choice as the first retry. This answers the
        // spec formula's blind spot: a node with no samples scores p = 0.5
        // and would otherwise never win a site.
        let mut explore: Option<String> = None;
        if reason == SelectReason::Best && pin.is_none() && !self.conditions.low_data {
            self.explore_tick = self.explore_tick.wrapping_add(1);
            if self.explore_tick % limits::SMART_EXPLORE_EVERY == 0 {
                // Only nodes known to work (a success on another site or a
                // probe), so a never-tried dead node is not handed traffic.
                explore = ranked
                    .iter()
                    .filter(|c| {
                        c.samples < limits::SMART_EXPLORE_SAMPLES
                            && c.health == Health::Healthy
                            && c.node != chosen
                            && self
                                .health
                                .get(&c.node)
                                .is_some_and(|h| h.last_success_ms > 0)
                    })
                    .min_by_key(|c| c.samples)
                    .map(|c| c.node.clone());
            }
        }
        let remembered = chosen.clone();
        let (chosen, reason) = match explore {
            Some(node) => (node, SelectReason::Explore),
            None => (chosen, reason),
        };
        if reason == SelectReason::Explore {
            if self.exploring.len() >= limits::SMART_EXPLORE_PENDING_MAX {
                self.exploring.pop_front();
            }
            self.exploring
                .push_back((group.to_string(), site.clone(), chosen.clone()));
        }

        let strict = pin
            .as_ref()
            .is_some_and(|p| p.mode == PinMode::Strict && p.node == chosen);
        let mut order = vec![chosen.clone()];
        if reason == SelectReason::Explore {
            order.push(remembered.clone());
        }
        if !strict {
            for c in &ranked {
                if order.len() >= max_len {
                    break;
                }
                if c.node != chosen {
                    order.push(c.node.clone());
                }
            }
        }
        let timeouts_ms = order.iter().map(|n| self.timeout_for(n, now_ms)).collect();

        // Remember the choice and touch the stats used (LRU).
        let notify_ok;
        {
            let g = self.groups.get_mut(group)?;
            let switched = prev.as_ref().is_none_or(|p| p.node != remembered);
            if switched {
                g.choices.insert(
                    site.clone(),
                    SiteChoice {
                        node: remembered.clone(),
                        last_switch_ms: now_ms,
                        failed: false,
                    },
                );
            } else if let Some(c) = g.choices.get_mut(&site) {
                c.failed = false;
            }
            notify_ok = g.cfg.notify_failover
                && g.last_notify_ms.is_none_or(|t| {
                    now_ms.saturating_sub(t) >= limits::SMART_NOTIFY_MIN_INTERVAL_MS
                });
            if reason == SelectReason::Failover && notify_ok {
                g.last_notify_ms = Some(now_ms);
            }
        }
        if reason == SelectReason::Failover
            && let Some(p) = prev.as_ref()
            && p.node != chosen
        {
            self.push_event(SmartEvent::Failover {
                group: group.to_string(),
                site: site.clone(),
                from: p.node.clone(),
                to: chosen.clone(),
                reason,
                notify: notify_ok,
            });
        }
        if site != NODE_WIDE {
            self.stats.touch(&chosen, &site, now_ms);
        }
        cands.sort_by(|a, b| a.cost.total_cmp(&b.cost));
        Some(Selection {
            group: group.to_string(),
            site,
            order,
            reason,
            candidates: cands,
            timeouts_ms,
        })
    }

    /// Node with the most recent success (all-dead fallback).
    fn fallback_node(&self, members: &[String]) -> String {
        members
            .iter()
            .max_by_key(|n| self.health.get(*n).map_or(0, |h| h.last_success_ms))
            .cloned()
            .unwrap_or_default()
    }

    /// A connection on `node` succeeded (passive measurement, S2). When the
    /// node differs from the remembered choice (a retry carried it), it
    /// becomes the site's choice.
    pub fn record_success(
        &mut self,
        group: Option<&str>,
        site: &str,
        node: &str,
        sample: Sample,
        now_ms: u64,
    ) {
        self.last_traffic_ms = Some(now_ms);
        self.stats
            .record(node, site, Sample { ok: true, ..sample }, false, now_ms);
        self.site_success_ms.insert(site.to_string(), now_ms);
        let t = self
            .health
            .entry(node.to_string())
            .or_default()
            .on_success(now_ms);
        self.note_transition(node, t);
        let explored = group.and_then(|gid| {
            self.exploring
                .iter()
                .position(|(g, s, n)| g == gid && s == site && n == node)
        });
        if let Some(i) = explored {
            self.exploring.remove(i);
            self.dirty = true;
            return;
        }
        if let Some(g) = group.and_then(|g| self.groups.get_mut(g)) {
            let prev = g.choices.get(site).map(|c| c.node.clone());
            if prev.as_deref() != Some(node) {
                g.choices.insert(
                    site.to_string(),
                    SiteChoice {
                        node: node.to_string(),
                        last_switch_ms: now_ms,
                        failed: false,
                    },
                );
                if let (Some(from), Some(gid)) = (prev, group) {
                    let notify = g.cfg.notify_failover
                        && g.last_notify_ms.is_none_or(|t| {
                            now_ms.saturating_sub(t) >= limits::SMART_NOTIFY_MIN_INTERVAL_MS
                        });
                    if notify {
                        g.last_notify_ms = Some(now_ms);
                    }
                    self.push_event(SmartEvent::Failover {
                        group: gid.to_string(),
                        site: site.to_string(),
                        from,
                        to: node.to_string(),
                        reason: SelectReason::Failover,
                        notify,
                    });
                }
            }
        }
        self.dirty = true;
    }

    /// A finished flow's size and throughput (S2 throughput sampling).
    pub fn record_transfer(
        &mut self,
        site: &str,
        node: &str,
        bytes: u64,
        transfer_ms: u32,
        now_ms: u64,
    ) {
        self.stats
            .record_transfer(node, site, bytes, transfer_ms, now_ms);
        self.dirty = true;
    }

    /// A connection on `node` failed in `phase`. Applies the blame rules:
    /// 2+ nodes failing one site with no success there = the site's problem
    /// (nodes keep their score); one node failing 2+ sites = node health;
    /// otherwise only the node x site record.
    pub fn record_failure(
        &mut self,
        group: Option<&str>,
        site: &str,
        node: &str,
        phase: FailPhase,
        connect_ms: Option<u32>,
        now_ms: u64,
    ) {
        self.last_traffic_ms = Some(now_ms);
        let _ = phase;
        while let Some(f) = self.recent_failures.front() {
            if now_ms.saturating_sub(f.at_ms) > limits::SMART_DEAD_WINDOW_MS {
                self.recent_failures.pop_front();
            } else {
                break;
            }
        }
        if self.recent_failures.len() >= 256 {
            self.recent_failures.pop_front();
        }
        self.recent_failures.push_back(RecentFailure {
            at_ms: now_ms,
            node: node.to_string(),
            site: site.to_string(),
            fed_to_health: false,
        });
        if let Some(g) = group.and_then(|g| self.groups.get_mut(g))
            && let Some(c) = g.choices.get_mut(site)
            && c.node == node
        {
            c.failed = true;
        }
        self.dirty = true;

        let site_recent_success = self
            .site_success_ms
            .get(site)
            .is_some_and(|t| now_ms.saturating_sub(*t) <= limits::SMART_DEAD_WINDOW_MS);
        let mut nodes_on_site: Vec<&str> = self
            .recent_failures
            .iter()
            .filter(|f| f.site == site)
            .map(|f| f.node.as_str())
            .collect();
        nodes_on_site.sort_unstable();
        nodes_on_site.dedup();
        if site != NODE_WIDE && nodes_on_site.len() >= 2 && !site_recent_success {
            // The site itself looks broken: don't punish the nodes.
            return;
        }

        let mut sites_on_node: Vec<&str> = self
            .recent_failures
            .iter()
            .filter(|f| f.node == node)
            .map(|f| f.site.as_str())
            .collect();
        sites_on_node.sort_unstable();
        sites_on_node.dedup();
        let node_blame = sites_on_node.len() >= limits::SMART_DEAD_MIN_SITES || site == NODE_WIDE;

        let sample = Sample {
            connect_ms,
            ok: false,
            ..Sample::default()
        };
        self.stats.record(node, site, sample, node_blame, now_ms);
        if node_blame {
            let pending: Vec<(String, u64)> = self
                .recent_failures
                .iter_mut()
                .filter(|f| f.node == node && !f.fed_to_health)
                .map(|f| {
                    f.fed_to_health = true;
                    (f.site.clone(), f.at_ms)
                })
                .collect();
            for (s, at) in pending {
                let t = self
                    .health
                    .entry(node.to_string())
                    .or_default()
                    .on_node_failure(&s, at);
                self.note_transition(node, t);
            }
        }
    }

    // --- Active probing (S6) -------------------------------------------

    /// User traffic happened. Returns the probes to send now, if any.
    pub fn note_traffic(&mut self, now_ms: u64) -> Vec<ProbeTask> {
        self.last_traffic_ms = Some(now_ms);
        let mode = scheduler::mode(&self.conditions, now_ms, self.last_traffic_ms);
        self.plan_probes(mode, now_ms)
    }

    fn test_url_for(&self, node: &str) -> String {
        self.groups
            .values()
            .find(|g| g.members.iter().any(|m| m == node))
            .map_or_else(|| DEFAULT_TEST_URL.to_string(), |g| g.cfg.test_url.clone())
    }

    fn plan_probes(&mut self, mode: ProbeMode, now_ms: u64) -> Vec<ProbeTask> {
        let mut tasks: Vec<ProbeTask> = Vec::new();
        if mode == ProbeMode::None {
            return tasks;
        }
        let due: Vec<String> = self
            .health
            .iter()
            .filter(|(_, h)| h.state == Health::Dead && now_ms >= h.backoff_until_ms)
            .map(|(n, _)| n.clone())
            .collect();
        for node in due {
            let t = self.health.get_mut(&node).and_then(NodeHealth::start_probe);
            self.note_transition(&node, t);
            let url = self.test_url_for(&node);
            tasks.push(ProbeTask {
                node,
                test_url: url,
                kind: ProbeKind::Recovery,
            });
        }
        if mode == ProbeMode::Full {
            let period = scheduler::round_period_ms(self.conditions.net);
            let group_ids: Vec<String> = self.groups.keys().cloned().collect();
            for gid in group_ids {
                let Some(g) = self.groups.get(&gid) else {
                    continue;
                };
                if g.last_round_ms
                    .is_some_and(|t| now_ms.saturating_sub(t) < period)
                {
                    continue;
                }
                let mut cands = self.candidates(g, NODE_WIDE, now_ms);
                cands.retain(|c| c.health.selectable());
                cands.sort_by(|a, b| a.cost.total_cmp(&b.cost));
                let url = g.cfg.test_url.clone();
                let stale: Vec<String> = cands
                    .iter()
                    .filter(|c| {
                        self.stats.get(&c.node, NODE_WIDE, now_ms).is_none_or(|s| {
                            now_ms.saturating_sub(s.last_sample_ms()) > limits::SMART_STALE_MS
                        })
                    })
                    .take(limits::SMART_PROBE_TOP_N)
                    .map(|c| c.node.clone())
                    .collect();
                if let Some(g) = self.groups.get_mut(&gid) {
                    g.last_round_ms = Some(now_ms);
                }
                for node in stale {
                    if !tasks.iter().any(|t| t.node == node) {
                        tasks.push(ProbeTask {
                            node,
                            test_url: url.clone(),
                            kind: ProbeKind::Refresh,
                        });
                    }
                }
            }
        }
        self.probes_sent += tasks.len() as u64;
        tasks
    }

    /// Result of a probe: handshake = TCP to the proxy server, full = the
    /// test URL through the proxy (spec "测速细节").
    pub fn record_probe(
        &mut self,
        node: &str,
        ok: bool,
        handshake_ms: Option<u32>,
        full_ms: Option<u32>,
        now_ms: u64,
    ) {
        let sample = Sample {
            connect_ms: handshake_ms,
            ttfb_ms: match (handshake_ms, full_ms) {
                (Some(h), Some(f)) => Some(f.saturating_sub(h)),
                (None, Some(f)) => Some(f),
                _ => None,
            },
            ok,
            ..Sample::default()
        };
        self.stats.record(node, NODE_WIDE, sample, !ok, now_ms);
        let t = self
            .health
            .entry(node.to_string())
            .or_default()
            .on_probe(ok, now_ms);
        self.note_transition(node, t);
        self.dirty = true;
    }

    /// Diagnosis of a manual probe (spec "测速细节").
    #[must_use]
    pub fn diagnose(handshake_ok: bool, full_ok: bool) -> &'static str {
        match (handshake_ok, full_ok) {
            (false, _) => "server_unreachable",
            (true, false) => "proxy_failed",
            (true, true) => "ok",
        }
    }

    // --- Platform events (S7) ------------------------------------------

    pub fn set_power(&mut self, low_power: bool, low_data: bool) {
        self.conditions.low_power = low_power;
        self.conditions.low_data = low_data;
    }

    pub fn set_low_power(&mut self, on: bool) {
        self.conditions.low_power = on;
    }

    pub fn set_low_data(&mut self, on: bool) {
        self.conditions.low_data = on;
    }

    /// Network path changed (Wi-Fi <-> cellular, IP change). Returns the
    /// quick probes to send (best 3 per group plus nodes now probing).
    pub fn on_network_change(&mut self, net: NetKind, now_ms: u64) -> Vec<ProbeTask> {
        self.conditions.net = net;
        self.stats.demote_latency(now_ms);
        self.recent_failures.clear();
        let nodes: Vec<String> = self.health.keys().cloned().collect();
        for n in nodes {
            let t = self
                .health
                .get_mut(&n)
                .and_then(|h| h.on_network_change(now_ms));
            self.note_transition(&n, t);
        }
        for g in self.groups.values_mut() {
            for c in g.choices.values_mut() {
                // Latency on the new network is unknown: allow a switch now.
                c.last_switch_ms = 0;
            }
            g.last_round_ms = None;
        }
        let mut tasks: Vec<ProbeTask> = Vec::new();
        let group_ids: Vec<String> = self.groups.keys().cloned().collect();
        for gid in group_ids {
            let Some(g) = self.groups.get(&gid) else {
                continue;
            };
            let url = g.cfg.test_url.clone();
            let mut cands = self.candidates(g, NODE_WIDE, now_ms);
            cands.sort_by(|a, b| a.cost.total_cmp(&b.cost));
            for c in cands
                .iter()
                .filter(|c| c.health.selectable())
                .take(limits::SMART_NETCHANGE_PROBE_TOP)
            {
                if !tasks.iter().any(|t| t.node == c.node) {
                    tasks.push(ProbeTask {
                        node: c.node.clone(),
                        test_url: url.clone(),
                        kind: ProbeKind::NetworkChange,
                    });
                }
            }
        }
        let probing: Vec<String> = self
            .health
            .iter()
            .filter(|(_, h)| h.state == Health::Probing)
            .map(|(n, _)| n.clone())
            .collect();
        for node in probing {
            if !tasks.iter().any(|t| t.node == node) {
                let url = self.test_url_for(&node);
                tasks.push(ProbeTask {
                    node,
                    test_url: url,
                    kind: ProbeKind::NetworkChange,
                });
            }
        }
        self.probes_sent += tasks.len() as u64;
        tasks
    }

    /// The tunnel is going to sleep: probing stops; caller should flush stats.
    pub fn sleep(&mut self, now_ms: u64) {
        self.conditions.asleep = true;
        self.slept_at_ms = Some(now_ms);
    }

    /// Woke up. After more than a minute asleep the network may have
    /// changed, so it is handled like a network change.
    pub fn wake(&mut self, now_ms: u64) -> Vec<ProbeTask> {
        self.conditions.asleep = false;
        let long = self
            .slept_at_ms
            .take()
            .is_some_and(|t| now_ms.saturating_sub(t) > limits::SMART_WAKE_AS_NETCHANGE_MS);
        if long {
            let net = self.conditions.net;
            self.on_network_change(net, now_ms)
        } else {
            Vec::new()
        }
    }

    // --- Persistence ---------------------------------------------------

    /// Whether stats should be written now (dirty and the flush interval passed).
    #[must_use]
    pub fn flush_due(&self, now_ms: u64) -> bool {
        self.dirty && now_ms.saturating_sub(self.last_flush_ms) >= limits::SMART_STATS_FLUSH_MS
    }

    /// Encodes the stats and marks them clean.
    pub fn take_flush(&mut self, now_ms: u64) -> Vec<u8> {
        self.dirty = false;
        self.last_flush_ms = now_ms;
        self.stats.encode(now_ms)
    }

    // --- Status (S10) --------------------------------------------------

    #[must_use]
    pub fn node_summary(&self, node: &str, site: Option<&str>, now_ms: u64) -> NodeSummary {
        let st = self.stats.get(node, site.unwrap_or(NODE_WIDE), now_ms);
        let wide = self.stats.get(node, NODE_WIDE, now_ms);
        let health = self.health_of(node);
        NodeSummary {
            node: node.to_string(),
            health,
            cost: cost(&CostInput {
                site: site.and(st),
                node: wide,
                health,
                weight: 1.0,
                failure_penalty_ms: limits::SMART_FAILURE_PENALTY_MS,
                site_flow_bytes: None,
            }),
            connect_ms: st
                .filter(|s| s.samples > 0)
                .map(|s| f64::from(s.connect_ewma)),
            ttfb_ms: st.filter(|s| s.samples > 0).map(|s| f64::from(s.ttfb_ewma)),
            success_rate: st.map_or(0.5, |s| s.success_rate()),
            samples: st.map_or(0, |s| s.samples),
            last_sample_ms: st.map_or(0, |s| s.last_sample_ms()),
        }
    }

    #[must_use]
    pub fn group_status(&self, group: &str, now_ms: u64) -> Option<GroupStatus> {
        let g = self.groups.get(group)?;
        let mut choices: Vec<(String, String)> = g
            .choices
            .iter()
            .map(|(s, c)| (s.clone(), c.node.clone()))
            .collect();
        choices.sort();
        Some(GroupStatus {
            group: group.to_string(),
            choices,
            nodes: g
                .members
                .iter()
                .map(|n| self.node_summary(n, None, now_ms))
                .collect(),
        })
    }

    /// Group ids currently installed.
    #[must_use]
    pub fn group_ids(&self) -> Vec<String> {
        let mut v: Vec<String> = self.groups.keys().cloned().collect();
        v.sort();
        v
    }
}

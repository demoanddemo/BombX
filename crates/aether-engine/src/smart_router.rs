//! Smart Router health scoring, failover & power-saving probe gate (SPEC §5.3.4, M3 T1).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Active probe period when foreground / screen-on with recent traffic (SPEC §5.3.4).
pub const PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// Idle traffic duration after which active probing pauses.
pub const IDLE_PAUSE_DURATION: Duration = Duration::from_secs(5 * 60);
/// Real-connection dial timeout before counting as failure.
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
/// Minimum score advantage required for a candidate to win a probe cycle.
pub const SCORE_LEAD_THRESHOLD: f64 = 12.0;
/// Number of consecutive cycles a candidate must lead before switching.
pub const SCORE_LEAD_CYCLES: u32 = 2;
/// Number of consecutive real connection failures triggering immediate failover.
pub const CONSECUTIVE_FAIL_THRESHOLD: u32 = 3;

const RTT_WINDOW_CAP: usize = 5;
const OUTCOME_WINDOW_CAP: usize = 10;

/// Reason why the Smart Router switched the active node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchReason {
    /// Candidate led the active node by >= 12 points for 2 consecutive cycles.
    ScoreLead,
    /// Active node suffered 3 consecutive real connection failures.
    ConsecutiveFailures,
    /// Initial selection when no active node was set.
    InitialSelection,
}

/// Event emitted when Smart Router switches the active node for new connections.
#[derive(Debug, Clone, PartialEq)]
pub struct FailoverEvent {
    pub from: Option<String>,
    pub to: String,
    pub reason: SwitchReason,
    pub new_score: u8,
}

/// Snapshot of a node's health metrics.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeHealthSnapshot {
    pub node_id: String,
    pub score: u8,
    pub median_rtt_ms: Option<u32>,
    pub consecutive_real_failures: u32,
}

#[derive(Debug, Clone, Default)]
struct NodeMetrics {
    rtt_ms: VecDeque<u32>,
    outcomes: VecDeque<bool>,
    consecutive_real_failures: u32,
    target_score: Option<f64>,
    lead_streak: u32,
}

impl NodeMetrics {
    fn record_outcome(&mut self, ok: bool, rtt_ms: Option<u32>, is_real_conn: bool) {
        if self.outcomes.len() >= OUTCOME_WINDOW_CAP {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back(ok);

        if ok {
            if let Some(rtt) = rtt_ms {
                if self.rtt_ms.len() >= RTT_WINDOW_CAP {
                    self.rtt_ms.pop_front();
                }
                self.rtt_ms.push_back(rtt);
            }
            if is_real_conn {
                self.consecutive_real_failures = 0;
            }
        } else if is_real_conn {
            self.consecutive_real_failures = self.consecutive_real_failures.saturating_add(1);
        }
    }

    fn median_rtt_ms(&self) -> Option<u32> {
        if self.rtt_ms.is_empty() {
            return None;
        }
        let mut sorted: Vec<u32> = self.rtt_ms.iter().copied().collect();
        sorted.sort_unstable();
        let mid = sorted.len() / 2;
        if sorted.len() % 2 == 1 {
            sorted.get(mid).copied()
        } else {
            let a = sorted.get(mid.saturating_sub(1)).copied().unwrap_or(0);
            let b = sorted.get(mid).copied().unwrap_or(a);
            Some((a + b) / 2)
        }
    }

    fn stddev_rtt_ms(&self) -> f64 {
        if self.rtt_ms.len() < 2 {
            return 0.0;
        }
        let n = self.rtt_ms.len() as f64;
        let mean = self.rtt_ms.iter().map(|&x| f64::from(x)).sum::<f64>() / n;
        let var = self
            .rtt_ms
            .iter()
            .map(|&x| {
                let d = f64::from(x) - mean;
                d * d
            })
            .sum::<f64>()
            / n;
        var.sqrt()
    }

    /// Computes total score in `[0.0, 100.0]` per SPEC §5.3.4.
    fn compute_score_f64(&self) -> f64 {
        let s_rtt = match self.median_rtt_ms() {
            Some(rtt) => ((1000.0 - f64::from(rtt)) / 900.0).clamp(0.0, 1.0),
            None => 0.5,
        };
        let s_succ = if self.outcomes.len() < 3 {
            0.5
        } else {
            let ok_count = self.outcomes.iter().filter(|&&b| b).count();
            (ok_count as f64) / (self.outcomes.len() as f64)
        };
        let s_jitter = (1.0 - self.stddev_rtt_ms() / 200.0).clamp(0.0, 1.0);

        match self.target_score {
            Some(s_target) => {
                let t = s_target.clamp(0.0, 1.0);
                100.0 * (0.35 * s_rtt + 0.40 * s_succ + 0.15 * s_jitter + 0.10 * t)
            }
            None => {
                // Redistribute 0.10 proportionally across (0.35, 0.40, 0.15) -> sum 0.90.
                100.0 * (0.35 * s_rtt + 0.40 * s_succ + 0.15 * s_jitter) / 0.90
            }
        }
    }

    fn score_u8(&self) -> u8 {
        self.compute_score_f64().round().clamp(0.0, 100.0) as u8
    }
}

/// Smart Router managing candidate health scoring, seamless failover, and
/// power-saving probe gating for a policy group (SPEC §5.3.4).
#[derive(Debug)]
pub struct SmartRouter {
    candidates: Vec<String>,
    metrics: HashMap<String, NodeMetrics>,
    active_node: Option<String>,
    is_screen_on: bool,
    is_low_power_mode: bool,
    last_traffic_at: Instant,
}

impl SmartRouter {
    #[must_use]
    pub fn new(candidates: Vec<String>, now: Instant) -> Self {
        let mut metrics = HashMap::with_capacity(candidates.len());
        for id in &candidates {
            metrics.insert(id.clone(), NodeMetrics::default());
        }
        let active_node = candidates.first().cloned();
        Self {
            candidates,
            metrics,
            active_node,
            is_screen_on: true,
            is_low_power_mode: false,
            last_traffic_at: now,
        }
    }

    /// Returns the currently active outbound node ID for **new** connections.
    #[must_use]
    pub fn active_node(&self) -> Option<&str> {
        self.active_node.as_deref()
    }

    /// Updates power state from the platform shell (`notify_power_state`).
    pub fn set_power_state(&mut self, is_screen_on: bool, is_low_power_mode: bool) {
        self.is_screen_on = is_screen_on;
        self.is_low_power_mode = is_low_power_mode;
    }

    /// Records observed user traffic timestamp (used by the 5-minute idle pause).
    pub fn note_traffic(&mut self, now: Instant) {
        self.last_traffic_at = now;
    }

    /// Returns `true` when active background probing is permitted under SPEC §5.3.4
    /// power-saving rules.
    #[must_use]
    pub fn should_active_probe(&self, now: Instant) -> bool {
        if !self.is_screen_on || self.is_low_power_mode {
            return false;
        }
        now.saturating_duration_since(self.last_traffic_at) < IDLE_PAUSE_DURATION
    }

    /// Sets an optional scenario-probe score (`S_target` in `[0.0, 1.0]`) for a node.
    pub fn set_target_score(&mut self, node_id: &str, score: Option<f64>) {
        if let Some(m) = self.metrics.get_mut(node_id) {
            m.target_score = score;
        }
    }

    /// Records a probe result (does not count toward the 3-real-failure immediate trigger).
    pub fn record_probe(&mut self, node_id: &str, ok: bool, rtt_ms: Option<u32>) {
        if let Some(m) = self.metrics.get_mut(node_id) {
            m.record_outcome(ok, rtt_ms, false);
        }
    }

    /// Records a real connection outcome. If the active node reaches 3 consecutive
    /// failures, immediately fails over to the highest-scoring alternative without
    /// waiting for the next probe cycle (SPEC §5.3.4).
    pub fn record_real_connection(
        &mut self,
        node_id: &str,
        ok: bool,
        rtt_ms: Option<u32>,
    ) -> Option<FailoverEvent> {
        if let Some(m) = self.metrics.get_mut(node_id) {
            m.record_outcome(ok, rtt_ms, true);
        }
        if !ok && self.active_node.as_deref() == Some(node_id) {
            let fails = self
                .metrics
                .get(node_id)
                .map_or(0, |m| m.consecutive_real_failures);
            if fails >= CONSECUTIVE_FAIL_THRESHOLD {
                return self.failover_away_from(node_id);
            }
        }
        None
    }

    fn failover_away_from(&mut self, failed_id: &str) -> Option<FailoverEvent> {
        let mut best: Option<(String, f64)> = None;
        for id in &self.candidates {
            if id == failed_id {
                continue;
            }
            let score = self
                .metrics
                .get(id)
                .map_or(0.0, NodeMetrics::compute_score_f64);
            match &best {
                Some((_, best_score)) if score <= *best_score => {}
                _ => best = Some((id.clone(), score)),
            }
        }
        let (next_id, next_score) = best?;
        let prev = self.active_node.replace(next_id.clone());
        for m in self.metrics.values_mut() {
            m.lead_streak = 0;
        }
        Some(FailoverEvent {
            from: prev,
            to: next_id,
            reason: SwitchReason::ConsecutiveFailures,
            new_score: next_score.round().clamp(0.0, 100.0) as u8,
        })
    }

    /// Evaluates one periodic probe cycle: switches active node if the best
    /// candidate leads the active node by >= 12 points for 2 consecutive cycles.
    pub fn evaluate_probe_cycle(&mut self) -> Option<FailoverEvent> {
        if self.candidates.is_empty() {
            return None;
        }
        let Some(active_id) = self.active_node.clone() else {
            let first = self.candidates.first()?.clone();
            let score = self.metrics.get(&first).map_or(50, NodeMetrics::score_u8);
            self.active_node = Some(first.clone());
            return Some(FailoverEvent {
                from: None,
                to: first,
                reason: SwitchReason::InitialSelection,
                new_score: score,
            });
        };

        let active_score = self
            .metrics
            .get(&active_id)
            .map_or(0.0, NodeMetrics::compute_score_f64);

        let mut best_cand: Option<(String, f64)> = None;
        for id in &self.candidates {
            if id == &active_id {
                continue;
            }
            let score = self
                .metrics
                .get(id)
                .map_or(0.0, NodeMetrics::compute_score_f64);
            match &best_cand {
                Some((_, best_s)) if score <= *best_s => {}
                _ => best_cand = Some((id.clone(), score)),
            }
        }

        let (cand_id, cand_score) = best_cand?;

        if cand_score - active_score >= SCORE_LEAD_THRESHOLD {
            for (id, m) in &mut self.metrics {
                if id == &cand_id {
                    m.lead_streak = m.lead_streak.saturating_add(1);
                } else {
                    m.lead_streak = 0;
                }
            }
            let streak = self.metrics.get(&cand_id).map_or(0, |m| m.lead_streak);
            if streak >= SCORE_LEAD_CYCLES {
                let prev = self.active_node.replace(cand_id.clone());
                for m in self.metrics.values_mut() {
                    m.lead_streak = 0;
                }
                return Some(FailoverEvent {
                    from: prev,
                    to: cand_id,
                    reason: SwitchReason::ScoreLead,
                    new_score: cand_score.round().clamp(0.0, 100.0) as u8,
                });
            }
        } else {
            for m in self.metrics.values_mut() {
                m.lead_streak = 0;
            }
        }
        None
    }

    /// Returns health snapshots for all candidates in registration order.
    #[must_use]
    pub fn snapshots(&self) -> Vec<NodeHealthSnapshot> {
        self.candidates
            .iter()
            .map(|id| {
                let m = self.metrics.get(id);
                NodeHealthSnapshot {
                    node_id: id.clone(),
                    score: m.map_or(0, NodeMetrics::score_u8),
                    median_rtt_ms: m.and_then(NodeMetrics::median_rtt_ms),
                    consecutive_real_failures: m.map_or(0, |x| x.consecutive_real_failures),
                }
            })
            .collect()
    }
}

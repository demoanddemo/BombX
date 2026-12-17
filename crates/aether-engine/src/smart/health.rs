//! Node health state machine (S5).
//!
//! ```text
//!   Healthy --node failure--> Suspect --success--> Healthy
//!   Healthy/Suspect --3 failures on 2+ sites within 30 s--> Dead
//!   Dead --backoff elapsed or network change--> Probing
//!   Probing --probe ok--> Healthy        Probing --probe fails--> Dead (backoff x2)
//! ```
//! Suspect nodes only cost more; Dead and Probing nodes are not selected.

use std::collections::VecDeque;

use crate::limits;

/// Health of one node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Health {
    #[default]
    Healthy,
    Suspect,
    Dead,
    Probing,
}

impl Health {
    /// Whether the node may carry new connections.
    #[must_use]
    pub fn selectable(self) -> bool {
        matches!(self, Self::Healthy | Self::Suspect)
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Suspect => "suspect",
            Self::Dead => "dead",
            Self::Probing => "probing",
        }
    }
}

/// Health record of one node.
#[derive(Debug, Clone, Default)]
pub struct NodeHealth {
    pub state: Health,
    /// Recent node-attributed failures `(time, site)` inside the dead window.
    failures: VecDeque<(u64, String)>,
    /// Next recovery probe is due at this time (Dead only).
    pub backoff_until_ms: u64,
    backoff_ms: u64,
    /// Last time the node carried a successful connection or probe.
    pub last_success_ms: u64,
}

/// What a health update changed, for events and notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub from: Health,
    pub to: Health,
}

impl NodeHealth {
    fn set(&mut self, to: Health) -> Option<Transition> {
        let from = self.state;
        if from == to {
            return None;
        }
        self.state = to;
        Some(Transition { from, to })
    }

    /// A successful connection on this node.
    pub fn on_success(&mut self, now_ms: u64) -> Option<Transition> {
        self.last_success_ms = now_ms;
        match self.state {
            Health::Suspect => {
                self.failures.clear();
                self.set(Health::Healthy)
            }
            // A real success while dead / probing (e.g. a pinned connection)
            // proves the node works.
            Health::Dead | Health::Probing => {
                self.failures.clear();
                self.backoff_ms = 0;
                self.set(Health::Healthy)
            }
            Health::Healthy => None,
        }
    }

    /// A failure attributed to the node itself (see `SmartCore` blame rules).
    pub fn on_node_failure(&mut self, site: &str, now_ms: u64) -> Option<Transition> {
        while let Some((t, _)) = self.failures.front() {
            if now_ms.saturating_sub(*t) > limits::SMART_DEAD_WINDOW_MS {
                self.failures.pop_front();
            } else {
                break;
            }
        }
        self.failures.push_back((now_ms, site.to_string()));
        if self.failures.len() > limits::SMART_DEAD_FAILS * 4 {
            self.failures.pop_front();
        }
        match self.state {
            Health::Healthy | Health::Suspect => {
                let mut sites: Vec<&str> = self.failures.iter().map(|(_, s)| s.as_str()).collect();
                sites.sort_unstable();
                sites.dedup();
                if self.failures.len() >= limits::SMART_DEAD_FAILS
                    && sites.len() >= limits::SMART_DEAD_MIN_SITES
                {
                    self.backoff_ms = limits::SMART_BACKOFF_BASE_MS;
                    self.backoff_until_ms = now_ms + self.backoff_ms;
                    self.set(Health::Dead)
                } else {
                    self.set(Health::Suspect)
                }
            }
            Health::Dead | Health::Probing => None,
        }
    }

    /// Dead and the backoff has run out: time for a recovery probe.
    #[must_use]
    pub fn probe_due(&self, now_ms: u64) -> bool {
        matches!(self.state, Health::Dead) && now_ms >= self.backoff_until_ms
            || matches!(self.state, Health::Probing)
    }

    /// A recovery probe is being sent.
    pub fn start_probe(&mut self) -> Option<Transition> {
        if self.state == Health::Dead {
            self.set(Health::Probing)
        } else {
            None
        }
    }

    /// Result of a recovery or regular probe.
    pub fn on_probe(&mut self, ok: bool, now_ms: u64) -> Option<Transition> {
        if ok {
            return self.on_success(now_ms);
        }
        match self.state {
            Health::Probing | Health::Dead => {
                self.backoff_ms = (self.backoff_ms.max(limits::SMART_BACKOFF_BASE_MS) * 2)
                    .min(limits::SMART_BACKOFF_MAX_MS);
                self.backoff_until_ms = now_ms + self.backoff_ms;
                self.set(Health::Dead)
            }
            // A failed probe of a live node counts like a node failure.
            Health::Healthy | Health::Suspect => self.on_node_failure("#probe", now_ms),
        }
    }

    /// Network changed: a dead node may only have been dead on the old
    /// network, so probe it right away.
    pub fn on_network_change(&mut self, now_ms: u64) -> Option<Transition> {
        self.failures.clear();
        if self.state == Health::Dead {
            self.backoff_ms = 0;
            self.backoff_until_ms = now_ms;
            self.set(Health::Probing)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspect_then_healthy() {
        let mut h = NodeHealth::default();
        assert_eq!(
            h.on_node_failure("a", 0).map(|t| t.to),
            Some(Health::Suspect)
        );
        assert_eq!(h.on_success(1).map(|t| t.to), Some(Health::Healthy));
    }

    #[test]
    fn dead_needs_two_sites_in_window() {
        let mut h = NodeHealth::default();
        h.on_node_failure("a", 0);
        h.on_node_failure("a", 1);
        h.on_node_failure("a", 2);
        assert_eq!(h.state, Health::Suspect, "one site only");
        h.on_node_failure("b", 3);
        assert_eq!(h.state, Health::Dead);
        let mut h = NodeHealth::default();
        h.on_node_failure("a", 0);
        h.on_node_failure("b", 1);
        h.on_node_failure("c", 40_000);
        assert_eq!(h.state, Health::Suspect, "outside the 30 s window");
    }

    #[test]
    fn dead_recovers_only_through_probe() {
        let mut h = NodeHealth::default();
        for (i, s) in ["a", "b", "c"].iter().enumerate() {
            h.on_node_failure(s, i as u64);
        }
        assert_eq!(h.state, Health::Dead);
        assert!(!h.probe_due(10));
        assert!(h.probe_due(2 + limits::SMART_BACKOFF_BASE_MS));
        h.start_probe();
        assert_eq!(h.state, Health::Probing);
        h.on_probe(false, 100_000);
        assert_eq!(h.state, Health::Dead);
        assert_eq!(
            h.backoff_until_ms,
            100_000 + 2 * limits::SMART_BACKOFF_BASE_MS
        );
        h.start_probe();
        h.on_probe(true, 200_000);
        assert_eq!(h.state, Health::Healthy);
    }

    #[test]
    fn network_change_moves_dead_to_probing() {
        let mut h = NodeHealth::default();
        for (i, s) in ["a", "b", "c"].iter().enumerate() {
            h.on_node_failure(s, i as u64);
        }
        h.on_network_change(10);
        assert_eq!(h.state, Health::Probing);
        assert!(h.probe_due(10));
    }
}

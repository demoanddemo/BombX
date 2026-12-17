//! Direct-path choice for one Tailscale peer (M4.14 T8, ADR-0021).
//!
//! A small state machine, driven by the peer tunnel and tested on its own:
//! - every candidate endpoint (IPv4 and IPv6, at most `TS_MAX_CANDIDATES`)
//!   is pinged every `TS_PROBE_INTERVAL_SECS`;
//! - the first pong makes the path direct; afterwards a candidate replaces
//!   the current one only when it is `TS_SWITCH_GAIN` faster on
//!   `TS_SWITCH_STREAK` probes in a row;
//! - `TS_MAX_MISSED_PINGS` missed pings, or `TS_DIRECT_IDLE_SECS` without a
//!   pong or inbound packet, fall back to DERP (always kept open);
//! - a network change forgets every measurement and starts over on DERP.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::limits;

/// Why the path last changed (status display and the persistent log).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeReason {
    /// Tunnel just started: DERP.
    Start,
    /// First pong from a candidate.
    Pong,
    /// The peer reached us directly first (ping or WireGuard over UDP).
    Inbound,
    /// A faster candidate, confirmed on consecutive probes.
    Faster,
    /// The current path stopped answering pings.
    MissedPings,
    /// Nothing heard on the current path for a while.
    Idle,
    /// The device changed network.
    NetworkChange,
}

impl ChangeReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Pong => "pong",
            Self::Inbound => "inbound",
            Self::Faster => "faster",
            Self::MissedPings => "missed-pings",
            Self::Idle => "idle",
            Self::NetworkChange => "network-change",
        }
    }
}

/// A change of path: `None` = DERP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChange {
    pub from: Option<SocketAddr>,
    pub to: Option<SocketAddr>,
    pub reason: ChangeReason,
}

/// What `tailscale_status.json` shows for a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathStatus {
    /// `"direct"` or `"derp"`.
    pub path: String,
    pub endpoint: Option<String>,
    pub rtt_ms: Option<u32>,
    pub last_change_reason: String,
}

#[derive(Debug, Clone)]
struct Candidate {
    addr: SocketAddr,
    rtt: Option<Duration>,
    /// Pings sent and not yet answered.
    outstanding: Vec<([u8; 12], Instant)>,
    missed: u8,
    /// Consecutive probes on which this candidate beat the current path.
    streak: u8,
    last_heard: Option<Instant>,
}

impl Candidate {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            rtt: None,
            outstanding: Vec::new(),
            missed: 0,
            streak: 0,
            last_heard: None,
        }
    }
}

/// Path state of one peer.
#[derive(Debug)]
pub struct PathSelector {
    candidates: Vec<Candidate>,
    current: Option<SocketAddr>,
    last_probe: Option<Instant>,
    reason: ChangeReason,
}

impl Default for PathSelector {
    fn default() -> Self {
        Self::new()
    }
}

impl PathSelector {
    #[must_use]
    pub fn new() -> Self {
        Self {
            candidates: Vec::new(),
            current: None,
            last_probe: None,
            reason: ChangeReason::Start,
        }
    }

    /// The direct endpoint in use, `None` = DERP.
    #[must_use]
    pub fn current(&self) -> Option<SocketAddr> {
        self.current
    }

    #[must_use]
    pub fn candidates(&self) -> Vec<SocketAddr> {
        self.candidates.iter().map(|c| c.addr).collect()
    }

    /// Adds an endpoint (deduplicated). When full, the oldest candidate that
    /// is not the current path is dropped.
    pub fn add_candidate(&mut self, addr: SocketAddr) {
        if addr.ip().is_unspecified() || addr.port() == 0 {
            return;
        }
        if self.candidates.iter().any(|c| c.addr == addr) {
            return;
        }
        if self.candidates.len() >= limits::TS_MAX_CANDIDATES {
            let current = self.current;
            if let Some(i) = self.candidates.iter().position(|c| Some(c.addr) != current) {
                self.candidates.remove(i);
            } else {
                return;
            }
        }
        self.candidates.push(Candidate::new(addr));
    }

    /// `true` when a probe round is due.
    #[must_use]
    pub fn probe_due(&self, now: Instant) -> bool {
        self.last_probe.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(limits::TS_PROBE_INTERVAL_SECS)
        })
    }

    /// Starts a probe round: expires unanswered pings and returns every
    /// candidate to ping. May fall back to DERP (missed pings).
    pub fn begin_probe(&mut self, now: Instant) -> (Vec<SocketAddr>, Option<PathChange>) {
        self.last_probe = Some(now);
        let timeout = Duration::from_secs(limits::TS_PING_TIMEOUT_SECS);
        for c in &mut self.candidates {
            let before = c.outstanding.len();
            c.outstanding
                .retain(|(_, sent)| now.saturating_duration_since(*sent) < timeout);
            if c.outstanding.len() < before {
                c.missed = c.missed.saturating_add(1);
                c.streak = 0;
            }
        }
        let mut change = None;
        if let Some(cur) = self.current
            && self
                .candidates
                .iter()
                .any(|c| c.addr == cur && c.missed >= limits::TS_MAX_MISSED_PINGS)
        {
            change = Some(self.set(None, ChangeReason::MissedPings));
        }
        (self.candidates(), change)
    }

    /// Records a ping sent to `addr`.
    pub fn record_ping(&mut self, addr: SocketAddr, tx_id: [u8; 12], now: Instant) {
        if let Some(c) = self.candidates.iter_mut().find(|c| c.addr == addr) {
            if c.outstanding.len() >= 4 {
                c.outstanding.remove(0);
            }
            c.outstanding.push((tx_id, now));
        }
    }

    /// A pong for `tx_id` arrived.
    pub fn on_pong(&mut self, tx_id: [u8; 12], now: Instant) -> Option<PathChange> {
        let idx = self
            .candidates
            .iter()
            .position(|c| c.outstanding.iter().any(|(id, _)| *id == tx_id))?;
        let (addr, rtt) = {
            let c = self.candidates.get_mut(idx)?;
            let sent = c
                .outstanding
                .iter()
                .find(|(id, _)| *id == tx_id)
                .map(|(_, t)| *t)?;
            c.outstanding.retain(|(id, _)| *id != tx_id);
            let rtt = now.saturating_duration_since(sent);
            c.rtt = Some(rtt);
            c.missed = 0;
            c.last_heard = Some(now);
            (c.addr, rtt)
        };
        let Some(cur) = self.current else {
            return Some(self.set(Some(addr), ChangeReason::Pong));
        };
        if cur == addr {
            return None;
        }
        let cur_rtt = self
            .candidates
            .iter()
            .find(|c| c.addr == cur)
            .and_then(|c| c.rtt);
        let faster = cur_rtt.is_none_or(|cr| {
            rtt.as_secs_f64() <= cr.as_secs_f64() * (1.0 - limits::TS_SWITCH_GAIN)
        });
        let c = self.candidates.get_mut(idx)?;
        if faster {
            c.streak = c.streak.saturating_add(1);
            if c.streak >= limits::TS_SWITCH_STREAK {
                c.streak = 0;
                return Some(self.set(Some(addr), ChangeReason::Faster));
            }
        } else {
            c.streak = 0;
        }
        None
    }

    /// A packet (ping or WireGuard) arrived directly from `src`.
    pub fn on_inbound(&mut self, src: SocketAddr, now: Instant) -> Option<PathChange> {
        self.add_candidate(src);
        if let Some(c) = self.candidates.iter_mut().find(|c| c.addr == src) {
            c.last_heard = Some(now);
        }
        if self.current.is_none() {
            return Some(self.set(Some(src), ChangeReason::Inbound));
        }
        None
    }

    /// Falls back to DERP when the current path went quiet.
    pub fn check_idle(&mut self, now: Instant) -> Option<PathChange> {
        let cur = self.current?;
        let heard = self
            .candidates
            .iter()
            .find(|c| c.addr == cur)
            .and_then(|c| c.last_heard);
        let idle = heard.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(limits::TS_DIRECT_IDLE_SECS)
        });
        idle.then(|| self.set(None, ChangeReason::Idle))
    }

    /// The device changed network: back to DERP, measurements forgotten,
    /// a probe round due now.
    pub fn reset(&mut self) -> Option<PathChange> {
        for c in &mut self.candidates {
            *c = Candidate::new(c.addr);
        }
        self.last_probe = None;
        let was = self.current;
        let change = self.set(None, ChangeReason::NetworkChange);
        was.is_some().then_some(change)
    }

    #[must_use]
    pub fn status(&self) -> PathStatus {
        let rtt = self
            .current
            .and_then(|cur| self.candidates.iter().find(|c| c.addr == cur))
            .and_then(|c| c.rtt)
            .map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX));
        PathStatus {
            path: if self.current.is_some() {
                "direct".to_string()
            } else {
                "derp".to_string()
            },
            endpoint: self.current.map(|a| a.to_string()),
            rtt_ms: rtt,
            last_change_reason: self.reason.as_str().to_string(),
        }
    }

    fn set(&mut self, to: Option<SocketAddr>, reason: ChangeReason) -> PathChange {
        let from = self.current;
        self.current = to;
        self.reason = reason;
        for c in &mut self.candidates {
            c.streak = 0;
        }
        if let Some(addr) = to
            && let Some(c) = self.candidates.iter_mut().find(|c| c.addr == addr)
        {
            c.missed = 0;
        }
        PathChange { from, to, reason }
    }
}

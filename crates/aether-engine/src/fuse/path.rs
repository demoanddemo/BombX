//! Fuse 3-tier path ladder state machine (M4.16 T4, ADR-0027).
//!
//! Tier priority (strictly ordered):
//! - **L1 `LanDirect`** (`"lan"`): same-LAN private / link-local / ULA endpoint.
//! - **L2 `P2pDirect`** (`"p2p"`): public IPv4/IPv6 UDP endpoint via STUN + Disco.
//! - **L3 `ProxyRelay`** (`"relay"`): WireGuard UDP ciphertext relayed through
//!   an optional user-selected UDP-capable proxy group (default `None`/off, Q50).
//! - **`Offline`** (`"offline"`): no reachable path.
//!
//! Power / memory saving (ADR-0027 §4):
//! - Once no traffic has flowed for [`limits::FUSE_IDLE_ZERO_PROBE_SECS`] (60 s),
//!   or while Low Power Mode is active, [`FusePathLadder::probe_due`] returns
//!   `false` so zero Disco probe packets are sent in the background.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::limits;

/// Path tier classification matching IPC v1.6 `IpcFusePeerStatus.path_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FusePathKind {
    Offline = 0,
    ProxyRelay = 1,
    P2pDirect = 2,
    LanDirect = 3,
}

impl FusePathKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LanDirect => "lan",
            Self::P2pDirect => "p2p",
            Self::ProxyRelay => "relay",
            Self::Offline => "offline",
        }
    }
}

/// Active selected transport path for one Fuse peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuseActivePath {
    Direct {
        addr: SocketAddr,
        kind: FusePathKind,
        rtt_ms: Option<u32>,
    },
    Relay {
        group: String,
        target: SocketAddr,
        rtt_ms: Option<u32>,
    },
    Offline,
}

impl FuseActivePath {
    #[must_use]
    pub fn kind(&self) -> FusePathKind {
        match self {
            Self::Direct { kind, .. } => *kind,
            Self::Relay { .. } => FusePathKind::ProxyRelay,
            Self::Offline => FusePathKind::Offline,
        }
    }

    #[must_use]
    pub fn endpoint(&self) -> Option<SocketAddr> {
        match self {
            Self::Direct { addr, .. } => Some(*addr),
            Self::Relay { target, .. } => Some(*target),
            Self::Offline => None,
        }
    }

    #[must_use]
    pub fn rtt_ms(&self) -> Option<u32> {
        match self {
            Self::Direct { rtt_ms, .. } | Self::Relay { rtt_ms, .. } => *rtt_ms,
            Self::Offline => None,
        }
    }
}

/// Reason why the active Fuse path changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FusePathChangeReason {
    Start,
    Pong,
    Inbound,
    TierUpgrade,
    Faster,
    MissedPings,
    RelayFallback,
    NetworkChange,
}

/// Notification returned whenever the active path transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FusePathChange {
    pub from: FuseActivePath,
    pub to: FuseActivePath,
    pub reason: FusePathChangeReason,
}

#[derive(Debug, Clone)]
struct Candidate {
    addr: SocketAddr,
    kind: FusePathKind,
    rtt: Option<Duration>,
    outstanding: Vec<([u8; 12], Instant)>,
    missed: u8,
    streak: u8,
    last_heard: Option<Instant>,
}

impl Candidate {
    fn new(addr: SocketAddr, kind: FusePathKind) -> Self {
        Self {
            addr,
            kind,
            rtt: None,
            outstanding: Vec::new(),
            missed: 0,
            streak: 0,
            last_heard: None,
        }
    }

    fn is_healthy(&self) -> bool {
        self.last_heard.is_some() && self.missed < limits::FUSE_MAX_MISSED_PINGS
    }

    fn rtt_ms(&self) -> Option<u32> {
        self.rtt.map(|d| d.as_millis().min(u32::MAX as u128) as u32)
    }
}

/// Returns `true` if `ip` belongs to a local/LAN address range (RFC1918,
/// IPv4 link-local, IPv6 ULA/link-local, or loopback).
#[must_use]
pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_lan_ip(IpAddr::V4(v4)))
        }
    }
}

/// Classifies a direct UDP endpoint into L1 (`LanDirect`) or L2 (`P2pDirect`).
#[must_use]
pub fn classify_endpoint(addr: SocketAddr) -> FusePathKind {
    if is_lan_ip(addr.ip()) {
        FusePathKind::LanDirect
    } else {
        FusePathKind::P2pDirect
    }
}

/// Per-peer 3-tier path ladder state machine.
#[derive(Debug)]
pub struct FusePathLadder {
    candidates: Vec<Candidate>,
    relay_group: Option<String>,
    current: FuseActivePath,
    last_probe: Option<Instant>,
    last_traffic: Instant,
    low_power: bool,
    reason: FusePathChangeReason,
}

impl FusePathLadder {
    #[must_use]
    pub fn new(now: Instant, relay_group: Option<String>) -> Self {
        Self {
            candidates: Vec::new(),
            relay_group,
            current: FuseActivePath::Offline,
            last_probe: None,
            last_traffic: now,
            low_power: false,
            reason: FusePathChangeReason::Start,
        }
    }

    #[must_use]
    pub fn current(&self) -> &FuseActivePath {
        &self.current
    }

    #[must_use]
    pub fn last_change_reason(&self) -> FusePathChangeReason {
        self.reason
    }

    #[must_use]
    pub fn relay_group(&self) -> Option<&str> {
        self.relay_group.as_deref()
    }

    pub fn set_relay_group(&mut self, group: Option<String>) {
        self.relay_group = group.filter(|s| !s.trim().is_empty());
        if self.relay_group.is_none() && matches!(self.current, FuseActivePath::Relay { .. }) {
            self.current = FuseActivePath::Offline;
        }
    }

    pub fn set_low_power(&mut self, low_power: bool) {
        self.low_power = low_power;
    }

    /// Records outbound or inbound WireGuard traffic, waking probing from idle.
    pub fn record_activity(&mut self, now: Instant) {
        self.last_traffic = now;
    }

    /// Returns `true` when idle >= `FUSE_IDLE_ZERO_PROBE_SECS` or in Low Power Mode.
    #[must_use]
    pub fn is_idle(&self, now: Instant) -> bool {
        self.low_power
            || now.saturating_duration_since(self.last_traffic)
                >= Duration::from_secs(limits::FUSE_IDLE_ZERO_PROBE_SECS)
    }

    /// Returns `true` if a Disco probe round should be sent now.
    /// Always `false` while idle or in Low Power Mode (zero-probe power saving).
    #[must_use]
    pub fn probe_due(&self, now: Instant) -> bool {
        if self.is_idle(now) || self.candidates.is_empty() {
            return false;
        }
        self.last_probe.is_none_or(|t| {
            now.saturating_duration_since(t)
                >= Duration::from_secs(limits::FUSE_PROBE_INTERVAL_SECS)
        })
    }

    /// Adds a candidate endpoint with automatic LAN vs P2P classification.
    pub fn add_candidate(&mut self, addr: SocketAddr) {
        self.add_candidate_with_kind(addr, classify_endpoint(addr));
    }

    /// Adds a candidate endpoint with an explicit tier (`LanDirect` or `P2pDirect`).
    /// Useful when tests run simulated public NAT endpoints on loopback addresses.
    pub fn add_candidate_with_kind(&mut self, addr: SocketAddr, kind: FusePathKind) {
        if addr.ip().is_unspecified() || addr.port() == 0 {
            return;
        }
        let tier = match kind {
            FusePathKind::LanDirect => FusePathKind::LanDirect,
            _ => FusePathKind::P2pDirect,
        };
        if let Some(existing) = self.candidates.iter_mut().find(|c| c.addr == addr) {
            existing.kind = tier;
            return;
        }
        if self.candidates.len() >= limits::FUSE_MAX_CANDIDATES {
            let active = self.current.endpoint();
            if let Some(i) = self.candidates.iter().position(|c| Some(c.addr) != active) {
                self.candidates.remove(i);
            } else {
                return;
            }
        }
        self.candidates.push(Candidate::new(addr, tier));
    }

    /// Replaces the peer's candidate list from a live endpoint update (`fuse_endpoints.bin`),
    /// preserving measurements for endpoints that are still present.
    pub fn update_endpoints(&mut self, lan: &[SocketAddr], wan: &[SocketAddr]) {
        let mut desired: Vec<(SocketAddr, FusePathKind)> = Vec::new();
        for &a in lan {
            if !a.ip().is_unspecified() && a.port() != 0 {
                desired.push((a, FusePathKind::LanDirect));
            }
        }
        for &a in wan {
            if !a.ip().is_unspecified()
                && a.port() != 0
                && !desired.iter().any(|(existing, _)| *existing == a)
            {
                desired.push((a, FusePathKind::P2pDirect));
            }
        }
        desired.truncate(limits::FUSE_MAX_CANDIDATES);

        self.candidates
            .retain(|c| desired.iter().any(|(a, _)| *a == c.addr));
        for (addr, kind) in desired {
            self.add_candidate_with_kind(addr, kind);
        }
    }

    #[must_use]
    pub fn candidates(&self) -> Vec<(SocketAddr, FusePathKind)> {
        self.candidates.iter().map(|c| (c.addr, c.kind)).collect()
    }

    /// Starts a probe round, returning `(endpoint, tx_id)` pairs ordered L1 LAN
    /// first, then L2 P2P, and recording outstanding ping timestamps.
    pub fn begin_probe_round<F>(&mut self, now: Instant, next_tx: F) -> Vec<(SocketAddr, [u8; 12])>
    where
        F: FnMut() -> [u8; 12],
    {
        if self.is_idle(now) {
            return Vec::new();
        }
        self.probe_all(now, next_tx)
    }

    /// Hole-punch round (M4.16 T13): like [`Self::begin_probe_round`] but also
    /// while idle, because the peer is punching towards us right now and both
    /// sides must send for the pinholes to open. Still nothing in Low Power Mode.
    pub fn begin_punch_round<F>(&mut self, now: Instant, next_tx: F) -> Vec<(SocketAddr, [u8; 12])>
    where
        F: FnMut() -> [u8; 12],
    {
        if self.low_power {
            return Vec::new();
        }
        self.probe_all(now, next_tx)
    }

    fn probe_all<F>(&mut self, now: Instant, mut next_tx: F) -> Vec<(SocketAddr, [u8; 12])>
    where
        F: FnMut() -> [u8; 12],
    {
        if self.candidates.is_empty() {
            return Vec::new();
        }
        self.last_probe = Some(now);
        // Order L1 LAN candidates first so same-LAN replies win immediately.
        let mut indices: Vec<usize> = (0..self.candidates.len()).collect();
        indices.sort_by(|&a, &b| self.candidates[b].kind.cmp(&self.candidates[a].kind));

        let mut out = Vec::with_capacity(indices.len());
        for idx in indices {
            let tx = next_tx();
            let cand = &mut self.candidates[idx];
            cand.outstanding.push((tx, now));
            if cand.outstanding.len() > 8 {
                cand.outstanding.remove(0);
            }
            out.push((cand.addr, tx));
        }
        out
    }

    /// Processes a Disco `Pong` from `from` matching `tx_id`.
    pub fn on_pong(
        &mut self,
        from: SocketAddr,
        tx_id: [u8; 12],
        now: Instant,
    ) -> Option<FusePathChange> {
        self.record_activity(now);
        if !self.candidates.iter().any(|c| c.addr == from) {
            self.add_candidate(from);
        }
        let cand_idx = self.candidates.iter().position(|c| c.addr == from)?;
        let sent_at = {
            let c = &mut self.candidates[cand_idx];
            let pos = c.outstanding.iter().position(|(t, _)| *t == tx_id);
            pos.map(|i| c.outstanding.remove(i).1)
        };
        let rtt = sent_at.map(|t| now.saturating_duration_since(t));
        let (cand_kind, cand_rtt_ms) = {
            let c = &mut self.candidates[cand_idx];
            c.missed = 0;
            c.last_heard = Some(now);
            if let Some(d) = rtt {
                c.rtt = Some(d);
            }
            (c.kind, c.rtt_ms())
        };

        // Evaluate whether `from` should become the active path.
        match &self.current {
            FuseActivePath::Offline | FuseActivePath::Relay { .. } => {
                let reason = if matches!(self.current, FuseActivePath::Relay { .. }) {
                    FusePathChangeReason::TierUpgrade
                } else {
                    FusePathChangeReason::Pong
                };
                self.switch_to(
                    FuseActivePath::Direct {
                        addr: from,
                        kind: cand_kind,
                        rtt_ms: cand_rtt_ms,
                    },
                    reason,
                )
            }
            FuseActivePath::Direct {
                addr: cur_addr,
                kind: cur_kind,
                rtt_ms: cur_rtt_ms,
            } => {
                if *cur_addr == from {
                    // Refresh RTT in place without firing a path change.
                    self.current = FuseActivePath::Direct {
                        addr: from,
                        kind: cand_kind,
                        rtt_ms: cand_rtt_ms,
                    };
                    return None;
                }
                // Higher tier (L1 LAN over L2 P2P) upgrades immediately, or replace an
                // unconfirmed path (rtt_ms == None) with any confirmed Pong path.
                if cand_kind > *cur_kind || (cur_rtt_ms.is_none() && cand_rtt_ms.is_some()) {
                    return self.switch_to(
                        FuseActivePath::Direct {
                            addr: from,
                            kind: cand_kind,
                            rtt_ms: cand_rtt_ms,
                        },
                        FusePathChangeReason::TierUpgrade,
                    );
                }
                // Same tier: switch only if consistently faster by FUSE_SWITCH_GAIN.
                if cand_kind == *cur_kind {
                    let cur_rtt = self
                        .candidates
                        .iter()
                        .find(|c| c.addr == *cur_addr)
                        .and_then(|c| c.rtt);
                    if let (Some(new_d), Some(old_d)) = (rtt, cur_rtt) {
                        let threshold = old_d.mul_f64(1.0 - limits::FUSE_SWITCH_GAIN);
                        if new_d < threshold {
                            self.candidates[cand_idx].streak =
                                self.candidates[cand_idx].streak.saturating_add(1);
                            if self.candidates[cand_idx].streak >= limits::FUSE_SWITCH_STREAK {
                                self.candidates[cand_idx].streak = 0;
                                return self.switch_to(
                                    FuseActivePath::Direct {
                                        addr: from,
                                        kind: cand_kind,
                                        rtt_ms: cand_rtt_ms,
                                    },
                                    FusePathChangeReason::Faster,
                                );
                            }
                        } else {
                            self.candidates[cand_idx].streak = 0;
                        }
                    }
                }
                None
            }
        }
    }

    /// Records an inbound direct UDP packet (WireGuard or Disco Ping) from `from`.
    pub fn on_inbound_packet(&mut self, from: SocketAddr, now: Instant) -> Option<FusePathChange> {
        self.record_activity(now);
        if !self.candidates.iter().any(|c| c.addr == from) {
            self.add_candidate(from);
        }
        let cand_idx = self.candidates.iter().position(|c| c.addr == from)?;
        let c = &mut self.candidates[cand_idx];
        c.missed = 0;
        c.last_heard = Some(now);
        let kind = c.kind;
        let rtt_ms = c.rtt_ms();

        if matches!(
            self.current,
            FuseActivePath::Offline | FuseActivePath::Relay { .. }
        ) {
            return self.switch_to(
                FuseActivePath::Direct {
                    addr: from,
                    kind,
                    rtt_ms,
                },
                FusePathChangeReason::Inbound,
            );
        }
        None
    }

    /// Advances timeouts: expires missed Disco pings, demotes broken direct paths
    /// to the best remaining direct candidate, or falls back to L3 `ProxyRelay`
    /// (only when `relay_group` is configured, Q50).
    pub fn tick(&mut self, now: Instant) -> Option<FusePathChange> {
        let timeout = Duration::from_secs(limits::FUSE_PING_TIMEOUT_SECS);
        for c in &mut self.candidates {
            let before = c.outstanding.len();
            c.outstanding
                .retain(|(_, sent)| now.saturating_duration_since(*sent) < timeout);
            let expired = before.saturating_sub(c.outstanding.len());
            if expired > 0 {
                c.missed = c.missed.saturating_add(expired.min(u8::MAX as usize) as u8);
                c.streak = 0;
            }
        }

        // Check if current direct path is now unhealthy.
        let current_broken = match &self.current {
            FuseActivePath::Direct { addr, .. } => self
                .candidates
                .iter()
                .find(|c| c.addr == *addr)
                .is_none_or(|c| c.missed >= limits::FUSE_MAX_MISSED_PINGS),
            FuseActivePath::Offline => {
                // If we probed and every candidate failed >= FUSE_MAX_MISSED_PINGS,
                // consider L3 relay fallback.
                !self.candidates.is_empty()
                    && self
                        .candidates
                        .iter()
                        .all(|c| c.missed >= limits::FUSE_MAX_MISSED_PINGS)
            }
            FuseActivePath::Relay { .. } => false,
        };

        if !current_broken {
            return None;
        }

        // 1. Try best remaining healthy direct candidate (L1 > L2, lowest RTT).
        if let Some(best) = self.best_healthy_direct() {
            return self.switch_to(best, FusePathChangeReason::MissedPings);
        }

        // 2. Fall back to L3 ProxyRelay ONLY if user configured `relay_group` (Q50).
        if let Some(relay_path) = self.build_relay_path() {
            return self.switch_to(relay_path, FusePathChangeReason::RelayFallback);
        }

        // 3. Otherwise Offline.
        self.switch_to(FuseActivePath::Offline, FusePathChangeReason::MissedPings)
    }

    /// Resets measurements on network change (e.g. Wi-Fi <-> 5G) and wakes probing.
    pub fn on_network_change(&mut self, now: Instant) -> Option<FusePathChange> {
        self.record_activity(now);
        self.last_probe = None;
        for c in &mut self.candidates {
            c.rtt = None;
            c.outstanding.clear();
            c.missed = 0;
            c.streak = 0;
            c.last_heard = None;
        }
        let fallback = self.build_relay_path().unwrap_or(FuseActivePath::Offline);
        self.switch_to(fallback, FusePathChangeReason::NetworkChange)
    }

    fn best_healthy_direct(&self) -> Option<FuseActivePath> {
        self.candidates
            .iter()
            .filter(|c| c.is_healthy())
            .max_by(|a, b| {
                a.kind.cmp(&b.kind).then_with(|| {
                    b.rtt
                        .unwrap_or(Duration::MAX)
                        .cmp(&a.rtt.unwrap_or(Duration::MAX))
                })
            })
            .map(|c| FuseActivePath::Direct {
                addr: c.addr,
                kind: c.kind,
                rtt_ms: c.rtt_ms(),
            })
    }

    fn build_relay_path(&self) -> Option<FuseActivePath> {
        let group = self.relay_group.as_ref()?.clone();
        // Prefer a WAN endpoint as the relay target, falling back to any candidate.
        let target = self
            .candidates
            .iter()
            .find(|c| c.kind == FusePathKind::P2pDirect)
            .or_else(|| self.candidates.first())
            .map(|c| c.addr)?;
        Some(FuseActivePath::Relay {
            group,
            target,
            rtt_ms: None,
        })
    }

    fn switch_to(
        &mut self,
        next: FuseActivePath,
        reason: FusePathChangeReason,
    ) -> Option<FusePathChange> {
        if self.current == next {
            return None;
        }
        let from = std::mem::replace(&mut self.current, next.clone());
        self.reason = reason;
        Some(FusePathChange {
            from,
            to: next,
            reason,
        })
    }
}

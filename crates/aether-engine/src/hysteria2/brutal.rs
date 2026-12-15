//! Hysteria2 Brutal congestion controller for `quinn` (ADR-0009, M2d T1).
//!
//! Tracks a 5-second sliding window of acknowledged vs. lost bytes and adjusts
//! the congestion window to sustain `target_bps / ack_rate`, clamped to
//! iOS-safe memory bounds. Falls back to `quinn::congestion::BbrConfig` when
//! no explicit upload bandwidth is configured.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;

const SLOT_COUNT: usize = 5;
const MIN_ACK_RATE: f64 = 0.2;
const MIN_SAMPLE_BYTES: u64 = 16 * 1024;
const MAX_BRUTAL_CWND_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB ceiling for iOS memory safety

/// Factory for [`BrutalController`].
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    /// Target sending rate in bytes per second.
    pub target_bps: u64,
    /// Optional upper bound on congestion window in bytes.
    pub max_cwnd: u64,
}

impl BrutalConfig {
    #[must_use]
    pub const fn from_mbps(up_mbps: u32) -> Self {
        let target_bps = (up_mbps as u64) * 1_000_000 / 8;
        Self {
            target_bps,
            max_cwnd: MAX_BRUTAL_CWND_BYTES,
        }
    }
}

/// Returns a [`BrutalConfig`] controller factory when `up_mbps > 0`, otherwise
/// falls back to `quinn`'s built-in [`BbrConfig`].
#[must_use]
pub fn build_congestion_factory(up_mbps: Option<u32>) -> Arc<dyn ControllerFactory + Send + Sync> {
    match up_mbps {
        Some(mbps) if mbps > 0 => Arc::new(BrutalConfig::from_mbps(mbps)),
        _ => Arc::new(BbrConfig::default()),
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(
            self.target_bps,
            self.max_cwnd,
            now,
            current_mtu,
        ))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Slot {
    sec: u64,
    acked_bytes: u64,
    lost_bytes: u64,
}

/// Pure-Rust Hysteria2 Brutal congestion controller.
#[derive(Debug, Clone)]
pub struct BrutalController {
    target_bps: u64,
    max_cwnd: u64,
    mtu: u64,
    epoch: Instant,
    slots: [Slot; SLOT_COUNT],
    rtt: Duration,
    cwnd: u64,
}

impl BrutalController {
    #[must_use]
    pub fn new(target_bps: u64, max_cwnd: u64, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu).max(1200);
        let init_rtt = Duration::from_millis(100);
        let mut ctrl = Self {
            target_bps,
            max_cwnd: max_cwnd.max(mtu * 10),
            mtu,
            epoch: now,
            slots: [Slot::default(); SLOT_COUNT],
            rtt: init_rtt,
            cwnd: mtu * 10,
        };
        ctrl.recompute_cwnd(now);
        ctrl
    }

    fn slot_mut(&mut self, now: Instant) -> &mut Slot {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        let idx = (sec as usize) % SLOT_COUNT;
        let slot = &mut self.slots[idx];
        if slot.sec != sec {
            slot.sec = sec;
            slot.acked_bytes = 0;
            slot.lost_bytes = 0;
        }
        slot
    }

    /// Computes the current sliding-window ack rate in `[MIN_ACK_RATE, 1.0]`.
    #[must_use]
    pub fn current_ack_rate(&self, now: Instant) -> f64 {
        let cur_sec = now.saturating_duration_since(self.epoch).as_secs();
        let mut acked = 0u64;
        let mut lost = 0u64;
        for slot in &self.slots {
            if cur_sec.saturating_sub(slot.sec) < SLOT_COUNT as u64 {
                acked = acked.saturating_add(slot.acked_bytes);
                lost = lost.saturating_add(slot.lost_bytes);
            }
        }
        let total = acked.saturating_add(lost);
        if total < MIN_SAMPLE_BYTES {
            return 1.0;
        }
        ((acked as f64) / (total as f64)).clamp(MIN_ACK_RATE, 1.0)
    }

    /// Updates internal RTT and recomputes `cwnd` (also callable in unit tests).
    pub fn update_rtt_and_recompute(&mut self, rtt: Duration, now: Instant) {
        if !rtt.is_zero() {
            self.rtt = rtt;
        }
        self.recompute_cwnd(now);
    }

    fn recompute_cwnd(&mut self, now: Instant) {
        let ack_rate = self.current_ack_rate(now);
        let pacing_bps = (self.target_bps as f64) / ack_rate;
        let rtt_secs = self.rtt.as_secs_f64().max(0.005);
        // 2x BDP window so pacing keeps the pipe full under jitter.
        let raw_cwnd = (pacing_bps * rtt_secs * 2.0) as u64;
        let min_cwnd = self.mtu.saturating_mul(10);
        self.cwnd = raw_cwnd.clamp(min_cwnd, self.max_cwnd);
    }

    /// Records acknowledged bytes directly (useful for deterministic unit tests).
    pub fn record_ack_sample(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        let slot = self.slot_mut(now);
        slot.acked_bytes = slot.acked_bytes.saturating_add(bytes);
        self.update_rtt_and_recompute(rtt, now);
    }

    /// Records lost bytes directly (useful for deterministic unit tests).
    pub fn record_loss_sample(&mut self, now: Instant, lost_bytes: u64) {
        let slot = self.slot_mut(now);
        slot.lost_bytes = slot.lost_bytes.saturating_add(lost_bytes);
        self.recompute_cwnd(now);
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.record_ack_sample(now, bytes, rtt.get());
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.record_loss_sample(now, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1200);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn initial_window(&self) -> u64 {
        self.cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
}

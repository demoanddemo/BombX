//! In-process fault-injection bench (S11, Q15 option a).
//!
//! Simulates nodes whose behaviour is a function of (node, site, time) and
//! drives [`SmartCore`] exactly as the data plane does: select, try nodes in
//! order within the retry budget and replay rules, report outcomes, run the
//! probes it asks for. Time comes from a [`ManualClock`], so scenarios are
//! deterministic. Used by `tests/smart_scenarios.rs`.

use super::clock::{Clock, ManualClock};
use super::core::{ProbeTask, SelectReason, SmartConfig, SmartCore};
use super::retry::{FailPhase, replayable};
use super::stats::Sample;

/// What one attempt on a node does.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SimOutcome {
    /// Works: connect time to the proxy and time to the remote first byte.
    Ok { connect_ms: u32, ttfb_ms: u32 },
    /// Fails in `phase` after `after_ms` (a black hole = `Connect` after the timeout).
    Fail { phase: FailPhase, after_ms: u32 },
    /// No answer at all: times out at the node's adaptive connect timeout.
    BlackHole,
}

/// Behaviour of the simulated network.
pub type Behaviour = Box<dyn Fn(&str, &str, u64) -> SimOutcome + Send>;

/// Result of one simulated request.
#[derive(Debug, Clone, PartialEq)]
pub struct RequestResult {
    pub ok: bool,
    /// Node that carried it (or the last one tried).
    pub node: String,
    pub attempts: usize,
    pub elapsed_ms: u64,
    pub reason: SelectReason,
    /// The first node chosen before any retry.
    pub first_choice: String,
}

/// The bench.
pub struct SmartBench {
    pub core: SmartCore,
    pub clock: ManualClock,
    behaviour: Behaviour,
    /// Probes the core asked for and the bench executed.
    pub probes_run: Vec<(u64, ProbeTask)>,
    /// First client bytes of simulated connections (TLS ClientHello by default).
    pub first_bytes: Vec<u8>,
}

/// A minimal TLS ClientHello record header (replayable).
pub const CLIENT_HELLO: [u8; 6] = [0x16, 0x03, 0x01, 0x00, 0x40, 0x01];

impl SmartBench {
    /// One smart group `group` with `members` and `cfg`.
    #[must_use]
    pub fn new(group: &str, members: &[&str], cfg: SmartConfig, behaviour: Behaviour) -> Self {
        let mut core = SmartCore::new();
        core.set_groups(vec![(
            group.to_string(),
            members.iter().map(|s| (*s).to_string()).collect(),
            cfg,
        )]);
        Self {
            core,
            clock: ManualClock::new(1_000_000),
            behaviour,
            probes_run: Vec::new(),
            first_bytes: CLIENT_HELLO.to_vec(),
        }
    }

    pub fn set_behaviour(&mut self, behaviour: Behaviour) {
        self.behaviour = behaviour;
    }

    #[must_use]
    pub fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    pub fn advance(&mut self, ms: u64) {
        self.clock.advance(ms);
    }

    /// Runs probe tasks against the behaviour (site "*" = node-wide).
    pub fn run_probes(&mut self, tasks: Vec<ProbeTask>) {
        for t in tasks {
            let now = self.now();
            let out = (self.behaviour)(&t.node, "*", now);
            match out {
                SimOutcome::Ok {
                    connect_ms,
                    ttfb_ms,
                } => {
                    self.core.record_probe(
                        &t.node,
                        true,
                        Some(connect_ms),
                        Some(connect_ms + ttfb_ms),
                        now,
                    );
                }
                SimOutcome::Fail { phase, .. } => {
                    let hs = matches!(
                        phase,
                        FailPhase::BeforeFirstByte | FailPhase::AfterFirstByte
                    )
                    .then_some(50);
                    self.core.record_probe(&t.node, false, hs, None, now);
                }
                SimOutcome::BlackHole => self.core.record_probe(&t.node, false, None, None, now),
            }
            self.probes_run.push((now, t));
        }
    }

    /// One new connection of `group` to `host`, then any probes it unlocks.
    pub fn request(&mut self, group: &str, host: &str) -> RequestResult {
        let start = self.now();
        let Some(sel) = self.core.select(group, Some(host), start) else {
            return RequestResult {
                ok: false,
                node: String::new(),
                attempts: 0,
                elapsed_ms: 0,
                reason: SelectReason::AllDeadFallback,
                first_choice: String::new(),
            };
        };
        let mut elapsed: u64 = 0;
        let mut attempts = 0;
        let mut last = String::new();
        let mut ok = false;
        for (i, node) in sel.order.iter().enumerate() {
            attempts += 1;
            last.clone_from(node);
            let now = start + elapsed;
            let timeout = sel.timeouts_ms.get(i).copied().unwrap_or(5000);
            match (self.behaviour)(node, &sel.site, now) {
                SimOutcome::Ok {
                    connect_ms,
                    ttfb_ms,
                } => {
                    elapsed += u64::from(connect_ms) + u64::from(ttfb_ms);
                    self.core.record_success(
                        Some(group),
                        &sel.site,
                        node,
                        Sample {
                            connect_ms: Some(connect_ms),
                            ttfb_ms: Some(ttfb_ms),
                            ok: true,
                            ..Sample::default()
                        },
                        start + elapsed,
                    );
                    ok = true;
                    break;
                }
                SimOutcome::Fail { phase, after_ms } => {
                    elapsed += u64::from(after_ms).min(timeout);
                    self.core.record_failure(
                        Some(group),
                        &sel.site,
                        node,
                        phase,
                        None,
                        start + elapsed,
                    );
                    if !replayable(phase, &self.first_bytes, false) {
                        break;
                    }
                }
                SimOutcome::BlackHole => {
                    elapsed += timeout;
                    self.core.record_failure(
                        Some(group),
                        &sel.site,
                        node,
                        FailPhase::Connect,
                        None,
                        start + elapsed,
                    );
                }
            }
        }
        self.clock.set(start + elapsed);
        let tasks = self.core.note_traffic(start + elapsed);
        self.run_probes(tasks);
        RequestResult {
            ok,
            node: last,
            attempts,
            elapsed_ms: elapsed,
            reason: sel.reason,
            first_choice: sel.order.first().cloned().unwrap_or_default(),
        }
    }
}

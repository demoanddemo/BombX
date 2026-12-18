//! Data-plane decision log (ADR-0015).
//!
//! Every TCP connection the tunnel routes is recorded here whether or not the
//! UI is subscribed to telemetry, so the rule debugger can open the decision
//! chain of a connection after the fact. Bounded by
//! [`limits::DECISION_LOG_CAPACITY`]; the oldest entry is dropped when full.
//! Entries are metadata only: no payload bytes and no rule strings.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use aether_ipc::{
    IpcConnectionSummary, IpcConnectionTrace, IpcHostSource, IpcResolveTrace, IpcRouteKind,
    SNAPSHOT_LIMIT_MAX,
};

use crate::limits;

/// Bounded, process-wide log of routing decisions.
#[derive(Debug)]
pub struct DecisionLog {
    cap: usize,
    next_id: AtomicU64,
    inner: Mutex<VecDeque<IpcConnectionTrace>>,
}

impl DecisionLog {
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            next_id: AtomicU64::new(1),
            inner: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    /// The log shared by the TUN pump and the IPC handler.
    pub fn global() -> &'static DecisionLog {
        static LOG: OnceLock<DecisionLog> = OnceLock::new();
        LOG.get_or_init(|| DecisionLog::with_capacity(limits::DECISION_LOG_CAPACITY))
    }

    /// Connection id unique for the life of the process (survives pump restarts,
    /// so a reconnect never reuses an id still in the log).
    pub fn next_conn_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Records a new routing decision, evicting the oldest entry if full.
    pub fn begin(
        &self,
        generation: u64,
        summary: IpcConnectionSummary,
        host_source: IpcHostSource,
        route_kind: IpcRouteKind,
    ) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        guard.retain(|t| t.summary.conn_id != summary.conn_id);
        while guard.len() >= self.cap {
            let _ = guard.pop_front();
        }
        guard.push_back(IpcConnectionTrace {
            generation,
            summary,
            host_source,
            route_kind,
            resolve: None,
            fallback_used: false,
            smart: None,
            mitm: None,
        });
    }

    fn with_entry(&self, conn_id: u64, f: impl FnOnce(&mut IpcConnectionTrace)) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(entry) = guard
                .iter_mut()
                .rev()
                .find(|t| t.summary.conn_id == conn_id)
        {
            f(entry);
        }
    }

    /// Replaces the summary of a logged connection (dial done, closed). A
    /// connection already evicted is not re-added.
    pub fn update(&self, summary: &IpcConnectionSummary) {
        self.with_entry(summary.conn_id, |t| t.summary = summary.clone());
    }

    /// Stores the dial-time DNS resolve of a connection.
    pub fn set_resolve(&self, conn_id: u64, resolve: IpcResolveTrace) {
        self.with_entry(conn_id, |t| t.resolve = Some(resolve));
    }

    /// Stores how a smart group chose the node (IPC v1.4).
    pub fn set_smart(&self, conn_id: u64, smart: aether_ipc::IpcSmartTrace) {
        self.with_entry(conn_id, |t| t.smart = Some(smart));
    }

    /// Stores whether the connection was decrypted, and why not (IPC v1.5).
    pub fn set_mitm(&self, conn_id: u64, mitm: aether_ipc::IpcMitmTrace) {
        self.with_entry(conn_id, |t| t.mitm = Some(mitm));
    }

    /// Marks that a fallback node carried the connection.
    pub fn set_fallback_used(&self, conn_id: u64) {
        self.with_entry(conn_id, |t| t.fallback_used = true);
    }

    #[must_use]
    pub fn get(&self, conn_id: u64) -> Option<IpcConnectionTrace> {
        let guard = self.inner.lock().ok()?;
        guard
            .iter()
            .rev()
            .find(|t| t.summary.conn_id == conn_id)
            .cloned()
    }

    /// Up to `min(limit, SNAPSHOT_LIMIT_MAX)` most recent entries, oldest first.
    ///
    /// The entries also fit in [`limits::DECISION_LOG_RESPONSE_BYTES_MAX`]
    /// encoded bytes: when long host / node names would make the answer too
    /// large for one IPC frame, the oldest entries are left out, so the list
    /// never fails as a whole (M4.15 phone check: empty Inspector list).
    #[must_use]
    pub fn recent(&self, limit: u16) -> Vec<IpcConnectionTrace> {
        let max_items = usize::from(limit.min(SNAPSHOT_LIMIT_MAX));
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut picked: Vec<IpcConnectionTrace> = Vec::with_capacity(max_items.min(guard.len()));
        let mut bytes = 0usize;
        for trace in guard.iter().rev().take(max_items) {
            let size = encoded_size(trace);
            if bytes.saturating_add(size) > limits::DECISION_LOG_RESPONSE_BYTES_MAX {
                break;
            }
            bytes = bytes.saturating_add(size);
            picked.push(trace.clone());
        }
        picked.reverse();
        picked
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Postcard size of one entry; an entry that cannot be encoded counts as
/// too large to send.
fn encoded_size(trace: &IpcConnectionTrace) -> usize {
    postcard::serialize_with_flavor::<_, postcard::ser_flavors::Size, usize>(
        trace,
        postcard::ser_flavors::Size::default(),
    )
    .unwrap_or(usize::MAX)
}

/// Latest physical memory footprint of the host process (the iOS tunnel
/// extension), as measured by the shell's watchdog. Reported in
/// `TrafficTick`; 0 until the first measurement.
static MEMORY_FOOTPRINT_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Records the host's latest memory footprint.
pub fn set_memory_footprint(bytes: u64) {
    MEMORY_FOOTPRINT_BYTES.store(bytes, std::sync::atomic::Ordering::Relaxed);
}

/// The host's latest memory footprint (0 = not measured yet).
pub fn memory_footprint() -> u64 {
    MEMORY_FOOTPRINT_BYTES.load(std::sync::atomic::Ordering::Relaxed)
}

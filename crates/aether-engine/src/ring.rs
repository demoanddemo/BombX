//! Bounded connection summary ring buffer (`limits::CONNECTION_RING_CAPACITY`).

use std::collections::VecDeque;
use std::sync::Mutex;

use aether_ipc::{IpcConnectionSummary, SNAPSHOT_LIMIT_MAX};

use crate::limits;

/// Volatile ring buffer of recent connection summaries for the Inspector (SPEC §5.8).
///
/// Strictly capped at [`limits::CONNECTION_RING_CAPACITY`]; drops the oldest
/// entry when full. Never buffers HTTP/TLS payloads.
#[derive(Debug)]
pub struct ConnectionRing {
    cap: usize,
    inner: Mutex<VecDeque<IpcConnectionSummary>>,
}

impl ConnectionRing {
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(limits::CONNECTION_RING_CAPACITY)
    }

    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            inner: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    /// Records a connection summary, evicting the oldest if at capacity.
    pub fn push(&self, summary: IpcConnectionSummary) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.len() >= self.cap {
                let _ = guard.pop_front();
            }
            guard.push_back(summary);
        }
    }

    /// Returns up to `min(limit, SNAPSHOT_LIMIT_MAX)` most recent summaries.
    #[must_use]
    pub fn snapshot(&self, limit: u16) -> Vec<IpcConnectionSummary> {
        let max_items = usize::from(limit.min(SNAPSHOT_LIMIT_MAX));
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let skip = guard.len().saturating_sub(max_items);
        guard.iter().skip(skip).cloned().collect()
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

impl Default for ConnectionRing {
    fn default() -> Self {
        Self::new()
    }
}

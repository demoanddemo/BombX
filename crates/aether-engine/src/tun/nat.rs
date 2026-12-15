//! Fixed-size LRU UDP NAT table (`limits::UDP_NAT_CAPACITY`, `limits::UDP_NAT_IDLE_SECS`).
//!
//! Cleared completely on network change (`notify_network_changed`, SPEC §5.3.2).

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::limits;

/// Key identifying a UDP flow inside the TUN NAT table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpNatKey {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

struct NatEntry<V> {
    value: V,
    last_active: Instant,
}

/// Fixed-capacity LRU UDP NAT table with idle expiration.
pub struct UdpNatTable<V> {
    cap: usize,
    idle_timeout: Duration,
    entries: HashMap<UdpNatKey, NatEntry<V>>,
    order: VecDeque<UdpNatKey>,
}

impl<V> UdpNatTable<V> {
    /// Creates a NAT table bounded by [`limits::UDP_NAT_CAPACITY`] and [`limits::UDP_NAT_IDLE_SECS`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            limits::UDP_NAT_CAPACITY,
            Duration::from_secs(limits::UDP_NAT_IDLE_SECS),
        )
    }

    #[must_use]
    pub fn with_limits(cap: usize, idle_timeout: Duration) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            idle_timeout,
            entries: HashMap::with_capacity(cap.min(256)),
            order: VecDeque::with_capacity(cap.min(256)),
        }
    }

    /// Looks up `key`, promoting it to MRU and updating `last_active`.
    pub fn get_mut(&mut self, key: &UdpNatKey, now: Instant) -> Option<&mut V> {
        if self.entries.contains_key(key) {
            self.touch(*key);
            if let Some(entry) = self.entries.get_mut(key) {
                entry.last_active = now;
                return Some(&mut entry.value);
            }
        }
        None
    }

    /// Gets an existing entry or inserts a new one, evicting the LRU entry if at capacity.
    pub fn get_or_insert_with<F: FnOnce() -> V>(
        &mut self,
        key: UdpNatKey,
        now: Instant,
        create: F,
    ) -> &mut V {
        if self.entries.contains_key(&key) {
            self.touch(key);
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.last_active = now;
            }
        } else {
            if self.entries.len() >= self.cap
                && let Some(evicted) = self.order.pop_front()
            {
                self.entries.remove(&evicted);
            }
            self.entries.insert(
                key,
                NatEntry {
                    value: create(),
                    last_active: now,
                },
            );
            self.order.push_back(key);
        }
        // Key was just verified/inserted above.
        match self.entries.get_mut(&key) {
            Some(e) => &mut e.value,
            None => unreachable!("key just inserted"),
        }
    }

    /// Evicts all entries idle longer than `idle_timeout` and returns the evicted count.
    pub fn evict_idle(&mut self, now: Instant) -> usize {
        let timeout = self.idle_timeout;
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_active) <= timeout);
        self.order.retain(|k| self.entries.contains_key(k));
        before.saturating_sub(self.entries.len())
    }

    /// Clears all NAT mappings (MUST be called on network change per SPEC §5.3.2).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn touch(&mut self, key: UdpNatKey) {
        if let Some(pos) = self.order.iter().position(|k| k == &key) {
            let _ = self.order.remove(pos);
        }
        self.order.push_back(key);
    }
}

impl<V> Default for UdpNatTable<V> {
    fn default() -> Self {
        Self::new()
    }
}

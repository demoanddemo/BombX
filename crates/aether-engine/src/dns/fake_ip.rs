//! Bidirectional Fake-IP LRU pool (`198.18.0.0/15` & `fc00::/18`, SPEC §5.3.3).
//!
//! Strictly bounded to [`crate::limits::FAKE_IP_CAPACITY`].

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use crate::limits;

// 198.18.0.0/15: 0xC612_0000 ..= 0xC613_FFFF (skip .0.0 and .255.255)
const V4_BASE: u32 = 0xC612_0000;
const V4_MASK: u32 = 0xFFFE_0000;
const V4_FIRST: u32 = 0xC612_0001;
const V4_LAST: u32 = 0xC613_FFFE;

// fc00::/18: top 18 bits == 0b1111_1100_0000_0000_00
const V6_BASE: u128 = 0xFC00_0000_0000_0000_0000_0000_0000_0000;
const V6_MASK: u128 = 0xFFFF_C000_0000_0000_0000_0000_0000_0000;

/// Returns `true` if `ip` belongs to the Aether Fake-IP pool (`198.18.0.0/15` or `fc00::/18`).
#[must_use]
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => (u32::from(v4) & V4_MASK) == V4_BASE,
        IpAddr::V6(v6) => (u128::from(v6) & V6_MASK) == V6_BASE,
    }
}

struct PoolInner<I: Copy + Eq + std::hash::Hash> {
    cap: usize,
    host_to_ip: HashMap<String, I>,
    ip_to_host: HashMap<I, String>,
    /// FIFO/LRU order: front = oldest, back = most recently used.
    order: VecDeque<I>,
    next_cursor: u64,
}

impl<I: Copy + Eq + std::hash::Hash> PoolInner<I> {
    fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            host_to_ip: HashMap::with_capacity(cap.min(1024)),
            ip_to_host: HashMap::with_capacity(cap.min(1024)),
            order: VecDeque::with_capacity(cap.min(1024)),
            next_cursor: 0,
        }
    }

    fn touch(&mut self, ip: I) {
        if let Some(pos) = self.order.iter().position(|&x| x == ip) {
            let _ = self.order.remove(pos);
        }
        self.order.push_back(ip);
    }

    fn get_or_alloc<F: Fn(u64) -> I>(&mut self, host_lower: &str, make_ip: F) -> I {
        if let Some(&existing) = self.host_to_ip.get(host_lower) {
            self.touch(existing);
            return existing;
        }

        // If at capacity, reuse the LRU entry's IP!
        let ip = if self.ip_to_host.len() >= self.cap {
            if let Some(evicted_ip) = self.order.pop_front() {
                if let Some(old_host) = self.ip_to_host.remove(&evicted_ip) {
                    self.host_to_ip.remove(&old_host);
                }
                evicted_ip
            } else {
                let c = self.next_cursor;
                self.next_cursor = self.next_cursor.wrapping_add(1);
                make_ip(c)
            }
        } else {
            let c = self.next_cursor;
            self.next_cursor = self.next_cursor.wrapping_add(1);
            make_ip(c)
        };

        let host = host_lower.to_string();
        self.host_to_ip.insert(host.clone(), ip);
        self.ip_to_host.insert(ip, host);
        self.order.push_back(ip);
        ip
    }

    fn lookup_host(&mut self, ip: I) -> Option<String> {
        let host = self.ip_to_host.get(&ip)?.clone();
        self.touch(ip);
        Some(host)
    }

    fn clear(&mut self) {
        self.host_to_ip.clear();
        self.ip_to_host.clear();
        self.order.clear();
        self.next_cursor = 0;
    }
}

/// Thread-safe bidirectional Fake-IP pool for both IPv4 and IPv6.
pub struct FakeIpPool {
    v4: Mutex<PoolInner<Ipv4Addr>>,
    v6: Mutex<PoolInner<Ipv6Addr>>,
}

impl FakeIpPool {
    /// Creates a Fake-IP pool capped at [`limits::FAKE_IP_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(limits::FAKE_IP_CAPACITY)
    }

    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            v4: Mutex::new(PoolInner::new(cap)),
            v6: Mutex::new(PoolInner::new(cap)),
        }
    }

    /// Allocates (or reuses) a Fake-IPv4 in `198.18.0.0/15` for `host`.
    #[must_use]
    pub fn allocate_v4(&self, host: &str) -> Ipv4Addr {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let span = u64::from(V4_LAST - V4_FIRST + 1);
        match self.v4.lock() {
            Ok(mut guard) => guard.get_or_alloc(&norm, |c| {
                let addr = V4_FIRST + (c % span) as u32;
                Ipv4Addr::from(addr)
            }),
            Err(_) => Ipv4Addr::from(V4_FIRST),
        }
    }

    /// Allocates (or reuses) a Fake-IPv6 in `fc00::/18` for `host`.
    #[must_use]
    pub fn allocate_v6(&self, host: &str) -> Ipv6Addr {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        match self.v6.lock() {
            Ok(mut guard) => guard.get_or_alloc(&norm, |c| {
                let offset = u128::from(c.saturating_add(1));
                Ipv6Addr::from(V6_BASE | offset)
            }),
            Err(_) => Ipv6Addr::from(V6_BASE | 1),
        }
    }

    /// Reverse-maps a Fake-IP back to its original domain name.
    #[must_use]
    pub fn lookup_host(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => self.v4.lock().ok().and_then(|mut g| g.lookup_host(v4)),
            IpAddr::V6(v6) => self.v6.lock().ok().and_then(|mut g| g.lookup_host(v6)),
        }
    }

    /// Clears all Fake-IP mappings.
    pub fn clear(&self) {
        if let Ok(mut g) = self.v4.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.v6.lock() {
            g.clear();
        }
    }
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new()
    }
}

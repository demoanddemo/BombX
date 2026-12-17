//! Bidirectional Fake-IP LRU pool (`198.18.0.0/15` by default & `fc00::/18`, SPEC §5.3.3).
//!
//! Strictly bounded to [`crate::limits::FAKE_IP_CAPACITY`].

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::limits;

// Default IPv4 pool 198.18.0.0/15 (RFC 2544 benchmarking range). Configurable
// per generation (`RuntimeDnsConfig::fake_ip_range`, ADR-0016), e.g. when an
// upstream soft router already hands out Fake-IPs from 198.18.0.0/15.
const DEFAULT_V4_BASE: u32 = 0xC612_0000;
const DEFAULT_V4_MASK: u32 = 0xFFFE_0000;

/// Current IPv4 range packed as `base << 32 | mask`.
static V4_RANGE: AtomicU64 =
    AtomicU64::new(((DEFAULT_V4_BASE as u64) << 32) | DEFAULT_V4_MASK as u64);

// fc00::/18: top 18 bits == 0b1111_1100_0000_0000_00
const V6_BASE: u128 = 0xFC00_0000_0000_0000_0000_0000_0000_0000;
const V6_MASK: u128 = 0xFFFF_C000_0000_0000_0000_0000_0000_0000;

fn v4_range() -> (u32, u32) {
    let packed = V4_RANGE.load(Ordering::Relaxed);
    ((packed >> 32) as u32, packed as u32)
}

/// Parses an IPv4 CIDR usable as a Fake-IP pool (prefix /8 to /24).
#[must_use]
pub fn parse_fake_ip_range(cidr: &str) -> Option<(u32, u32)> {
    let (addr, prefix) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = addr.trim().parse().ok()?;
    let prefix: u32 = prefix.trim().parse().ok()?;
    if !(8..=24).contains(&prefix) {
        return None;
    }
    let mask = u32::MAX << (32 - prefix);
    Some((u32::from(ip) & mask, mask))
}

/// Sets the IPv4 Fake-IP range (`None` or an invalid CIDR = default
/// 198.18.0.0/15). Returns `true` when the range changed, in which case the
/// caller MUST clear its [`FakeIpPool`].
pub fn set_fake_ip_range(cidr: Option<&str>) -> bool {
    let (base, mask) = cidr
        .and_then(parse_fake_ip_range)
        .unwrap_or((DEFAULT_V4_BASE, DEFAULT_V4_MASK));
    let packed = (u64::from(base) << 32) | u64::from(mask);
    V4_RANGE.swap(packed, Ordering::Relaxed) != packed
}

/// The current IPv4 Fake-IP range as `a.b.c.d/len`.
#[must_use]
pub fn fake_ip_range() -> String {
    let (base, mask) = v4_range();
    format!("{}/{}", Ipv4Addr::from(base), mask.count_ones())
}

/// Returns `true` if `ip` lies inside the Fake-IP ranges (IPv4 range as
/// configured, or `fc00::/18`). An address in range is not necessarily one
/// this tunnel handed out: check [`FakeIpPool::lookup_host`].
#[must_use]
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let (base, mask) = v4_range();
            (u32::from(v4) & mask) == base
        }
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

    /// Allocates (or reuses) a Fake-IPv4 in the current range for `host`.
    #[must_use]
    pub fn allocate_v4(&self, host: &str) -> Ipv4Addr {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        // Skip the network (.0) and broadcast (last) addresses of the range.
        let (base, mask) = v4_range();
        let first = base | 1;
        let last = (base | !mask).saturating_sub(1);
        let span = u64::from(last.saturating_sub(first)).saturating_add(1);
        match self.v4.lock() {
            Ok(mut guard) => guard.get_or_alloc(&norm, |c| {
                let addr = first.saturating_add((c % span) as u32);
                Ipv4Addr::from(addr)
            }),
            Err(_) => Ipv4Addr::from(first),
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

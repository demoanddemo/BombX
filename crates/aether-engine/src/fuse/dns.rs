//! Internal `<device>.fuse` DNS resolution table (M4.16 T5, ADR-0027, Q47).
//!
//! Resolves `<device>.fuse` hostnames (case-insensitive, optional trailing dot)
//! to each authorized peer's assigned `100.127.0.0/16` virtual IPv4 address.
//! Intentionally rejects `.sgponte` and multi-label subdomains.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use aether_runtime::FuseRuntimeConfig;

const FUSE_DOMAIN_SUFFIX: &str = ".fuse";
const MAX_DEVICE_NAME_LEN: usize = 63;

/// Parses a `<device>.fuse` hostname (case-insensitive, optional trailing dot)
/// and returns the lower-cased `<device>` label.
#[must_use]
pub fn parse_fuse_domain(host: &str) -> Option<String> {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = trimmed.strip_suffix(FUSE_DOMAIN_SUFFIX)?;
    if label.is_empty()
        || label.len() > MAX_DEVICE_NAME_LEN
        || label.contains('.')
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(label.to_string())
}

/// Bidirectional lookup table between Fuse device names (`<device>.fuse`)
/// and their `100.127.0.0/16` virtual IPv4 addresses.
#[derive(Debug, Clone, Default)]
pub struct FuseDnsTable {
    by_device: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
}

impl FuseDnsTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a DNS table from a compiled [`FuseRuntimeConfig`].
    #[must_use]
    pub fn from_runtime_config(cfg: &FuseRuntimeConfig) -> Self {
        let mut tbl = Self::new();
        if !cfg.enabled {
            return tbl;
        }
        if !cfg.device_id.is_empty() {
            tbl.insert(&cfg.device_id, Ipv4Addr::from(cfg.virtual_ip));
        }
        for peer in &cfg.peers {
            tbl.insert(&peer.device_id, Ipv4Addr::from(peer.virtual_ip));
        }
        tbl
    }

    pub fn insert(&mut self, device_id: &str, ip: Ipv4Addr) {
        let key = device_id.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        if let Some(old_ip) = self.by_device.insert(key.clone(), ip) {
            self.by_ip.remove(&old_ip);
        }
        self.by_ip.insert(ip, key);
    }

    /// Resolves `<device>.fuse` (case-insensitive) to its `100.127.x.y` IPv4.
    #[must_use]
    pub fn resolve_host(&self, host: &str) -> Option<Ipv4Addr> {
        let device = parse_fuse_domain(host)?;
        self.by_device.get(&device).copied()
    }

    /// Resolves a bare `device_id` to its `100.127.x.y` IPv4.
    #[must_use]
    pub fn resolve_device(&self, device_id: &str) -> Option<Ipv4Addr> {
        self.by_device
            .get(&device_id.trim().to_ascii_lowercase())
            .copied()
    }

    /// Reverse-maps a `100.127.x.y` IPv4 back to its `device_id`.
    #[must_use]
    pub fn lookup_ip(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_device.is_empty()
    }
}

//! Bypass and leak-prevention policies (SPEC §5.3.3).
//!
//! - Auto-bypass RFC1918, Link-Local, Loopback, and Captive Portal probe domains.
//! - Block AAAA resolution and IPv6 packets when IPv6 proxy is disabled.

use std::net::IpAddr;

use crate::dns::fake_ip::is_fake_ip;

const CAPTIVE_PORTAL_DOMAINS: &[&str] = &[
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
];

/// Returns `true` if `host` is a well-known OS Captive Portal probe domain (SPEC §5.3.3).
#[must_use]
pub fn is_captive_portal_domain(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    CAPTIVE_PORTAL_DOMAINS.contains(&norm.as_str())
}

/// Returns `true` if `ip` should automatically bypass proxy rules (RFC1918,
/// Link-Local, Loopback, Multicast). Never returns `true` for Fake-IP addresses.
#[must_use]
pub fn is_bypass_ip(ip: IpAddr) -> bool {
    if is_fake_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6.is_unique_local()
        }
    }
}

/// Returns `true` when an IPv6 packet MUST be dropped to prevent IPv6 leaks (SPEC §5.3.3).
#[must_use]
pub const fn should_block_ipv6_packet(ipv6_enabled: bool, dst_ip: IpAddr) -> bool {
    !ipv6_enabled && dst_ip.is_ipv6()
}

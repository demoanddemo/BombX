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

/// Matches `host` against a DNS pattern (ADR-0016): `example.com` exact,
/// `+.example.com` itself and subdomains, `*.example.com` subdomains only.
/// Case-insensitive; trailing dots ignored.
#[must_use]
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    let pat = pattern.trim().trim_end_matches('.');
    if host.is_empty() || pat.is_empty() {
        return false;
    }
    let ends_with_label = |suffix: &str| {
        host.len() > suffix.len()
            && host
                .get(host.len() - suffix.len()..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
            && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.')
    };
    if let Some(suffix) = pat.strip_prefix("+.") {
        host.eq_ignore_ascii_case(suffix) || ends_with_label(suffix)
    } else if let Some(suffix) = pat.strip_prefix("*.") {
        ends_with_label(suffix)
    } else {
        host.eq_ignore_ascii_case(pat)
    }
}

/// Static answer for `host` from `hosts` (first match wins).
#[must_use]
pub fn lookup_hosts(hosts: &[aether_runtime::RuntimeHostEntry], host: &str) -> Option<IpAddr> {
    hosts
        .iter()
        .find(|h| domain_matches(&h.pattern, host))
        .and_then(|h| h.ip.trim().parse().ok())
}

/// Upstream servers for `host` from a nameserver policy (first match wins).
#[must_use]
pub fn policy_servers<'a>(
    policy: &'a [aether_runtime::RuntimeDnsPolicy],
    host: &str,
) -> Option<&'a [String]> {
    policy
        .iter()
        .find(|p| !p.servers.is_empty() && domain_matches(&p.pattern, host))
        .map(|p| p.servers.as_slice())
}

/// `true` when `host` must get a real answer instead of a Fake-IP.
#[must_use]
pub fn fake_ip_filtered(filter: &[String], host: &str) -> bool {
    filter.iter().any(|p| domain_matches(p, host))
}

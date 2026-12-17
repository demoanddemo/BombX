//! MITM host list (ADR-0022): Surge-style patterns compiled once per
//! generation.
//!
//! - `*` matches any run of characters (dots included), `?` one character.
//! - `host:port` limits a pattern to that port; without a port the pattern
//!   covers 443 only (Surge semantics).
//! - A leading `-` makes an exclusion; exclusions win over inclusions.
//!
//! Matching is ASCII case-insensitive. `%APPEND%` / `%INSERT%` are resolved
//! by the control plane before the list reaches `runtime.bin`.

use aether_runtime::HttpMitmConfig;

/// Port a pattern without `:port` applies to.
pub const DEFAULT_MITM_PORT: u16 = 443;

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostPattern {
    glob: Vec<u8>,
    /// `None` = any port written as `:*`.
    port: Option<u16>,
}

impl HostPattern {
    fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim().to_ascii_lowercase();
        if raw.is_empty() {
            return None;
        }
        let (host, port) = match raw.rsplit_once(':') {
            // `[v6]:port` or `host:port`; a bare IPv6 address has several colons.
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => {
                let port = if p == "*" {
                    None
                } else {
                    Some(p.parse::<u16>().ok()?)
                };
                (
                    h.trim_start_matches('[').trim_end_matches(']').to_string(),
                    port,
                )
            }
            _ => (raw.clone(), Some(DEFAULT_MITM_PORT)),
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            glob: host.into_bytes(),
            port,
        })
    }

    fn matches(&self, host: &[u8], port: u16) -> bool {
        self.port.is_none_or(|p| p == port) && glob_match(&self.glob, host)
    }
}

/// Iterative glob match (`*`, `?`) with single-star backtracking: linear in
/// practice, no recursion.
fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == b'?' || Some(&c) == text.get(t) => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp + 1;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pattern
        .get(p..)
        .is_some_and(|rest| rest.iter().all(|&c| c == b'*'))
}

/// Result of looking a host up in the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMatch {
    Included,
    Excluded,
    NotListed,
}

/// Compiled MITM settings of one generation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MitmPolicy {
    pub enabled: bool,
    pub skip_server_cert_verify: bool,
    includes: Vec<HostPattern>,
    excludes: Vec<HostPattern>,
}

impl MitmPolicy {
    /// Compiles the `runtime.bin` MITM section; malformed entries are dropped.
    #[must_use]
    pub fn from_config(cfg: &HttpMitmConfig) -> Self {
        let mut includes = Vec::new();
        let mut excludes = Vec::new();
        for raw in &cfg.hostnames {
            let raw = raw.trim();
            if let Some(ex) = raw.strip_prefix('-') {
                excludes.extend(HostPattern::parse(ex));
            } else {
                includes.extend(HostPattern::parse(raw));
            }
        }
        Self {
            enabled: cfg.enabled && !includes.is_empty(),
            skip_server_cert_verify: cfg.skip_server_cert_verify,
            includes,
            excludes,
        }
    }

    /// Number of inclusion patterns.
    #[must_use]
    pub fn host_count(&self) -> usize {
        self.includes.len()
    }

    #[must_use]
    pub fn lookup(&self, host: &str, port: u16) -> HostMatch {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let host = host.as_bytes();
        if self.excludes.iter().any(|p| p.matches(host, port)) {
            HostMatch::Excluded
        } else if self.includes.iter().any(|p| p.matches(host, port)) {
            HostMatch::Included
        } else {
            HostMatch::NotListed
        }
    }

    /// Whether some inclusion pattern covers `port`: a connection to a bare
    /// IP on this port may still be decrypted once its SNI is known.
    #[must_use]
    pub fn covers_port(&self, port: u16) -> bool {
        self.includes
            .iter()
            .any(|p| p.port.is_none_or(|q| q == port))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn policy(list: &[&str]) -> MitmPolicy {
        MitmPolicy::from_config(&HttpMitmConfig {
            enabled: true,
            hostnames: list.iter().map(|s| (*s).to_string()).collect(),
            skip_server_cert_verify: false,
        })
    }

    #[test]
    fn globs() {
        assert!(glob_match(b"*.example.com", b"a.example.com"));
        assert!(glob_match(b"*.example.com", b"a.b.example.com"));
        assert!(!glob_match(b"*.example.com", b"example.com"));
        assert!(glob_match(b"api?.x.com", b"api1.x.com"));
        assert!(!glob_match(b"api?.x.com", b"api.x.com"));
        assert!(glob_match(b"*", b"anything"));
        assert!(glob_match(b"a*b*c", b"axxbyyc"));
        assert!(!glob_match(b"a*b*c", b"axxbyy"));
    }

    #[test]
    fn ports_and_exclusions() {
        let p = policy(&[
            "*.example.com",
            "-pay.example.com",
            "api.test.com:8443",
            "any.io:*",
        ]);
        assert_eq!(p.lookup("www.example.com", 443), HostMatch::Included);
        assert_eq!(p.lookup("WWW.Example.COM.", 443), HostMatch::Included);
        assert_eq!(p.lookup("www.example.com", 8443), HostMatch::NotListed);
        assert_eq!(p.lookup("pay.example.com", 443), HostMatch::Excluded);
        assert_eq!(p.lookup("api.test.com", 8443), HostMatch::Included);
        assert_eq!(p.lookup("api.test.com", 443), HostMatch::NotListed);
        assert_eq!(p.lookup("any.io", 9999), HostMatch::Included);
        assert!(p.covers_port(443) && p.covers_port(8443) && p.covers_port(1));
        assert_eq!(p.host_count(), 3);
    }

    #[test]
    fn disabled_or_empty_list_is_off() {
        assert!(!policy(&[]).enabled);
        assert!(!policy(&["-only.exclusion.com"]).enabled);
        let mut cfg = HttpMitmConfig {
            enabled: false,
            hostnames: vec!["a.com".into()],
            skip_server_cert_verify: false,
        };
        assert!(!MitmPolicy::from_config(&cfg).enabled);
        cfg.enabled = true;
        assert!(MitmPolicy::from_config(&cfg).enabled);
        assert!(!MitmPolicy::from_config(&cfg).covers_port(80));
    }
}

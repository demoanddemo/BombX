//! Zero-dependency parsing helpers (base64, percent-decoding, host/port validation,
//! query parsing, SS cipher allow-list). Strictly `#![deny(clippy::indexing_slicing)]`.

use std::net::IpAddr;

/// Decodes standard (`+/`) or URL-safe (`-_`) Base64, with or without `=` padding.
/// Ignores ASCII whitespace. Returns `None` on invalid characters or malformed length.
#[must_use]
pub fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    let mut saw_pad = false;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return None;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        vals.push(v);
    }

    if vals.is_empty() || vals.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut iter = vals.chunks_exact(4);
    for chunk in iter.by_ref() {
        let (Some(&a), Some(&b), Some(&c), Some(&d)) =
            (chunk.first(), chunk.get(1), chunk.get(2), chunk.get(3))
        else {
            return None;
        };
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }

    let rem = iter.remainder();
    match rem.len() {
        0 => {}
        2 => {
            let (Some(&a), Some(&b)) = (rem.first(), rem.get(1)) else {
                return None;
            };
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let (Some(&a), Some(&b), Some(&c)) = (rem.first(), rem.get(1), rem.get(2)) else {
                return None;
            };
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return None,
    }

    Some(out)
}

/// Percent-decodes a URI component (fragment, userinfo, query value).
/// Invalid `%` sequences are preserved literally rather than failing.
#[must_use]
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2))
        {
            out.push((v1 << 4) | v2);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Splits a URI `host:port` authority (after stripping `userinfo@`), supporting
/// bracketed IPv6 (`[2001:db8::1]:443`).
///
/// Returns:
/// - `Ok((host, port_str))`
/// - `Err(HostPortError::InvalidAddress)` for empty host or unbracketed IPv6
/// - `Err(HostPortError::InvalidPort)` for missing/invalid port
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPortError {
    InvalidAddress,
    InvalidPort,
}

pub fn split_host_port(authority: &str) -> Result<(String, u16), HostPortError> {
    let authority = authority.trim();
    if authority.is_empty() {
        return Err(HostPortError::InvalidAddress);
    }

    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return Err(HostPortError::InvalidAddress);
        };
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(HostPortError::InvalidAddress);
        }
        let Some(p) = after.strip_prefix(':') else {
            return Err(HostPortError::InvalidPort);
        };
        (v6.to_string(), p)
    } else {
        // Count colons: more than 1 means unbracketed IPv6 -> InvalidAddress.
        let colon_count = authority.bytes().filter(|&b| b == b':').count();
        if colon_count > 1 {
            return Err(HostPortError::InvalidAddress);
        }
        let Some((h, p)) = authority.split_once(':') else {
            return Err(HostPortError::InvalidPort);
        };
        (h.to_string(), p)
    };

    if !is_valid_host(&host) {
        return Err(HostPortError::InvalidAddress);
    }

    let port = parse_port_str(port_str).ok_or(HostPortError::InvalidPort)?;
    Ok((host, port))
}

/// Parses a port string, requiring `1..=65535`.
#[must_use]
pub fn parse_port_str(s: &str) -> Option<u16> {
    let s = s.trim();
    let p: u16 = s.parse().ok()?;
    if p == 0 { None } else { Some(p) }
}

/// Validates a non-empty host (IPv4, IPv6, or reasonable DNS hostname).
#[must_use]
pub fn is_valid_host(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Hostname: no whitespace, no colons/slashes/brackets, valid label chars.
    if host.bytes().any(|b| {
        b.is_ascii_whitespace()
            || matches!(b, b':' | b'/' | b'\\' | b'[' | b']' | b'@' | b'?' | b'#')
    }) {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Parses `key=value&...` query parameters with percent-decoding.
#[must_use]
pub fn parse_query_params(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        out.push((k, v));
    }
    out
}

/// Case-insensitive lookup in a parsed query list.
#[must_use]
pub fn query_get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// Returns `true` for supported AEAD and Shadowsocks 2022 ciphers.
/// Legacy stream ciphers (e.g. `rc4-md5`, `aes-256-cfb`) are rejected as `UnsupportedOption`.
#[must_use]
pub fn is_supported_ss_method(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_lowercase().as_str(),
        "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "none"
            | "plain"
    )
}

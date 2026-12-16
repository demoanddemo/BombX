//! Control-plane pure-Rust UDP DNS lookup helper for the DNS Diagnostic Toolbox (M3.6).

use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use crate::{AetherError, DnsLookupResult, ErrorCode};

const DEFAULT_DNS_SERVER: &str = "223.5.5.5:53";

fn build_a_query(id: u16, domain: &str) -> Result<Vec<u8>, AetherError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "invalid domain name for DNS lookup",
            false,
        ));
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "invalid DNS label",
                false,
            ));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Ok(pkt)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0u8;
    while pos < buf.len() {
        let b = buf[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            return if pos + 1 < buf.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos += 1 + usize::from(b);
        jumps = jumps.saturating_add(1);
        if jumps > 64 {
            return None;
        }
    }
    None
}

fn parse_a_answers(resp: &[u8]) -> Vec<String> {
    if resp.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    let mut pos = 12usize;

    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return Vec::new();
        };
        pos = next + 4;
        if pos > resp.len() {
            return Vec::new();
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(resp, pos) else {
            break;
        };
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([resp[next + 8], resp[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            );
            ips.push(ip.to_string());
        }
        pos = rdata_end;
    }
    ips
}

/// Performs a synchronous UDP DNS `A` lookup against `server` (default `223.5.5.5:53`).
pub fn udp_dns_lookup(domain: &str, server: Option<&str>) -> Result<DnsLookupResult, AetherError> {
    let srv_raw = server
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_DNS_SERVER);
    let srv_addr = if srv_raw.contains(':') {
        srv_raw.to_string()
    } else {
        format!("{srv_raw}:53")
    };

    let query = build_a_query(0xB0BB, domain)?;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("DNS socket bind failed: {e}"),
            true,
        )
    })?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
    sock.set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

    let start = Instant::now();
    sock.send_to(&query, &srv_addr).map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("DNS send failed: {e}"),
            true,
        )
    })?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("DNS query timed out or failed: {e}"),
            true,
        )
    })?;
    let elapsed_ms = u32::try_from(start.elapsed().as_millis())
        .unwrap_or(u32::MAX)
        .max(1);
    let ips = parse_a_answers(&buf[..n]);

    Ok(DnsLookupResult {
        domain: domain.trim().to_string(),
        ips,
        elapsed_ms,
        server: srv_addr,
    })
}

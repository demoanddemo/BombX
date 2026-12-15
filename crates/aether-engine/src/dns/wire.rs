//! Minimal RFC 1035 DNS wire-format parser and builder (zero unsafe, zero indexing).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

const DNS_HEADER_LEN: usize = 12;

/// Parsed first question from a DNS query packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Byte offset immediately after the first question section.
    pub question_end: usize,
}

/// Parses the header and first question of a raw DNS wire packet.
#[must_use]
pub fn parse_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }
    let id = read_u16_be(packet, 0)?;
    let flags = read_u16_be(packet, 2)?;
    let qdcount = read_u16_be(packet, 4)?;
    if qdcount == 0 {
        return None;
    }
    let (qname, next_off) = decode_name(packet, DNS_HEADER_LEN)?;
    let qtype = read_u16_be(packet, next_off)?;
    let qclass = read_u16_be(packet, next_off.checked_add(2)?)?;
    let question_end = next_off.checked_add(4)?;
    Some(DnsQuestion {
        id,
        flags,
        qname,
        qtype,
        qclass,
        question_end,
    })
}

/// Builds a standard recursive DNS query packet for `domain` and `qtype`.
#[must_use]
pub fn build_query(id: u16, domain: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    encode_name(domain, &mut out)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Some(out)
}

/// Builds a synthetic `NOERROR` response with a single `A` record (e.g. Fake-IPv4).
#[must_use]
pub fn build_a_response(query_packet: &[u8], ip: Ipv4Addr, ttl_secs: u32) -> Option<Vec<u8>> {
    build_single_ip_response(query_packet, QTYPE_A, &ip.octets(), ttl_secs)
}

/// Builds a synthetic `NOERROR` response with a single `AAAA` record (e.g. Fake-IPv6).
#[must_use]
pub fn build_aaaa_response(query_packet: &[u8], ip: Ipv6Addr, ttl_secs: u32) -> Option<Vec<u8>> {
    build_single_ip_response(query_packet, QTYPE_AAAA, &ip.octets(), ttl_secs)
}

/// Builds a synthetic `NOERROR` response with 0 answers (used to block `AAAA`
/// when IPv6 proxy is disabled per SPEC §5.3.3).
#[must_use]
pub fn build_empty_noerror_response(query_packet: &[u8]) -> Option<Vec<u8>> {
    let q = parse_question(query_packet)?;
    let question_slice = query_packet.get(DNS_HEADER_LEN..q.question_end)?;
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_slice.len());
    out.extend_from_slice(&q.id.to_be_bytes());
    // QR=1, preserve RD, set RA=1, RCODE=0 (NOERROR)
    let resp_flags = 0x8080u16 | (q.flags & 0x0100u16);
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    out.extend_from_slice(question_slice);
    Some(out)
}

/// Extracts all `A` and `AAAA` IP addresses from a DNS response packet's answer section.
#[must_use]
pub fn extract_answer_ips(packet: &[u8]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if packet.len() < DNS_HEADER_LEN {
        return ips;
    }
    let Some(qdcount) = read_u16_be(packet, 4) else {
        return ips;
    };
    let Some(ancount) = read_u16_be(packet, 6) else {
        return ips;
    };

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let Some((_, next)) = decode_name(packet, pos) else {
            return ips;
        };
        let Some(after_q) = next.checked_add(4) else {
            return ips;
        };
        if after_q > packet.len() {
            return ips;
        }
        pos = after_q;
    }

    for _ in 0..ancount {
        let Some((_, next)) = decode_name(packet, pos) else {
            break;
        };
        let Some(rtype) = read_u16_be(packet, next) else {
            break;
        };
        let Some(rdlen) = read_u16_be(packet, next.saturating_add(8)) else {
            break;
        };
        let rdata_start = next.saturating_add(10);
        let Some(rdata_end) = rdata_start.checked_add(usize::from(rdlen)) else {
            break;
        };
        let Some(rdata) = packet.get(rdata_start..rdata_end) else {
            break;
        };
        if rtype == QTYPE_A && rdata.len() == 4 {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(rdata);
            ips.push(IpAddr::V4(Ipv4Addr::from(octets)));
        } else if rtype == QTYPE_AAAA && rdata.len() == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos = rdata_end;
    }

    ips
}

fn build_single_ip_response(
    query_packet: &[u8],
    rtype: u16,
    rdata: &[u8],
    ttl_secs: u32,
) -> Option<Vec<u8>> {
    let q = parse_question(query_packet)?;
    let question_slice = query_packet.get(DNS_HEADER_LEN..q.question_end)?;
    let rdlen = u16::try_from(rdata.len()).ok()?;

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_slice.len() + 12 + rdata.len());
    out.extend_from_slice(&q.id.to_be_bytes());
    let resp_flags = 0x8080u16 | (q.flags & 0x0100u16);
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    out.extend_from_slice(question_slice);

    // Compression pointer to offset 12 (the question name)
    out.extend_from_slice(&0xC00Cu16.to_be_bytes());
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl_secs.to_be_bytes());
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(rdata);
    Some(out)
}

fn encode_name(domain: &str, out: &mut Vec<u8>) -> Option<()> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        for b in label.bytes() {
            out.push(b.to_ascii_lowercase());
        }
    }
    out.push(0);
    Some(())
}

/// Decodes a DNS domain name with compression pointer loop protection.
fn decode_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos = start;
    let mut jumped = false;
    let mut hops = 0u8;

    loop {
        if hops > 32 {
            return None;
        }
        let len_byte = *packet.get(pos)?;
        if len_byte == 0 {
            if !jumped {
                end_pos = pos.checked_add(1)?;
            }
            break;
        }
        if (len_byte & 0xC0) == 0xC0 {
            let b2 = *packet.get(pos.checked_add(1)?)?;
            let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(b2);
            if ptr >= packet.len() {
                return None;
            }
            if !jumped {
                end_pos = pos.checked_add(2)?;
                jumped = true;
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return None;
        }
        let label_len = usize::from(len_byte);
        let label_start = pos.checked_add(1)?;
        let label_end = label_start.checked_add(label_len)?;
        let label_bytes = packet.get(label_start..label_end)?;
        let label = std::str::from_utf8(label_bytes).ok()?.to_ascii_lowercase();
        labels.push(label);
        pos = label_end;
        if !jumped {
            end_pos = pos;
        }
    }

    Some((labels.join("."), end_pos))
}

fn read_u16_be(buf: &[u8], pos: usize) -> Option<u16> {
    let b0 = *buf.get(pos)?;
    let b1 = *buf.get(pos.checked_add(1)?)?;
    Some(u16::from_be_bytes([b0, b1]))
}

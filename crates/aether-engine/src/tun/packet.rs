//! Safe IPv4/IPv6 header inspection and UDP packet parsing/construction.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

/// Parsed IP header summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPacketMeta {
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub header_len: usize,
}

/// Inspects an IPv4 or IPv6 packet header without panicking or unchecked indexing.
#[must_use]
pub fn parse_ip_meta(pkt: &[u8]) -> Option<IpPacketMeta> {
    let first = *pkt.first()?;
    let version = first >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(first & 0x0F) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let proto = *pkt.get(9)?;
            let src = Ipv4Addr::new(*pkt.get(12)?, *pkt.get(13)?, *pkt.get(14)?, *pkt.get(15)?);
            let dst = Ipv4Addr::new(*pkt.get(16)?, *pkt.get(17)?, *pkt.get(18)?, *pkt.get(19)?);
            Some(IpPacketMeta {
                proto,
                src: IpAddr::V4(src),
                dst: IpAddr::V4(dst),
                header_len: ihl,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let proto = *pkt.get(6)?;
            let mut src_bytes = [0u8; 16];
            src_bytes.copy_from_slice(pkt.get(8..24)?);
            let mut dst_bytes = [0u8; 16];
            dst_bytes.copy_from_slice(pkt.get(24..40)?);
            Some(IpPacketMeta {
                proto,
                src: IpAddr::V6(Ipv6Addr::from(src_bytes)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                header_len: 40,
            })
        }
        _ => None,
    }
}

/// Extracts `(src_port, dst_port, is_syn_only)` from a raw IP+TCP packet.
#[must_use]
pub fn parse_tcp_syn_info(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, bool)> {
    let meta = parse_ip_meta(pkt)?;
    if meta.proto != IP_PROTO_TCP {
        return None;
    }
    let tcp = pkt.get(meta.header_len..)?;
    if tcp.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([*tcp.first()?, *tcp.get(1)?]);
    let dst_port = u16::from_be_bytes([*tcp.get(2)?, *tcp.get(3)?]);
    let flags = *tcp.get(13)?;
    let is_syn_only = (flags & 0x12) == 0x02; // SYN=1, ACK=0
    Some((
        SocketAddr::new(meta.src, src_port),
        SocketAddr::new(meta.dst, dst_port),
        is_syn_only,
    ))
}

/// Parses an IPv4/IPv6 UDP datagram into `(src, dst, udp_payload)`.
#[must_use]
pub fn parse_udp_datagram(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
    let meta = parse_ip_meta(pkt)?;
    if meta.proto != IP_PROTO_UDP {
        return None;
    }
    let udp = pkt.get(meta.header_len..)?;
    if udp.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([*udp.first()?, *udp.get(1)?]);
    let dst_port = u16::from_be_bytes([*udp.get(2)?, *udp.get(3)?]);
    let udp_len = usize::from(u16::from_be_bytes([*udp.get(4)?, *udp.get(5)?]));
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    let payload = udp.get(8..udp_len)?;
    Some((
        SocketAddr::new(meta.src, src_port),
        SocketAddr::new(meta.dst, dst_port),
        payload,
    ))
}

/// Builds a valid IPv4 + UDP packet (with IPv4 header checksum and UDP checksum).
#[must_use]
pub fn build_ipv4_udp_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(8usize.checked_add(payload.len())?).ok()?;
    let total_len = u16::try_from(20usize.checked_add(usize::from(udp_len))?).ok()?;

    let mut pkt = Vec::with_capacity(usize::from(total_len));
    // IPv4 header (20 bytes)
    pkt.push(0x45); // version=4, IHL=5
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt.push(64); // TTL
    pkt.push(IP_PROTO_UDP);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // header checksum placeholder
    pkt.extend_from_slice(&src.ip().octets());
    pkt.extend_from_slice(&dst.ip().octets());

    let ip_cksum = internet_checksum(&pkt);
    if let Some(slot) = pkt.get_mut(10..12) {
        slot.copy_from_slice(&ip_cksum.to_be_bytes());
    }

    // UDP header (8 bytes) + payload
    let udp_start = pkt.len();
    pkt.extend_from_slice(&src.port().to_be_bytes());
    pkt.extend_from_slice(&dst.port().to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum placeholder
    pkt.extend_from_slice(payload);

    let udp_cksum = ipv4_udp_checksum(src.ip().octets(), dst.ip().octets(), &pkt[udp_start..]);
    if let Some(slot) = pkt.get_mut(udp_start + 6..udp_start + 8) {
        slot.copy_from_slice(&udp_cksum.to_be_bytes());
    }

    Some(pkt)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in chunks.by_ref() {
        if let (Some(&hi), Some(&lo)) = (c.first(), c.get(1)) {
            sum += u32::from(u16::from_be_bytes([hi, lo]));
        }
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_udp_checksum(src: [u8; 4], dst: [u8; 4], udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    sum += u32::from(IP_PROTO_UDP);
    sum += u32::from(udp_segment.len() as u16);

    let mut chunks = udp_segment.chunks_exact(2);
    for c in chunks.by_ref() {
        if let (Some(&hi), Some(&lo)) = (c.first(), c.get(1)) {
            sum += u32::from(u16::from_be_bytes([hi, lo]));
        }
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xFFFF } else { res }
}

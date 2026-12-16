//! STUN (RFC 5389) + Tailscale Disco NAT Traversal (`Ping` / `Pong` / `CallMeMaybe`).
//!
//! Enables BombX to punch direct UDP WireGuard tunnels through 5G CGNAT and home NAT
//! (dropping RTT from ~400ms via Hong Kong DERP down to ~20-40ms direct UDP), while
//! seamlessly falling back to DERP when symmetric NAT blocks direct UDP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crypto_box::aead::Aead;
use crypto_box::{PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use tokio::net::UdpSocket;

/// 6-byte Tailscale Disco packet magic: `"TS"` + UTF-8 speech balloon `💬` (`F0 9F 92 AC`).
pub const DISCO_MAGIC: &[u8; 6] = b"TS\xF0\x9F\x92\xAC";

const DISCO_TYPE_PING: u8 = 0x01;
const DISCO_TYPE_PONG: u8 = 0x02;
const DISCO_TYPE_CALL_ME_MAYBE: u8 = 0x03;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    Ping {
        tx_id: [u8; 12],
    },
    Pong {
        tx_id: [u8; 12],
        src: Option<SocketAddr>,
    },
    CallMeMaybe {
        addrs: Vec<SocketAddr>,
    },
}

/// Returns `true` if `pkt` begins with the 6-byte Tailscale Disco magic prefix.
pub fn is_disco_packet(pkt: &[u8]) -> bool {
    pkt.len() >= 6 + 32 + 24 + 16 && &pkt[..6] == DISCO_MAGIC
}

fn ip_to_16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn ip_from_16(bytes: [u8; 16]) -> Option<IpAddr> {
    if bytes == [0u8; 16] {
        return None;
    }
    let v6 = Ipv6Addr::from(bytes);
    if let Some(v4) = v6.to_ipv4_mapped() {
        Some(IpAddr::V4(v4))
    } else {
        Some(IpAddr::V6(v6))
    }
}

fn seal_disco(
    self_disco_priv: [u8; 32],
    self_disco_pub: [u8; 32],
    peer_disco_pub: [u8; 32],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let sbox = SalsaBox::new(
        &BoxPublicKey::from(peer_disco_pub),
        &BoxSecretKey::from(self_disco_priv),
    );
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).ok()?;
    let ct = sbox.encrypt((&nonce).into(), plaintext).ok()?;

    let mut out = Vec::with_capacity(6 + 32 + 24 + ct.len());
    out.extend_from_slice(DISCO_MAGIC);
    out.extend_from_slice(&self_disco_pub);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Some(out)
}

/// Builds a Tailscale Disco `Ping` packet (`type=0x01`, `ver=0x00`, `tx_id[12]`, `node_pub[32]`).
pub fn build_disco_ping(
    self_disco_priv: [u8; 32],
    self_disco_pub: [u8; 32],
    peer_disco_pub: [u8; 32],
    self_node_pub: [u8; 32],
    tx_id: [u8; 12],
) -> Option<Vec<u8>> {
    let mut plain = [0u8; 2 + 12 + 32];
    plain[0] = DISCO_TYPE_PING;
    plain[1] = 0x00;
    plain[2..14].copy_from_slice(&tx_id);
    plain[14..46].copy_from_slice(&self_node_pub);
    seal_disco(self_disco_priv, self_disco_pub, peer_disco_pub, &plain)
}

/// Builds a Tailscale Disco `Pong` packet (`type=0x02`, `ver=0x00`, `tx_id[12]`, `src_ip[16]`, `src_port_le[2]`).
pub fn build_disco_pong(
    self_disco_priv: [u8; 32],
    self_disco_pub: [u8; 32],
    peer_disco_pub: [u8; 32],
    tx_id: [u8; 12],
    observed_src: Option<SocketAddr>,
) -> Option<Vec<u8>> {
    let mut plain = [0u8; 32];
    plain[0] = DISCO_TYPE_PONG;
    plain[1] = 0x00;
    plain[2..14].copy_from_slice(&tx_id);
    if let Some(sa) = observed_src {
        plain[14..30].copy_from_slice(&ip_to_16(sa.ip()));
        plain[30..32].copy_from_slice(&sa.port().to_le_bytes());
    }
    seal_disco(self_disco_priv, self_disco_pub, peer_disco_pub, &plain)
}

/// Builds a Tailscale Disco `CallMeMaybe` packet (`type=0x03`, `ver=0x00`, `(ip16 || port_be)*N`).
pub fn build_disco_call_me_maybe(
    self_disco_priv: [u8; 32],
    self_disco_pub: [u8; 32],
    peer_disco_pub: [u8; 32],
    my_addrs: &[SocketAddr],
) -> Option<Vec<u8>> {
    let mut plain = Vec::with_capacity(2 + my_addrs.len() * 18);
    plain.push(DISCO_TYPE_CALL_ME_MAYBE);
    plain.push(0x00);
    for sa in my_addrs {
        plain.extend_from_slice(&ip_to_16(sa.ip()));
        plain.extend_from_slice(&sa.port().to_be_bytes());
    }
    seal_disco(self_disco_priv, self_disco_pub, peer_disco_pub, &plain)
}

/// Decrypts and parses a Tailscale Disco packet, returning `(sender_disco_pub, DiscoMessage)`.
pub fn parse_disco_packet(
    wire_in: &[u8],
    self_disco_priv: [u8; 32],
) -> Option<([u8; 32], DiscoMessage)> {
    if !is_disco_packet(wire_in) {
        return None;
    }
    let mut sender_pub = [0u8; 32];
    sender_pub.copy_from_slice(&wire_in[6..38]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&wire_in[38..62]);

    let sbox = SalsaBox::new(
        &BoxPublicKey::from(sender_pub),
        &BoxSecretKey::from(self_disco_priv),
    );
    let plain = sbox.decrypt((&nonce).into(), &wire_in[62..]).ok()?;
    if plain.len() < 2 {
        return None;
    }
    match plain[0] {
        DISCO_TYPE_PING if plain.len() >= 14 => {
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&plain[2..14]);
            Some((sender_pub, DiscoMessage::Ping { tx_id }))
        }
        DISCO_TYPE_PONG if plain.len() >= 32 => {
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&plain[2..14]);
            let mut ip16 = [0u8; 16];
            ip16.copy_from_slice(&plain[14..30]);
            let port = u16::from_le_bytes([plain[30], plain[31]]);
            let src =
                ip_from_16(ip16).and_then(|ip| (port > 0).then_some(SocketAddr::new(ip, port)));
            Some((sender_pub, DiscoMessage::Pong { tx_id, src }))
        }
        DISCO_TYPE_CALL_ME_MAYBE => {
            let mut addrs = Vec::new();
            let mut off = 2;
            while off + 18 <= plain.len() {
                let mut ip16 = [0u8; 16];
                ip16.copy_from_slice(&plain[off..off + 16]);
                let port = u16::from_be_bytes([plain[off + 16], plain[off + 17]]);
                if let Some(ip) = ip_from_16(ip16)
                    && port > 0
                {
                    addrs.push(SocketAddr::new(ip, port));
                }
                off += 18;
            }
            Some((sender_pub, DiscoMessage::CallMeMaybe { addrs }))
        }
        _ => None,
    }
}

/// Builds a 20-byte RFC 5389 STUN Binding Request.
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Parses an RFC 5389 STUN Binding Response, extracting the reflexive IPv4 `SocketAddr`.
pub fn parse_stun_binding_response(pkt: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_RESPONSE || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if &pkt[8..20] != expected_tx_id {
        return None;
    }

    let end = (20 + msg_len).min(pkt.len());
    let mut off = 20;
    let mut fallback: Option<SocketAddr> = None;

    while off + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let attr_len = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
        off += 4;
        if off + attr_len > end {
            break;
        }
        let val = &pkt[off..off + attr_len];
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(xip)), xport));
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            fallback = Some(SocketAddr::new(IpAddr::V4(ip), port));
        }
        // Attributes are padded to 4-byte boundaries.
        off += (attr_len + 3) & !3;
    }
    fallback
}

/// Probes a Tailscale STUN server (typically `<derp_host>:3478`) on `sock` to discover our
/// external reflexive `ip:port` for NAT hole-punching.
pub async fn stun_probe(sock: &UdpSocket, host: &str, port: u16) -> Option<SocketAddr> {
    let stun_port = if port == 0 { 3478 } else { port };
    let target = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((host, stun_port)),
    )
    .await
    .ok()?
    .ok()?
    .find(|a| a.is_ipv4())?;

    let mut tx_id = [0u8; 12];
    getrandom::getrandom(&mut tx_id).ok()?;
    let req = build_stun_binding_request(tx_id);

    let mut buf = [0u8; 512];
    for _ in 0..2 {
        let _ = sock.send_to(&req, target).await;
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(800), sock.recv_from(&mut buf)).await
            && let Some(sa) = parse_stun_binding_response(&buf[..n], &tx_id)
        {
            return Some(sa);
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn disco_ping_pong_and_call_me_maybe_roundtrip() {
        let mut a_priv = [0u8; 32];
        let mut b_priv = [0u8; 32];
        getrandom::getrandom(&mut a_priv).unwrap();
        getrandom::getrandom(&mut b_priv).unwrap();
        let a_pub = *PublicKey::from(&StaticSecret::from(a_priv)).as_bytes();
        let b_pub = *PublicKey::from(&StaticSecret::from(b_priv)).as_bytes();
        let node_pub = [0x11u8; 32];
        let tx_id = [0x22u8; 12];

        let ping = build_disco_ping(a_priv, a_pub, b_pub, node_pub, tx_id).unwrap();
        let (sender, msg) = parse_disco_packet(&ping, b_priv).unwrap();
        assert_eq!(sender, a_pub);
        assert_eq!(msg, DiscoMessage::Ping { tx_id });

        let observed: SocketAddr = "203.0.113.9:51820".parse().unwrap();
        let pong = build_disco_pong(b_priv, b_pub, a_pub, tx_id, Some(observed)).unwrap();
        let (sender2, msg2) = parse_disco_packet(&pong, a_priv).unwrap();
        assert_eq!(sender2, b_pub);
        assert_eq!(
            msg2,
            DiscoMessage::Pong {
                tx_id,
                src: Some(observed)
            }
        );

        let cmm = build_disco_call_me_maybe(a_priv, a_pub, b_pub, &[observed]).unwrap();
        let (sender3, msg3) = parse_disco_packet(&cmm, b_priv).unwrap();
        assert_eq!(sender3, a_pub);
        assert_eq!(
            msg3,
            DiscoMessage::CallMeMaybe {
                addrs: vec![observed]
            }
        );
    }

    #[test]
    fn stun_xor_mapped_address_parses() {
        let tx_id = [7u8; 12];
        let ip = Ipv4Addr::new(198, 51, 100, 42);
        let port: u16 = 41641;
        let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let xip = u32::from(ip) ^ STUN_MAGIC_COOKIE;

        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx_id);
        resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(1); // IPv4
        resp.extend_from_slice(&xport.to_be_bytes());
        resp.extend_from_slice(&xip.to_be_bytes());

        let parsed = parse_stun_binding_response(&resp, &tx_id).unwrap();
        assert_eq!(parsed, SocketAddr::new(IpAddr::V4(ip), port));
    }
}

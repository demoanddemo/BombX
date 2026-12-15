//! WireGuard Noise_IK tunnel session layer backed by `boringtun` (M2e T1).
//!
//! Supports:
//! - Standard base64 32-byte X25519 private/peer keys and optional PSK
//! - 3-byte Cloudflare WARP `reserved` header patching
//! - Noise_IK handshake initiation, keepalive/rekey timers, and IPv4/IPv6 encapsulation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;

use crate::EngineError;

const MAX_WG_PACKET: usize = 65536;

/// Parsed WireGuard peer/interface configuration.
#[derive(Debug, Clone)]
pub struct WireGuardConfig {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub local_ipv4: Ipv4Addr,
    pub local_ipv6: Option<Ipv6Addr>,
    pub mtu: u16,
    pub reserved: [u8; 3],
}

impl WireGuardConfig {
    pub fn from_strings(
        private_key_b64: &str,
        peer_public_key_b64: &str,
        preshared_key_b64: Option<&str>,
        local_addresses: &[String],
        mtu: Option<u16>,
        reserved: Option<[u8; 3]>,
    ) -> Result<Self, EngineError> {
        let private_key = decode_wg_key(private_key_b64)?;
        let peer_public_key = decode_wg_key(peer_public_key_b64)?;
        let preshared_key = match preshared_key_b64.map(str::trim).filter(|s| !s.is_empty()) {
            Some(psk) => Some(decode_wg_key(psk)?),
            None => None,
        };

        let mut local_ipv4 = Ipv4Addr::new(10, 0, 0, 2);
        let mut local_ipv6 = None;
        for addr in local_addresses {
            let ip_part = addr.split('/').next().unwrap_or(addr).trim();
            if let Ok(ip) = ip_part.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => local_ipv4 = v4,
                    IpAddr::V6(v6) => local_ipv6 = Some(v6),
                }
            }
        }

        Ok(Self {
            private_key,
            peer_public_key,
            preshared_key,
            local_ipv4,
            local_ipv6,
            mtu: mtu.unwrap_or(1280).clamp(576, 1500),
            reserved: reserved.unwrap_or([0, 0, 0]),
        })
    }
}

/// Decodes a 32-byte WireGuard key from standard or URL-safe base64.
pub fn decode_wg_key(encoded: &str) -> Result<[u8; 32], EngineError> {
    let mut vals = Vec::with_capacity(encoded.len());
    for b in encoded.trim().bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => {
                return Err(EngineError::OutboundFailed(
                    "invalid base64 char in WireGuard key".into(),
                ));
            }
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        out.push((vals[i] << 2) | (vals[i + 1] >> 4));
        out.push((vals[i + 1] << 4) | (vals[i + 2] >> 2));
        out.push((vals[i + 2] << 6) | vals[i + 3]);
        i += 4;
    }
    let rem = vals.len() - i;
    if rem == 2 {
        out.push((vals[i] << 2) | (vals[i + 1] >> 4));
    } else if rem == 3 {
        out.push((vals[i] << 2) | (vals[i + 1] >> 4));
        out.push((vals[i + 1] << 4) | (vals[i + 2] >> 2));
    }
    if out.len() != 32 {
        return Err(EngineError::OutboundFailed(format!(
            "WireGuard key must be 32 bytes, got {}",
            out.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    Ok(key)
}

/// Async WireGuard UDP tunnel wrapping `boringtun::noise::Tunn`.
pub struct WireGuardTunnel {
    tunn: Tunn,
    socket: UdpSocket,
    peer_addr: SocketAddr,
    reserved: [u8; 3],
    rx_wire: Vec<u8>,
    tx_wire: Vec<u8>,
}

impl WireGuardTunnel {
    pub fn new(
        cfg: &WireGuardConfig,
        socket: UdpSocket,
        peer_addr: SocketAddr,
    ) -> Result<Self, EngineError> {
        let static_private = StaticSecret::from(cfg.private_key);
        let peer_static_public = PublicKey::from(cfg.peer_public_key);
        let tunn = Tunn::new(
            static_private,
            peer_static_public,
            cfg.preshared_key,
            Some(25), // persistent keepalive 25s
            0,
            None,
        );
        Ok(Self {
            tunn,
            socket,
            peer_addr,
            reserved: cfg.reserved,
            rx_wire: vec![0u8; MAX_WG_PACKET],
            tx_wire: vec![0u8; MAX_WG_PACKET],
        })
    }

    /// Sends an explicit WireGuard Noise_IK handshake initiation packet.
    pub async fn initiate_handshake(&mut self) -> Result<(), EngineError> {
        let res = self
            .tunn
            .format_handshake_initiation(&mut self.tx_wire, false);
        if let TunnResult::WriteToNetwork(pkt) = res {
            apply_reserved(pkt, self.reserved);
            self.socket.send_to(pkt, self.peer_addr).await?;
        }
        Ok(())
    }

    /// Encapsulates a raw IPv4/IPv6 packet and transmits it over UDP.
    pub async fn send_ip_packet(&mut self, ip_packet: &[u8]) -> Result<(), EngineError> {
        match self.tunn.encapsulate(ip_packet, &mut self.tx_wire) {
            TunnResult::WriteToNetwork(pkt) => {
                apply_reserved(pkt, self.reserved);
                self.socket.send_to(pkt, self.peer_addr).await?;
            }
            TunnResult::Done => {}
            TunnResult::Err(e) => {
                return Err(EngineError::OutboundFailed(format!(
                    "WireGuard encapsulate error: {e:?}"
                )));
            }
            TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {}
        }
        Ok(())
    }

    /// Receives one UDP datagram from the WireGuard peer, advancing handshakes
    /// automatically and returning `Some(len)` when a decrypted IP packet is
    /// written into `dst`.
    pub async fn recv_ip_packet(&mut self, dst: &mut [u8]) -> Result<Option<usize>, EngineError> {
        let (n, peer) = self.socket.recv_from(&mut self.rx_wire).await?;
        // Learn/update peer address when acting as responder or after NAT rebind.
        self.peer_addr = peer;
        let wire_pkt = &mut self.rx_wire[..n];
        // Zero out WARP reserved bytes [1..4] before feeding boringtun.
        if wire_pkt.len() >= 4 {
            wire_pkt[1] = 0;
            wire_pkt[2] = 0;
            wire_pkt[3] = 0;
        }

        match self.tunn.decapsulate(Some(peer.ip()), wire_pkt, dst) {
            TunnResult::WriteToNetwork(reply) => {
                apply_reserved(reply, self.reserved);
                self.socket.send_to(reply, self.peer_addr).await?;
                // Drain any queued packets after handshake completes.
                while let TunnResult::WriteToNetwork(queued) =
                    self.tunn.decapsulate(None, &[], &mut self.tx_wire)
                {
                    apply_reserved(queued, self.reserved);
                    self.socket.send_to(queued, self.peer_addr).await?;
                }
                Ok(None)
            }
            TunnResult::WriteToTunnelV4(plain, _) | TunnResult::WriteToTunnelV6(plain, _) => {
                Ok(Some(plain.len()))
            }
            TunnResult::Done => Ok(None),
            TunnResult::Err(e) => Err(EngineError::OutboundFailed(format!(
                "WireGuard decapsulate error: {e:?}"
            ))),
        }
    }

    /// Runs periodic WireGuard keepalive/rekey timers.
    pub async fn tick_timers(&mut self) -> Result<(), EngineError> {
        match self.tunn.update_timers(&mut self.tx_wire) {
            TunnResult::WriteToNetwork(pkt) => {
                apply_reserved(pkt, self.reserved);
                self.socket.send_to(pkt, self.peer_addr).await?;
            }
            TunnResult::Done
            | TunnResult::WriteToTunnelV4(..)
            | TunnResult::WriteToTunnelV6(..) => {}
            TunnResult::Err(e) => {
                return Err(EngineError::OutboundFailed(format!(
                    "WireGuard timer error: {e:?}"
                )));
            }
        }
        Ok(())
    }

    /// Returns the local UDP socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, EngineError> {
        Ok(self.socket.local_addr()?)
    }
}

fn apply_reserved(pkt: &mut [u8], reserved: [u8; 3]) {
    if pkt.len() >= 4 && reserved != [0, 0, 0] {
        pkt[1] = reserved[0];
        pkt[2] = reserved[1];
        pkt[3] = reserved[2];
    }
}

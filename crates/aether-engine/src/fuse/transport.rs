//! Fuse UDP transport, STUN (IPv4/IPv6) discovery, Disco Ping/Pong
//! multiplexing, and optional L3 UDP proxy relay (M4.16 T4, ADR-0027).
//!
//! Reuses the NaCl `SalsaBox`-encrypted Disco packet codec and RFC 5389 STUN
//! request builder from [`crate::tailscale::disco`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::EngineError;
use crate::fuse::path::FuseActivePath;
use crate::outbound::{TargetAddr, UdpOutboundSocket};
use crate::tailscale::disco::{
    self, DiscoMessage, build_disco_ping, build_disco_pong, build_stun_binding_request,
    is_disco_packet, parse_disco_packet,
};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Abstraction for opening an L3 UDP proxy relay socket through a user-selected
/// UDP-capable proxy group (Hysteria2 / TUIC / SS UDP / Trojan / VLESS).
#[async_trait]
pub trait FuseRelayDialer: Send + Sync {
    async fn dial_udp_relay(
        &self,
        relay_group: &str,
        target: SocketAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError>;
}

/// Decoded datagram received by [`FuseUdpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuseInboundDatagram {
    /// Disco `Pong` from a peer (sender X25519 public key, source addr, tx_id, observed reflexive addr).
    DiscoPong {
        sender_pub: [u8; 32],
        from: SocketAddr,
        tx_id: [u8; 12],
        observed: Option<SocketAddr>,
        via_relay: bool,
    },
    /// Disco `Ping` from a peer (already answered with a `Pong` by the transport).
    DiscoPing {
        sender_pub: [u8; 32],
        from: SocketAddr,
        tx_id: [u8; 12],
        via_relay: bool,
    },
    /// STUN Binding Response on a direct socket (M4.16 T12): this socket's
    /// reflexive (public) address as seen by the STUN server.
    Stun { tx_id: [u8; 12], mapped: SocketAddr },
    /// Raw WireGuard UDP payload (ciphertext) ready for `boringtun`.
    WireGuard {
        from: SocketAddr,
        payload: Vec<u8>,
        via_relay: bool,
    },
}

/// Parses an RFC 5389 STUN Binding Response supporting both IPv4 (`0x01`) and
/// IPv6 (`0x02`) `XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS`.
#[must_use]
pub fn parse_stun_binding_response_any(
    pkt: &[u8],
    expected_tx_id: &[u8; 12],
) -> Option<SocketAddr> {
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
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 {
            match val[1] {
                0x01 => {
                    let xport =
                        u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
                    let xip =
                        u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
                    return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(xip)), xport));
                }
                0x02 if val.len() >= 20 => {
                    let xport =
                        u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
                    let mut mask = [0u8; 16];
                    mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                    mask[4..16].copy_from_slice(expected_tx_id);
                    let mut ip = [0u8; 16];
                    for i in 0..16 {
                        ip[i] = val[4 + i] ^ mask[i];
                    }
                    return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), xport));
                }
                _ => {}
            }
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && val.len() >= 8 {
            if val[1] == 0x01 {
                let port = u16::from_be_bytes([val[2], val[3]]);
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                fallback = Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if val[1] == 0x02 && val.len() >= 20 {
                let port = u16::from_be_bytes([val[2], val[3]]);
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&val[4..20]);
                fallback = Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port));
            }
        }
        off += (attr_len + 3) & !3;
    }
    fallback
}

/// Recognizes a STUN Binding Response and returns its transaction id and
/// mapped address. WireGuard and Disco packets never carry the STUN magic
/// cookie at bytes 4..8 together with type `0x0101`, so this does not steal them.
#[must_use]
pub fn parse_stun_response_with_tx(pkt: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    let tx: [u8; 12] = pkt.get(8..20)?.try_into().ok()?;
    let mapped = parse_stun_binding_response_any(pkt, &tx)?;
    Some((tx, mapped))
}

/// Probes a STUN server at a known `SocketAddr` (IPv4 or IPv6) on `sock` to
/// discover the local socket's reflexive external `ip:port`.
pub async fn stun_probe_addr(sock: &UdpSocket, stun_addr: SocketAddr) -> Option<SocketAddr> {
    let mut tx_id = [0u8; 12];
    getrandom::getrandom(&mut tx_id).ok()?;
    let req = build_stun_binding_request(tx_id);
    let mut buf = [0u8; 512];
    for _ in 0..2 {
        let _ = sock.send_to(&req, stun_addr).await;
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(600), sock.recv_from(&mut buf)).await
            && let Some(sa) = parse_stun_binding_response_any(&buf[..n], &tx_id)
        {
            return Some(sa);
        }
    }
    None
}

type RelaySocketEntry = (String, SocketAddr, Arc<dyn UdpOutboundSocket>);

/// Multiplexed Fuse UDP transport combining direct OS UDP socket(s) (L1/L2,
/// IPv4 + IPv6 dual-stack) with an optional L3 UDP proxy relay socket.
pub struct FuseUdpTransport {
    direct: Arc<UdpSocket>,
    direct_v6: Option<Arc<UdpSocket>>,
    self_priv: [u8; 32],
    self_pub: [u8; 32],
    relay_dialer: Option<Arc<dyn FuseRelayDialer>>,
    relay_sock: Mutex<Option<RelaySocketEntry>>,
}

fn normalize_sockaddr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))
            } else {
                SocketAddr::V6(v6)
            }
        }
        other => other,
    }
}

impl FuseUdpTransport {
    /// Binds direct UDP socket(s) on `bind_addr` for Fuse Disco + WireGuard.
    ///
    /// - For `0.0.0.0:0` (Client): binds both IPv4 `0.0.0.0:0` and IPv6 `[::]:0`
    ///   so LAN IPv4 and cellular/WAN public IPv6 work simultaneously.
    /// - For `0.0.0.0:<port>` with `port > 0` (Host): prefers dual-stack
    ///   `[::]:<port>` on Unix (accepting both IPv4-mapped and native IPv6),
    ///   falling back to IPv4 `0.0.0.0:<port>` if IPv6 is unavailable.
    pub async fn bind(
        bind_addr: SocketAddr,
        self_priv: [u8; 32],
        self_pub: [u8; 32],
        relay_dialer: Option<Arc<dyn FuseRelayDialer>>,
    ) -> Result<Self, EngineError> {
        let (direct, direct_v6) = if bind_addr
            == SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        {
            let v4 = UdpSocket::bind(bind_addr).await?;
            let v6 = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
                .await
                .ok()
                .map(Arc::new);
            (Arc::new(v4), v6)
        } else if bind_addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && bind_addr.port() != 0 {
            #[cfg(unix)]
            {
                let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), bind_addr.port());
                if let Ok(dual) = UdpSocket::bind(v6_addr).await {
                    (Arc::new(dual), None)
                } else {
                    (Arc::new(UdpSocket::bind(bind_addr).await?), None)
                }
            }
            #[cfg(not(unix))]
            {
                (Arc::new(UdpSocket::bind(bind_addr).await?), None)
            }
        } else {
            (Arc::new(UdpSocket::bind(bind_addr).await?), None)
        };
        prefer_stable_ipv6_source(&direct);
        if let Some(v6) = &direct_v6 {
            prefer_stable_ipv6_source(v6);
        }
        Ok(Self {
            direct,
            direct_v6,
            self_priv,
            self_pub,
            relay_dialer,
            relay_sock: Mutex::new(None),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, EngineError> {
        Ok(self.direct.local_addr()?)
    }

    /// Returns `true` when this transport can send/receive IPv6 UDP datagrams.
    #[must_use]
    pub fn supports_ipv6(&self) -> bool {
        self.direct_v6.is_some() || self.direct.local_addr().is_ok_and(|a| a.is_ipv6())
    }

    async fn send_direct(&self, payload: &[u8], target: SocketAddr) -> Result<(), EngineError> {
        match target {
            SocketAddr::V6(_) => {
                if let Some(ref v6) = self.direct_v6 {
                    v6.send_to(payload, target).await?;
                } else {
                    self.direct.send_to(payload, target).await?;
                }
            }
            SocketAddr::V4(v4) => {
                if self.direct.local_addr().is_ok_and(|a| a.is_ipv6()) {
                    let mapped = SocketAddr::V6(SocketAddrV6::new(
                        v4.ip().to_ipv6_mapped(),
                        v4.port(),
                        0,
                        0,
                    ));
                    self.direct.send_to(payload, mapped).await?;
                } else {
                    self.direct.send_to(payload, target).await?;
                }
            }
        }
        Ok(())
    }

    /// Sends a STUN Binding Request to `server` on the matching direct socket
    /// (IPv6 servers via the IPv6 socket). The response comes back through
    /// [`Self::recv`] as [`FuseInboundDatagram::Stun`].
    pub async fn send_stun_request(
        &self,
        server: SocketAddr,
        tx_id: [u8; 12],
    ) -> Result<(), EngineError> {
        let req = build_stun_binding_request(tx_id);
        self.send_direct(&req, server).await
    }

    /// Probes a STUN server by `SocketAddr` using this transport's UDP socket.
    pub async fn stun_probe(&self, stun_addr: SocketAddr) -> Option<SocketAddr> {
        stun_probe_addr(&self.direct, stun_addr).await
    }

    /// Probes a STUN server by hostname:port (reusing `tailscale::disco::stun_probe`).
    pub async fn stun_probe_host(&self, host: &str, port: u16) -> Option<SocketAddr> {
        disco::stun_probe(&self.direct, host, port).await
    }

    /// Sends an encrypted Disco `Ping` directly to `target`.
    pub async fn send_disco_ping(
        &self,
        peer_pub: [u8; 32],
        target: SocketAddr,
        tx_id: [u8; 12],
    ) -> Result<(), EngineError> {
        let pkt = build_disco_ping(
            self.self_priv,
            self.self_pub,
            peer_pub,
            self.self_pub,
            tx_id,
        )
        .ok_or_else(|| EngineError::OutboundFailed("failed to seal Fuse Disco ping".into()))?;
        self.send_direct(&pkt, target).await?;
        Ok(())
    }

    /// Sends a WireGuard payload over the currently active [`FuseActivePath`]
    /// (L1 LAN direct, L2 P2P direct, or L3 UDP proxy relay).
    pub async fn send_wireguard(
        &self,
        path: &FuseActivePath,
        payload: &[u8],
    ) -> Result<(), EngineError> {
        match path {
            FuseActivePath::Direct { addr, .. } => {
                self.send_direct(payload, *addr).await?;
                Ok(())
            }
            FuseActivePath::Relay { group, target, .. } => {
                let sock = self.ensure_relay_socket(group, *target).await?;
                sock.send_to(payload, &TargetAddr::Ip(*target)).await?;
                Ok(())
            }
            FuseActivePath::Offline => Err(EngineError::OutboundFailed(
                "Fuse peer is offline (no reachable direct or relay path)".into(),
            )),
        }
    }

    /// Receives the next datagram from the direct UDP socket (or active L3 relay
    /// socket), automatically replying to Disco `Ping` with an encrypted `Pong`.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<FuseInboundDatagram, EngineError> {
        let relay = {
            let guard = self.relay_sock.lock().await;
            guard
                .as_ref()
                .map(|(_, target, sock)| (*target, Arc::clone(sock)))
        };

        let (n, raw_from, via_relay) = match (self.direct_v6.as_ref(), relay) {
            (Some(v6), Some((fallback_target, relay_sock))) => {
                let mut v6_buf = vec![0u8; buf.len()];
                let mut relay_buf = vec![0u8; buf.len()];
                tokio::select! {
                    res = self.direct.recv_from(buf) => {
                        let (n, from) = res?;
                        (n, from, false)
                    }
                    res = v6.recv_from(&mut v6_buf) => {
                        let (n, from) = res?;
                        buf[..n].copy_from_slice(&v6_buf[..n]);
                        (n, from, false)
                    }
                    res = relay_sock.recv_from(&mut relay_buf) => {
                        let (n, target) = res?;
                        buf[..n].copy_from_slice(&relay_buf[..n]);
                        let from = match target {
                            TargetAddr::Ip(sa) => sa,
                            TargetAddr::Domain(_, _) => fallback_target,
                        };
                        (n, from, true)
                    }
                }
            }
            (Some(v6), None) => {
                let mut v6_buf = vec![0u8; buf.len()];
                tokio::select! {
                    res = self.direct.recv_from(buf) => {
                        let (n, from) = res?;
                        (n, from, false)
                    }
                    res = v6.recv_from(&mut v6_buf) => {
                        let (n, from) = res?;
                        buf[..n].copy_from_slice(&v6_buf[..n]);
                        (n, from, false)
                    }
                }
            }
            (None, Some((fallback_target, relay_sock))) => {
                let mut relay_buf = vec![0u8; buf.len()];
                tokio::select! {
                    res = self.direct.recv_from(buf) => {
                        let (n, from) = res?;
                        (n, from, false)
                    }
                    res = relay_sock.recv_from(&mut relay_buf) => {
                        let (n, target) = res?;
                        buf[..n].copy_from_slice(&relay_buf[..n]);
                        let from = match target {
                            TargetAddr::Ip(sa) => sa,
                            TargetAddr::Domain(_, _) => fallback_target,
                        };
                        (n, from, true)
                    }
                }
            }
            (None, None) => {
                let (n, from) = self.direct.recv_from(buf).await?;
                (n, from, false)
            }
        };
        let from = normalize_sockaddr(raw_from);

        let pkt = &buf[..n];
        if !via_relay && let Some((tx_id, mapped)) = parse_stun_response_with_tx(pkt) {
            return Ok(FuseInboundDatagram::Stun {
                tx_id,
                mapped: normalize_sockaddr(mapped),
            });
        }
        if is_disco_packet(pkt)
            && let Some((sender_pub, msg)) = parse_disco_packet(pkt, self.self_priv)
        {
            match msg {
                DiscoMessage::Ping { tx_id } => {
                    if let Some(pong) = build_disco_pong(
                        self.self_priv,
                        self.self_pub,
                        sender_pub,
                        tx_id,
                        Some(from),
                    ) {
                        if via_relay {
                            if let Some((_, _, sock)) = self.relay_sock.lock().await.as_ref() {
                                let _ = sock.send_to(&pong, &TargetAddr::Ip(from)).await;
                            }
                        } else {
                            let _ = self.send_direct(&pong, from).await;
                        }
                    }
                    return Ok(FuseInboundDatagram::DiscoPing {
                        sender_pub,
                        from,
                        tx_id,
                        via_relay,
                    });
                }
                DiscoMessage::Pong { tx_id, src } => {
                    return Ok(FuseInboundDatagram::DiscoPong {
                        sender_pub,
                        from,
                        tx_id,
                        observed: src,
                        via_relay,
                    });
                }
                DiscoMessage::CallMeMaybe { .. } => {}
            }
        }

        Ok(FuseInboundDatagram::WireGuard {
            from,
            payload: pkt.to_vec(),
            via_relay,
        })
    }

    async fn ensure_relay_socket(
        &self,
        group: &str,
        target: SocketAddr,
    ) -> Result<Arc<dyn UdpOutboundSocket>, EngineError> {
        let mut guard = self.relay_sock.lock().await;
        if let Some((cur_group, cur_target, sock)) = guard.as_ref()
            && cur_group == group
            && *cur_target == target
        {
            return Ok(Arc::clone(sock));
        }
        let dialer = self.relay_dialer.as_ref().ok_or_else(|| {
            EngineError::OutboundFailed(
                "Fuse L3 relay requested but no relay dialer configured".into(),
            )
        })?;
        let sock: Arc<dyn UdpOutboundSocket> =
            Arc::from(dialer.dial_udp_relay(group, target).await?);
        *guard = Some((group.to_string(), target, Arc::clone(&sock)));
        Ok(sock)
    }
}

/// Sends from the stable ("secured") IPv6 address instead of a temporary one.
///
/// Apple systems prefer temporary IPv6 addresses as the source. A peer that
/// pings our stable address (from a QR code or a signaling record) would then
/// get the Pong and every WireGuard packet from another address, which the
/// peer's carrier or home-router firewall drops as unsolicited. Peers learn
/// the stable address, and it does not rotate daily.
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[allow(unsafe_code)]
fn prefer_stable_ipv6_source(sock: &UdpSocket) {
    use std::os::fd::AsRawFd;
    // <netinet6/in6.h>: IPV6_PREFER_TEMPADDR (not exported by the libc crate).
    const IPV6_PREFER_TEMPADDR: libc::c_int = 63;
    let off: libc::c_int = 0;
    if sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false) {
        // SAFETY: valid fd owned by `sock`; option value is a c_int.
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                IPV6_PREFER_TEMPADDR,
                std::ptr::addr_of!(off).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn prefer_stable_ipv6_source(_sock: &UdpSocket) {}

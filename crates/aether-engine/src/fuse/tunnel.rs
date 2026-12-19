//! Fuse WireGuard (`boringtun`) + `smoltcp` Client outbound and macOS Host
//! forwarding server (M4.16 T5, ADR-0027).
//!
//! - **Client (`FuseClientTunnel`)**: implements [`Outbound`] for `FUSE:<device>`.
//!   Resolves `<device>.fuse` via [`FuseDnsTable`], establishes a WireGuard
//!   Noise_IK tunnel over [`FuseUdpTransport`] (guided by [`FusePathLadder`]),
//!   and runs a user-space `smoltcp` TCP stack over the encrypted tunnel.
//! - **Host (`FuseHostServer`)**: listens for authorized Fuse peers' WireGuard
//!   packets, decapsulates them, enforces [`FuseHostPolicy`] (`allow_lan_access`
//!   and `allow_exit_node`), terminates TCP via `smoltcp`, and forwards allowed
//!   flows to localhost (`<host>.fuse`), home LAN, or the internet.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey as WgPublicKey, StaticSecret as WgStaticSecret};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::EngineError;
use crate::fuse::dns::FuseDnsTable;
use crate::fuse::path::{FuseActivePath, FusePathKind, FusePathLadder, is_lan_ip};
use crate::fuse::stun::{FuseStunProber, FuseStunServer, SelfEndpoints};
use crate::fuse::transport::{FuseInboundDatagram, FuseRelayDialer, FuseUdpTransport};
use crate::limits::{self, TCP_BUFFER_DEFAULT};
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::tun::packet::parse_tcp_syn_info;
use crate::tun::stack::TunTcpStack;

const FUSE_MTU: usize = 1280;
const MAX_WG_BUF: usize = 65536;

// ---------------------------------------------------------------------------
// Shared peer status snapshot (used by T6 IPC GetFuseStatus / FusePing)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FusePeerStatusSnapshot {
    pub device_id: String,
    pub display_name: String,
    pub virtual_ip: String,
    pub path_kind: FusePathKind,
    pub endpoint: Option<String>,
    pub rtt_ms: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake_ms: Option<u64>,
}

// ---------------------------------------------------------------------------
// Host forwarding policy & dialer abstraction
// ---------------------------------------------------------------------------

/// Decision returned by [`FuseHostPolicy::check`] for an incoming decrypted TCP SYN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseForwardDecision {
    /// Destination is the Host's own virtual IP (`<host>.fuse:<port>`) -> dial `127.0.0.1:<port>`.
    HostLocal(u16),
    /// Destination is an authorized LAN or exit-node address -> dial as-is.
    Forward(SocketAddr),
    /// Denied by `allow_lan_access` / `allow_exit_node` policy.
    Denied(&'static str),
}

/// Access control policy enforced on the macOS Fuse Host.
#[derive(Debug, Clone)]
pub struct FuseHostPolicy {
    pub host_virtual_ip: Ipv4Addr,
    pub allow_lan_access: bool,
    pub allow_exit_node: bool,
    pub lan_cidrs: Vec<(Ipv4Addr, u8)>,
}

impl FuseHostPolicy {
    #[must_use]
    pub fn new(
        host_virtual_ip: Ipv4Addr,
        allow_lan_access: bool,
        allow_exit_node: bool,
        lan_cidr_strs: &[String],
    ) -> Self {
        let lan_cidrs = lan_cidr_strs
            .iter()
            .filter_map(|s| parse_ipv4_cidr(s))
            .collect();
        Self {
            host_virtual_ip,
            allow_lan_access,
            allow_exit_node,
            lan_cidrs,
        }
    }

    #[must_use]
    pub fn check(&self, dst: SocketAddr) -> FuseForwardDecision {
        let IpAddr::V4(v4) = dst.ip() else {
            return if self.allow_exit_node {
                FuseForwardDecision::Forward(dst)
            } else {
                FuseForwardDecision::Denied("exit node disabled for IPv6")
            };
        };

        // 1. Host's own virtual IP (`<host>.fuse:<port>`) is always allowed for authorized peers.
        if v4 == self.host_virtual_ip {
            return FuseForwardDecision::HostLocal(dst.port());
        }

        // 2. Check LAN (RFC1918 / link-local / explicitly advertised LAN CIDRs).
        let in_advertised_cidr = self
            .lan_cidrs
            .iter()
            .any(|&(net, prefix)| ipv4_in_cidr(v4, net, prefix));
        if in_advertised_cidr || is_lan_ip(IpAddr::V4(v4)) {
            if !self.allow_lan_access {
                return FuseForwardDecision::Denied("LAN access disabled on Host");
            }
            if !self.lan_cidrs.is_empty() && !in_advertised_cidr {
                return FuseForwardDecision::Denied("destination outside advertised LAN CIDRs");
            }
            return FuseForwardDecision::Forward(dst);
        }

        // 3. Public internet IP (exit node).
        if self.allow_exit_node {
            FuseForwardDecision::Forward(dst)
        } else {
            FuseForwardDecision::Denied("exit node disabled on Host")
        }
    }
}

fn parse_ipv4_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, p_s) = s.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let prefix: u8 = p_s.parse().ok()?;
    (prefix <= 32).then_some((ip, prefix))
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

/// Outbound TCP dialer used by [`FuseHostServer`] to connect to approved
/// localhost / LAN / exit destinations.
#[async_trait]
pub trait FuseHostDialer: Send + Sync {
    async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxedStream, EngineError>;
}

/// Default Host dialer using OS `tokio::net::TcpStream::connect`.
pub struct DefaultHostDialer;

#[async_trait]
impl FuseHostDialer for DefaultHostDialer {
    async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxedStream, EngineError> {
        let stream = TcpStream::connect(dst).await?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }
}

// ---------------------------------------------------------------------------
// In-memory smoltcp IP device for FuseClientTunnel
// ---------------------------------------------------------------------------

struct FuseIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl FuseIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

struct FuseRxToken(Vec<u8>);
impl RxToken for FuseRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct FuseTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for FuseTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for FuseIpDevice {
    type RxToken<'a> = FuseRxToken;
    type TxToken<'a> = FuseTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx_queue
            .pop_front()
            .map(|pkt| (FuseRxToken(pkt), FuseTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(FuseTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ---------------------------------------------------------------------------
// Client side: FuseClientTunnel (implements Outbound for FUSE:<device>)
// ---------------------------------------------------------------------------

/// Configuration to start one [`FuseClientTunnel`] toward a remote Fuse Host.
#[derive(Clone)]
pub struct FuseClientPeerConfig {
    pub device_id: String,
    pub display_name: String,
    pub local_priv_key: [u8; 32],
    pub local_pub_key: [u8; 32],
    pub local_virtual_ip: Ipv4Addr,
    pub peer_pub_key: [u8; 32],
    pub peer_virtual_ip: Ipv4Addr,
    pub initial_endpoints: Vec<SocketAddr>,
    pub relay_group: Option<String>,
    pub bind_addr: SocketAddr,
    /// STUN servers for this tunnel's own public endpoints (empty = no STUN).
    pub stun_servers: Vec<FuseStunServer>,
}

enum ClientCmd {
    OpenTcp {
        target: SocketAddrV4,
        reply: oneshot::Sender<Result<DuplexStream, EngineError>>,
    },
    UpdateEndpoints {
        lan: Vec<SocketAddr>,
        wan: Vec<SocketAddr>,
    },
    SetRelayGroup(Option<String>),
    SetLowPower(bool),
    NetworkChanged,
    RotateKeys {
        new_local_priv: [u8; 32],
        new_peer_pub: [u8; 32],
        reply: oneshot::Sender<()>,
    },
    GetStatus(oneshot::Sender<FusePeerStatusSnapshot>),
    PingNow(oneshot::Sender<Result<(FusePathKind, u32), EngineError>>),
}

struct ActiveClientTcp {
    handle: SocketHandle,
    bridge_tx: Option<mpsc::Sender<Vec<u8>>>,
    bridge_rx: mpsc::Receiver<Vec<u8>>,
    bridge_rx_eof: bool,
    pending_tx: VecDeque<u8>,
    established: bool,
    reply: Option<oneshot::Sender<Result<DuplexStream, EngineError>>>,
    client_stream: Option<DuplexStream>,
}

/// Client-side WireGuard + `smoltcp` Fuse tunnel implementing [`Outbound`]
/// for a single `FUSE:<device>` peer.
pub struct FuseClientTunnel {
    outbound_id: String,
    dns: Arc<FuseDnsTable>,
    cmd_tx: mpsc::Sender<ClientCmd>,
    local_udp_addr: SocketAddr,
    self_endpoints: SelfEndpoints,
}

impl FuseClientTunnel {
    /// Starts the client WireGuard + `smoltcp` reactor for one Fuse Host peer.
    pub async fn start(
        cfg: FuseClientPeerConfig,
        relay_dialer: Option<Arc<dyn FuseRelayDialer>>,
    ) -> Result<Self, EngineError> {
        let transport = FuseUdpTransport::bind(
            cfg.bind_addr,
            cfg.local_priv_key,
            cfg.local_pub_key,
            relay_dialer,
        )
        .await?;
        let local_udp_addr = transport.local_addr()?;

        let mut dns = FuseDnsTable::new();
        dns.insert(&cfg.device_id, cfg.peer_virtual_ip);

        let outbound_id = format!("FUSE:{}", cfg.device_id);
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let stun = FuseStunProber::new(cfg.stun_servers.clone());
        let self_endpoints = stun.shared();
        tokio::spawn(run_client_reactor(cfg, transport, stun, cmd_rx));

        Ok(Self {
            outbound_id,
            dns: Arc::new(dns),
            cmd_tx,
            local_udp_addr,
            self_endpoints,
        })
    }

    #[must_use]
    pub fn local_udp_addr(&self) -> SocketAddr {
        self.local_udp_addr
    }

    /// This tunnel's own public (STUN-reflexive) endpoints found so far.
    #[must_use]
    pub fn self_endpoints(&self) -> Vec<SocketAddr> {
        self.self_endpoints
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub async fn update_endpoints(&self, lan: Vec<SocketAddr>, wan: Vec<SocketAddr>) {
        let _ = self
            .cmd_tx
            .send(ClientCmd::UpdateEndpoints { lan, wan })
            .await;
    }

    pub async fn set_relay_group(&self, group: Option<String>) {
        let _ = self.cmd_tx.send(ClientCmd::SetRelayGroup(group)).await;
    }

    pub async fn set_low_power(&self, low_power: bool) {
        let _ = self.cmd_tx.send(ClientCmd::SetLowPower(low_power)).await;
    }

    pub async fn notify_network_changed(&self) {
        let _ = self.cmd_tx.send(ClientCmd::NetworkChanged).await;
    }

    pub async fn rotate_keys(&self, new_local_priv: [u8; 32], new_peer_pub: [u8; 32]) {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(ClientCmd::RotateKeys {
                new_local_priv,
                new_peer_pub,
                reply: tx,
            })
            .await;
        let _ = rx.await;
    }

    pub async fn status(&self) -> Result<FusePeerStatusSnapshot, EngineError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::GetStatus(tx))
            .await
            .map_err(|_| EngineError::OutboundFailed("Fuse client reactor stopped".into()))?;
        rx.await
            .map_err(|_| EngineError::OutboundFailed("Fuse status channel closed".into()))
    }

    pub async fn ping_now(&self) -> Result<(FusePathKind, u32), EngineError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::PingNow(tx))
            .await
            .map_err(|_| EngineError::OutboundFailed("Fuse client reactor stopped".into()))?;
        rx.await
            .map_err(|_| EngineError::OutboundFailed("Fuse ping channel closed".into()))?
    }
}

#[async_trait]
impl Outbound for FuseClientTunnel {
    fn id(&self) -> &str {
        &self.outbound_id
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        _via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let target_v4 = match target {
            TargetAddr::Ip(SocketAddr::V4(v4)) => *v4,
            TargetAddr::Domain(host, port) => {
                if let Some(vip) = self.dns.resolve_host(host) {
                    SocketAddrV4::new(vip, *port)
                } else {
                    tokio::net::lookup_host((host.as_str(), *port))
                        .await?
                        .find_map(|sa| match sa {
                            SocketAddr::V4(v4) => Some(v4),
                            SocketAddr::V6(_) => None,
                        })
                        .ok_or_else(|| {
                            EngineError::OutboundFailed(format!(
                                "Fuse failed to resolve IPv4 for {host}"
                            ))
                        })?
                }
            }
            TargetAddr::Ip(SocketAddr::V6(_)) => {
                return Err(EngineError::OutboundFailed(
                    "Fuse v1 supports IPv4 destinations".into(),
                ));
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::OpenTcp {
                target: target_v4,
                reply: reply_tx,
            })
            .await
            .map_err(|_| EngineError::OutboundFailed("Fuse client reactor stopped".into()))?;

        let stream = tokio::time::timeout(Duration::from_secs(10), reply_rx)
            .await
            .map_err(|_| EngineError::OutboundFailed("Fuse TCP dial timed out".into()))?
            .map_err(|_| EngineError::OutboundFailed("Fuse TCP dial canceled".into()))??;
        Ok(Box::new(stream))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::OutboundFailed(
            "Fuse client UDP outbound is not enabled yet".into(),
        ))
    }
}

async fn run_client_reactor(
    cfg: FuseClientPeerConfig,
    transport: FuseUdpTransport,
    mut stun: FuseStunProber,
    mut cmd_rx: mpsc::Receiver<ClientCmd>,
) {
    let start = StdInstant::now();
    let now_smol =
        |s: StdInstant| -> SmolInstant { SmolInstant::from_millis(s.elapsed().as_millis() as i64) };

    let mut device = FuseIpDevice::new(FUSE_MTU);
    let iface_cfg = Config::new(HardwareAddress::Ip);
    let mut iface = Interface::new(iface_cfg, &mut device, now_smol(start));
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(cfg.local_virtual_ip), 0));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_conns: Vec<ActiveClientTcp> = Vec::new();
    let mut next_tcp_port: u16 = 42000;

    let mut peer_pub = cfg.peer_pub_key;
    let mut tunn = make_tunn(cfg.local_priv_key, peer_pub);
    let mut ladder = FusePathLadder::new(start, cfg.relay_group.clone());
    let can_v6 = transport.supports_ipv6();
    let mut ipv4_eps = Vec::new();
    let mut ipv6_eps = Vec::new();
    for &ep in &cfg.initial_endpoints {
        if ep.is_ipv4() {
            ipv4_eps.push(ep);
        } else if can_v6 {
            ipv6_eps.push(ep);
        }
    }
    for &ep in ipv4_eps.iter().chain(ipv6_eps.iter()) {
        ladder.add_candidate(ep);
    }
    // Kick off an immediate startup Disco probe round across all IPv4 + IPv6
    // candidates so whichever tier is actually reachable (L1 LAN on Wi-Fi or
    // L2 public IPv6/WAN on 5G) wins on its first real Pong.
    for (ep, tx_id) in ladder.begin_probe_round(start, random_tx_id) {
        let _ = transport.send_disco_ping(peer_pub, ep, tx_id).await;
    }
    // Learn our own public endpoints right away (the control plane puts them
    // into the signed signaling record so the Host can punch towards us).
    let mut low_power = false;
    stun.start_round(start);
    stun.pump(&transport, start).await;

    let mut rx_bytes: u64 = 0;
    let mut tx_bytes: u64 = 0;
    let mut last_handshake_ms: Option<u64> = None;
    type PendingPing = (
        Vec<[u8; 12]>,
        oneshot::Sender<Result<(FusePathKind, u32), EngineError>>,
    );
    let mut pending_pings: Vec<PendingPing> = Vec::new();

    let mut udp_buf = vec![0u8; MAX_WG_BUF];
    let mut wg_dst = vec![0u8; MAX_WG_BUF];
    let mut wg_tx = vec![0u8; MAX_WG_BUF];

    let mut poll_tick = tokio::time::interval(Duration::from_millis(5));
    let mut wg_timer = tokio::time::interval(Duration::from_secs(1));
    let mut punch_tick =
        tokio::time::interval(Duration::from_millis(limits::FUSE_PUNCH_BURST_INTERVAL_MS));
    // Hole-punch burst (T13): the Host punches towards us when it reads our
    // new endpoints, so we ping all its candidates at the same time.
    let mut punch_until: Option<StdInstant> =
        Some(start + Duration::from_secs(limits::FUSE_PUNCH_BURST_SECS));
    // WireGuard packets produced while no path is known yet (typically the
    // first handshake initiation racing the first Disco Pong). Without this the
    // handshake is lost and boringtun only retries after 5 s.
    let mut held_wg: VecDeque<Vec<u8>> = VecDeque::new();

    loop {
        tokio::select! {
            recv_res = transport.recv(&mut udp_buf) => {
                let Ok(dg) = recv_res else {
                    continue;
                };
                let now = StdInstant::now();
                match dg {
                    FuseInboundDatagram::Stun { tx_id, mapped } => {
                        let _ = stun.on_response(tx_id, mapped);
                    }
                    FuseInboundDatagram::DiscoPong { from, tx_id, .. } => {
                        let _ = ladder.on_pong(from, tx_id, now);
                        let kind = ladder.current().kind();
                        let rtt = ladder.current().rtt_ms().unwrap_or(1);
                        if let Some(pos) = pending_pings.iter().position(|(ids, _)| ids.contains(&tx_id)) {
                            let (_, reply) = pending_pings.remove(pos);
                            let _ = reply.send(Ok((kind, rtt)));
                        }
                        flush_held(&transport, &ladder, &mut held_wg).await;
                    }
                    FuseInboundDatagram::DiscoPing { from, .. } => {
                        let _ = ladder.on_inbound_packet(from, now);
                        flush_held(&transport, &ladder, &mut held_wg).await;
                    }
                    FuseInboundDatagram::WireGuard { from, payload, via_relay } => {
                        rx_bytes = rx_bytes.saturating_add(payload.len() as u64);
                        if !via_relay {
                            let _ = ladder.on_inbound_packet(from, now);
                        } else {
                            ladder.record_activity(now);
                        }
                        match tunn.decapsulate(Some(from.ip()), &payload, &mut wg_dst) {
                            TunnResult::WriteToNetwork(reply) => {
                                last_handshake_ms = Some(now_unix_ms());
                                tx_bytes = tx_bytes.saturating_add(reply.len() as u64);
                                send_or_hold(&transport, &ladder, &mut held_wg, reply).await;
                                while let TunnResult::WriteToNetwork(queued) =
                                    tunn.decapsulate(None, &[], &mut wg_tx)
                                {
                                    tx_bytes = tx_bytes.saturating_add(queued.len() as u64);
                                    send_or_hold(&transport, &ladder, &mut held_wg, queued).await;
                                }
                            }
                            TunnResult::WriteToTunnelV4(plain, _) => {
                                device.rx_queue.push_back(plain.to_vec());
                            }
                            TunnResult::WriteToTunnelV6(_, _) | TunnResult::Done | TunnResult::Err(_) => {}
                        }
                    }
                }
            }

            Some(cmd) = cmd_rx.recv() => {
                let now = StdInstant::now();
                match cmd {
                    ClientCmd::OpenTcp { target, reply } => {
                        ladder.record_activity(now);
                        let rx_buf = SocketBuffer::new(vec![0u8; TCP_BUFFER_DEFAULT]);
                        let tx_buf = SocketBuffer::new(vec![0u8; TCP_BUFFER_DEFAULT]);
                        let mut sock = TcpSocket::new(rx_buf, tx_buf);
                        let local_port = next_tcp_port;
                        next_tcp_port = if next_tcp_port >= 60000 { 42000 } else { next_tcp_port + 1 };
                        let remote = (IpAddress::Ipv4(*target.ip()), target.port());
                        if let Err(e) = sock.connect(iface.context(), remote, local_port) {
                            let _ = reply.send(Err(EngineError::OutboundFailed(format!("Fuse smoltcp connect: {e:?}"))));
                            continue;
                        }
                        let handle = sockets.add(sock);
                        let (client_end, reactor_end) = tokio::io::duplex(TCP_BUFFER_DEFAULT);
                        let (bridge_tx, mut to_client_rx) = mpsc::channel::<Vec<u8>>(64);
                        let (from_client_tx, bridge_rx) = mpsc::channel::<Vec<u8>>(64);
                        tokio::spawn(async move {
                            let (mut rd, mut wr) = tokio::io::split(reactor_end);
                            let r_task = tokio::spawn(async move {
                                let mut buf = vec![0u8; 8192];
                                loop {
                                    match rd.read(&mut buf).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if from_client_tx.send(buf[..n].to_vec()).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });
                            let w_task = tokio::spawn(async move {
                                while let Some(chunk) = to_client_rx.recv().await {
                                    if wr.write_all(&chunk).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = wr.shutdown().await;
                            });
                            let _ = tokio::join!(r_task, w_task);
                        });
                        tcp_conns.push(ActiveClientTcp {
                            handle,
                            bridge_tx: Some(bridge_tx),
                            bridge_rx,
                            bridge_rx_eof: false,
                            pending_tx: VecDeque::new(),
                            established: false,
                            reply: Some(reply),
                            client_stream: Some(client_end),
                        });
                    }
                    ClientCmd::UpdateEndpoints { lan, wan } => {
                        let lan_f: Vec<SocketAddr> = lan
                            .into_iter()
                            .filter(|a| a.is_ipv4() || can_v6)
                            .collect();
                        let wan_f: Vec<SocketAddr> = wan
                            .into_iter()
                            .filter(|a| a.is_ipv4() || can_v6)
                            .collect();
                        let before = ladder.candidates();
                        ladder.update_endpoints(&lan_f, &wan_f);
                        if ladder.candidates() != before {
                            punch_until = Some(now + Duration::from_secs(limits::FUSE_PUNCH_BURST_SECS));
                        }
                    }
                    ClientCmd::SetRelayGroup(group) => {
                        ladder.set_relay_group(group);
                    }
                    ClientCmd::SetLowPower(lp) => {
                        low_power = lp;
                        ladder.set_low_power(lp);
                    }
                    ClientCmd::NetworkChanged => {
                        stun.reset();
                        if !low_power {
                            stun.start_round(now);
                            stun.pump(&transport, now).await;
                        }
                        let _ = ladder.on_network_change(now);
                        punch_until = Some(now + Duration::from_secs(limits::FUSE_PUNCH_BURST_SECS));
                        for (ep, tx_id) in ladder.begin_punch_round(now, random_tx_id) {
                            let _ = transport.send_disco_ping(peer_pub, ep, tx_id).await;
                        }
                    }
                    ClientCmd::RotateKeys { new_local_priv, new_peer_pub, reply } => {
                        peer_pub = new_peer_pub;
                        tunn = make_tunn(new_local_priv, peer_pub);
                        last_handshake_ms = None;
                        let _ = reply.send(());
                    }
                    ClientCmd::GetStatus(reply) => {
                        let snap = FusePeerStatusSnapshot {
                            device_id: cfg.device_id.clone(),
                            display_name: cfg.display_name.clone(),
                            virtual_ip: cfg.peer_virtual_ip.to_string(),
                            path_kind: ladder.current().kind(),
                            endpoint: ladder.current().endpoint().map(|a| a.to_string()),
                            rtt_ms: ladder.current().rtt_ms(),
                            rx_bytes,
                            tx_bytes,
                            last_handshake_ms,
                        };
                        let _ = reply.send(snap);
                    }
                    ClientCmd::PingNow(reply) => {
                        ladder.record_activity(now);
                        let probes = ladder.begin_probe_round(now, random_tx_id);
                        if probes.is_empty() {
                            let _ = reply.send(Err(EngineError::OutboundFailed(
                                "no candidate endpoints to ping".into(),
                            )));
                        } else {
                            let mut sent_ids = Vec::with_capacity(probes.len());
                            for (ep, tx_id) in probes {
                                if transport.send_disco_ping(peer_pub, ep, tx_id).await.is_ok() {
                                    sent_ids.push(tx_id);
                                }
                            }
                            if sent_ids.is_empty() {
                                let _ = reply.send(Err(EngineError::OutboundFailed(
                                    "failed to send Disco ping to any candidate endpoint".into(),
                                )));
                            } else {
                                pending_pings.push((sent_ids, reply));
                            }
                        }
                    }
                }
            }

            _ = poll_tick.tick() => {
                // Drive smoltcp + active TCP bridges.
                let ts = now_smol(start);
                let _ = iface.poll(ts, &mut device, &mut sockets);
                pump_client_tcp_bridges(&mut sockets, &mut tcp_conns);
                let _ = iface.poll(now_smol(start), &mut device, &mut sockets);

                while let Some(ip_pkt) = device.tx_queue.pop_front() {
                    ladder.record_activity(StdInstant::now());
                    match tunn.encapsulate(&ip_pkt, &mut wg_tx) {
                        TunnResult::WriteToNetwork(pkt) => {
                            tx_bytes = tx_bytes.saturating_add(pkt.len() as u64);
                            send_or_hold(&transport, &ladder, &mut held_wg, pkt).await;
                        }
                        TunnResult::Done | TunnResult::Err(_) | TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {}
                    }
                }
            }

            _ = punch_tick.tick(), if punch_until.is_some() => {
                let now = StdInstant::now();
                if punch_until.is_some_and(|t| now >= t)
                    || matches!(ladder.current(), FuseActivePath::Direct { .. })
                {
                    punch_until = None;
                } else {
                    for (ep, tx_id) in ladder.begin_punch_round(now, random_tx_id) {
                        let _ = transport.send_disco_ping(peer_pub, ep, tx_id).await;
                    }
                }
            }

            _ = wg_timer.tick() => {
                let now = StdInstant::now();
                if !ladder.is_idle(now) && stun.refresh_due(now) {
                    stun.start_round(now);
                }
                stun.pump(&transport, now).await;
                let _ = ladder.tick(now);
                flush_held(&transport, &ladder, &mut held_wg).await;
                if ladder.probe_due(now) {
                    let probes = ladder.begin_probe_round(now, random_tx_id);
                    for (ep, tx_id) in probes {
                        let _ = transport.send_disco_ping(peer_pub, ep, tx_id).await;
                    }
                }
                if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut wg_tx) {
                    tx_bytes = tx_bytes.saturating_add(pkt.len() as u64);
                    send_or_hold(&transport, &ladder, &mut held_wg, pkt).await;
                }
            }
        }
    }
}

fn pump_client_tcp_bridges(sockets: &mut SocketSet<'_>, conns: &mut Vec<ActiveClientTcp>) {
    let mut i = 0;
    while i < conns.len() {
        let remove = {
            let conn = &mut conns[i];
            let sock = sockets.get_mut::<TcpSocket>(conn.handle);

            if !conn.established && sock.state() == tcp::State::Established {
                conn.established = true;
                if let (Some(reply), Some(stream)) = (conn.reply.take(), conn.client_stream.take())
                {
                    let _ = reply.send(Ok(stream));
                }
            }

            // smoltcp -> bridge_tx
            while sock.can_recv() {
                let mut tmp = [0u8; 4096];
                match sock.recv_slice(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(tx) = &conn.bridge_tx
                            && tx.try_send(tmp[..n].to_vec()).is_err()
                        {
                            break;
                        }
                    }
                }
            }
            if conn.established && !sock.can_recv() && !sock.may_recv() {
                // Propagate remote FIN as EOF on the DuplexStream.
                conn.bridge_tx = None;
            }

            // bridge_rx -> pending_tx -> smoltcp
            while !conn.bridge_rx_eof && conn.pending_tx.len() < TCP_BUFFER_DEFAULT {
                match conn.bridge_rx.try_recv() {
                    Ok(chunk) => conn.pending_tx.extend(chunk),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        conn.bridge_rx_eof = true;
                        break;
                    }
                }
            }
            while !conn.pending_tx.is_empty() && sock.can_send() {
                let (s1, _) = conn.pending_tx.as_slices();
                if s1.is_empty() {
                    break;
                }
                match sock.send_slice(s1) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        conn.pending_tx.drain(..n);
                    }
                }
            }
            if conn.bridge_rx_eof && conn.pending_tx.is_empty() && sock.is_open() {
                sock.close();
            }

            if sock.state() == tcp::State::Closed {
                if let Some(reply) = conn.reply.take() {
                    let _ = reply.send(Err(EngineError::OutboundFailed(
                        "Fuse TCP connection closed before establishment".into(),
                    )));
                }
                true
            } else {
                false
            }
        };

        if remove {
            let conn = conns.swap_remove(i);
            sockets.remove(conn.handle);
        } else {
            i += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Host side: FuseHostServer (macOS Host WireGuard responder + policy forwarder)
// ---------------------------------------------------------------------------

/// Authorized Client peer entry registered on a [`FuseHostServer`].
#[derive(Clone)]
pub struct FuseAuthorizedPeer {
    pub device_id: String,
    pub display_name: String,
    pub public_key: [u8; 32],
    pub virtual_ip: Ipv4Addr,
}

/// Configuration for starting a [`FuseHostServer`].
pub struct FuseHostConfig {
    pub bind_addr: SocketAddr,
    pub local_priv_key: [u8; 32],
    pub local_pub_key: [u8; 32],
    pub policy: FuseHostPolicy,
    pub peers: Vec<FuseAuthorizedPeer>,
    /// STUN servers for the Host socket's own public endpoints (empty = no STUN).
    pub stun_servers: Vec<FuseStunServer>,
}

enum HostCmd {
    UpdatePeerKey {
        device_id: String,
        new_pub_key: [u8; 32],
        reply: oneshot::Sender<()>,
    },
    RotateLocalKey {
        new_local_priv: [u8; 32],
        reply: oneshot::Sender<()>,
    },
    GetStatus(oneshot::Sender<Vec<FusePeerStatusSnapshot>>),
    SetLowPower(bool),
    NetworkChanged,
    UpdatePeerEndpoints {
        device_id: String,
        endpoints: Vec<SocketAddr>,
    },
    Shutdown(oneshot::Sender<()>),
}

struct HostPeerState {
    info: FuseAuthorizedPeer,
    tunn: Tunn,
    endpoint: Option<SocketAddr>,
    /// Peer candidates from signaling (`fuse_endpoints.bin`) the Host punches to.
    candidates: Vec<SocketAddr>,
    punch_until: Option<StdInstant>,
    last_punch: Option<StdInstant>,
    last_heard: Option<StdInstant>,
    /// When a packet last arrived from `endpoint` itself.
    endpoint_heard: Option<StdInstant>,
    rx_bytes: u64,
    tx_bytes: u64,
    last_handshake_ms: Option<u64>,
}

impl HostPeerState {
    /// WireGuard packets are authenticated: the peer's real current path, so
    /// they always move the endpoint (WireGuard roaming).
    fn heard_wireguard(&mut self, from: SocketAddr, now: StdInstant) {
        self.endpoint = Some(from);
        self.endpoint_heard = Some(now);
        self.last_heard = Some(now);
    }

    /// A client pings every candidate from both its IPv4 and IPv6 sockets, so
    /// Disco must not flip the endpoint on each ping: it moves the endpoint
    /// only when there is none or the current one has gone quiet.
    fn heard_disco(&mut self, from: SocketAddr, now: StdInstant) {
        self.last_heard = Some(now);
        if self.endpoint == Some(from) {
            self.endpoint_heard = Some(now);
            return;
        }
        let quiet = self.endpoint_heard.is_none_or(|t| {
            now.saturating_duration_since(t)
                >= Duration::from_secs(limits::FUSE_HOST_ENDPOINT_QUIET_SECS)
        });
        if self.endpoint.is_none() || quiet {
            self.endpoint = Some(from);
            self.endpoint_heard = Some(now);
        }
    }
}

struct ActiveHostFlow {
    handle: SocketHandle,
    peer_idx: usize,
    to_upstream: Option<mpsc::Sender<Vec<u8>>>,
    from_upstream: mpsc::Receiver<Vec<u8>>,
    upstream_eof: bool,
    seen_open: bool,
    pending_tx: VecDeque<u8>,
}

/// macOS Fuse Host WireGuard server & policy-gated TCP forwarder.
pub struct FuseHostServer {
    local_udp_addr: SocketAddr,
    cmd_tx: mpsc::Sender<HostCmd>,
    self_endpoints: SelfEndpoints,
}

impl FuseHostServer {
    pub async fn start(
        cfg: FuseHostConfig,
        dialer: Arc<dyn FuseHostDialer>,
    ) -> Result<Self, EngineError> {
        let transport =
            FuseUdpTransport::bind(cfg.bind_addr, cfg.local_priv_key, cfg.local_pub_key, None)
                .await?;
        let local_udp_addr = transport.local_addr()?;
        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let stun = FuseStunProber::new(cfg.stun_servers.clone());
        let self_endpoints = stun.shared();
        tokio::spawn(run_host_reactor(cfg, transport, dialer, stun, cmd_rx));
        Ok(Self {
            local_udp_addr,
            cmd_tx,
            self_endpoints,
        })
    }

    /// The Host socket's own public (STUN-reflexive) endpoints found so far.
    #[must_use]
    pub fn self_endpoints(&self) -> Vec<SocketAddr> {
        self.self_endpoints
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub async fn set_low_power(&self, low_power: bool) {
        let _ = self.cmd_tx.send(HostCmd::SetLowPower(low_power)).await;
    }

    pub async fn notify_network_changed(&self) {
        let _ = self.cmd_tx.send(HostCmd::NetworkChanged).await;
    }

    /// Replaces one peer's signaled candidate endpoints; a change starts a
    /// hole-punch burst towards them (M4.16 T13).
    pub async fn update_peer_endpoints(&self, device_id: &str, endpoints: Vec<SocketAddr>) {
        let _ = self
            .cmd_tx
            .send(HostCmd::UpdatePeerEndpoints {
                device_id: device_id.to_string(),
                endpoints,
            })
            .await;
    }

    #[must_use]
    pub fn local_udp_addr(&self) -> SocketAddr {
        self.local_udp_addr
    }

    pub async fn rotate_keys(
        &self,
        new_local_priv: [u8; 32],
        peer_device_id: &str,
        new_peer_pub: [u8; 32],
    ) {
        let (tx1, rx1) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(HostCmd::RotateLocalKey {
                new_local_priv,
                reply: tx1,
            })
            .await;
        let _ = rx1.await;

        let (tx2, rx2) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(HostCmd::UpdatePeerKey {
                device_id: peer_device_id.to_string(),
                new_pub_key: new_peer_pub,
                reply: tx2,
            })
            .await;
        let _ = rx2.await;
    }

    pub async fn status(&self) -> Result<Vec<FusePeerStatusSnapshot>, EngineError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCmd::GetStatus(tx))
            .await
            .map_err(|_| EngineError::OutboundFailed("Fuse host reactor stopped".into()))?;
        rx.await
            .map_err(|_| EngineError::OutboundFailed("Fuse host status channel closed".into()))
    }

    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(HostCmd::Shutdown(tx)).await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
        }
    }
}

async fn run_host_reactor(
    cfg: FuseHostConfig,
    transport: FuseUdpTransport,
    dialer: Arc<dyn FuseHostDialer>,
    mut stun: FuseStunProber,
    mut cmd_rx: mpsc::Receiver<HostCmd>,
) {
    let start = StdInstant::now();
    let mut low_power = false;
    stun.start_round(start);
    stun.pump(&transport, start).await;
    let mut local_priv = cfg.local_priv_key;
    let mut peers: Vec<HostPeerState> = cfg
        .peers
        .into_iter()
        .map(|info| {
            let tunn = make_tunn(local_priv, info.public_key);
            HostPeerState {
                info,
                tunn,
                endpoint: None,
                candidates: Vec::new(),
                punch_until: None,
                last_punch: None,
                last_heard: None,
                endpoint_heard: None,
                rx_bytes: 0,
                tx_bytes: 0,
                last_handshake_ms: None,
            }
        })
        .collect();

    let mut stack = TunTcpStack::new(FUSE_MTU, false);
    let mut flows: Vec<ActiveHostFlow> = Vec::new();
    let mut flow_peer_by_ip: HashMap<Ipv4Addr, usize> = HashMap::new();
    for (idx, p) in peers.iter().enumerate() {
        flow_peer_by_ip.insert(p.info.virtual_ip, idx);
    }

    let mut udp_buf = vec![0u8; MAX_WG_BUF];
    let mut wg_dst = vec![0u8; MAX_WG_BUF];
    let mut wg_tx = vec![0u8; MAX_WG_BUF];

    let mut poll_tick = tokio::time::interval(Duration::from_millis(5));
    let mut wg_timer = tokio::time::interval(Duration::from_secs(1));
    let mut punch_tick =
        tokio::time::interval(Duration::from_millis(limits::FUSE_PUNCH_BURST_INTERVAL_MS));

    loop {
        tokio::select! {
            _ = punch_tick.tick() => {
                host_punch_round(&mut peers, &transport, low_power, StdInstant::now()).await;
            }

            recv_res = transport.recv(&mut udp_buf) => {
                let Ok(dg) = recv_res else { continue; };
                match dg {
                    FuseInboundDatagram::Stun { tx_id, mapped } => {
                        let _ = stun.on_response(tx_id, mapped);
                    }
                    FuseInboundDatagram::DiscoPing { sender_pub, from, .. }
                    | FuseInboundDatagram::DiscoPong { sender_pub, from, .. } => {
                        if let Some(p) = peers.iter_mut().find(|p| p.info.public_key == sender_pub) {
                            p.heard_disco(from, StdInstant::now());
                        }
                    }
                    FuseInboundDatagram::WireGuard { from, payload, .. } => {
                        // Try each authorized peer's Tunn (unauthorized keys fail decryption and are dropped).
                        for peer in &mut peers {
                            match peer.tunn.decapsulate(Some(from.ip()), &payload, &mut wg_dst) {
                                TunnResult::WriteToNetwork(reply) => {
                                    peer.heard_wireguard(from, StdInstant::now());
                                    peer.rx_bytes = peer.rx_bytes.saturating_add(payload.len() as u64);
                                    peer.last_handshake_ms = Some(now_unix_ms());
                                    peer.tx_bytes = peer.tx_bytes.saturating_add(reply.len() as u64);
                                    let path = FuseActivePath::Direct {
                                        addr: from,
                                        kind: crate::fuse::classify_endpoint(from),
                                        rtt_ms: None,
                                    };
                                    let _ = transport.send_wireguard(&path, reply).await;
                                    while let TunnResult::WriteToNetwork(queued) =
                                        peer.tunn.decapsulate(None, &[], &mut wg_tx)
                                    {
                                        peer.tx_bytes = peer.tx_bytes.saturating_add(queued.len() as u64);
                                        let _ = transport.send_wireguard(&path, queued).await;
                                    }
                                    break;
                                }
                                TunnResult::WriteToTunnelV4(plain, _) => {
                                    peer.heard_wireguard(from, StdInstant::now());
                                    peer.rx_bytes = peer.rx_bytes.saturating_add(payload.len() as u64);
                                    let pkt = plain.to_vec();
                                    // Policy check on TCP SYN before injecting into smoltcp.
                                    if let Some((_src, dst, true)) = parse_tcp_syn_info(&pkt) {
                                        if matches!(cfg.policy.check(dst), FuseForwardDecision::Denied(_)) {
                                            // Drop denied SYN silently (no upstream dial).
                                            break;
                                        }
                                    }
                                    let _ = stack.inject_packet(pkt);
                                    break;
                                }
                                TunnResult::Done => {
                                    peer.heard_wireguard(from, StdInstant::now());
                                    peer.rx_bytes = peer.rx_bytes.saturating_add(payload.len() as u64);
                                    break;
                                }
                                TunnResult::WriteToTunnelV6(..) | TunnResult::Err(_) => {}
                            }
                        }
                    }
                }
            }

            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    HostCmd::RotateLocalKey { new_local_priv, reply } => {
                        local_priv = new_local_priv;
                        for peer in &mut peers {
                            peer.tunn = make_tunn(local_priv, peer.info.public_key);
                            peer.last_handshake_ms = None;
                        }
                        let _ = reply.send(());
                    }
                    HostCmd::UpdatePeerKey { device_id, new_pub_key, reply } => {
                        if let Some(peer) = peers.iter_mut().find(|p| p.info.device_id == device_id) {
                            peer.info.public_key = new_pub_key;
                            peer.tunn = make_tunn(local_priv, new_pub_key);
                            peer.last_handshake_ms = None;
                        }
                        let _ = reply.send(());
                    }
                    HostCmd::GetStatus(reply) => {
                        let list = peers
                            .iter()
                            .map(|p| FusePeerStatusSnapshot {
                                device_id: p.info.device_id.clone(),
                                display_name: p.info.display_name.clone(),
                                virtual_ip: p.info.virtual_ip.to_string(),
                                // A phone that left (or went to sleep) keeps its
                                // last endpoint; report it offline once quiet.
                                path_kind: p
                                    .endpoint
                                    .filter(|_| {
                                        p.last_heard.is_some_and(|t| {
                                            t.elapsed()
                                                < Duration::from_secs(limits::FUSE_DIRECT_FRESH_SECS)
                                        })
                                    })
                                    .map(crate::fuse::classify_endpoint)
                                    .unwrap_or(FusePathKind::Offline),
                                endpoint: p.endpoint.map(|a| a.to_string()),
                                rtt_ms: None,
                                rx_bytes: p.rx_bytes,
                                tx_bytes: p.tx_bytes,
                                last_handshake_ms: p.last_handshake_ms,
                            })
                            .collect();
                        let _ = reply.send(list);
                    }
                    HostCmd::SetLowPower(lp) => {
                        low_power = lp;
                    }
                    HostCmd::UpdatePeerEndpoints { device_id, endpoints } => {
                        let now = StdInstant::now();
                        let can_v6 = transport.supports_ipv6();
                        if let Some(p) = peers.iter_mut().find(|p| p.info.device_id.eq_ignore_ascii_case(&device_id)) {
                            let mut eps: Vec<SocketAddr> = Vec::new();
                            for ep in endpoints {
                                if (ep.is_ipv4() || can_v6)
                                    && !ep.ip().is_unspecified()
                                    && ep.port() != 0
                                    && !eps.contains(&ep)
                                {
                                    eps.push(ep);
                                }
                            }
                            eps.truncate(limits::FUSE_MAX_CANDIDATES);
                            if eps != p.candidates {
                                p.candidates = eps;
                                p.punch_until = Some(now + Duration::from_secs(limits::FUSE_PUNCH_BURST_SECS));
                            }
                        }
                    }
                    HostCmd::NetworkChanged => {
                        let now = StdInstant::now();
                        for p in &mut peers {
                            if !p.candidates.is_empty() {
                                p.punch_until = Some(now + Duration::from_secs(limits::FUSE_PUNCH_BURST_SECS));
                            }
                        }
                        stun.reset();
                        if !low_power {
                            stun.start_round(now);
                            stun.pump(&transport, now).await;
                        }
                    }
                    HostCmd::Shutdown(done) => {
                        drop(transport);
                        let _ = done.send(());
                        break;
                    }
                }
            }

            _ = poll_tick.tick() => {
                let now_ms = start.elapsed().as_millis() as i64;
                let tx_pkts = stack.poll(now_ms);
                send_host_tx_packets(&tx_pkts, &flow_peer_by_ip, &mut peers, &transport, &mut wg_tx).await;

                // Spawn upstream dialers for newly accepted TCP flows.
                while let Some(accepted) = stack.next_accepted() {
                    let peer_idx = match accepted.src.ip() {
                        IpAddr::V4(v4) => flow_peer_by_ip.get(&v4).copied().unwrap_or(0),
                        IpAddr::V6(_) => 0,
                    };
                    let dial_target = match cfg.policy.check(accepted.dst) {
                        FuseForwardDecision::HostLocal(port) => {
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
                        }
                        FuseForwardDecision::Forward(sa) => sa,
                        FuseForwardDecision::Denied(_) => {
                            stack.close_tcp(accepted.handle);
                            continue;
                        }
                    };
                    let (to_up_tx, mut to_up_rx) = mpsc::channel::<Vec<u8>>(64);
                    let (from_up_tx, from_up_rx) = mpsc::channel::<Vec<u8>>(64);
                    let d = Arc::clone(&dialer);
                    tokio::spawn(async move {
                        let Ok(stream) = d.dial_tcp(dial_target).await else {
                            return;
                        };
                        let (mut rd, mut wr) = tokio::io::split(stream);
                        let r_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 8192];
                            loop {
                                match rd.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if from_up_tx.send(buf[..n].to_vec()).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                        let w_task = tokio::spawn(async move {
                            while let Some(chunk) = to_up_rx.recv().await {
                                if wr.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                            let _ = wr.shutdown().await;
                        });
                        let _ = tokio::join!(r_task, w_task);
                    });

                    flows.push(ActiveHostFlow {
                        handle: accepted.handle,
                        peer_idx,
                        to_upstream: Some(to_up_tx),
                        from_upstream: from_up_rx,
                        upstream_eof: false,
                        seen_open: false,
                        pending_tx: VecDeque::new(),
                    });
                }

                // Pump active Host flows <-> smoltcp.
                let mut i = 0;
                while i < flows.len() {
                    let remove = {
                        let f = &mut flows[i];
                        let _ = f.peer_idx;

                        if stack.may_recv(f.handle) {
                            f.seen_open = true;
                        }

                        while stack.can_recv(f.handle) {
                            let mut tmp = [0u8; 4096];
                            let n = stack.recv_tcp(f.handle, &mut tmp);
                            if n == 0 {
                                break;
                            }
                            if let Some(tx) = &f.to_upstream
                                && tx.try_send(tmp[..n].to_vec()).is_err()
                            {
                                break;
                            }
                        }
                        if f.seen_open && !stack.can_recv(f.handle) && !stack.may_recv(f.handle) {
                            f.to_upstream = None;
                        }

                        while !f.upstream_eof && f.pending_tx.len() < TCP_BUFFER_DEFAULT {
                            match f.from_upstream.try_recv() {
                                Ok(chunk) => f.pending_tx.extend(chunk),
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    f.upstream_eof = true;
                                    break;
                                }
                            }
                        }
                        while !f.pending_tx.is_empty() && stack.can_send(f.handle) {
                            let (s1, _) = f.pending_tx.as_slices();
                            if s1.is_empty() {
                                break;
                            }
                            let n = stack.send_tcp(f.handle, s1);
                            if n == 0 {
                                break;
                            }
                            f.pending_tx.drain(..n);
                        }
                        if f.upstream_eof && f.pending_tx.is_empty() && !stack.is_closed(f.handle) {
                            stack.close_tcp(f.handle);
                        }

                        stack.is_closed(f.handle)
                    };
                    if remove {
                        flows.swap_remove(i);
                    } else {
                        i += 1;
                    }
                }
                let _ = stack.prune_closed();

                let tx_pkts2 = stack.poll(start.elapsed().as_millis() as i64);
                send_host_tx_packets(&tx_pkts2, &flow_peer_by_ip, &mut peers, &transport, &mut wg_tx).await;
            }

            _ = wg_timer.tick() => {
                let now = StdInstant::now();
                if !low_power && stun.refresh_due(now) {
                    stun.start_round(now);
                }
                stun.pump(&transport, now).await;
                for peer in &mut peers {
                    let Some(ep) = peer.endpoint else { continue; };
                    if let TunnResult::WriteToNetwork(pkt) = peer.tunn.update_timers(&mut wg_tx) {
                        peer.tx_bytes = peer.tx_bytes.saturating_add(pkt.len() as u64);
                        let path = FuseActivePath::Direct {
                            addr: ep,
                            kind: crate::fuse::classify_endpoint(ep),
                            rtt_ms: None,
                        };
                        let _ = transport.send_wireguard(&path, pkt).await;
                    }
                }
            }
        }
    }
}

/// Sends a client WireGuard packet on the current path, or holds it (bounded,
/// oldest dropped) while the path is still `Offline`.
async fn send_or_hold(
    transport: &FuseUdpTransport,
    ladder: &FusePathLadder,
    held: &mut VecDeque<Vec<u8>>,
    pkt: &[u8],
) {
    if matches!(ladder.current(), FuseActivePath::Offline) {
        if held.len() >= limits::FUSE_HELD_WG_PACKETS_MAX {
            held.pop_front();
        }
        held.push_back(pkt.to_vec());
    } else {
        let _ = transport.send_wireguard(ladder.current(), pkt).await;
    }
}

/// Sends held WireGuard packets once a path exists.
async fn flush_held(
    transport: &FuseUdpTransport,
    ladder: &FusePathLadder,
    held: &mut VecDeque<Vec<u8>>,
) {
    if held.is_empty() || matches!(ladder.current(), FuseActivePath::Offline) {
        return;
    }
    while let Some(pkt) = held.pop_front() {
        let _ = transport.send_wireguard(ladder.current(), &pkt).await;
    }
}

/// Host side of hole punching (M4.16 T13). Per peer:
/// - during a burst (new candidates or network change): ping every candidate;
/// - with a live direct endpoint: keepalive ping so NAT / firewall state stays;
/// - otherwise: ping every candidate every `FUSE_HOST_PUNCH_INTERVAL_SECS`, so
///   the home router already lets a phone in when it starts sending.
///
/// Our outbound ping is what makes the home router (IPv6 SPI firewall or IPv4
/// NAT) accept the phone's packets from that address.
async fn host_punch_round(
    peers: &mut [HostPeerState],
    transport: &FuseUdpTransport,
    low_power: bool,
    now: StdInstant,
) {
    let secs = Duration::from_secs;
    for p in peers.iter_mut() {
        let fresh = p.last_heard.is_some_and(|t| {
            now.saturating_duration_since(t) < secs(limits::FUSE_DIRECT_FRESH_SECS)
        });
        let since_punch = |every: u64| {
            p.last_punch
                .is_none_or(|t| now.saturating_duration_since(t) >= secs(every))
        };
        let in_burst = p.punch_until.is_some_and(|t| now < t);
        if !in_burst {
            p.punch_until = None;
        }
        let targets: Vec<SocketAddr> = if in_burst {
            let mut t = p.candidates.clone();
            if let Some(ep) = p.endpoint
                && !t.contains(&ep)
            {
                t.push(ep);
            }
            t
        } else if low_power {
            Vec::new()
        } else if fresh {
            match p.endpoint {
                Some(ep)
                    if crate::fuse::classify_endpoint(ep) == FusePathKind::P2pDirect
                        && since_punch(limits::FUSE_PINHOLE_KEEPALIVE_SECS) =>
                {
                    vec![ep]
                }
                _ => Vec::new(),
            }
        } else if since_punch(limits::FUSE_HOST_PUNCH_INTERVAL_SECS) {
            p.candidates.clone()
        } else {
            Vec::new()
        };
        if targets.is_empty() {
            continue;
        }
        p.last_punch = Some(now);
        for ep in targets {
            let _ = transport
                .send_disco_ping(p.info.public_key, ep, random_tx_id())
                .await;
        }
    }
}

async fn send_host_tx_packets(
    pkts: &[Vec<u8>],
    flow_peer_by_ip: &HashMap<Ipv4Addr, usize>,
    peers: &mut [HostPeerState],
    transport: &FuseUdpTransport,
    wg_tx: &mut [u8],
) {
    for ip_pkt in pkts {
        // IPv4 destination address is bytes [16..20].
        if ip_pkt.len() < 20 || (ip_pkt[0] >> 4) != 4 {
            continue;
        }
        let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
        let Some(&idx) = flow_peer_by_ip.get(&dst_ip) else {
            continue;
        };
        let peer = &mut peers[idx];
        let Some(ep) = peer.endpoint else {
            continue;
        };
        if let TunnResult::WriteToNetwork(pkt) = peer.tunn.encapsulate(ip_pkt, wg_tx) {
            peer.tx_bytes = peer.tx_bytes.saturating_add(pkt.len() as u64);
            let path = FuseActivePath::Direct {
                addr: ep,
                kind: crate::fuse::classify_endpoint(ep),
                rtt_ms: None,
            };
            let _ = transport.send_wireguard(&path, pkt).await;
        }
    }
}

fn make_tunn(local_priv: [u8; 32], peer_pub: [u8; 32]) -> Tunn {
    Tunn::new(
        WgStaticSecret::from(local_priv),
        WgPublicKey::from(peer_pub),
        None,
        None, // lazy handshake; zero keepalive spam when idle (ADR-0027 §4)
        0,
        None,
    )
}

fn random_tx_id() -> [u8; 12] {
    let mut id = [0u8; 12];
    let _ = getrandom::getrandom(&mut id);
    id
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

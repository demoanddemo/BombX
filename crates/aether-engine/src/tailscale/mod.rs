//! Native Pure-Rust Tailscale / Headscale Client & Subnet/Exit-Node Router (ADR-0011).
//!
//! Runs inside `aether-engine` (iOS `PacketTunnel` / Desktop daemon) alongside normal
//! proxy outbounds so users can access home soft routers (`192.168.x.0/24`), Tailscale
//! peers (`100.64.0.0/10`), and Exit Nodes simultaneously with overseas proxy nodes.

pub mod control;
pub mod derp;
pub mod keys;
pub mod noise_ts2021;

use std::fs::File;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boringtun::noise::{Tunn, TunnResult};
use serde::{Deserialize, Serialize};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::EngineError;
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::tailscale::control::{TailscaleMapState, TailscalePeer, register_and_fetch_map};
use crate::tailscale::derp::DerpClient;
use crate::tailscale::keys::TailscaleIdentity;

/// [`Outbound`] adapter wrapping [`TailscaleManager`] for seamless `tun/pump.rs` integration.
pub struct TailscaleOutbound(pub Arc<TailscaleManager>);

#[async_trait::async_trait]
impl Outbound for TailscaleOutbound {
    fn id(&self) -> &str {
        "Tailscale"
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        _via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        self.0.dial_tcp(target).await
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::OutboundFailed(
            "Tailscale UDP outbound not yet enabled".into(),
        ))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailscaleConfig {
    pub enabled: bool,
    pub auth_key: String,
    pub control_url: String,
    pub exit_node: String,
    pub always_derp: bool,
    pub use_subnets: bool,
    pub device_id: String,
}

impl TailscaleConfig {
    /// Loads `shared/state/tailscale.conf` (simple `key=value` lines).
    pub fn load_from_shared_dir(shared_dir: &Path) -> Self {
        let path = shared_dir.join("state").join("tailscale.conf");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut cfg = Self::default();
        for line in raw.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let val = v.trim();
            match k.trim() {
                "enabled" => cfg.enabled = val == "true" || val == "1",
                "auth_key" => cfg.auth_key = val.to_string(),
                "control_url" => cfg.control_url = val.to_string(),
                "exit_node" => cfg.exit_node = val.to_string(),
                "always_derp" => cfg.always_derp = val == "true" || val == "1",
                "use_subnets" => cfg.use_subnets = val == "true" || val == "1",
                "device_id" => cfg.device_id = val.to_string(),
                _ => {}
            }
        }
        cfg
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TailscalePeerSummary {
    pub name: String,
    pub tailscale_ip: String,
    pub subnets: Vec<String>,
    pub is_exit_node: bool,
    pub home_derp: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TailscaleStatusSnapshot {
    pub connected: bool,
    pub state: String,
    pub self_ip: String,
    pub self_name: String,
    pub derp_region: u16,
    pub peers: Vec<TailscalePeerSummary>,
    pub advertised_subnets: Vec<String>,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
}

fn write_status_atomic(shared_dir: &Path, snap: &TailscaleStatusSnapshot) {
    let state_dir = shared_dir.join("state");
    let _ = std::fs::create_dir_all(&state_dir);
    let tmp = state_dir.join("tailscale_status.json.tmp");
    let final_path = state_dir.join("tailscale_status.json");
    if let Ok(json) = serde_json::to_string_pretty(snap)
        && let Ok(mut f) = File::create(&tmp)
        && f.write_all(json.as_bytes()).is_ok()
        && f.sync_all().is_ok()
    {
        let _ = std::fs::rename(&tmp, &final_path);
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u8)> {
    let (ip_s, prefix_s) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip_s.trim().parse().ok()?;
    let prefix: u8 = prefix_s.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    Some((u32::from(ip), prefix))
}

fn ipv4_matches_cidr(ip: Ipv4Addr, net: u32, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    (u32::from(ip) & mask) == (net & mask)
}

/// Live Tailscale manager shared between the control-plane sync loop and `tun/pump.rs`.
pub struct TailscaleManager {
    shared_dir: PathBuf,
    state: RwLock<Option<Arc<LiveTailscaleState>>>,
}

struct LiveTailscaleState {
    config: TailscaleConfig,
    identity: TailscaleIdentity,
    map: TailscaleMapState,
}

impl TailscaleManager {
    pub fn new(shared_dir: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            shared_dir,
            state: RwLock::new(None),
        })
    }

    /// Starts the background Tailscale control-plane sync task on `handle`.
    /// Periodically checks `shared/state/tailscale.conf`, registers with `control_url`,
    /// refreshes `MapResponse`, and writes `shared/state/tailscale_status.json`.
    pub fn spawn_background(self: &Arc<Self>, handle: &tokio::runtime::Handle) {
        let mgr = Arc::clone(self);
        handle.spawn(async move {
            let mut last_cfg = TailscaleConfig::default();
            loop {
                let cfg = TailscaleConfig::load_from_shared_dir(&mgr.shared_dir);
                if !cfg.enabled || cfg.auth_key.trim().is_empty() {
                    if let Ok(mut g) = mgr.state.write() {
                        *g = None;
                    }
                    if last_cfg.enabled {
                        write_status_atomic(
                            &mgr.shared_dir,
                            &TailscaleStatusSnapshot {
                                connected: false,
                                state: "disabled".to_string(),
                                updated_at_ms: now_ms(),
                                ..Default::default()
                            },
                        );
                    }
                    last_cfg = cfg;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }

                let need_sync =
                    cfg != last_cfg || mgr.state.read().ok().is_none_or(|g| g.is_none());

                if need_sync {
                    write_status_atomic(
                        &mgr.shared_dir,
                        &TailscaleStatusSnapshot {
                            connected: false,
                            state: "connecting".to_string(),
                            updated_at_ms: now_ms(),
                            ..Default::default()
                        },
                    );
                    let state_dir = mgr.shared_dir.join("state");
                    let dev_id = if cfg.device_id.is_empty() {
                        "bombx-default".to_string()
                    } else {
                        cfg.device_id.clone()
                    };
                    match TailscaleIdentity::load_or_create(&state_dir, &dev_id) {
                        Ok(identity) => {
                            match register_and_fetch_map(&cfg.control_url, &cfg.auth_key, &identity)
                                .await
                            {
                                Ok(map) => {
                                    let snap = build_status_snapshot(&map, None);
                                    write_status_atomic(&mgr.shared_dir, &snap);
                                    if let Ok(mut g) = mgr.state.write() {
                                        *g = Some(Arc::new(LiveTailscaleState {
                                            config: cfg.clone(),
                                            identity,
                                            map,
                                        }));
                                    }
                                    last_cfg = cfg;
                                }
                                Err(e) => {
                                    write_status_atomic(
                                        &mgr.shared_dir,
                                        &TailscaleStatusSnapshot {
                                            connected: false,
                                            state: "error".to_string(),
                                            last_error: Some(e.to_string()),
                                            updated_at_ms: now_ms(),
                                            ..Default::default()
                                        },
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            write_status_atomic(
                                &mgr.shared_dir,
                                &TailscaleStatusSnapshot {
                                    connected: false,
                                    state: "error".to_string(),
                                    last_error: Some(e.to_string()),
                                    updated_at_ms: now_ms(),
                                    ..Default::default()
                                },
                            );
                        }
                    }
                }

                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        });
    }

    /// Returns `true` if `dst_ip` should be routed through Tailscale (matches a peer's
    /// `100.x.y.z`, an advertised subnet route when `use_subnets=true`, or the configured
    /// `exit_node`).
    pub fn should_route_ip(&self, dst_ip: IpAddr) -> bool {
        let IpAddr::V4(v4) = dst_ip else {
            return false;
        };
        let Ok(guard) = self.state.read() else {
            return false;
        };
        let Some(live) = guard.as_ref() else {
            return false;
        };
        match_peer_for_ipv4(&live.map, &live.config, v4).is_some()
    }

    /// Dials a TCP connection to `target` through the matching Tailscale peer over
    /// `boringtun` WireGuard (using Direct UDP or DERP-over-TLS relay).
    pub async fn dial_tcp(&self, target: &TargetAddr) -> Result<BoxedStream, EngineError> {
        let (dst_ip, dst_port) = match target {
            TargetAddr::Ip(SocketAddr::V4(v4)) => (*v4.ip(), v4.port()),
            TargetAddr::Domain(host, port) => {
                // Support MagicDNS peer name lookup (e.g. `home-openwrt` or `home-openwrt.ts.net`).
                let resolved = self.resolve_peer_name(host).ok_or_else(|| {
                    EngineError::OutboundFailed(format!("Tailscale peer '{host}' not found"))
                })?;
                (resolved, *port)
            }
            _ => {
                return Err(EngineError::OutboundFailed(
                    "Tailscale IPv6 target not yet supported".into(),
                ));
            }
        };

        let live =
            {
                let guard = self.state.read().map_err(|_| {
                    EngineError::OutboundFailed("tailscale state lock poisoned".into())
                })?;
                guard.as_ref().cloned().ok_or_else(|| {
                    EngineError::OutboundFailed("Tailscale is not connected".into())
                })?
            };

        let peer = match_peer_for_ipv4(&live.map, &live.config, dst_ip)
            .cloned()
            .ok_or_else(|| {
                EngineError::OutboundFailed(format!("no Tailscale peer route for {dst_ip}"))
            })?;
        let self_ipv4 = live
            .map
            .self_ipv4
            .unwrap_or_else(|| Ipv4Addr::new(100, 64, 0, 2));

        let node_priv = live.identity.node_secret()?;
        let node_pub = live.identity.node_public()?;
        let derp_endpoint = live
            .map
            .derp_regions
            .get(&peer.home_derp)
            .and_then(|v| v.first())
            .or_else(|| {
                live.map
                    .derp_regions
                    .values()
                    .next()
                    .and_then(|v| v.first())
            })
            .cloned();

        dial_tailscale_peer_tcp(
            self_ipv4,
            node_priv,
            node_pub,
            peer,
            derp_endpoint,
            live.config.always_derp,
            dst_ip,
            dst_port,
        )
        .await
    }

    fn resolve_peer_name(&self, host: &str) -> Option<Ipv4Addr> {
        let guard = self.state.read().ok()?;
        let live = guard.as_ref()?;
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        for peer in &live.map.peers {
            let pname = peer.name.to_ascii_lowercase();
            let short = pname.split('.').next().unwrap_or(&pname);
            if pname == clean || short == clean {
                for a in &peer.addresses {
                    let ip_s = a.split('/').next().unwrap_or(a);
                    if let Ok(v4) = ip_s.parse::<Ipv4Addr>() {
                        return Some(v4);
                    }
                }
            }
        }
        None
    }
}

pub fn build_status_snapshot(
    map: &TailscaleMapState,
    last_error: Option<String>,
) -> TailscaleStatusSnapshot {
    let mut subnets = Vec::new();
    let peers: Vec<TailscalePeerSummary> = map
        .peers
        .iter()
        .map(|p| {
            let ts_ip = p
                .addresses
                .first()
                .map(|a| a.split('/').next().unwrap_or(a).to_string())
                .unwrap_or_default();
            let peer_subnets: Vec<String> = p
                .allowed_ips
                .iter()
                .filter(|c| {
                    *c != "0.0.0.0/0"
                        && *c != "::/0"
                        && !c.starts_with("100.")
                        && !c.starts_with("fd7a:")
                })
                .cloned()
                .collect();
            for s in &peer_subnets {
                if !subnets.contains(s) {
                    subnets.push(s.clone());
                }
            }
            TailscalePeerSummary {
                name: p.name.clone(),
                tailscale_ip: ts_ip,
                subnets: peer_subnets,
                is_exit_node: p.is_exit_node,
                home_derp: p.home_derp,
            }
        })
        .collect();

    let derp_region = map
        .peers
        .first()
        .map(|p| p.home_derp)
        .or_else(|| map.derp_regions.keys().next().copied())
        .unwrap_or(0);

    TailscaleStatusSnapshot {
        connected: map.self_ipv4.is_some(),
        state: if map.self_ipv4.is_some() {
            "connected".to_string()
        } else {
            "initializing".to_string()
        },
        self_ip: map.self_ipv4.map(|ip| ip.to_string()).unwrap_or_default(),
        self_name: map.self_name.clone(),
        derp_region,
        peers,
        advertised_subnets: subnets,
        last_error,
        updated_at_ms: now_ms(),
    }
}

/// Longest-prefix route match for `dst_ip` across all Tailscale peers.
pub fn match_peer_for_ipv4<'a>(
    map: &'a TailscaleMapState,
    cfg: &TailscaleConfig,
    dst_ip: Ipv4Addr,
) -> Option<&'a TailscalePeer> {
    let mut best: Option<(u8, &'a TailscalePeer)> = None;
    let is_cgnat = ipv4_matches_cidr(dst_ip, u32::from(Ipv4Addr::new(100, 64, 0, 0)), 10);

    for peer in &map.peers {
        for cidr in &peer.allowed_ips {
            let Some((net, prefix)) = parse_ipv4_cidr(cidr) else {
                continue;
            };
            if prefix == 0 {
                // Exit node (`0.0.0.0/0`) is only used when explicitly configured in `cfg.exit_node`.
                continue;
            }
            if !is_cgnat && !cfg.use_subnets {
                continue;
            }
            if ipv4_matches_cidr(dst_ip, net, prefix)
                && best.is_none_or(|(best_p, _)| prefix > best_p)
            {
                best = Some((prefix, peer));
            }
        }
    }

    if let Some((_, peer)) = best {
        return Some(peer);
    }

    // Fallback to configured Exit Node if set.
    let exit = cfg.exit_node.trim();
    if !exit.is_empty() {
        for peer in &map.peers {
            if !peer.is_exit_node {
                continue;
            }
            let ip_match = peer
                .addresses
                .iter()
                .any(|a| a.split('/').next().unwrap_or(a) == exit);
            if ip_match || peer.name.eq_ignore_ascii_case(exit) {
                return Some(peer);
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Per-connection `boringtun` WireGuard + `smoltcp` TCP over Direct UDP / DERP
// ---------------------------------------------------------------------------

struct MemDevice {
    rx_queue: Vec<Vec<u8>>,
    tx_queue: Vec<Vec<u8>>,
    mtu: usize,
}

impl MemDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: Vec::new(),
            tx_queue: Vec::new(),
            mtu,
        }
    }
}

struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MemTxToken<'a>(&'a mut Vec<Vec<u8>>);
impl TxToken for MemTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for MemDevice {
    type RxToken<'a> = MemRxToken;
    type TxToken<'a> = MemTxToken<'a>;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx_queue.is_empty() {
            return None;
        }
        let pkt = self.rx_queue.remove(0);
        Some((MemRxToken(pkt), MemTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_tailscale_peer_tcp(
    self_ipv4: Ipv4Addr,
    node_priv: [u8; 32],
    node_pub: [u8; 32],
    peer: TailscalePeer,
    derp_ep: Option<control::DerpNodeEndpoint>,
    always_derp: bool,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Result<BoxedStream, EngineError> {
    let direct_addr: Option<SocketAddr> = if always_derp {
        None
    } else {
        peer.endpoints
            .iter()
            .find_map(|ep| ep.parse::<SocketAddr>().ok())
    };

    enum WireTransport {
        Udp(UdpSocket, SocketAddr),
        Derp(DerpClient, [u8; 32]),
    }

    let transport = if let Some(addr) = direct_addr {
        let bind_addr = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let sock = UdpSocket::bind(bind_addr).await.map_err(EngineError::Io)?;
        WireTransport::Udp(sock, addr)
    } else if let Some(dep) = derp_ep {
        let client = DerpClient::connect(&dep.host_name, dep.port, node_priv, node_pub).await?;
        WireTransport::Derp(client, peer.node_pubkey)
    } else {
        return Err(EngineError::OutboundFailed(
            "Tailscale peer has neither direct endpoint nor DERP relay".into(),
        ));
    };

    let mut tunn = Tunn::new(
        x25519_dalek::StaticSecret::from(node_priv),
        x25519_dalek::PublicKey::from(peer.node_pubkey),
        None,
        Some(25),
        1,
        None,
    );

    let (client_io, mut pump_io) = tokio::io::duplex(32 * 1024);

    tokio::spawn(async move {
        let mut dev = MemDevice::new(1280);
        let start = std::time::Instant::now();
        let now = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);

        let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ip), &mut dev, now());
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::from(self_ipv4.octets())),
                32,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from(self_ipv4.octets()));

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_sock = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
            smol_tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
        );
        let local_port = 40000 + (now_ms() % 20000) as u16;
        let remote_ep = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from(dst_ip.octets())),
            dst_port,
        );
        if tcp_sock
            .connect(iface.context(), remote_ep, local_port)
            .is_err()
        {
            return;
        }
        let handle = sockets.add(tcp_sock);

        let mut wg_out = vec![0u8; 2048];
        let mut wg_dec = vec![0u8; 2048];
        let mut udp_rx = vec![0u8; 2048];
        let mut app_rx = vec![0u8; 4096];
        let (tx_app_done, mut rx_app_done) = mpsc::channel::<()>(1);
        let _ = tx_app_done;

        let mut tick = tokio::time::interval(Duration::from_millis(10));
        let mut idle_ticks: u32 = 0;

        loop {
            iface.poll(now(), &mut dev, &mut sockets);

            // Encapsulate smoltcp outbound IP packets through boringtun -> UDP / DERP
            for ip_pkt in dev.tx_queue.drain(..) {
                if let TunnResult::WriteToNetwork(wire) = tunn.encapsulate(&ip_pkt, &mut wg_out) {
                    match &transport {
                        WireTransport::Udp(sock, addr) => {
                            let _ = sock.send_to(wire, addr).await;
                        }
                        WireTransport::Derp(derp, dst_key) => {
                            let _ = derp.send_packet(*dst_key, wire.to_vec()).await;
                        }
                    }
                }
            }

            // Pump decrypted TCP data to/from duplex `pump_io`
            {
                let sock = sockets.get_mut::<smol_tcp::Socket<'_>>(handle);
                if sock.can_recv() {
                    let mut out = Vec::new();
                    let _ = sock.recv(|data| {
                        out.extend_from_slice(data);
                        (data.len(), ())
                    });
                    if !out.is_empty() {
                        idle_ticks = 0;
                        if pump_io.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                }
                if !sock.is_open() {
                    break;
                }
            }

            tokio::select! {
                _ = tick.tick() => {
                    idle_ticks = idle_ticks.saturating_add(1);
                    if idle_ticks > 6000 { // 60s idle timeout
                        break;
                    }
                    if let TunnResult::WriteToNetwork(wire) = tunn.update_timers(&mut wg_out) {
                        match &transport {
                            WireTransport::Udp(sock, addr) => { let _ = sock.send_to(wire, addr).await; }
                            WireTransport::Derp(derp, dst_key) => { let _ = derp.send_packet(*dst_key, wire.to_vec()).await; }
                        }
                    }
                }
                res = pump_io.read(&mut app_rx) => {
                    match res {
                        Ok(0) | Err(_) => {
                            sockets.get_mut::<smol_tcp::Socket<'_>>(handle).close();
                            break;
                        }
                        Ok(n) => {
                            idle_ticks = 0;
                            let sock = sockets.get_mut::<smol_tcp::Socket<'_>>(handle);
                            let _ = sock.send_slice(&app_rx[..n]);
                        }
                    }
                }
                pkt_opt = async {
                    match &transport {
                        WireTransport::Udp(sock, _) => {
                            sock.recv_from(&mut udp_rx).await.ok().map(|(n, _)| udp_rx[..n].to_vec())
                        }
                        WireTransport::Derp(derp, _) => {
                            derp.recv_packet().await.map(|(_, data)| data)
                        }
                    }
                } => {
                    let Some(wire_in) = pkt_opt else { break };
                    idle_ticks = 0;
                    match tunn.decapsulate(None, &wire_in, &mut wg_dec) {
                        TunnResult::WriteToNetwork(reply) => {
                            match &transport {
                                WireTransport::Udp(sock, addr) => { let _ = sock.send_to(reply, addr).await; }
                                WireTransport::Derp(derp, dst_key) => { let _ = derp.send_packet(*dst_key, reply.to_vec()).await; }
                            }
                        }
                        TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                            dev.rx_queue.push(ip_pkt.to_vec());
                        }
                        _ => {}
                    }
                }
                _ = rx_app_done.recv() => break,
            }
        }
    });

    Ok(Box::new(client_io))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn matches_peer_ip_subnet_router_and_exit_node() {
        let map = TailscaleMapState {
            self_ipv4: Some(Ipv4Addr::new(100, 64, 0, 10)),
            self_name: "bombx".into(),
            peers: vec![TailscalePeer {
                name: "home-openwrt".into(),
                node_pubkey: [1u8; 32],
                addresses: vec!["100.64.0.2/32".into()],
                allowed_ips: vec![
                    "100.64.0.2/32".into(),
                    "192.168.1.0/24".into(),
                    "0.0.0.0/0".into(),
                ],
                endpoints: vec!["203.0.113.5:41641".into()],
                home_derp: 20,
                is_exit_node: true,
            }],
            derp_regions: HashMap::new(),
        };

        let cfg_subnets = TailscaleConfig {
            enabled: true,
            use_subnets: true,
            ..Default::default()
        };
        // Matches peer Tailscale IP
        assert_eq!(
            match_peer_for_ipv4(&map, &cfg_subnets, Ipv4Addr::new(100, 64, 0, 2))
                .map(|p| p.name.as_str()),
            Some("home-openwrt")
        );
        // Matches home soft router subnet 192.168.1.1
        assert_eq!(
            match_peer_for_ipv4(&map, &cfg_subnets, Ipv4Addr::new(192, 168, 1, 1))
                .map(|p| p.name.as_str()),
            Some("home-openwrt")
        );
        // Does NOT match unrelated public IP when exit_node is empty
        assert!(match_peer_for_ipv4(&map, &cfg_subnets, Ipv4Addr::new(1, 1, 1, 1)).is_none());

        // When use_subnets=false, 192.168.1.1 is not matched
        let cfg_no_sub = TailscaleConfig {
            enabled: true,
            use_subnets: false,
            ..Default::default()
        };
        assert!(match_peer_for_ipv4(&map, &cfg_no_sub, Ipv4Addr::new(192, 168, 1, 1)).is_none());

        // When exit_node is set to home-openwrt, public IP routes through it
        let cfg_exit = TailscaleConfig {
            enabled: true,
            exit_node: "home-openwrt".into(),
            ..Default::default()
        };
        assert_eq!(
            match_peer_for_ipv4(&map, &cfg_exit, Ipv4Addr::new(1, 1, 1, 1))
                .map(|p| p.name.as_str()),
            Some("home-openwrt")
        );
    }
}

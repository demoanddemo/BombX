//! Native Pure-Rust Tailscale / Headscale Client & Subnet/Exit-Node Router (ADR-0011).
//!
//! Runs inside `aether-engine` (iOS `PacketTunnel` / Desktop daemon) alongside normal
//! proxy outbounds so users can access home soft routers (`192.168.x.0/24`), Tailscale
//! peers (`100.64.0.0/10`), and Exit Nodes simultaneously with overseas proxy nodes.

pub mod control;
pub mod derp;
pub mod disco;
pub mod keys;
pub mod noise_ts2021;

use std::collections::HashMap;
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
use crate::tailscale::control::{
    TailscaleControlSession, TailscaleMapState, TailscalePeer, register_and_fetch_map,
};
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

fn append_diag_log(shared_dir: &Path, msg: &str) {
    // Write to `<appGroup>/Library/Caches/tailscale_diag.log` when `shared_dir` is `<appGroup>/shared`,
    // falling back to `<shared_dir>/state/tailscale_diag.log` on desktop/tests.
    let log_path = shared_dir
        .parent()
        .map(|p| p.join("Library").join("Caches"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| shared_dir.join("state"))
        .join("tailscale_diag.log");
    // Rotate if > 128 KiB so iOS tunnel disk footprint stays tiny.
    if let Ok(meta) = std::fs::metadata(&log_path)
        && meta.len() > 128 * 1024
    {
        let _ = std::fs::remove_file(&log_path);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let _ = writeln!(f, "[{}] {}", now_ms(), msg);
    }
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
    _control_session: TailscaleControlSession,
    tunnels: tokio::sync::Mutex<HashMap<[u8; 32], Arc<PeerTunnel>>>,
    derp_rr: std::sync::atomic::AtomicUsize,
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
                                Ok(session) => {
                                    let snap = build_status_snapshot(&session.map, None);
                                    append_diag_log(
                                        &mgr.shared_dir,
                                        &format!(
                                            "control connected self_ip={} peers={} subnets={:?} derp_region={}",
                                            snap.self_ip,
                                            snap.peers.len(),
                                            snap.advertised_subnets,
                                            snap.derp_region
                                        ),
                                    );
                                    write_status_atomic(&mgr.shared_dir, &snap);
                                    let map = session.map.clone();
                                    if let Ok(mut g) = mgr.state.write() {
                                        *g = Some(Arc::new(LiveTailscaleState {
                                            config: cfg.clone(),
                                            identity,
                                            map,
                                            _control_session: session,
                                            tunnels: tokio::sync::Mutex::new(HashMap::new()),
                                            derp_rr: std::sync::atomic::AtomicUsize::new(0),
                                        }));
                                    }
                                    last_cfg = cfg;
                                }
                                Err(e) => {
                                    append_diag_log(
                                        &mgr.shared_dir,
                                        &format!("control error: {e}"),
                                    );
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
        let disco_priv = live.identity.disco_secret()?;
        let disco_pub = live.identity.disco_public()?;
        let peer_key = peer.node_pubkey;
        // Reuse existing persistent PeerTunnel (1 DERP + 1 boringtun WireGuard session per peer)
        // so concurrent browser TCP connections never kick each other off DERP or reset WG keys.
        let existing = {
            let guard = live.tunnels.lock().await;
            guard.get(&peer_key).cloned()
        };
        if let Some(tun) = existing
            && let Ok(stream) = tun.open_tcp(dst_ip, dst_port).await
        {
            return Ok(stream);
        }

        let tun = {
            let mut guard = live.tunnels.lock().await;
            if let Some(t) = guard.get(&peer_key)
                && !t.is_closed()
            {
                Arc::clone(t)
            } else {
                let derp_candidates = live
                    .map
                    .derp_regions
                    .get(&peer.home_derp)
                    .or_else(|| live.map.derp_regions.values().next())
                    .cloned()
                    .unwrap_or_default();
                let attempt = live
                    .derp_rr
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let derp_endpoint = if derp_candidates.is_empty() {
                    None
                } else {
                    derp_candidates
                        .get(attempt % derp_candidates.len())
                        .cloned()
                };
                append_diag_log(
                    &self.shared_dir,
                    &format!(
                        "peer_tunnel connect target={dst_ip}:{dst_port} peer={} home_derp={} always_derp={} derp={:?} eps={}",
                        peer.name,
                        peer.home_derp,
                        live.config.always_derp,
                        derp_endpoint.as_ref().map(|d| (&d.host_name, d.port)),
                        peer.endpoints.len()
                    ),
                );
                let created = PeerTunnel::connect(
                    self.shared_dir.clone(),
                    self_ipv4,
                    node_priv,
                    node_pub,
                    disco_priv,
                    disco_pub,
                    peer,
                    derp_endpoint,
                    live.config.always_derp,
                )
                .await;
                match created {
                    Ok(t) => {
                        let arc = Arc::new(t);
                        guard.insert(peer_key, Arc::clone(&arc));
                        arc
                    }
                    Err(e) => {
                        append_diag_log(&self.shared_dir, &format!("peer_tunnel failed: {e}"));
                        return Err(e);
                    }
                }
            }
        };

        tun.open_tcp(dst_ip, dst_port).await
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

struct OpenTcpReq {
    dst_ip: Ipv4Addr,
    dst_port: u16,
    rx_from_app: mpsc::Receiver<Vec<u8>>,
    tx_to_app: mpsc::Sender<Vec<u8>>,
}

struct ActiveStream {
    handle: smoltcp::iface::SocketHandle,
    rx_from_app: mpsc::Receiver<Vec<u8>>,
    tx_to_app: Option<mpsc::Sender<Vec<u8>>>,
    pending_tx: Vec<u8>,
    app_eof: bool,
}

/// Persistent WireGuard (`boringtun`) + DERP/UDP + `smoltcp` multiplexer shared by all
/// concurrent TCP connections targeting a single Tailscale peer (e.g. home soft router).
struct PeerTunnel {
    tx_open: mpsc::Sender<OpenTcpReq>,
}

impl PeerTunnel {
    fn is_closed(&self) -> bool {
        self.tx_open.is_closed()
    }

    async fn open_tcp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> Result<BoxedStream, EngineError> {
        let (client_io, pump_io) = tokio::io::duplex(32 * 1024);
        let (tx_from_app, rx_from_app) = mpsc::channel::<Vec<u8>>(32);
        let (tx_to_app, mut rx_to_app) = mpsc::channel::<Vec<u8>>(32);

        self.tx_open
            .send(OpenTcpReq {
                dst_ip,
                dst_port,
                rx_from_app,
                tx_to_app,
            })
            .await
            .map_err(|_| EngineError::OutboundFailed("Tailscale peer tunnel closed".into()))?;

        // Lightweight per-stream bridge between `pump_io` and the shared PeerTunnel actor.
        tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(pump_io);
            let tx_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = rd.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if tx_from_app.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            while let Some(data) = rx_to_app.recv().await {
                if wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
            tx_task.abort();
        });

        Ok(Box::new(client_io))
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect(
        shared_dir: PathBuf,
        self_ipv4: Ipv4Addr,
        node_priv: [u8; 32],
        node_pub: [u8; 32],
        disco_priv: [u8; 32],
        disco_pub: [u8; 32],
        peer: TailscalePeer,
        derp_ep: Option<control::DerpNodeEndpoint>,
        always_derp: bool,
    ) -> Result<Self, EngineError> {
        let Some(dep) = derp_ep else {
            return Err(EngineError::OutboundFailed(
                "Tailscale peer has no DERP relay endpoint".into(),
            ));
        };

        // Always establish DERP first so traffic flows immediately with zero hole-punch wait.
        let derp = DerpClient::connect(&dep.host_name, dep.port, node_priv, node_pub).await?;
        let peer_node_pub = peer.node_pubkey;
        let peer_disco_pub = peer.disco_pubkey;

        // When `always_derp=false`, also bind a UDP socket, run STUN to discover our
        // reflexive 5G/NAT ip:port, and kick off bidirectional Disco hole-punching
        // (`CallMeMaybe` over DERP + `Ping` over UDP to all peer IPv4 endpoints).
        let udp_candidates: Vec<SocketAddr> = peer
            .endpoints
            .iter()
            .filter_map(|ep| ep.parse::<SocketAddr>().ok())
            .filter(|sa| sa.is_ipv4())
            .collect();

        let (udp_sock, my_reflexive) = if !always_derp {
            match UdpSocket::bind("0.0.0.0:0").await {
                Ok(sock) => {
                    let refl = disco::stun_probe(&sock, &dep.host_name, dep.stun_port).await;
                    append_diag_log(
                        &shared_dir,
                        &format!(
                            "stun probe host={}:{} reflexive={:?} peer_eps={:?}",
                            dep.host_name, dep.stun_port, refl, udp_candidates
                        ),
                    );
                    (Some(sock), refl)
                }
                Err(_) => (None, None),
            }
        } else {
            (None, None)
        };

        // Fire initial hole-punch burst (CallMeMaybe over DERP + Disco Pings over UDP).
        if let (Some(sock), Some(p_disco)) = (udp_sock.as_ref(), peer_disco_pub) {
            if let Some(refl) = my_reflexive
                && let Some(cmm) =
                    disco::build_disco_call_me_maybe(disco_priv, disco_pub, p_disco, &[refl])
            {
                let _ = derp.send_packet(peer_node_pub, cmm).await;
            }
            let mut tx_id = [0u8; 12];
            let _ = getrandom::getrandom(&mut tx_id);
            if let Some(ping) =
                disco::build_disco_ping(disco_priv, disco_pub, p_disco, node_pub, tx_id)
            {
                for ep in &udp_candidates {
                    let _ = sock.send_to(&ping, *ep).await;
                }
            }
        }

        let mut idx_bytes = [0u8; 4];
        let _ = getrandom::getrandom(&mut idx_bytes);
        let wg_index = (u32::from_le_bytes(idx_bytes) & 0x00ff_ffff).max(1);
        let mut tunn = Tunn::new(
            x25519_dalek::StaticSecret::from(node_priv),
            x25519_dalek::PublicKey::from(peer_node_pub),
            None,
            Some(25),
            wg_index,
            None,
        );

        let (tx_open, mut rx_open) = mpsc::channel::<OpenTcpReq>(64);
        let peer_name = peer.name.clone();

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
            let mut streams: Vec<ActiveStream> = Vec::new();
            let mut next_local_port: u16 = 40000 + (now_ms() % 10000) as u16;

            let mut wg_out = vec![0u8; 2048];
            let mut wg_dec = vec![0u8; 2048];
            let mut udp_rx = vec![0u8; 2048];
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            let mut idle_ticks: u32 = 0;
            let mut reprobe_ticks: u32 = 0;
            let mut logged_wg_rx = false;
            let mut tx_wire_count: u32 = 0;
            let mut rx_wire_count: u32 = 0;
            let mut active_udp: Option<(SocketAddr, std::time::Instant)> = None;
            let mut dynamic_eps = udp_candidates;
            let mut derp_closed = false;

            append_diag_log(
                &shared_dir,
                &format!("peer_tunnel started peer={peer_name} self_ip={self_ipv4}"),
            );

            loop {
                let direct_addr = active_udp
                    .filter(|(_, ts)| ts.elapsed() < Duration::from_secs(20))
                    .map(|(addr, _)| addr);
                if derp_closed && direct_addr.is_none() {
                    append_diag_log(
                        &shared_dir,
                        &format!("peer_tunnel both paths closed peer={peer_name}"),
                    );
                    break;
                }

                // 1. Poll smoltcp and send any outbound IPv4 packets via WireGuard -> Direct UDP or DERP
                iface.poll(now(), &mut dev, &mut sockets);
                for ip_pkt in dev.tx_queue.drain(..) {
                    match tunn.encapsulate(&ip_pkt, &mut wg_out) {
                        TunnResult::WriteToNetwork(wire) => {
                            tx_wire_count = tx_wire_count.saturating_add(1);
                            if tx_wire_count <= 5 {
                                append_diag_log(
                                    &shared_dir,
                                    &format!(
                                        "wg tx #{tx_wire_count} via={} len={} type={}",
                                        if direct_addr.is_some() { "UDP" } else { "DERP" },
                                        wire.len(),
                                        wire.first().copied().unwrap_or(0)
                                    ),
                                );
                            }
                            let send_err = if let (Some(sock), Some(addr)) =
                                (udp_sock.as_ref(), direct_addr)
                            {
                                sock.send_to(wire, addr).await.is_err()
                            } else {
                                derp.send_packet(peer_node_pub, wire.to_vec())
                                    .await
                                    .is_err()
                            };
                            if send_err {
                                append_diag_log(
                                    &shared_dir,
                                    &format!("peer_tunnel tx err peer={peer_name}"),
                                );
                                return;
                            }
                        }
                        TunnResult::Err(e) => {
                            append_diag_log(&shared_dir, &format!("wg encapsulate err={e:?}"));
                        }
                        _ => {}
                    }
                }

                // 2. Pump all active TCP streams (app -> smoltcp and smoltcp -> app)
                let mut had_tx_work = false;
                let mut i = 0;
                while i < streams.len() {
                    let remove_stream = {
                        let st = &mut streams[i];
                        let sock = sockets.get_mut::<smol_tcp::Socket<'_>>(st.handle);

                        if !st.pending_tx.is_empty()
                            && sock.can_send()
                            && let Ok(sent) = sock.send_slice(&st.pending_tx)
                            && sent > 0
                        {
                            st.pending_tx.drain(..sent);
                            had_tx_work = true;
                            idle_ticks = 0;
                        }

                        while st.pending_tx.is_empty() && !st.app_eof && sock.can_send() {
                            match st.rx_from_app.try_recv() {
                                Ok(chunk) => {
                                    idle_ticks = 0;
                                    match sock.send_slice(&chunk) {
                                        Ok(sent) if sent < chunk.len() => {
                                            st.pending_tx.extend_from_slice(&chunk[sent..]);
                                            had_tx_work = true;
                                        }
                                        Ok(_) => {
                                            had_tx_work = true;
                                        }
                                        Err(_) => {
                                            st.pending_tx.extend_from_slice(&chunk);
                                        }
                                    }
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    st.app_eof = true;
                                    sock.close();
                                    had_tx_work = true;
                                }
                            }
                        }

                        if sock.can_recv()
                            && let Some(tx) = st.tx_to_app.as_ref()
                            && tx.capacity() > 0
                        {
                            let mut out = Vec::new();
                            let _ = sock.recv(|data| {
                                out.extend_from_slice(data);
                                (data.len(), ())
                            });
                            if !out.is_empty() {
                                idle_ticks = 0;
                                had_tx_work = true;
                                if tx.try_send(out).is_err() {
                                    st.tx_to_app = None;
                                    sock.close();
                                }
                            }
                        }

                        // Remote peer sent FIN (CloseWait / Closing / LastAck / TimeWait / Closed) and
                        // all buffered RX bytes have been drained: drop `tx_to_app` so the client gets EOF.
                        let remote_closed = matches!(
                            sock.state(),
                            smol_tcp::State::CloseWait
                                | smol_tcp::State::Closing
                                | smol_tcp::State::LastAck
                                | smol_tcp::State::TimeWait
                                | smol_tcp::State::Closed
                        );
                        if remote_closed && !sock.can_recv() && st.tx_to_app.is_some() {
                            st.tx_to_app = None;
                            if sock.state() == smol_tcp::State::CloseWait {
                                sock.close();
                                had_tx_work = true;
                            }
                        }

                        !sock.is_open()
                    };

                    if remove_stream {
                        let st = streams.remove(i);
                        sockets.remove(st.handle);
                    } else {
                        i += 1;
                    }
                }

                if had_tx_work {
                    continue;
                }

                tokio::select! {
                    maybe_req = rx_open.recv() => {
                        let Some(req) = maybe_req else { break };
                        idle_ticks = 0;
                        let mut tcp_sock = smol_tcp::Socket::new(
                            smol_tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                            smol_tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                        );
                        let local_port = next_local_port;
                        next_local_port = if next_local_port >= 60000 { 40000 } else { next_local_port + 1 };
                        let remote_ep = IpEndpoint::new(
                            IpAddress::Ipv4(Ipv4Address::from(req.dst_ip.octets())),
                            req.dst_port,
                        );
                        if tcp_sock.connect(iface.context(), remote_ep, local_port).is_ok() {
                            let handle = sockets.add(tcp_sock);
                            streams.push(ActiveStream {
                                handle,
                                rx_from_app: req.rx_from_app,
                                tx_to_app: Some(req.tx_to_app),
                                pending_tx: Vec::new(),
                                app_eof: false,
                            });
                        }
                    }
                    _ = tick.tick() => {
                        if streams.is_empty() {
                            idle_ticks = idle_ticks.saturating_add(1);
                            if idle_ticks > 30000 { // 5 min completely idle -> close tunnel
                                append_diag_log(&shared_dir, &format!("peer_tunnel idle exit peer={peer_name}"));
                                break;
                            }
                        } else if !logged_wg_rx && tx_wire_count > 0 {
                            idle_ticks = idle_ticks.saturating_add(1);
                            // If WireGuard handshake gets no reply within 4.5s, exit PeerTunnel so
                            // the next connection immediately rotates to another DERP node in the region.
                            if idle_ticks > 450 {
                                append_diag_log(&shared_dir, &format!("wg handshake timeout -> rotating DERP peer={peer_name}"));
                                break;
                            }
                        }
                        if let TunnResult::WriteToNetwork(wire) = tunn.update_timers(&mut wg_out) {
                            if let (Some(sock), Some(addr)) = (udp_sock.as_ref(), direct_addr) {
                                let _ = sock.send_to(wire, addr).await;
                            } else {
                                let _ = derp.send_packet(peer_node_pub, wire.to_vec()).await;
                            }
                        }
                        // Periodically re-probe direct UDP every 10s when not yet on direct UDP
                        if let (Some(sock), Some(p_disco)) = (udp_sock.as_ref(), peer_disco_pub) {
                            reprobe_ticks = reprobe_ticks.saturating_add(1);
                            if direct_addr.is_none() && reprobe_ticks >= 1000 {
                                reprobe_ticks = 0;
                                if let Some(refl) = my_reflexive
                                    && let Some(cmm) = disco::build_disco_call_me_maybe(
                                        disco_priv,
                                        disco_pub,
                                        p_disco,
                                        &[refl],
                                    )
                                {
                                    let _ = derp.send_packet(peer_node_pub, cmm).await;
                                }
                                let mut tx_id = [0u8; 12];
                                let _ = getrandom::getrandom(&mut tx_id);
                                if let Some(ping) = disco::build_disco_ping(
                                    disco_priv,
                                    disco_pub,
                                    p_disco,
                                    node_pub,
                                    tx_id,
                                ) {
                                    for ep in &dynamic_eps {
                                        let _ = sock.send_to(&ping, *ep).await;
                                    }
                                }
                            }
                        }
                    }
                    udp_res = async {
                        match udp_sock.as_ref() {
                            Some(sock) => sock
                                .recv_from(&mut udp_rx)
                                .await
                                .ok()
                                .map(|(n, addr)| (udp_rx[..n].to_vec(), addr)),
                            None => std::future::pending().await,
                        }
                    } => {
                        let Some((wire_in, src_addr)) = udp_res else {
                            continue;
                        };
                        idle_ticks = 0;
                        if let Some((sender_disco, msg)) = disco::parse_disco_packet(&wire_in, disco_priv) {
                            match msg {
                                disco::DiscoMessage::Ping { tx_id } => {
                                    if active_udp.map(|(a, _)| a) != Some(src_addr) {
                                        append_diag_log(
                                            &shared_dir,
                                            &format!("DIRECT UDP UPGRADED (ping) peer={peer_name} addr={src_addr}"),
                                        );
                                    }
                                    active_udp = Some((src_addr, std::time::Instant::now()));
                                    if let Some(pong) = disco::build_disco_pong(
                                        disco_priv,
                                        disco_pub,
                                        sender_disco,
                                        tx_id,
                                        Some(src_addr),
                                    ) && let Some(sock) = udp_sock.as_ref()
                                    {
                                        let _ = sock.send_to(&pong, src_addr).await;
                                    }
                                }
                                disco::DiscoMessage::Pong { .. } => {
                                    if active_udp.map(|(a, _)| a) != Some(src_addr) {
                                        append_diag_log(
                                            &shared_dir,
                                            &format!("DIRECT UDP UPGRADED (pong) peer={peer_name} addr={src_addr}"),
                                        );
                                    }
                                    active_udp = Some((src_addr, std::time::Instant::now()));
                                }
                                disco::DiscoMessage::CallMeMaybe { addrs } => {
                                    if let Some(sock) = udp_sock.as_ref() {
                                        let mut tx_id = [0u8; 12];
                                        let _ = getrandom::getrandom(&mut tx_id);
                                        if let Some(ping) = disco::build_disco_ping(
                                            disco_priv,
                                            disco_pub,
                                            sender_disco,
                                            node_pub,
                                            tx_id,
                                        ) {
                                            for ep in addrs.into_iter().filter(|a| a.is_ipv4()) {
                                                if !dynamic_eps.contains(&ep) {
                                                    dynamic_eps.push(ep);
                                                }
                                                let _ = sock.send_to(&ping, ep).await;
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        // Direct UDP WireGuard packet!
                        if active_udp.map(|(a, _)| a) != Some(src_addr) {
                            append_diag_log(
                                &shared_dir,
                                &format!("DIRECT UDP UPGRADED (wg) peer={peer_name} addr={src_addr}"),
                            );
                        }
                        active_udp = Some((src_addr, std::time::Instant::now()));
                        match tunn.decapsulate(None, &wire_in, &mut wg_dec) {
                            TunnResult::WriteToNetwork(reply) => {
                                if !logged_wg_rx {
                                    logged_wg_rx = true;
                                    append_diag_log(&shared_dir, &format!("wg handshake ok (UDP) peer={peer_name}"));
                                }
                                if let Some(sock) = udp_sock.as_ref() {
                                    let _ = sock.send_to(reply, src_addr).await;
                                    while let TunnResult::WriteToNetwork(more) =
                                        tunn.decapsulate(None, &[], &mut wg_dec)
                                    {
                                        let _ = sock.send_to(more, src_addr).await;
                                    }
                                }
                            }
                            TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                dev.rx_queue.push(ip_pkt.to_vec());
                            }
                            _ => {}
                        }
                    }
                    pkt_opt = derp.recv_packet(), if !derp_closed => {
                        let Some((_, wire_in)) = pkt_opt else {
                            derp_closed = true;
                            if active_udp.is_some_and(|(_, ts)| ts.elapsed() < Duration::from_secs(20)) {
                                append_diag_log(&shared_dir, &format!("derp closed, staying on DIRECT UDP peer={peer_name}"));
                                continue;
                            }
                            append_diag_log(&shared_dir, &format!("peer_tunnel transport EOF peer={peer_name}"));
                            break;
                        };
                        idle_ticks = 0;
                        if let Some((sender_disco, msg)) = disco::parse_disco_packet(&wire_in, disco_priv) {
                            match msg {
                                disco::DiscoMessage::Ping { tx_id } => {
                                    if let Some(pong) = disco::build_disco_pong(
                                        disco_priv,
                                        disco_pub,
                                        sender_disco,
                                        tx_id,
                                        None,
                                    ) {
                                        let _ = derp.send_packet(peer_node_pub, pong).await;
                                    }
                                }
                                disco::DiscoMessage::CallMeMaybe { addrs } => {
                                    if let Some(sock) = udp_sock.as_ref() {
                                        let mut tx_id = [0u8; 12];
                                        let _ = getrandom::getrandom(&mut tx_id);
                                        if let Some(ping) = disco::build_disco_ping(
                                            disco_priv,
                                            disco_pub,
                                            sender_disco,
                                            node_pub,
                                            tx_id,
                                        ) {
                                            for ep in addrs.into_iter().filter(|a| a.is_ipv4()) {
                                                if !dynamic_eps.contains(&ep) {
                                                    dynamic_eps.push(ep);
                                                }
                                                let _ = sock.send_to(&ping, ep).await;
                                            }
                                        }
                                    }
                                }
                                disco::DiscoMessage::Pong { .. } => {}
                            }
                            continue;
                        }
                        rx_wire_count = rx_wire_count.saturating_add(1);
                        if rx_wire_count <= 5 {
                            append_diag_log(
                                &shared_dir,
                                &format!("wg rx #{rx_wire_count} via=DERP len={} type={}", wire_in.len(), wire_in.first().copied().unwrap_or(0)),
                            );
                        }
                        match tunn.decapsulate(None, &wire_in, &mut wg_dec) {
                            TunnResult::WriteToNetwork(reply) => {
                                if !logged_wg_rx {
                                    logged_wg_rx = true;
                                    append_diag_log(&shared_dir, &format!("wg handshake ok (DERP) peer={peer_name}"));
                                }
                                let _ = derp.send_packet(peer_node_pub, reply.to_vec()).await;
                                while let TunnResult::WriteToNetwork(more) =
                                    tunn.decapsulate(None, &[], &mut wg_dec)
                                {
                                    let _ = derp.send_packet(peer_node_pub, more.to_vec()).await;
                                }
                            }
                            TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                dev.rx_queue.push(ip_pkt.to_vec());
                            }
                            TunnResult::Err(e) => {
                                append_diag_log(&shared_dir, &format!("wg decapsulate err={e:?} len={}", wire_in.len()));
                            }
                            _ => {}
                        }
                        // Batch-drain any additional queued DERP packets before polling smoltcp
                        for _ in 0..32 {
                            let Some((_, extra_in)) = derp.try_recv_packet() else {
                                break;
                            };
                            if let Some((sender_disco, disco::DiscoMessage::Ping { tx_id })) =
                                disco::parse_disco_packet(&extra_in, disco_priv)
                            {
                                if let Some(pong) = disco::build_disco_pong(
                                    disco_priv,
                                    disco_pub,
                                    sender_disco,
                                    tx_id,
                                    None,
                                ) {
                                    let _ = derp.send_packet(peer_node_pub, pong).await;
                                }
                                continue;
                            }
                            match tunn.decapsulate(None, &extra_in, &mut wg_dec) {
                                TunnResult::WriteToNetwork(reply) => {
                                    let _ = derp.send_packet(peer_node_pub, reply.to_vec()).await;
                                    while let TunnResult::WriteToNetwork(more) =
                                        tunn.decapsulate(None, &[], &mut wg_dec)
                                    {
                                        let _ = derp.send_packet(peer_node_pub, more.to_vec()).await;
                                    }
                                }
                                TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                    dev.rx_queue.push(ip_pkt.to_vec());
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        });

        Ok(Self { tx_open })
    }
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
                disco_pubkey: None,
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

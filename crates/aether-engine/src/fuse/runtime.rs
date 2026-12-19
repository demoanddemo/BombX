//! Process-wide Fuse data-plane runtime manager (M4.16 T6, ADR-0027).
//!
//! Responsibilities:
//! - Starts/reloads/stops [`FuseClientTunnel`]s and macOS [`FuseHostServer`]
//!   from `runtime_profile.fuse` + Keychain X25519 private key (zero overhead
//!   when disabled).
//! - Hot-reloads live peer endpoints from `shared/state/fuse_endpoints.bin`
//!   without rebuilding `runtime.bin`.
//! - Serves IPC v1.6 [`IpcRequest::GetFuseStatus`] and [`IpcRequest::FusePing`].
//! - Propagates Low Power Mode, sleep/wake, and memory pressure degradation.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use aether_ipc::{IpcFusePeerStatus, IpcRequest, IpcResponse, PressureLevel};
use aether_runtime::{
    FuseEndpointsState, FuseRole, FuseRuntimeConfig, GroupMember, decode_fuse_endpoints,
};
use async_trait::async_trait;
use boringtun::x25519::{PublicKey as WgPublicKey, StaticSecret as WgStaticSecret};

use crate::EngineError;
use crate::fuse::dns::FuseDnsTable;
use crate::fuse::path::FusePathKind;
use crate::fuse::stun::{FuseStunServer, default_stun_servers};
use crate::fuse::transport::FuseRelayDialer;
use crate::fuse::tunnel::{
    DefaultHostDialer, FuseAuthorizedPeer, FuseClientPeerConfig, FuseClientTunnel, FuseHostConfig,
    FuseHostDialer, FuseHostPolicy, FuseHostServer, FusePeerStatusSnapshot,
};
use crate::generation::{GenerationStore, SelectionStore};
use crate::limits;
use crate::outbound::{Outbound, OutboundRegistry, TargetAddr, UdpOutboundSocket};

const ENDPOINTS_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Production L3 [`FuseRelayDialer`] backed by the active [`GenerationStore`]
/// and [`SelectionStore`]. Resolves a user-selected policy group (or node name)
/// and opens a UDP relay socket through that outbound.
pub struct EngineFuseRelayDialer {
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
}

impl EngineFuseRelayDialer {
    #[must_use]
    pub fn new(generations: Arc<GenerationStore>, selections: Arc<SelectionStore>) -> Self {
        Self {
            generations,
            selections,
        }
    }
}

#[async_trait]
impl FuseRelayDialer for EngineFuseRelayDialer {
    async fn dial_udp_relay(
        &self,
        relay_group: &str,
        target: SocketAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let loaded = self.generations.current().ok_or_else(|| {
            EngineError::OutboundFailed("Fuse L3 relay: no active profile loaded".into())
        })?;
        let reg = OutboundRegistry::from_runtime_profile(&loaded.profile);

        // Resolve policy group -> selected member (up to 4 nested hops), or direct node match.
        let mut cur_name = relay_group.trim().to_string();
        let mut chosen: Option<Arc<dyn Outbound>> = None;
        for _ in 0..4 {
            if let Some(ob) = reg.get(&cur_name) {
                chosen = Some(ob);
                break;
            }
            if let Some(node) = loaded
                .profile
                .nodes
                .iter()
                .find(|n| n.name.eq_ignore_ascii_case(&cur_name))
                && let Some(ob) = reg.get(&node.id)
            {
                chosen = Some(ob);
                break;
            }
            let Some(group) = loaded.profile.groups.iter().find(|g| {
                g.id.eq_ignore_ascii_case(&cur_name) || g.name.eq_ignore_ascii_case(&cur_name)
            }) else {
                break;
            };
            let next = self
                .selections
                .selected(&group.id)
                .or_else(|| self.selections.selected(&group.name))
                .or_else(|| {
                    group.members.iter().find_map(|m| match m {
                        GroupMember::Node(id) | GroupMember::Group(id) => Some(id.clone()),
                        _ => None,
                    })
                });
            match next {
                Some(n) if !n.eq_ignore_ascii_case(&cur_name) => cur_name = n,
                _ => break,
            }
        }

        let ob = chosen.ok_or_else(|| {
            EngineError::OutboundFailed(format!(
                "Fuse L3 relay group '{relay_group}' has no usable proxy node"
            ))
        })?;
        ob.dial_udp(&TargetAddr::Ip(target)).await
    }
}

/// Live Fuse data-plane state managed by [`FuseRuntime`].
struct RuntimeInner {
    enabled: bool,
    role: FuseRole,
    clients: HashMap<String, Arc<FuseClientTunnel>>,
    host: Option<Arc<FuseHostServer>>,
    last_endpoints_gen: u64,
    low_power: bool,
    pressure: PressureLevel,
    sleeping: bool,
}

impl Default for RuntimeInner {
    fn default() -> Self {
        Self {
            enabled: false,
            role: FuseRole::Client,
            clients: HashMap::new(),
            host: None,
            last_endpoints_gen: 0,
            low_power: false,
            pressure: PressureLevel::Normal,
            sleeping: false,
        }
    }
}

/// Singleton Fuse data-plane runtime (mirrors `SmartRuntime` / `MitmRuntime`).
pub struct FuseRuntime {
    inner: Mutex<RuntimeInner>,
    dns: RwLock<FuseDnsTable>,
    watcher_stop: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// STUN servers handed to tunnels started by [`Self::sync_config`] (Q53 default).
    stun_servers: RwLock<Vec<FuseStunServer>>,
}

impl Default for FuseRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl FuseRuntime {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RuntimeInner::default()),
            dns: RwLock::new(FuseDnsTable::new()),
            watcher_stop: Mutex::new(None),
            stun_servers: RwLock::new(default_stun_servers()),
        }
    }

    /// Replaces the STUN server list used by tunnels started from now on
    /// (empty = no STUN; tests use loopback servers).
    pub fn set_stun_servers(&self, servers: Vec<FuseStunServer>) {
        if let Ok(mut g) = self.stun_servers.write() {
            *g = servers;
        }
    }

    fn stun_servers(&self) -> Vec<FuseStunServer> {
        self.stun_servers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<FuseRuntime> = OnceLock::new();
        GLOBAL.get_or_init(FuseRuntime::new)
    }

    /// Returns `true` when Fuse is currently enabled and active.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.inner.lock().map(|g| g.enabled).unwrap_or(false)
    }

    /// Resolves `<device>.fuse` to its `100.127.0.0/16` virtual IPv4 address.
    #[must_use]
    pub fn resolve_fuse_domain(&self, host: &str) -> Option<Ipv4Addr> {
        self.dns.read().ok()?.resolve_host(host)
    }

    /// Looks up a [`FuseClientTunnel`] outbound for a `"FUSE:<device>"` target.
    #[must_use]
    pub fn outbound_for_target(&self, target: &str) -> Option<Arc<dyn Outbound>> {
        let trimmed = target.trim();
        let rest = trimmed
            .get(..5)
            .filter(|p| p.eq_ignore_ascii_case("FUSE:"))
            .and_then(|_| trimmed.get(5..))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())?;
        let guard = self.inner.lock().ok()?;
        guard
            .clients
            .get(&rest)
            .map(|c| Arc::clone(c) as Arc<dyn Outbound>)
    }

    /// Reverse-maps a peer's `100.127.x.y` virtual IPv4 address to its
    /// `("FUSE:<device>", FuseClientTunnel)` outbound.
    #[must_use]
    pub fn outbound_for_virtual_ip(&self, ip: Ipv4Addr) -> Option<(String, Arc<dyn Outbound>)> {
        let dev_id = self.dns.read().ok()?.lookup_ip(ip)?.to_string();
        let guard = self.inner.lock().ok()?;
        let ob = guard
            .clients
            .get(&dev_id)
            .map(|c| Arc::clone(c) as Arc<dyn Outbound>)?;
        Some((format!("FUSE:{dev_id}"), ob))
    }

    /// Synchronizes the Fuse data plane with `cfg` from `runtime.bin` schema 6
    /// and the local X25519 private key loaded from the OS Keychain.
    ///
    /// When `cfg` is `None`, disabled, or no private key is available, shuts
    /// down all Fuse tasks so idle overhead is zero (ADR-0027 §2).
    pub async fn sync_config(
        &self,
        cfg: Option<&FuseRuntimeConfig>,
        private_key: Option<[u8; 32]>,
        relay_dialer: Option<Arc<dyn FuseRelayDialer>>,
        host_dialer: Option<Arc<dyn FuseHostDialer>>,
    ) -> Result<(), EngineError> {
        // Tear down any previous Host server cleanly before replacing.
        let old_host = self.inner.lock().ok().and_then(|mut g| g.host.take());
        if let Some(h) = old_host {
            h.shutdown().await;
        }

        let (Some(cfg), Some(priv_key)) = (cfg.filter(|c| c.enabled), private_key) else {
            if let Ok(mut g) = self.inner.lock() {
                g.enabled = false;
                g.clients.clear();
                g.host = None;
                g.last_endpoints_gen = 0;
            }
            if let Ok(mut d) = self.dns.write() {
                *d = FuseDnsTable::new();
            }
            return Ok(());
        };

        let pub_key = *WgPublicKey::from(&WgStaticSecret::from(priv_key)).as_bytes();
        let dns_table = FuseDnsTable::from_runtime_config(cfg);
        let local_vip = Ipv4Addr::from(cfg.virtual_ip);

        // Start Host server when configured as macOS Host.
        let host = if cfg.role == FuseRole::Host {
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.listen_port);
            let authorized: Vec<FuseAuthorizedPeer> = cfg
                .peers
                .iter()
                .map(|p| FuseAuthorizedPeer {
                    device_id: p.device_id.clone(),
                    display_name: p.display_name.clone(),
                    public_key: p.public_key,
                    virtual_ip: Ipv4Addr::from(p.virtual_ip),
                })
                .collect();
            let dialer = host_dialer.unwrap_or_else(|| Arc::new(DefaultHostDialer));
            let srv = FuseHostServer::start(
                FuseHostConfig {
                    bind_addr,
                    local_priv_key: priv_key,
                    local_pub_key: pub_key,
                    policy: FuseHostPolicy::new(
                        local_vip,
                        cfg.allow_lan_access,
                        cfg.allow_exit_node,
                        &[],
                    ),
                    peers: authorized,
                    stun_servers: self.stun_servers(),
                },
                dialer,
            )
            .await?;
            Some(Arc::new(srv))
        } else {
            None
        };

        // Start Client tunnels for all authorized peers (for `FUSE:<device>` outbounds).
        let mut clients: HashMap<String, Arc<FuseClientTunnel>> = HashMap::new();
        for peer in &cfg.peers {
            let initial_endpoints: Vec<SocketAddr> = peer
                .static_endpoints
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            let relay_group = peer
                .relay_group
                .clone()
                .or_else(|| cfg.default_relay_group.clone());
            let client_cfg = FuseClientPeerConfig {
                device_id: peer.device_id.clone(),
                display_name: peer.display_name.clone(),
                local_priv_key: priv_key,
                local_pub_key: pub_key,
                local_virtual_ip: local_vip,
                peer_pub_key: peer.public_key,
                peer_virtual_ip: Ipv4Addr::from(peer.virtual_ip),
                initial_endpoints,
                relay_group,
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                stun_servers: self.stun_servers(),
            };
            if let Ok(tunnel) = FuseClientTunnel::start(client_cfg, relay_dialer.clone()).await {
                clients.insert(peer.device_id.to_ascii_lowercase(), Arc::new(tunnel));
            }
        }

        let effective_lp = {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| EngineError::OutboundFailed("Fuse runtime lock poisoned".into()))?;
            g.enabled = true;
            g.role = cfg.role;
            g.clients = clients.clone();
            g.host = host;
            g.last_endpoints_gen = 0;
            g.low_power || g.sleeping || g.pressure != PressureLevel::Normal
        };
        if let Ok(mut d) = self.dns.write() {
            *d = dns_table;
        }
        if effective_lp {
            for c in clients.values() {
                c.set_low_power(true).await;
            }
            let host = self.inner.lock().ok().and_then(|g| g.host.clone());
            if let Some(h) = host {
                h.set_low_power(true).await;
            }
        }
        Ok(())
    }

    /// Reads `shared/state/fuse_endpoints.bin` and applies any newer endpoint
    /// generation to active [`FuseClientTunnel`]s without rebuilding `runtime.bin`.
    /// Returns `Ok(true)` if a newer generation was applied.
    pub async fn reload_endpoints_from_file(&self, path: &Path) -> Result<bool, EngineError> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(EngineError::Io(e)),
        };
        let state: FuseEndpointsState = decode_fuse_endpoints(&bytes)?;
        let (clients, host) = {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| EngineError::OutboundFailed("Fuse runtime lock poisoned".into()))?;
            if !g.enabled || state.generation <= g.last_endpoints_gen {
                return Ok(false);
            }
            g.last_endpoints_gen = state.generation;
            (g.clients.clone(), g.host.clone())
        };

        for peer_ep in &state.peers {
            let key = peer_ep.device_id.to_ascii_lowercase();
            if let Some(client) = clients.get(&key) {
                let lan: Vec<SocketAddr> = peer_ep
                    .lan_endpoints
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                let wan: Vec<SocketAddr> = peer_ep
                    .wan_endpoints
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                client.update_endpoints(lan, wan).await;
            }
            // The Host punches from its listening socket towards the peer (T13).
            if let Some(h) = host.as_ref() {
                let eps: Vec<SocketAddr> = peer_ep
                    .wan_endpoints
                    .iter()
                    .chain(peer_ep.lan_endpoints.iter())
                    .filter_map(|s| s.parse().ok())
                    .collect();
                h.update_peer_endpoints(&peer_ep.device_id, eps).await;
            }
        }
        Ok(true)
    }

    /// Spawns a lightweight background watcher polling `shared/state/fuse_endpoints.bin`.
    /// Skips polling when Fuse is disabled or sleeping.
    pub fn start_endpoints_watcher(
        &'static self,
        shared_dir: PathBuf,
        handle: &tokio::runtime::Handle,
    ) {
        self.stop_endpoints_watcher();
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        if let Ok(mut guard) = self.watcher_stop.lock() {
            *guard = Some(tx);
        }
        let path = shared_dir.join("state").join("fuse_endpoints.bin");
        handle.spawn(async move {
            let mut tick = tokio::time::interval(ENDPOINTS_POLL_INTERVAL);
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    _ = tick.tick() => {
                        let should_poll = self
                            .inner
                            .lock()
                            .map(|g| g.enabled && !g.sleeping)
                            .unwrap_or(false);
                        if should_poll {
                            let _ = self.reload_endpoints_from_file(&path).await;
                        }
                    }
                }
            }
        });
    }

    pub fn stop_endpoints_watcher(&self) {
        if let Ok(mut guard) = self.watcher_stop.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
    }

    /// Updates Low Power Mode state and propagates zero-probe suppression to peers.
    pub fn set_low_power(&self, low_power: bool, handle: &tokio::runtime::Handle) {
        let (clients, effective) = match self.inner.lock() {
            Ok(mut g) => {
                g.low_power = low_power;
                let eff = g.low_power || g.sleeping || g.pressure != PressureLevel::Normal;
                (g.clients.values().cloned().collect::<Vec<_>>(), eff)
            }
            Err(_) => return,
        };
        self.host_set_low_power(effective, handle);
        if !clients.is_empty() {
            handle.spawn(async move {
                for c in clients {
                    c.set_low_power(effective).await;
                }
            });
        }
    }

    /// Updates memory pressure level; `Warning` and `Critical` suppress background probes.
    pub fn set_pressure(&self, level: PressureLevel, handle: &tokio::runtime::Handle) {
        let (clients, effective) = match self.inner.lock() {
            Ok(mut g) => {
                g.pressure = level;
                let eff = g.low_power || g.sleeping || g.pressure != PressureLevel::Normal;
                (g.clients.values().cloned().collect::<Vec<_>>(), eff)
            }
            Err(_) => return,
        };
        self.host_set_low_power(effective, handle);
        if !clients.is_empty() {
            handle.spawn(async move {
                for c in clients {
                    c.set_low_power(effective).await;
                }
            });
        }
    }

    /// Called on `NEPacketTunnelProvider.sleep`: suspends background Disco probes.
    pub fn sleep(&self, handle: &tokio::runtime::Handle) {
        let clients = match self.inner.lock() {
            Ok(mut g) => {
                g.sleeping = true;
                g.clients.values().cloned().collect::<Vec<_>>()
            }
            Err(_) => return,
        };
        self.host_set_low_power(true, handle);
        if !clients.is_empty() {
            handle.spawn(async move {
                for c in clients {
                    c.set_low_power(true).await;
                }
            });
        }
    }

    /// Called on `NEPacketTunnelProvider.wake`: restores probing according to power/pressure.
    pub fn wake(&self, handle: &tokio::runtime::Handle) {
        let (clients, effective) = match self.inner.lock() {
            Ok(mut g) => {
                g.sleeping = false;
                let eff = g.low_power || g.pressure != PressureLevel::Normal;
                (g.clients.values().cloned().collect::<Vec<_>>(), eff)
            }
            Err(_) => return,
        };
        self.host_set_low_power(effective, handle);
        if !clients.is_empty() {
            handle.spawn(async move {
                for c in clients {
                    c.set_low_power(effective).await;
                }
            });
        }
    }

    /// Resets cached direct paths and triggers a fresh Disco probe round across
    /// all IPv4/IPv6 candidates when the OS network interface changes (Wi-Fi <-> 5G).
    pub fn notify_network_changed(&self, handle: &tokio::runtime::Handle) {
        let clients: Vec<Arc<FuseClientTunnel>> = self
            .inner
            .lock()
            .map(|g| g.clients.values().cloned().collect())
            .unwrap_or_default();
        let host = self.inner.lock().ok().and_then(|g| g.host.clone());
        if let Some(h) = host {
            handle.spawn(async move {
                h.notify_network_changed().await;
            });
        }
        if clients.is_empty() {
            return;
        }
        handle.spawn(async move {
            for c in clients {
                c.notify_network_changed().await;
            }
        });
    }

    /// Handles IPC v1.6 `GetFuseStatus` / `FusePing` and v1.7 `GetFuseSelfEndpoints`.
    pub async fn handle_ipc(&self, req: &IpcRequest) -> Option<IpcResponse> {
        match req {
            IpcRequest::GetFuseStatus => {
                let (clients, host) = match self.inner.lock() {
                    Ok(g) => (
                        g.clients.values().cloned().collect::<Vec<_>>(),
                        g.host.clone(),
                    ),
                    Err(_) => return Some(IpcResponse::FuseStatus { peers: Vec::new() }),
                };

                let mut by_id: HashMap<String, FusePeerStatusSnapshot> = HashMap::new();
                for c in clients {
                    if let Ok(snap) = c.status().await {
                        by_id.insert(snap.device_id.to_ascii_lowercase(), snap);
                    }
                }
                if let Some(h) = host
                    && let Ok(list) = h.status().await
                {
                    for snap in list {
                        let key = snap.device_id.to_ascii_lowercase();
                        // A device can be both our Host peer (it dials us) and a
                        // Client peer (we dial it). Show whichever side is live,
                        // preferring the Host side when both are.
                        match by_id.get(&key) {
                            Some(existing)
                                if existing.path_kind != FusePathKind::Offline
                                    && snap.path_kind == FusePathKind::Offline => {}
                            _ => {
                                by_id.insert(key, snap);
                            }
                        }
                    }
                }

                let mut peers: Vec<IpcFusePeerStatus> = by_id
                    .into_values()
                    .map(|s| IpcFusePeerStatus {
                        device_id: s.device_id,
                        display_name: s.display_name,
                        path_kind: s.path_kind.as_str().to_string(),
                        active_endpoint: s.endpoint,
                        rtt_ms: s.rtt_ms,
                        rx_bytes: s.rx_bytes,
                        tx_bytes: s.tx_bytes,
                        last_handshake_ms: s.last_handshake_ms.unwrap_or(0),
                    })
                    .collect();
                peers.sort_by(|a, b| a.device_id.cmp(&b.device_id));
                Some(IpcResponse::FuseStatus { peers })
            }
            IpcRequest::FusePing { device_id } => {
                let key = device_id.trim().to_ascii_lowercase();
                let client = self
                    .inner
                    .lock()
                    .ok()
                    .and_then(|g| g.clients.get(&key).cloned());
                let Some(client) = client else {
                    return Some(IpcResponse::FusePong {
                        device_id: device_id.clone(),
                        path_kind: FusePathKind::Offline.as_str().to_string(),
                        rtt_ms: None,
                    });
                };
                match tokio::time::timeout(Duration::from_secs(3), client.ping_now()).await {
                    Ok(Ok((kind, rtt_ms))) => Some(IpcResponse::FusePong {
                        device_id: device_id.clone(),
                        path_kind: kind.as_str().to_string(),
                        rtt_ms: Some(rtt_ms),
                    }),
                    _ => Some(IpcResponse::FusePong {
                        device_id: device_id.clone(),
                        path_kind: FusePathKind::Offline.as_str().to_string(),
                        rtt_ms: None,
                    }),
                }
            }
            IpcRequest::GetFuseSelfEndpoints => Some(IpcResponse::FuseSelfEndpoints {
                endpoints: self.self_endpoints(),
            }),
            _ => None,
        }
    }

    fn host_set_low_power(&self, low_power: bool, handle: &tokio::runtime::Handle) {
        let host = self.inner.lock().ok().and_then(|g| g.host.clone());
        if let Some(h) = host {
            handle.spawn(async move {
                h.set_low_power(low_power).await;
            });
        }
    }

    /// This device's own public Fuse endpoints (Host socket first, then every
    /// Client tunnel), deduplicated, at most `FUSE_SELF_ENDPOINTS_MAX`.
    #[must_use]
    pub fn self_endpoints(&self) -> Vec<String> {
        let (host, clients) = match self.inner.lock() {
            Ok(g) if g.enabled => (
                g.host.clone(),
                g.clients.values().cloned().collect::<Vec<_>>(),
            ),
            _ => return Vec::new(),
        };
        let mut all: Vec<SocketAddr> = Vec::new();
        if let Some(h) = host {
            all.extend(h.self_endpoints());
        }
        for c in clients {
            all.extend(c.self_endpoints());
        }
        let mut out: Vec<String> = Vec::new();
        for a in all {
            let s = a.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
            if out.len() >= limits::FUSE_SELF_ENDPOINTS_MAX {
                break;
            }
        }
        out
    }

    /// Stops all active Fuse clients, Host server, and endpoint watcher.
    pub async fn shutdown(&self) {
        self.stop_endpoints_watcher();
        let _ = self.sync_config(None, None, None, None).await;
    }
}

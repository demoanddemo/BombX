//! Outbound transport trait and recursive `detour` chain dialer (SPEC §5.3.3).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aether_runtime::{ProtocolConfig, RuntimeProfile};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

use crate::EngineError;
use crate::anytls::AnyTlsOutbound;
use crate::hysteria2::Hysteria2Outbound;
use crate::proxy_basic::{HttpProxyOutbound, Socks5Outbound};
use crate::ss2022::Ss2022Outbound;
use crate::trojan::TrojanOutbound;
use crate::tuic::TuicOutbound;
use crate::vless::VlessOutbound;
use crate::vmess::VmessOutbound;
use crate::wireguard::{WireGuardConfig, WireGuardOutbound};

/// Destination address for an outbound connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(sa) => write!(f, "{sa}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Object-safe bidirectional async byte stream returned by [`Outbound::dial_tcp`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

/// Boxed bidirectional TCP-like stream.
pub type BoxedStream = Box<dyn AsyncStream>;

/// Object-safe async UDP packet socket returned by [`Outbound::dial_udp`].
#[async_trait]
pub trait UdpOutboundSocket: Send + Sync {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError>;
}

/// Core outbound trait implemented by `DIRECT` and every proxy protocol (SPEC §5.3.3).
#[async_trait]
pub trait Outbound: Send + Sync {
    /// Stable node/outbound identifier.
    fn id(&self) -> &str;

    /// Optional upstream `detour` node ID for chained proxies.
    fn detour_id(&self) -> Option<&str> {
        None
    }

    /// Server endpoint of this outbound itself (used when tunneling through a `detour`).
    fn server_addr(&self) -> Option<TargetAddr> {
        None
    }

    /// Final telemetry chain and rule priority when they are only known after
    /// dialing (e.g. a rule decision that needed a DNS resolve). `None` keeps
    /// the values chosen before the dial.
    /// Whether this is a smart group's outbound (it retries on its own nodes).
    fn is_smart_group(&self) -> bool {
        false
    }

    /// Smart routing decision of the last dial (decision record, S8).
    fn smart_trace(&self) -> Option<crate::smart::measure::SmartTrace> {
        None
    }

    fn route_detail(&self) -> Option<(Vec<String>, Option<u32>)> {
        None
    }

    /// Dial-time DNS resolve done for rule matching and whether a fallback
    /// node carried the connection (decision log, ADR-0015). `None` when this
    /// outbound did not resolve.
    fn resolve_trace(&self) -> Option<(aether_ipc::IpcResolveTrace, bool)> {
        None
    }

    /// Opens a TCP connection to `target`. When `via` is `Some(stream)`, the
    /// protocol handshakes over that pre-established detour stream instead of
    /// opening a fresh OS TCP socket.
    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError>;

    /// Opens a UDP association/socket for `target`.
    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError>;
}

/// Built-in `DIRECT` outbound using OS TCP/UDP sockets.
///
/// Resolves domain names via direct UDP DNS (`223.5.5.5` / `119.29.29.29` / `1.1.1.1` / `8.8.8.8`)
/// before calling `TcpStream::connect` so that inside an iOS `NEPacketTunnelProvider` with
/// Fake-IP enabled, `DirectOutbound` NEVER queries `mDNSResponder` and NEVER loops into `198.18.0.0/15`.
#[derive(Debug, Default)]
pub struct DirectOutbound;

fn direct_dns_cache() -> &'static Mutex<HashMap<String, (IpAddr, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (IpAddr, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Plain UDP resolvers used when the profile names none, and to bootstrap the
/// host names of encrypted DNS servers.
const BOOTSTRAP_DNS: [&str; 4] = [
    "223.5.5.5:53",
    "119.29.29.29:53",
    "1.1.1.1:53",
    "8.8.8.8:53",
];

fn active_dns() -> &'static std::sync::RwLock<Option<Arc<aether_runtime::RuntimeDnsConfig>>> {
    static ACTIVE: OnceLock<std::sync::RwLock<Option<Arc<aether_runtime::RuntimeDnsConfig>>>> =
        OnceLock::new();
    ACTIVE.get_or_init(|| std::sync::RwLock::new(None))
}

/// Publishes the DNS settings of the serving generation for the data plane's
/// own lookups (dials, rule resolves): hosts, nameserver policy and the
/// direct servers (ADR-0016). Clears the lookup cache.
pub fn set_active_dns_config(cfg: Option<Arc<aether_runtime::RuntimeDnsConfig>>) {
    if let Ok(mut guard) = active_dns().write() {
        *guard = cfg;
    }
    if let Ok(mut guard) = direct_dns_cache().lock() {
        guard.clear();
    }
}

fn cache_answer(key: String, ip: IpAddr) {
    if let Ok(mut guard) = direct_dns_cache().lock() {
        if guard.len() > 1024 {
            guard.clear();
        }
        guard.insert(key, (ip, Instant::now() + Duration::from_secs(60)));
    }
}

/// Resolves `host` over plain UDP to `servers` (first answer wins).
async fn resolve_udp(host: &str, servers: &[SocketAddr]) -> Option<IpAddr> {
    resolve_udp_qtype(host, servers, crate::dns::QTYPE_A).await
}

/// Resolves an IPv6 address for `host` through the bootstrap resolvers,
/// dialed directly (never the system resolver, never a Fake-IP).
pub(crate) async fn resolve_bootstrap_v6(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_ipv6().then_some(ip);
    }
    let servers: Vec<SocketAddr> = BOOTSTRAP_DNS
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    resolve_udp_qtype(host, &servers, crate::dns::QTYPE_AAAA)
        .await
        .filter(IpAddr::is_ipv6)
}

async fn resolve_udp_qtype(host: &str, servers: &[SocketAddr], qtype: u16) -> Option<IpAddr> {
    let query = crate::dns::build_query(0xA37E, host, qtype)?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let mut buf = [0u8; 1500];
    for srv in servers {
        if sock.send_to(&query, srv).await.is_ok()
            && let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(1200), sock.recv_from(&mut buf)).await
            && let Some(ip) = buf.get(..n).and_then(|b| {
                crate::dns::extract_answer_ips(b)
                    .into_iter()
                    .find(|ip| (qtype == crate::dns::QTYPE_AAAA) == ip.is_ipv6())
            })
        {
            return Some(ip);
        }
    }
    None
}

/// Resolves a DNS server's own host name through the bootstrap resolvers.
pub(crate) async fn resolve_bootstrap(host: &str) -> Result<IpAddr, EngineError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let servers: Vec<SocketAddr> = BOOTSTRAP_DNS
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    resolve_udp(host, &servers)
        .await
        .ok_or_else(|| EngineError::OutboundFailed(format!("bootstrap DNS failed for '{host}'")))
}

/// Resolves `host` through one configured upstream, dialed directly.
async fn resolve_via(host: &str, raw: &str) -> Option<IpAddr> {
    let upstream = crate::dns::DnsUpstream::parse(raw)?;
    if let crate::dns::DnsUpstream::Udp(sa) = upstream {
        return resolve_udp(host, &[sa]).await;
    }
    // Pin encrypted servers to an IP first so the dial never comes back here.
    let pin = |server: &TargetAddr| {
        let server = server.clone();
        async move {
            match server {
                TargetAddr::Domain(h, port) => resolve_bootstrap(&h)
                    .await
                    .ok()
                    .map(|ip| TargetAddr::Ip(SocketAddr::new(ip, port))),
                ip => Some(ip),
            }
        }
    };
    use crate::dns::DnsUpstream as U;
    let pinned = match upstream {
        U::DoT {
            server,
            server_name,
        } => U::DoT {
            server: pin(&server).await?,
            server_name,
        },
        U::DoH {
            server,
            server_name,
            host_header,
            path,
        } => U::DoH {
            server: pin(&server).await?,
            server_name,
            host_header,
            path,
        },
        U::DoQ {
            server,
            server_name,
        } => U::DoQ {
            server: pin(&server).await?,
            server_name,
        },
        U::Udp(_) => return None,
    };
    let query = crate::dns::build_query(0xA37F, host, crate::dns::QTYPE_A)?;
    let tls = crate::dns::resolver::default_tls_config().ok()?;
    let resp = crate::dns::exchange_dns(&pinned, &query, &DirectOutbound, tls)
        .await
        .ok()?;
    crate::dns::extract_answer_ips(&resp).into_iter().next()
}

/// The data plane's own name lookup (dials, rule resolves): hosts, then the
/// nameserver policy, then the profile's direct servers (bootstrap list when
/// none), never `mDNSResponder` first.
///
/// An answer inside the Fake-IP range is accepted: it comes from an upstream
/// device (e.g. a soft router's transparent gateway), and only that device
/// can carry it, so it is dialed directly (ADR-0016).
pub(crate) async fn resolve_domain_direct(host: &str) -> Result<IpAddr, EngineError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }

    let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if key == "localhost" {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    if let Some(vip) = crate::fuse::FuseRuntime::global().resolve_fuse_domain(&key) {
        return Ok(IpAddr::V4(vip));
    }

    let cfg = active_dns().read().ok().and_then(|g| g.clone());
    if let Some(cfg) = &cfg
        && let Some(ip) = crate::dns::policy::lookup_hosts(&cfg.hosts, &key)
    {
        return Ok(ip);
    }

    if let Ok(guard) = direct_dns_cache().lock()
        && let Some((ip, exp)) = guard.get(&key)
        && Instant::now() < *exp
    {
        return Ok(*ip);
    }

    let mut servers: Vec<String> = cfg
        .as_ref()
        .and_then(|c| crate::dns::policy::policy_servers(&c.nameserver_policy, &key))
        .map(<[String]>::to_vec)
        .or_else(|| cfg.as_ref().map(|c| c.direct_servers.clone()))
        .unwrap_or_default();
    servers.retain(|s| crate::dns::DnsUpstream::parse(s).is_some());
    if servers.is_empty() {
        servers = BOOTSTRAP_DNS.iter().map(|s| (*s).to_string()).collect();
    }
    for raw in &servers {
        if let Some(ip) = resolve_via(&key, raw).await {
            cache_answer(key, ip);
            return Ok(ip);
        }
    }

    // Fallback to OS resolver (e.g. local /etc/hosts in tests). It may loop
    // back into this tunnel's own DNS, so Fake-IP range answers are refused.
    if let Ok(addrs) = tokio::net::lookup_host((host, 0)).await {
        for sa in addrs {
            if !crate::dns::is_fake_ip(sa.ip()) {
                return Ok(sa.ip());
            }
        }
    }

    Err(EngineError::OutboundFailed(format!(
        "direct DNS resolution failed for '{host}'"
    )))
}

struct DirectUdpSocket {
    socket: UdpSocket,
}

#[async_trait]
impl UdpOutboundSocket for DirectUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let n = match target {
            TargetAddr::Ip(sa) => self.socket.send_to(payload, sa).await?,
            TargetAddr::Domain(host, port) => {
                let ip = resolve_domain_direct(host).await?;
                self.socket
                    .send_to(payload, SocketAddr::new(ip, *port))
                    .await?
            }
        };
        Ok(n)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let (n, peer) = self.socket.recv_from(buf).await?;
        Ok((n, TargetAddr::Ip(peer)))
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn id(&self) -> &'static str {
        "DIRECT"
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        if let Some(stream) = via {
            return Ok(stream);
        }
        let sa = match target {
            // A Fake-IP range literal only reaches here when this tunnel's
            // pool has no mapping for it: an upstream device's Fake-IP.
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(host, port) => {
                let ip = resolve_domain_direct(host).await?;
                SocketAddr::new(ip, *port)
            }
        };
        let stream = TcpStream::connect(sa).await?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let bind_addr = match target {
            TargetAddr::Ip(SocketAddr::V6(_)) => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            }
            _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Box::new(DirectUdpSocket { socket }))
    }
}

/// Registry of outbounds supporting recursive `detour` dialing with runtime cycle protection.
#[derive(Default)]
pub struct OutboundRegistry {
    outbounds: HashMap<String, Arc<dyn Outbound>>,
}

impl OutboundRegistry {
    #[must_use]
    pub fn new() -> Self {
        let mut reg = Self {
            outbounds: HashMap::new(),
        };
        reg.register(Arc::new(DirectOutbound));
        reg
    }

    pub fn register(&mut self, outbound: Arc<dyn Outbound>) {
        self.outbounds.insert(outbound.id().to_string(), outbound);
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(id).cloned()
    }

    /// Builds an [`OutboundRegistry`] from a compiled [`RuntimeProfile`],
    /// registering `DIRECT` plus all supported protocol outbounds
    /// (SS-2022, Trojan, VLESS). Protocols not yet implemented in this
    /// milestone are skipped so newer profiles remain forward-compatible.
    #[must_use]
    pub fn from_runtime_profile(profile: &RuntimeProfile) -> Self {
        let mut reg = Self::new();
        for node in &profile.nodes {
            let server = match node.server.parse::<IpAddr>() {
                Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, node.port)),
                Err(_) => TargetAddr::Domain(node.server.clone(), node.port),
            };
            match &node.protocol {
                ProtocolConfig::Shadowsocks {
                    method, password, ..
                } => {
                    if let Ok(ob) = Ss2022Outbound::new(
                        node.id.clone(),
                        server.clone(),
                        method,
                        password,
                        node.detour_node_id.clone(),
                    ) {
                        reg.register(Arc::new(ob));
                    } else if let Ok(ob) = crate::ss2022::ClassicSsOutbound::new(
                        node.id.clone(),
                        server,
                        method,
                        password,
                        node.detour_node_id.clone(),
                    ) {
                        reg.register(Arc::new(ob));
                    }
                }
                ProtocolConfig::Trojan { password } => {
                    let tls = node.tls.clone().unwrap_or_default();
                    let ob = TrojanOutbound::new(
                        node.id.clone(),
                        server,
                        password,
                        node.transport.clone(),
                        tls,
                        node.detour_node_id.clone(),
                    );
                    reg.register(Arc::new(ob));
                }
                ProtocolConfig::Vless { uuid, flow, .. } => {
                    if let Ok(ob) = VlessOutbound::new(
                        node.id.clone(),
                        server,
                        uuid,
                        node.transport.clone(),
                        node.tls.clone(),
                        node.detour_node_id.clone(),
                    ) {
                        reg.register(Arc::new(ob.with_flow(flow.clone())));
                    }
                }
                ProtocolConfig::Hysteria2 {
                    password,
                    obfs_type,
                    obfs_password,
                    up_mbps,
                    down_mbps,
                    hop_ports,
                    ..
                } => {
                    let salamander_pass = match obfs_type.as_deref().map(str::to_ascii_lowercase) {
                        Some(ref t) if t == "salamander" => obfs_password.clone(),
                        _ => None,
                    };
                    let tls = node.tls.clone().unwrap_or_default();
                    let ob = Hysteria2Outbound::new(
                        node.id.clone(),
                        server,
                        password.clone(),
                        salamander_pass,
                        *up_mbps,
                        *down_mbps,
                        hop_ports.as_deref(),
                        tls,
                        node.detour_node_id.clone(),
                    );
                    reg.register(Arc::new(ob));
                }
                ProtocolConfig::WireGuard {
                    private_key,
                    peer_public_key,
                    pre_shared_key,
                    local_addresses,
                    mtu,
                    reserved,
                } => {
                    if let Ok(cfg) = WireGuardConfig::from_strings(
                        private_key,
                        peer_public_key,
                        pre_shared_key.as_deref(),
                        local_addresses,
                        *mtu,
                        *reserved,
                    ) {
                        let ob = WireGuardOutbound::new(
                            node.id.clone(),
                            server,
                            cfg,
                            node.detour_node_id.clone(),
                        );
                        reg.register(Arc::new(ob));
                    }
                }
                ProtocolConfig::Vmess { uuid, security, .. } => {
                    if let Ok(ob) = VmessOutbound::new(
                        node.id.clone(),
                        server,
                        uuid,
                        security,
                        node.transport.clone(),
                        node.tls.clone(),
                        node.detour_node_id.clone(),
                    ) {
                        reg.register(Arc::new(ob));
                    }
                }
                ProtocolConfig::Tuic { uuid, password, .. } => {
                    let tls = node.tls.clone().unwrap_or_default();
                    if let Ok(ob) = TuicOutbound::new(
                        node.id.clone(),
                        server,
                        uuid,
                        password.clone(),
                        tls,
                        node.detour_node_id.clone(),
                    ) {
                        reg.register(Arc::new(ob));
                    }
                }
                ProtocolConfig::AnyTls { password, .. } => {
                    let tls = node.tls.clone().unwrap_or_default();
                    let ob = AnyTlsOutbound::new(
                        node.id.clone(),
                        server,
                        password,
                        tls,
                        node.detour_node_id.clone(),
                    );
                    reg.register(Arc::new(ob));
                }
                ProtocolConfig::Socks5 { username, password } => {
                    let ob = Socks5Outbound::new(
                        node.id.clone(),
                        server,
                        username.clone(),
                        password.clone(),
                        node.detour_node_id.clone(),
                    );
                    reg.register(Arc::new(ob));
                }
                ProtocolConfig::Http { username, password } => {
                    let ob = HttpProxyOutbound::new(
                        node.id.clone(),
                        server,
                        username.clone(),
                        password.clone(),
                        node.tls.clone(),
                        node.detour_node_id.clone(),
                    );
                    reg.register(Arc::new(ob));
                }
            }
        }
        reg
    }

    /// Dials `outbound_id` toward `target`, recursively resolving any `detour_id()`
    /// chain (`A -> B -> C` dials `C` to `B.server`, then `B` to `A.server`, then `A` to `target`).
    pub async fn dial_tcp_with_detour(
        &self,
        outbound_id: &str,
        target: &TargetAddr,
    ) -> Result<(BoxedStream, Vec<String>), EngineError> {
        // Build hop chain from leaf outbound to outermost detour while guarding against cycles.
        let mut chain: Vec<Arc<dyn Outbound>> = Vec::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut cur_id = outbound_id.to_string();

        loop {
            if !visited.insert(cur_id.clone()) {
                return Err(EngineError::DetourCycle(cur_id));
            }
            let ob = self
                .outbounds
                .get(&cur_id)
                .cloned()
                .or_else(|| crate::fuse::FuseRuntime::global().outbound_for_target(&cur_id))
                .ok_or_else(|| EngineError::DetourTargetMissing(cur_id.clone()))?;
            let next_detour = ob.detour_id().map(str::to_string);
            chain.push(ob);
            match next_detour {
                Some(next) => cur_id = next,
                None => break,
            }
        }

        // Dial from outermost hop back to the requested leaf outbound.
        let mut via: Option<BoxedStream> = None;
        let mut path_ids: Vec<String> = Vec::with_capacity(chain.len());

        for idx in (0..chain.len()).rev() {
            let Some(hop) = chain.get(idx) else {
                break;
            };
            path_ids.push(hop.id().to_string());
            let hop_target = if idx == 0 {
                target.clone()
            } else {
                chain
                    .get(idx - 1)
                    .and_then(|child| child.server_addr())
                    .ok_or_else(|| {
                        EngineError::OutboundFailed(format!(
                            "detour child of '{}' has no server_addr",
                            hop.id()
                        ))
                    })?
            };
            let stream = hop.dial_tcp(&hop_target, via).await?;
            via = Some(stream);
        }

        let final_stream =
            via.ok_or_else(|| EngineError::OutboundFailed("empty outbound chain".to_string()))?;
        Ok((final_stream, path_ids))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use aether_runtime::{RuntimeDnsConfig, RuntimeNode, TlsConfig, TransportConfig};

    #[test]
    fn from_runtime_profile_registers_ss2022_trojan_and_vless() {
        // 16 bytes of 0x42 ('B') in standard base64
        let psk_b64 = "QkJCQkJCQkJCQkJCQkJCQg==".to_string();
        let profile = RuntimeProfile {
            profile_id: "test-profile".into(),
            generation: 1,
            default_group_id: None,
            nodes: vec![
                RuntimeNode {
                    id: "ss-1".into(),
                    name: "SS2022".into(),
                    server: "127.0.0.1".into(),
                    port: 8388,
                    region_tag: None,
                    detour_node_id: None,
                    protocol: ProtocolConfig::Shadowsocks {
                        method: "2022-blake3-aes-128-gcm".into(),
                        password: psk_b64,
                        plugin: None,
                        plugin_opts: None,
                    },
                    transport: TransportConfig::Tcp,
                    tls: None,
                    udp_enabled: true,
                },
                RuntimeNode {
                    id: "tr-1".into(),
                    name: "Trojan".into(),
                    server: "trojan.example.com".into(),
                    port: 443,
                    region_tag: Some("JP".into()),
                    detour_node_id: Some("ss-1".into()),
                    protocol: ProtocolConfig::Trojan {
                        password: "secret".into(),
                    },
                    transport: TransportConfig::Tcp,
                    tls: Some(TlsConfig {
                        server_name: Some("trojan.example.com".into()),
                        ..TlsConfig::default()
                    }),
                    udp_enabled: true,
                },
                RuntimeNode {
                    id: "vl-1".into(),
                    name: "VLESS".into(),
                    server: "vless.example.com".into(),
                    port: 443,
                    region_tag: Some("US".into()),
                    detour_node_id: Some("tr-1".into()),
                    protocol: ProtocolConfig::Vless {
                        uuid: "12345678-1234-5678-9abc-def012345678".into(),
                        flow: None,
                        encryption: None,
                        packet_encoding: None,
                    },
                    transport: TransportConfig::Ws {
                        path: "/ws".into(),
                        host: Some("vless.example.com".into()),
                        headers: vec![],
                        max_early_data: None,
                        early_data_header_name: None,
                    },
                    tls: Some(TlsConfig::default()),
                    udp_enabled: true,
                },
                RuntimeNode {
                    id: "unsupported-socks".into(),
                    name: "Socks5".into(),
                    server: "127.0.0.1".into(),
                    port: 1080,
                    region_tag: None,
                    detour_node_id: None,
                    protocol: ProtocolConfig::Socks5 {
                        username: None,
                        password: None,
                    },
                    transport: TransportConfig::Tcp,
                    tls: None,
                    udp_enabled: false,
                },
            ],
            groups: vec![],
            dns: RuntimeDnsConfig::default(),
            network_policies: Vec::new(),
            http: None,
            fuse: None,
        };

        let reg = OutboundRegistry::from_runtime_profile(&profile);
        assert!(reg.get("DIRECT").is_some());

        let ss = reg.get("ss-1").unwrap();
        assert_eq!(ss.detour_id(), None);
        assert_eq!(
            ss.server_addr(),
            Some(TargetAddr::Ip("127.0.0.1:8388".parse().unwrap()))
        );

        let tr = reg.get("tr-1").unwrap();
        assert_eq!(tr.detour_id(), Some("ss-1"));
        assert_eq!(
            tr.server_addr(),
            Some(TargetAddr::Domain("trojan.example.com".into(), 443))
        );

        let vl = reg.get("vl-1").unwrap();
        assert_eq!(vl.detour_id(), Some("tr-1"));
        assert_eq!(
            vl.server_addr(),
            Some(TargetAddr::Domain("vless.example.com".into(), 443))
        );

        assert!(reg.get("unsupported-socks").is_some());
    }
}

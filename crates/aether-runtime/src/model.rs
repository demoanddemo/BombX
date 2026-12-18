//! Data structures serialized into `runtime.bin` and `state/selection.bin`.
//!
//! Kept strictly types-only (ADR-0004): no parsers, no I/O, no SQLite, no YAML.

use serde::{Deserialize, Serialize};

/// Protocol family identifier for a runtime node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolKind {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    WireGuard,
    Socks5,
    Http,
    AnyTls,
}

/// Built-in routing/group targets (SPEC §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BuiltInTarget {
    Direct,
    Reject,
    RejectDrop,
    Dns,
}

/// Policy group selection strategy (SPEC §5.1, aligned with `aether-facade`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GroupStrategy {
    Manual,
    SmartAuto,
    Fallback,
    LoadBalance,
}

/// Member reference inside a [`RuntimeGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GroupMember {
    Node(String),
    Group(String),
    BuiltIn(BuiltInTarget),
}

/// REALITY TLS extension settings (VLESS / etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityConfig {
    pub public_key: String,
    pub short_id: Option<String>,
    pub spider_x: Option<String>,
}

/// TLS configuration for an outbound node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub fingerprint: Option<String>,
    pub reality: Option<RealityConfig>,
}

/// Transport layer settings for an outbound node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TransportConfig {
    #[default]
    Tcp,
    Ws {
        path: String,
        host: Option<String>,
        headers: Vec<(String, String)>,
        max_early_data: Option<u32>,
        early_data_header_name: Option<String>,
    },
    Grpc {
        service_name: String,
        authority: Option<String>,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
        headers: Vec<(String, String)>,
    },
    H2 {
        path: String,
        hosts: Vec<String>,
    },
    Quic,
}

/// Protocol-specific outbound configuration (SPEC §5.1 / §5.3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolConfig {
    Vless {
        uuid: String,
        flow: Option<String>,
        encryption: Option<String>,
        packet_encoding: Option<String>,
    },
    Vmess {
        uuid: String,
        alter_id: u16,
        security: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
        plugin: Option<String>,
        plugin_opts: Option<String>,
    },
    Hysteria2 {
        password: String,
        obfs_type: Option<String>,
        obfs_password: Option<String>,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        hop_ports: Option<String>,
        hop_interval_secs: Option<u32>,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: Option<String>,
        udp_relay_mode: Option<String>,
        zero_rtt_handshake: bool,
    },
    WireGuard {
        private_key: String,
        peer_public_key: String,
        pre_shared_key: Option<String>,
        local_addresses: Vec<String>,
        mtu: Option<u16>,
        reserved: Option<[u8; 3]>,
    },
    Socks5 {
        username: Option<String>,
        password: Option<String>,
    },
    Http {
        username: Option<String>,
        password: Option<String>,
    },
    AnyTls {
        password: String,
        idle_session_check_interval_secs: Option<u32>,
        idle_session_timeout_secs: Option<u32>,
        min_idle_session: Option<u32>,
    },
}

impl ProtocolConfig {
    /// Returns the coarse [`ProtocolKind`] for this protocol config.
    #[must_use]
    pub const fn kind(&self) -> ProtocolKind {
        match self {
            Self::Vless { .. } => ProtocolKind::Vless,
            Self::Vmess { .. } => ProtocolKind::Vmess,
            Self::Trojan { .. } => ProtocolKind::Trojan,
            Self::Shadowsocks { .. } => ProtocolKind::Shadowsocks,
            Self::Hysteria2 { .. } => ProtocolKind::Hysteria2,
            Self::Tuic { .. } => ProtocolKind::Tuic,
            Self::WireGuard { .. } => ProtocolKind::WireGuard,
            Self::Socks5 { .. } => ProtocolKind::Socks5,
            Self::Http { .. } => ProtocolKind::Http,
            Self::AnyTls { .. } => ProtocolKind::AnyTls,
        }
    }
}

/// Compiled outbound node entry stored inside [`RuntimeProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNode {
    pub id: String,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub region_tag: Option<String>,
    pub detour_node_id: Option<String>,
    pub protocol: ProtocolConfig,
    pub transport: TransportConfig,
    pub tls: Option<TlsConfig>,
    pub udp_enabled: bool,
}

impl RuntimeNode {
    /// Convenience accessor for the node's [`ProtocolKind`].
    #[must_use]
    pub const fn protocol_kind(&self) -> ProtocolKind {
        self.protocol.kind()
    }
}

/// Compiled policy group stored inside [`RuntimeProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeGroup {
    pub id: String,
    pub name: String,
    pub strategy: GroupStrategy,
    pub members: Vec<GroupMember>,
    pub test_url: Option<String>,
    pub interval_secs: Option<u32>,
    /// Smart routing settings (schema v3, ADR-0017). Only meaningful with
    /// [`GroupStrategy::SmartAuto`]; `None` keeps the classic behaviour
    /// (imported `url-test` groups stay as they were until upgraded).
    pub smart: Option<RuntimeSmartConfig>,
}

/// Statistics key granularity of a smart group (spec "site-scope").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SiteScope {
    /// Registrable domain (eTLD+1).
    #[default]
    Etld1,
    /// Full host name.
    Host,
    /// One key for every site.
    None,
}

/// User site group: hosts ending in `suffix` share the key `name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSiteGroup {
    pub suffix: String,
    pub name: String,
}

/// Preference weight of one node (1000 = 1.0; higher is preferred).
/// The control plane resolves name patterns to node ids at compile time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNodeWeight {
    pub node_id: String,
    pub weight_milli: u32,
}

/// Site pinned to a node. `strict` = never use another node for the site;
/// otherwise the node is preferred while healthy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSmartPin {
    pub site: String,
    pub node_id: String,
    pub strict: bool,
}

/// Smart group settings (spec "smart 策略组配置项"). The test URL is the
/// group's `test_url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSmartConfig {
    pub site_scope: SiteScope,
    pub site_groups: Vec<RuntimeSiteGroup>,
    pub node_weights: Vec<RuntimeNodeWeight>,
    /// Switch only when a candidate is this many percent cheaper.
    pub switch_threshold_pct: u8,
    pub min_dwell_s: u32,
    pub failure_penalty_ms: u32,
    pub max_retries: u8,
    pub pins: Vec<RuntimeSmartPin>,
    pub notify_failover: bool,
}

impl Default for RuntimeSmartConfig {
    /// Spec defaults; equal to `aether_engine::limits::SMART_*` (checked by
    /// an engine test).
    fn default() -> Self {
        Self {
            site_scope: SiteScope::Etld1,
            site_groups: Vec::new(),
            node_weights: Vec::new(),
            switch_threshold_pct: 20,
            min_dwell_s: 60,
            failure_penalty_ms: 3000,
            max_retries: 2,
            pins: Vec::new(),
            notify_failover: false,
        }
    }
}

/// DNS settings consumed by `aether-engine` (SPEC §5.3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDnsConfig {
    pub direct_servers: Vec<String>,
    pub proxy_servers: Vec<String>,
    pub fake_ip_enabled: bool,
    pub ipv6_enabled: bool,
    /// Static answers (schema v2, ADR-0016). Pattern syntax: `example.com`
    /// exact, `+.example.com` itself and subdomains, `*.example.com`
    /// subdomains only.
    pub hosts: Vec<RuntimeHostEntry>,
    /// Upstreams for matching domains, first match wins (same pattern syntax).
    pub nameserver_policy: Vec<RuntimeDnsPolicy>,
    /// IPv4 CIDR of the Fake-IP pool; `None` = `198.18.0.0/15`.
    pub fake_ip_range: Option<String>,
    /// Domains that get real answers instead of Fake-IPs (same pattern syntax).
    pub fake_ip_filter: Vec<String>,
}

/// One static DNS answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeHostEntry {
    pub pattern: String,
    pub ip: String,
}

/// Upstream servers for domains matching `pattern`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDnsPolicy {
    pub pattern: String,
    pub servers: Vec<String>,
}

impl Default for RuntimeDnsConfig {
    fn default() -> Self {
        Self {
            direct_servers: Vec::new(),
            proxy_servers: Vec::new(),
            fake_ip_enabled: true,
            ipv6_enabled: false,
            hosts: Vec::new(),
            nameserver_policy: Vec::new(),
            fake_ip_range: None,
            fake_ip_filter: Vec::new(),
        }
    }
}

/// Top-level compiled runtime profile stored in `shared/gen-<N>/runtime.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeProfile {
    pub generation: u64,
    pub profile_id: String,
    pub nodes: Vec<RuntimeNode>,
    pub groups: Vec<RuntimeGroup>,
    pub default_group_id: Option<String>,
    pub dns: RuntimeDnsConfig,
    /// Schema 4 (ADR-0019): per-network overrides, first match wins.
    pub network_policies: Vec<RuntimeNetworkPolicy>,
    /// Schema 5 (ADR-0024): MITM, rewrite rules and script entries; `None`
    /// when none is configured, and the data plane then builds nothing.
    pub http: Option<crate::http::HttpEngineConfig>,
    /// Schema 6 (ADR-0027): Fuse device-mesh runtime config; `None` when
    /// disabled (zero data-plane overhead).
    pub fuse: Option<crate::fuse::FuseRuntimeConfig>,
}

/// Which network a [`RuntimeNetworkPolicy`] applies to (ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMatch {
    /// Wi-Fi with exactly this SSID.
    Wifi(String),
    /// Any Wi-Fi.
    AnyWifi,
    /// Cellular data.
    Cellular,
}

/// Routing mode forced by a [`RuntimeNetworkPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMode {
    /// Match rules as usual.
    Rule,
    /// Every new connection goes to this group id.
    Global(String),
    /// Every new connection goes DIRECT.
    Direct,
}

/// One per-network override compiled into `runtime.bin` (ADR-0019).
/// Group and node ids are resolved at compile time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNetworkPolicy {
    /// Display name, used in the decision trace and the log.
    pub name: String,
    pub matcher: NetworkMatch,
    /// `None` = keep the current mode.
    pub mode: Option<NetworkMode>,
    /// `(group_id, node_id)` selections laid over the manual ones.
    pub selections: Vec<(String, String)>,
}

/// Schema 3 layout, decoded only to read an old `runtime.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RuntimeProfileV3 {
    pub generation: u64,
    pub profile_id: String,
    pub nodes: Vec<RuntimeNode>,
    pub groups: Vec<RuntimeGroup>,
    pub default_group_id: Option<String>,
    pub dns: RuntimeDnsConfig,
}

impl From<RuntimeProfileV3> for RuntimeProfile {
    fn from(v: RuntimeProfileV3) -> Self {
        Self {
            generation: v.generation,
            profile_id: v.profile_id,
            nodes: v.nodes,
            groups: v.groups,
            default_group_id: v.default_group_id,
            dns: v.dns,
            network_policies: Vec::new(),
            http: None,
            fuse: None,
        }
    }
}

/// Schema 4 layout, decoded only to read an old `runtime.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RuntimeProfileV4 {
    pub generation: u64,
    pub profile_id: String,
    pub nodes: Vec<RuntimeNode>,
    pub groups: Vec<RuntimeGroup>,
    pub default_group_id: Option<String>,
    pub dns: RuntimeDnsConfig,
    pub network_policies: Vec<RuntimeNetworkPolicy>,
}

impl From<RuntimeProfileV4> for RuntimeProfile {
    fn from(v: RuntimeProfileV4) -> Self {
        Self {
            generation: v.generation,
            profile_id: v.profile_id,
            nodes: v.nodes,
            groups: v.groups,
            default_group_id: v.default_group_id,
            dns: v.dns,
            network_policies: v.network_policies,
            http: None,
            fuse: None,
        }
    }
}

/// Schema 5 layout, decoded only to read an old `runtime.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RuntimeProfileV5 {
    pub generation: u64,
    pub profile_id: String,
    pub nodes: Vec<RuntimeNode>,
    pub groups: Vec<RuntimeGroup>,
    pub default_group_id: Option<String>,
    pub dns: RuntimeDnsConfig,
    pub network_policies: Vec<RuntimeNetworkPolicy>,
    pub http: Option<crate::http::HttpEngineConfig>,
}

impl From<RuntimeProfileV5> for RuntimeProfile {
    fn from(v: RuntimeProfileV5) -> Self {
        Self {
            generation: v.generation,
            profile_id: v.profile_id,
            nodes: v.nodes,
            groups: v.groups,
            default_group_id: v.default_group_id,
            dns: v.dns,
            network_policies: v.network_policies,
            http: v.http,
            fuse: None,
        }
    }
}

/// Persisted manual node selection stored in `shared/state/selection.bin` (SPEC §5.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionState {
    pub generation: u64,
    /// `(group_id, node_id)` pairs selected manually by the user.
    pub selections: Vec<(String, String)>,
}

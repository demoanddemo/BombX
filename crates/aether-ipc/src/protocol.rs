//! IPC protocol message definitions (`docs/IPC_PROTOCOL.md` §3).
//!
//! `aether-ipc` MUST NOT depend on `aether-facade`; the facade maps between
//! these wire types and public FFI view types.

use serde::{Deserialize, Serialize};

/// Frame sent from the control plane (UI) to the data plane (tunnel/daemon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientFrame {
    Request { id: u32, body: IpcRequest },
}

/// Control-plane requests to the data plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcRequest {
    Ping {
        seq: u64,
    },
    /// Read `shared/current`; its generation MUST equal `generation` (SPEC §5.7).
    ReloadRuntime {
        generation: u64,
    },
    SelectNode {
        group_id: String,
        node_id: String,
    },
    TriggerProbe {
        group_id: Option<String>,
    },
    /// `snapshot_limit` MUST be <= `SNAPSHOT_LIMIT_MAX`.
    SubscribeTelemetry {
        include_connections: bool,
        snapshot_limit: u16,
    },
    UnsubscribeTelemetry,
    GetHealthSnapshot,
    /// Decision trace of one connection from the data-plane decision log (ADR-0015).
    GetConnectionTrace {
        conn_id: u64,
    },
    /// Most recent decision-log entries, oldest first; `limit` MUST be <= `SNAPSHOT_LIMIT_MAX`.
    GetRecentConnections {
        limit: u16,
    },
    /// v1.4 (ADR-0017): smart group state; `None` = every smart group.
    GetSmartStatus {
        group_id: Option<String>,
    },
    /// v1.4: statistics of one node for `site` (`None` = node-wide).
    GetNodeStats {
        node_id: String,
        site: Option<String>,
    },
    /// v1.4: probe one node now (manual test; not limited by the scheduler).
    ProbeNode {
        node_id: String,
        test_url: Option<String>,
    },
    /// v1.5 (ADR-0022): most recent requests through the HTTP engine, oldest
    /// first; at most the data plane's record capacity.
    GetHttpRecords {
        limit: u16,
    },
    /// v1.5: CA loaded, active host count, temporary bypasses.
    GetMitmStatus,
    /// v1.5: ends one host's temporary bypass; `None` = all of them.
    ClearMitmBypass {
        host: Option<String>,
    },
    /// v1.5 (ADR-0023): manually run a named script (typically cron) now.
    RunScriptNow {
        script_name: String,
    },
    /// v1.5 (ADR-0024): list stored script keys (names + byte lengths only, never values).
    ListScriptStoreKeys {
        script_name: Option<String>,
    },
    /// v1.5: clear one script's store partition, or `None` = clear everything.
    ClearScriptStore {
        script_name: Option<String>,
    },
    /// v1.6 (ADR-0027): live status of all Fuse device-mesh peers.
    GetFuseStatus,
    /// v1.6 (ADR-0027): actively probe one Fuse peer and report path + RTT.
    FusePing {
        device_id: String,
    },
    /// v1.7 (ADR-0027 amendment): this device's own public Fuse candidate
    /// endpoints (STUN-mapped IPv4/IPv6 plus the IPv6 bound port), used by the
    /// control plane to fill the signed signaling record's `wan_endpoints`.
    GetFuseSelfEndpoints,
}

/// Frame sent from the data plane to the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerFrame {
    Response {
        id: u32,
        body: IpcResponse,
    },
    Event {
        event: IpcEvent,
    },
    Error {
        id: Option<u32>,
        code: IpcErrorCode,
        /// Redacted human-readable detail (never includes credentials).
        message: String,
    },
}

/// Responses to a [`ClientFrame::Request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcResponse {
    Pong {
        seq: u64,
    },
    Ack,
    ReloadDone {
        generation: u64,
    },
    HealthSnapshot {
        nodes: Vec<NodeHealthSnapshot>,
    },
    /// `None` when the connection already left the decision log.
    ConnectionTrace {
        trace: Option<Box<IpcConnectionTrace>>,
    },
    RecentConnections {
        traces: Vec<IpcConnectionTrace>,
    },
    /// v1.4.
    SmartStatus {
        groups: Vec<IpcSmartGroupStatus>,
    },
    /// v1.4; `None` when the node is unknown to the data plane.
    NodeStats {
        stats: Option<IpcSmartNodeStats>,
    },
    /// v1.4; `None` latencies = that measurement failed.
    ProbeResult {
        node_id: String,
        handshake_ms: Option<u32>,
        full_ms: Option<u32>,
    },
    /// v1.5.
    HttpRecords {
        records: Vec<IpcHttpRecord>,
    },
    /// v1.5.
    MitmStatus {
        status: IpcMitmStatus,
    },
    /// v1.5: reply to `RunScriptNow`.
    ScriptRun {
        result: IpcScriptRunResult,
    },
    /// v1.5: reply to `ListScriptStoreKeys` (keys + byte sizes only).
    ScriptStoreKeys {
        entries: Vec<IpcScriptStoreKey>,
    },
    /// v1.6 (ADR-0027): reply to `GetFuseStatus`.
    FuseStatus {
        peers: Vec<IpcFusePeerStatus>,
    },
    /// v1.6 (ADR-0027): reply to `FusePing`.
    FusePong {
        device_id: String,
        /// `"lan"` / `"p2p"` / `"relay"` / `"offline"`.
        path_kind: String,
        rtt_ms: Option<u32>,
    },
    /// v1.7: reply to `GetFuseSelfEndpoints` (`ip:port` / `[ipv6]:port`,
    /// deduplicated, at most `FUSE_SELF_ENDPOINTS_MAX`; empty when Fuse is
    /// off or no probe has succeeded yet).
    FuseSelfEndpoints {
        endpoints: Vec<String>,
    },
}

/// v1.4: one smart group (spec `smart_status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcSmartGroupStatus {
    pub group_id: String,
    /// Remembered `(site key, node)` choices, at most `SMART_STATUS_CHOICES_MAX`.
    pub choices: Vec<IpcSmartChoice>,
    pub nodes: Vec<IpcSmartNodeStats>,
}

/// v1.4: the node a smart group currently uses for a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcSmartChoice {
    pub site_key: String,
    pub node_id: String,
}

/// v1.4: statistics summary of one node (spec `node_stats`). Latencies and
/// cost are whole ms, `u32::MAX` = unknown / not selectable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcSmartNodeStats {
    pub node_id: String,
    pub health: String,
    pub cost: u32,
    pub connect_ms: u32,
    pub ttfb_ms: u32,
    pub success_permille: u16,
    pub samples: u32,
    /// Unix ms of the last sample (0 = never).
    pub last_sample_ms: u64,
}

/// Aggregated, droppable telemetry pushed from the data plane (IPC_PROTOCOL §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcEvent {
    TrafficTick {
        timestamp_ms: u64,
        upload_bps: u64,
        download_bps: u64,
        total_upload_bytes: u64,
        total_download_bytes: u64,
        active_connections: u32,
        memory_footprint_bytes: u64,
        active_group_score: u8,
    },
    ConnectionBatch {
        generation: u64,
        events: Vec<IpcConnectionSummary>,
    },
    MemoryWarning {
        level: PressureLevel,
        footprint_bytes: u64,
    },
}

/// Memory pressure levels (mapped to `aether_facade::MemoryPressureLevel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PressureLevel {
    Normal,
    Warning,
    Critical,
}

/// Machine-readable IPC error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcErrorCode {
    BadRequest,
    VersionMismatch,
    GenerationNotFound,
    ValidationFailed,
    Busy,
    Internal,
}

/// Node health metrics returned by `GetHealthSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHealthSnapshot {
    pub node_id: String,
    pub score: u8,
    pub rtt_ms: Option<u32>,
    pub success_ratio_permille: u16,
}

/// Connection metadata reported by the data plane without storing rule strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcConnectionSummary {
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub host: String,
    pub dst_ip: Option<String>,
    pub dst_port: u16,
    pub is_udp: bool,
    pub dns_ms: u32,
    pub handshake_ms: u32,
    /// Matched rule priority (`None` = default action).
    pub rule_priority: Option<u32>,
    /// Outbound node IDs along the chain.
    pub outbound_chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub is_active: bool,
    pub error_reason: Option<String>,
}

/// Where the host used for rule matching came from (ADR-0015).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcHostSource {
    /// Reverse-mapped from a Fake-IP answer.
    FakeIpReverse,
    /// The app connected to a literal IP; no host was known.
    IpLiteral,
    /// Named by the client of the local HTTP / SOCKS5 inbound.
    ProxyRequest,
}

/// Which path decided the route, before or instead of the rule list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcRouteKind {
    /// Ordered rules in `rules.arule`.
    Rules,
    /// Tailscale routes / MagicDNS take precedence over rules (ADR-0011).
    Tailscale,
    /// The destination is a proxy server itself (loop guard): always DIRECT.
    ProxyServerBypass,
    /// No generation loaded yet: DIRECT.
    NoProfile,
    /// Destination is in the Fake-IP range but this tunnel never handed it
    /// out: an upstream device's Fake-IP (e.g. a soft router), DIRECT
    /// (IPC v1.3, ADR-0016).
    UpstreamFakeIp,
}

/// DNS resolve done at dial time because an IP rule could still win (ARULE_FORMAT §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResolveTrace {
    /// Best hit known before resolving (`None` = default action).
    pub candidate_priority: Option<u32>,
    pub resolved_ip: Option<String>,
    pub resolve_ms: u32,
    /// Redacted resolver error, if resolving failed.
    pub error: Option<String>,
}

/// One decision-log entry: the connection summary plus how it was decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcConnectionTrace {
    pub generation: u64,
    pub summary: IpcConnectionSummary,
    pub host_source: IpcHostSource,
    pub route_kind: IpcRouteKind,
    pub resolve: Option<IpcResolveTrace>,
    /// The primary outbound failed and a fallback node carried the connection.
    pub fallback_used: bool,
    /// v1.4 (ADR-0017): how a smart group chose the node (`None` = not a smart group).
    /// Appended struct field: app and extension must match (Q18, confirmed).
    pub smart: Option<IpcSmartTrace>,
    /// v1.5 (ADR-0022): whether the connection was decrypted, and why not.
    /// Only for destinations the HTTP configuration covers. Appended struct
    /// field: app and extension must match, as for `smart`.
    pub mitm: Option<IpcMitmTrace>,
}

/// v1.5: the MITM part of a decision record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcMitmTrace {
    pub decrypted: bool,
    pub reason: IpcMitmReason,
    /// SNI, or the Fake-IP / proxy-request domain.
    pub host: String,
}

/// v1.5: why a connection was or was not decrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcMitmReason {
    Decrypted,
    NotListed,
    /// Matched a `-host` exclusion.
    Excluded,
    NoCa,
    /// Temporarily bypassed after the client refused our certificate (Q41).
    Bypassed,
    /// The client only offered HTTP/2 (Q40).
    H2Only,
    MemoryPressure,
    /// The server's certificate failed verification; the connection was closed.
    UpstreamCertInvalid,
    /// Plaintext HTTP through the engine (port 80, local proxy).
    PlainHttp,
}

/// v1.5 (ADR-0022): one request through the HTTP engine. Metadata only: no
/// body, no `Cookie`, no `Authorization`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcHttpRecord {
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub method: String,
    /// Credentials in the query replaced, cut to the data plane's URL limit.
    pub url: String,
    /// `None` = answered by a rule without a status (dropped) or the upstream failed.
    pub status: Option<u16>,
    /// Labels of the rules that applied, in order.
    pub rewrites: Vec<String>,
    pub scripts: Vec<IpcScriptExec>,
    /// `false` = plaintext HTTP.
    pub decrypted: bool,
}

/// v1.5 (ADR-0023): one script run inside a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcScriptExec {
    pub script_name: String,
    /// `request` / `response`.
    pub phase: String,
    pub elapsed_ms: u32,
    /// `ok` / `timeout` / `error` / `skipped-pressure` / `skipped-busy` /
    /// `skipped-body` (body past `max-size` or not held).
    pub outcome: String,
    /// Redacted, at most 1 KiB.
    pub error: Option<String>,
}

/// v1.5: MITM state of the running tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcMitmStatus {
    pub ca_loaded: bool,
    /// Host entries in the current generation's MITM list (0 = MITM off).
    pub active_hosts: u32,
    /// Temporary bypasses after certificate pinning (Q41), soonest expiry first.
    pub bypass: Vec<IpcMitmBypass>,
    pub leaf_cache_len: u32,
}

/// v1.5: one temporarily bypassed host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcMitmBypass {
    pub host: String,
    pub until_ms: u64,
    pub reason: String,
}

/// v1.5 (ADR-0023): result of `RunScriptNow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcScriptRunResult {
    pub script_name: String,
    pub elapsed_ms: u32,
    pub outcome: String,
    /// Redacted `console.*` lines (each <= 1 KiB, at most 50 lines).
    pub logs: Vec<String>,
}

/// v1.5 (ADR-0024): one key in the encrypted script store (no value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcScriptStoreKey {
    pub script_name: String,
    pub key: String,
    pub bytes: u32,
}

/// v1.6 (ADR-0027): live status of one Fuse device-mesh peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcFusePeerStatus {
    pub device_id: String,
    pub display_name: String,
    /// `"lan"` / `"p2p"` / `"relay"` / `"offline"`.
    pub path_kind: String,
    pub active_endpoint: Option<String>,
    pub rtt_ms: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake_ms: u64,
}

/// v1.4: the smart-routing part of a decision record (spec S8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcSmartTrace {
    pub group_id: String,
    /// Statistics key the choice was made under (eTLD+1, service group or `*`).
    pub site_key: String,
    pub reason: IpcSmartReason,
    /// Candidates in the order they were ranked (at most `SMART_TRACE_CANDIDATES`).
    pub candidates: Vec<IpcSmartCandidate>,
    /// Node that carried the connection (`None` = every attempt failed).
    pub chosen_node: Option<String>,
    /// Failed attempts in order.
    pub retries: Vec<IpcSmartRetry>,
}

/// Why a smart group picked the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcSmartReason {
    Best,
    Pinned,
    Failover,
    OnlyAvailable,
    AllDeadFallback,
    /// Appended: a node the site has not used yet, tried once.
    Explore,
}

/// One ranked candidate. Costs and latencies are whole milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcSmartCandidate {
    pub node_id: String,
    /// `u32::MAX` = not selectable.
    pub cost: u32,
    pub latency_ms: u32,
    /// Success rate in per mille (0..=1000).
    pub success_permille: u16,
    pub samples: u32,
    /// `healthy` / `suspect` / `dead` / `probing`.
    pub health: String,
}

/// One failed attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcSmartRetry {
    pub node_id: String,
    pub phase: IpcFailPhase,
}

/// Where an attempt failed (spec S4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcFailPhase {
    Connect,
    Handshake,
    BeforeFirstByte,
    AfterFirstByte,
    UdpNoReply,
}

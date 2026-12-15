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
    Pong { seq: u64 },
    Ack,
    ReloadDone { generation: u64 },
    HealthSnapshot { nodes: Vec<NodeHealthSnapshot> },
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

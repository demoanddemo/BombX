//! Unified cross-language facade for Project Aether.
//!
//! **This file is the authoritative API contract.** `docs/FACADE_API.md` only
//! explains the rules and rationale; the method index in
//! `docs/generated/FACADE_INDEX.md` is generated from this file by
//! `scripts/gen_facade_index.py` and checked by every gate.
//!
//! All public types MUST stay within the common subset supported by both
//! `uniffi` (Swift / Kotlin) and `flutter_rust_bridge` v2 (Dart):
//! - Scalars: `bool`, `u8`, `u16`, `u32`, `u64`, `i32`, `f32`, `f64` (never `usize` / `isize`)
//! - Owned `String`, `Vec<T>`, `Option<T>`, `Result<T, AetherError>`
//! - Flat structs and enums whose variants are unit or have *named* fields
//!   (no tuple variants, no generics, no lifetimes)
//!
//! Milestone 0 proves this mechanically: both binding generators must accept
//! every public item here (`scripts/build_flutter_bindings.sh --check` and the
//! UniFFI build in `scripts/build_apple_xcframework.sh`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Shared Error Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    InvalidArgument,
    StorageError,
    ParseFailed,
    CircularDetour,
    CompileFailed,
    IpcDisconnected,
    IpcTimeout,
    /// Peer speaks a different IPC protocol version (docs/IPC_PROTOCOL.md §2).
    IpcProtocolMismatch,
    EngineStartFailed,
    MemoryLimitExceeded,
    SyncCryptoFailed,
    InternalError,
}

#[derive(Debug, Clone, Error, Serialize, Deserialize)]
#[error("[{code:?}] {message}")]
pub struct AetherError {
    pub code: ErrorCode,
    /// Already redacted; safe to show and to log.
    pub message: String,
    /// UI shows a retry affordance when true, a blocking notice when false.
    pub recoverable: bool,
}

impl AetherError {
    pub fn new(code: ErrorCode, message: impl Into<String>, recoverable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            recoverable,
        }
    }

    /// Standard error for facade methods whose milestone has not landed yet.
    #[cfg(feature = "control-plane")]
    fn not_yet(milestone: &str, what: &str) -> Self {
        Self::new(
            ErrorCode::InternalError,
            format!("{milestone} TODO: {what}"),
            false,
        )
    }
}

// ---------------------------------------------------------------------------
// Shared View & Telemetry Types (UniFFI + FRB Safe)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyProtocol {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupStrategy {
    Manual,
    SmartAuto,
    Fallback,
    LoadBalance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleMatchKind {
    DomainExact,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    ProcessName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    ProxyGroup { group_id: String },
    Direct,
    Reject,
    RejectDrop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryPressureLevel {
    Normal,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportKind {
    Tcp,
    Udp,
}

/// Which list inside the source document a warning refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WarningScope {
    Node,
    Group,
    Rule,
}

/// Machine-readable reason for skipping a single entry during import.
/// Tests and `test-fixtures/subscriptions/manifest.json` assert on these codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParseWarningCode {
    UnknownScheme,
    MissingField,
    InvalidPort,
    InvalidAddress,
    InvalidBase64,
    InvalidJson,
    UnsupportedOption,
    DuplicateNode,
    UnknownDetourTarget,
    /// A proxy group lists a member that does not exist; the member is dropped.
    UnknownGroupMember,
    MalformedRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseWarning {
    pub scope: WarningScope,
    /// 0-based index of the entry in its source list (definition per format:
    /// docs/SPEC.md §5.1 "Warning index").
    pub index: u32,
    pub raw_name: Option<String>,
    pub code: ParseWarningCode,
    /// Human-readable detail; MUST be redacted (no credentials).
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportReport {
    pub profile_id: String,
    pub imported_nodes: u32,
    pub imported_groups: u32,
    pub imported_rules: u32,
    pub warnings: Vec<ParseWarning>,
}

/// Machine-readable reason a rule was skipped or altered at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompileWarningCode {
    /// e.g. DST-PORT, AND/OR/NOT, PROCESS-NAME on iOS (docs/ARULE_FORMAT.md §5).
    UnsupportedRuleType,
    /// e.g. geosite `regexp:` entries.
    UnsupportedMatcher,
    /// Rule appears after MATCH/FINAL and can never fire.
    DeadRuleAfterMatch,
    /// Target policy group does not exist.
    UnknownTarget,
    /// GEOIP / GEOSITE data not available; rule skipped.
    GeoDataUnavailable,
    /// RULE-SET resolved to zero entries.
    EmptyRuleSet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileWarning {
    /// Priority (0-based position) of the top-level source rule.
    pub rule_index: u32,
    pub code: CompileWarningCode,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileSummary {
    /// Generation number of the published `shared/gen-*` directory (SPEC §5.7).
    pub generation: u64,
    pub runtime_bytes: u64,
    pub rule_blob_bytes: u64,
    pub rule_count: u32,
    pub compile_ms: u32,
    pub warnings: Vec<CompileWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeView {
    pub id: String,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub server: String,
    pub port: u16,
    pub region_tag: Option<String>,
    pub detour_node_id: Option<String>,
    pub health_score: u8,
    pub rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupView {
    pub id: String,
    pub name: String,
    pub strategy: GroupStrategy,
    pub active_node_id: Option<String>,
    pub member_ids: Vec<String>,
    pub health_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficTick {
    pub timestamp_ms: u64,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub total_upload_bytes: u64,
    pub total_download_bytes: u64,
    pub active_connections: u32,
    pub memory_footprint_bytes: u64,
    pub active_group_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSummary {
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub host: String,
    pub dst_ip: Option<String>,
    pub dst_port: u16,
    pub network: TransportKind,
    pub dns_ms: u32,
    pub handshake_ms: u32,
    /// Display text of the matched rule. The data plane only reports the rule
    /// priority over IPC; the control plane resolves it to text using the
    /// profile of the same generation (docs/IPC_PROTOCOL.md §3).
    pub matched_rule: String,
    pub outbound_chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub is_active: bool,
    pub error_reason: Option<String>,
}

/// Single event type for bindings that prefer a stream over a callback
/// interface (e.g. an FRB `StreamSink<TelemetryEvent>` adapter in
/// `bindings/aether-frb`). Carries exactly what [`TelemetrySink`] receives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TelemetryEvent {
    Tick {
        tick: TrafficTick,
    },
    Connections {
        events: Vec<ConnectionSummary>,
    },
    MemoryWarning {
        level: MemoryPressureLevel,
        footprint_bytes: u64,
    },
    Disconnected {
        reason: String,
    },
}

/// Callback sink implemented by the UI layer to receive foreground telemetry.
/// UniFFI exposes it as a foreign-implemented interface; FRB adapts it to a
/// stream of [`TelemetryEvent`] inside `bindings/aether-frb`.
pub trait TelemetrySink: Send + Sync {
    fn on_traffic_tick(&self, tick: TrafficTick);
    fn on_connections(&self, events: Vec<ConnectionSummary>);
    fn on_memory_warning(&self, level: MemoryPressureLevel, footprint_bytes: u64);
    fn on_disconnected(&self, reason: String);
}

/// Smoke-test helper for Milestone 0 cross-language binding verification.
pub fn hello_facade() -> String {
    format!("aether-facade v{}", env!("CARGO_PKG_VERSION"))
}

// ---------------------------------------------------------------------------
// Control Plane Facade (Main App: SwiftUI / Flutter)
// ---------------------------------------------------------------------------

#[cfg(feature = "control-plane")]
#[allow(dead_code)] // fields are wired in Milestones 1–3
pub struct ControlPlaneFacade {
    data_dir: String,
    shared_dir: String,
    ipc_endpoint: String,
}

#[cfg(feature = "control-plane")]
impl ControlPlaneFacade {
    /// Open SQLite, migrate schema, prepare `shared_dir` (SPEC §5.7 layout).
    pub fn init(
        data_dir: String,
        shared_dir: String,
        ipc_endpoint: String,
    ) -> Result<Self, AetherError> {
        if data_dir.is_empty() || shared_dir.is_empty() || ipc_endpoint.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "data_dir, shared_dir, and ipc_endpoint must not be empty",
                false,
            ));
        }
        Ok(Self {
            data_dir,
            shared_dir,
            ipc_endpoint,
        })
    }

    /// Detect format, parse with per-entry fault tolerance, persist.
    pub fn import_subscription(
        &self,
        _raw_content: String,
        _source_url: Option<String>,
    ) -> Result<ImportReport, AetherError> {
        Err(AetherError::not_yet(
            "Milestone 1",
            "wire aether-ir subscription parser",
        ))
    }

    pub fn list_nodes(&self, _group_id: Option<String>) -> Result<Vec<NodeView>, AetherError> {
        Ok(Vec::new())
    }

    pub fn list_groups(&self) -> Result<Vec<GroupView>, AetherError> {
        Ok(Vec::new())
    }

    /// Persist the manual selection (SQLite + `shared/state/selection.bin`)
    /// and notify the data plane over IPC (SPEC §5.8 state ownership).
    pub fn select_node(&self, _group_id: String, _node_id: String) -> Result<(), AetherError> {
        Err(AetherError::not_yet(
            "Milestone 2a",
            "persist selection and send IPC SelectNode",
        ))
    }

    /// Set or clear a detour; runs cycle detection before persisting.
    /// Takes effect after the next `compile_and_activate`.
    pub fn set_detour(
        &self,
        _node_id: String,
        _detour_node_id: Option<String>,
    ) -> Result<(), AetherError> {
        Err(AetherError::not_yet(
            "Milestone 1",
            "detour graph validation and persistence",
        ))
    }

    /// Compile `runtime.bin` + `rules.arule` into a new generation directory,
    /// publish it atomically, and ask the data plane to reload (SPEC §5.7).
    pub fn compile_and_activate(&self, _profile_id: String) -> Result<CompileSummary, AetherError> {
        Err(AetherError::not_yet(
            "Milestone 1",
            "wire runtime.bin + rules.arule compiler",
        ))
    }

    /// Add a rule to the user override layer from an Inspector connection,
    /// recompile and hot-reload.
    pub fn create_rule_from_connection(
        &self,
        _conn_id: u64,
        _match_kind: RuleMatchKind,
        _action: RuleAction,
    ) -> Result<String, AetherError> {
        Err(AetherError::not_yet(
            "Milestone 3",
            "wire Inspector one-click rule creation",
        ))
    }

    pub fn trigger_health_probe(&self, _group_id: Option<String>) -> Result<(), AetherError> {
        Err(AetherError::not_yet("Milestone 3", "send IPC TriggerProbe"))
    }

    /// One subscription per IPC connection; returns a token for unsubscribe.
    pub fn subscribe_telemetry(&self, _sink: Box<dyn TelemetrySink>) -> Result<u64, AetherError> {
        Err(AetherError::new(
            ErrorCode::InternalError,
            "Milestone 2a TODO: wire IPC telemetry stream",
            true,
        ))
    }

    /// MUST be called when the app goes to background; closes the socket.
    pub fn unsubscribe_telemetry(&self, _token: u64) -> Result<(), AetherError> {
        Ok(())
    }

    pub fn export_redacted_diagnostics(&self) -> Result<String, AetherError> {
        Err(AetherError::not_yet(
            "Milestone 3",
            "LogRedactor diagnostics export",
        ))
    }
}

// ---------------------------------------------------------------------------
// Data Plane Facade (iOS PacketTunnel / Android :vpn / Windows & Linux Daemon)
// ---------------------------------------------------------------------------

#[cfg(feature = "data-plane")]
#[allow(dead_code)] // fields are wired in Milestone 2a
pub struct DataPlaneFacade {
    shared_dir: String,
    ipc_endpoint: String,
}

#[cfg(feature = "data-plane")]
impl DataPlaneFacade {
    /// Start the constrained tokio runtime, load the generation named by
    /// `shared/current`, start the IPC server.
    pub fn start_with_tun_fd(
        tun_fd: i32,
        shared_dir: String,
        ipc_endpoint: String,
        _is_mobile_constrained: bool,
    ) -> Result<Self, AetherError> {
        if tun_fd < 0 {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "tun_fd must be a valid non-negative file descriptor",
                false,
            ));
        }
        Ok(Self {
            shared_dir,
            ipc_endpoint,
        })
    }

    /// Re-read `shared/current` and atomically switch to that generation
    /// without interrupting existing connections. Returns the generation now
    /// in use.
    pub fn reload_runtime(&self) -> Result<u64, AetherError> {
        Err(AetherError::new(
            ErrorCode::InternalError,
            "Milestone 2a TODO: wire generation switch (SPEC §5.7)",
            true,
        ))
    }

    pub fn notify_network_changed(
        &self,
        _interface_name: String,
        _is_cellular: bool,
        _mtu: u32,
    ) -> Result<(), AetherError> {
        Ok(())
    }

    pub fn notify_power_state(&self, _is_screen_on: bool, _is_low_power_mode: bool) {}

    pub fn notify_memory_pressure(&self, _level: MemoryPressureLevel) {}

    pub fn stop(&self) -> Result<(), AetherError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn hello_facade_reports_version() {
        assert!(hello_facade().starts_with("aether-facade v"));
    }

    #[cfg(feature = "control-plane")]
    #[test]
    fn control_plane_init_rejects_empty_paths() {
        let err = ControlPlaneFacade::init(String::new(), "s".into(), "i".into())
            .err()
            .expect("empty data_dir must be rejected");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(!err.recoverable);
    }

    #[cfg(feature = "data-plane")]
    #[test]
    fn data_plane_rejects_negative_fd() {
        let err = DataPlaneFacade::start_with_tun_fd(-1, "s".into(), "i".into(), true)
            .err()
            .expect("negative fd must be rejected");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }
}

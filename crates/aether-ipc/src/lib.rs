//! Local IPC transport: `[u32 BE length][u8 version][postcard payload]`.
//!
//! The constants below are normative and mirror `docs/IPC_PROTOCOL.md`.
//! Crate rules: `crates/aether-ipc/AGENTS.md`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

pub mod codec;
pub mod protocol;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "server")]
pub mod server;

pub use codec::{
    IpcCodecError, decode_frame_from_slice, encode_frame, encode_frame_with_version, read_frame,
    write_frame,
};
pub use protocol::{
    ClientFrame, IpcConnectionSummary, IpcConnectionTrace, IpcErrorCode, IpcEvent, IpcFailPhase,
    IpcFusePeerStatus, IpcHostSource, IpcHttpRecord, IpcMitmBypass, IpcMitmReason, IpcMitmStatus,
    IpcMitmTrace, IpcRequest, IpcResolveTrace, IpcResponse, IpcRouteKind, IpcScriptExec,
    IpcScriptRunResult, IpcScriptStoreKey, IpcSmartCandidate, IpcSmartChoice, IpcSmartGroupStatus,
    IpcSmartNodeStats, IpcSmartReason, IpcSmartRetry, IpcSmartTrace, NodeHealthSnapshot,
    PressureLevel, ServerFrame,
};

/// Wire protocol version carried in byte 4 of every frame.
pub const PROTOCOL_VERSION: u8 = 1;

/// Bytes before the postcard payload: 4 (length) + 1 (version).
pub const FRAME_HEADER_LEN: usize = 5;

/// Upper bound for the length field, which counts the version byte plus the
/// postcard payload (i.e. everything after the 4-byte length prefix).
pub const MAX_FRAME_LEN: u32 = 256 * 1024;

/// Server -> client telemetry queue depth; when full, the oldest telemetry
/// frame is dropped. Never blocks the forwarding path.
pub const TELEMETRY_QUEUE_FRAMES: usize = 16;

/// Most site choices per group in a `SmartStatus` response (keeps frames
/// well under `MAX_FRAME_LEN`).
pub const SMART_STATUS_CHOICES_MAX: usize = 200;

/// Upper bound for `SubscribeTelemetry.snapshot_limit`.
pub const SNAPSHOT_LIMIT_MAX: u16 = 500;

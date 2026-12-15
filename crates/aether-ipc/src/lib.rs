//! Local IPC transport: `[u32 BE length][u8 version][postcard payload]`.
//!
//! The constants below are normative and mirror `docs/IPC_PROTOCOL.md`.
//! Crate rules: `crates/aether-ipc/AGENTS.md`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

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

/// Upper bound for `SubscribeTelemetry.snapshot_limit`.
pub const SNAPSHOT_LIMIT_MAX: u16 = 500;

#[cfg(feature = "client")]
pub mod client {
    //! IPC client used by the control plane (Milestone 2a).
}

#[cfg(feature = "server")]
pub mod server {
    //! IPC server hosted by the data plane (Milestone 2a).
}

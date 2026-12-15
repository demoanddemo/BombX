//! Data-plane engine error types.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("failed building tokio runtime: {0}")]
    RuntimeBuild(String),

    #[error("invalid shared/current pointer: {0}")]
    InvalidCurrentPointer(String),

    #[error("runtime.bin decode error: {0}")]
    RuntimeDecode(#[from] aether_runtime::RuntimeError),

    #[error("rules.arule load error: {0}")]
    RulesLoad(#[from] aether_rules::AruleError),

    #[error("generation mismatch: expected {expected}, found {found}")]
    GenerationMismatch { expected: u64, found: u64 },

    #[error("detour cycle detected at node '{0}'")]
    DetourCycle(String),

    #[error("detour target '{0}' not found")]
    DetourTargetMissing(String),

    #[error("outbound dial failed: {0}")]
    OutboundFailed(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

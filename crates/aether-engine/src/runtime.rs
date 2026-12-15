//! Constrained tokio runtime builder for mobile tunnels (SPEC §5.3.1).

use tokio::runtime::{Builder, Runtime};

use crate::{EngineError, limits};

/// Builds the data-plane tokio runtime.
///
/// When `is_mobile_constrained` is true (iOS PacketTunnel / Android `:vpn`),
/// worker threads and thread stack size are strictly bound to
/// [`limits::WORKER_THREADS`] and [`limits::THREAD_STACK_SIZE`].
pub fn build_tokio_runtime(is_mobile_constrained: bool) -> Result<Runtime, EngineError> {
    let mut builder = Builder::new_multi_thread();
    builder.enable_all();
    if is_mobile_constrained {
        builder
            .worker_threads(limits::WORKER_THREADS)
            .thread_stack_size(limits::THREAD_STACK_SIZE)
            .thread_name("aether-tunnel");
    } else {
        builder.thread_name("aether-engine");
    }
    builder
        .build()
        .map_err(|e| EngineError::RuntimeBuild(e.to_string()))
}

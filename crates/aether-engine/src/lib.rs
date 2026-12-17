//! Async data plane (data-plane only).
//!
//! Crate rules: `crates/aether-engine/AGENTS.md`.

#![deny(unsafe_code)]

pub mod anytls;
pub mod dns;
pub mod error;
pub mod generation;
pub mod hysteria2;
pub mod inbound;
pub mod outbound;
pub mod proxy_basic;
pub mod rewrite;
pub mod ring;
pub mod route;
pub mod runtime;
pub mod smart_router;
pub mod ss2022;
pub mod tailscale;
pub mod trace;
pub mod transport;
pub mod trojan;
pub mod tuic;
pub mod tun;
pub mod vless;
pub mod vmess;
pub mod wireguard;

pub use error::EngineError;
pub use generation::{GenerationStore, LoadedGeneration, SelectionStore, load_generation_from_dir};
pub use outbound::{
    AsyncStream, BoxedStream, DirectOutbound, Outbound, OutboundRegistry, TargetAddr,
    UdpOutboundSocket,
};
pub use ring::ConnectionRing;
pub use runtime::build_tokio_runtime;
pub use trace::DecisionLog;

/// Resource limits. These constants are the single source of truth for the
/// design values quoted in `docs/SPEC.md` §5.3; tests and code MUST reference
/// them instead of repeating literals.
pub mod limits {
    /// tokio worker threads on mobile-constrained targets.
    pub const WORKER_THREADS: usize = 2;
    /// tokio worker thread stack size on mobile-constrained targets.
    pub const THREAD_STACK_SIZE: usize = 512 * 1024;
    /// Connection summaries kept for the Inspector.
    pub const CONNECTION_RING_CAPACITY: usize = 500;
    /// Routing decisions kept for the rule debugger's decision chain (ADR-0015);
    /// about 400 B each.
    pub const DECISION_LOG_CAPACITY: usize = 256;
    /// UDP NAT LRU capacity.
    pub const UDP_NAT_CAPACITY: usize = 2048;
    /// UDP NAT idle timeout.
    pub const UDP_NAT_IDLE_SECS: u64 = 60;
    /// Fake-IP bidirectional LRU capacity.
    pub const FAKE_IP_CAPACITY: usize = 16_384;
    /// Per-connection TCP buffer, normal.
    pub const TCP_BUFFER_DEFAULT: usize = 32 * 1024;
    /// Per-connection TCP buffer under memory pressure.
    pub const TCP_BUFFER_CONSTRAINED: usize = 16 * 1024;
    /// Upper bound for resolving a host when a resolving IP rule could still win
    /// (ARULE_FORMAT §4.2 `NeedResolve`); on timeout the first-stage hit stands.
    pub const RULE_RESOLVE_TIMEOUT_MS: u64 = 2_000;
    /// Failover dial timeout for connections routed after a rule-time resolve.
    pub const RULE_FALLBACK_DIAL_TIMEOUT_MS: u64 = 5_000;

    // HTTP/2 transports (gRPC / H2, ADR-0013). Tightened for the iOS tunnel
    // instead of the `h2` defaults: received-but-unread data per connection
    // is bounded by `H2_CONN_WINDOW`.
    /// Initial per-stream receive window.
    pub const H2_STREAM_WINDOW: u32 = 128 * 1024;
    /// Initial per-connection receive window.
    pub const H2_CONN_WINDOW: u32 = 1024 * 1024;
    /// Largest HTTP/2 frame we accept (the RFC 9113 minimum).
    pub const H2_MAX_FRAME: u32 = 16 * 1024;
    /// Data buffered for sending per stream before writes wait.
    pub const H2_MAX_SEND_BUFFER: usize = 64 * 1024;
    /// Streams opened on one pooled connection before another is dialled.
    pub const H2_MAX_CONCURRENT_STREAMS: usize = 32;
    /// Pooled connections per node + TLS parameters.
    pub const H2_MAX_CONNS_PER_NODE: usize = 4;
    /// A pooled connection with no open stream for this long is closed.
    pub const H2_IDLE_CLOSE_SECS: u64 = 60;
    /// Upper bound for TCP + TLS + HTTP/2 handshake of a pooled connection.
    pub const H2_CONNECT_TIMEOUT_MS: u64 = 10_000;
}

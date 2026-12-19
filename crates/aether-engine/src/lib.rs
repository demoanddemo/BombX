//! Async data plane (data-plane only).
//!
//! Crate rules: `crates/aether-engine/AGENTS.md`.

#![deny(unsafe_code)]

pub mod anytls;
pub mod dns;
pub mod error;
pub mod fuse;
pub mod generation;
pub mod http;
pub mod hysteria2;
pub mod inbound;
pub mod logfile;
pub mod mitm;
pub mod nethistory;
pub mod netpolicy;
pub mod outbound;
pub mod proxy_basic;
pub mod rewrite;
pub mod ring;
pub mod route;
pub mod runtime;
pub mod scripting;
pub mod smart;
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
    /// Encoded size budget for one `RecentConnections` answer: well under
    /// `aether_ipc::MAX_FRAME_LEN` (256 KiB), so a full log of long host and
    /// node names never makes the frame too large to send. Oldest entries are
    /// left out first.
    pub const DECISION_LOG_RESPONSE_BYTES_MAX: usize = 192 * 1024;
    // Persistent log (ADR-0020, Q27 / Q28).
    /// Log lines buffered in memory before a write.
    pub const LOG_BUFFER_BYTES: usize = 64 * 1024;
    /// Buffered log lines are written at least this often.
    pub const LOG_FLUSH_SECS: u64 = 5;
    /// All day files together; the oldest go first.
    pub const LOG_TOTAL_MAX_BYTES: u64 = 20 * 1024 * 1024;
    /// Days kept when the user has not chosen (1 / 3 / 7).
    pub const LOG_DEFAULT_RETENTION_DAYS: u32 = 3;
    /// Wi-Fi networks kept in `state/network_history.json` (Q34).
    pub const NET_HISTORY_MAX_WIFI: usize = 32;
    /// Network / policy events kept in `state/network_history.json`.
    pub const NET_HISTORY_MAX_EVENTS: usize = 100;
    // Tailscale direct path (ADR-0021).
    /// Candidate endpoints remembered per peer.
    pub const TS_MAX_CANDIDATES: usize = 16;
    /// Every candidate is pinged this often (also while on a direct path).
    pub const TS_PROBE_INTERVAL_SECS: u64 = 10;
    /// A ping without a pong after this long counts as missed.
    pub const TS_PING_TIMEOUT_SECS: u64 = 5;
    /// Missed pings in a row on the current path before falling back to DERP.
    pub const TS_MAX_MISSED_PINGS: u8 = 3;
    /// No pong or inbound packet on the direct path for this long: back to DERP.
    pub const TS_DIRECT_IDLE_SECS: u64 = 20;
    /// A path must be at least this much faster (fraction) to replace the current one ...
    pub const TS_SWITCH_GAIN: f64 = 0.2;
    /// ... on this many consecutive probes.
    pub const TS_SWITCH_STREAK: u8 = 2;
    /// UDP flows open at once through one peer tunnel.
    pub const TS_MAX_UDP_FLOWS: usize = 64;
    // Fuse device mesh (M4.16, ADR-0027).
    /// Maximum candidate endpoints tracked per Fuse peer.
    pub const FUSE_MAX_CANDIDATES: usize = 16;
    /// Active Disco probe interval while traffic is flowing.
    pub const FUSE_PROBE_INTERVAL_SECS: u64 = 10;
    /// Disco ping timeout before counting as missed.
    pub const FUSE_PING_TIMEOUT_SECS: u64 = 4;
    /// Consecutive missed pings before demoting the active direct path.
    pub const FUSE_MAX_MISSED_PINGS: u8 = 3;
    /// Idle window after which Disco probing pauses completely (ADR-0027 §4).
    pub const FUSE_IDLE_ZERO_PROBE_SECS: u64 = 60;
    /// Minimum RTT improvement fraction required to switch within the same tier.
    pub const FUSE_SWITCH_GAIN: f64 = 0.2;
    /// Consecutive faster probes required before switching within the same tier.
    pub const FUSE_SWITCH_STREAK: u8 = 2;
    /// STUN servers for Fuse own public endpoints, tried in order (Q53).
    pub const FUSE_STUN_SERVERS: &[(&str, u16)] =
        &[("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)];
    /// Periodic STUN refresh while the tunnel is active (also on start, wake and
    /// network change).
    pub const FUSE_STUN_REFRESH_SECS: u64 = 300;
    /// Wait for a STUN response before trying the next server.
    pub const FUSE_STUN_TIMEOUT_MS: u64 = 1500;
    /// DNS resolution timeout for a STUN server name.
    pub const FUSE_STUN_RESOLVE_TIMEOUT_SECS: u64 = 2;
    /// Most own endpoints reported over IPC `GetFuseSelfEndpoints` (v1.7).
    pub const FUSE_SELF_ENDPOINTS_MAX: usize = 8;
    /// Hole-punch burst after a peer's endpoints change or the network changes.
    pub const FUSE_PUNCH_BURST_SECS: u64 = 10;
    /// Disco Ping spacing inside a hole-punch burst.
    pub const FUSE_PUNCH_BURST_INTERVAL_MS: u64 = 500;
    /// Host: background Disco Ping to every known peer candidate (keeps the
    /// home router's pinhole ready for a phone that starts sending).
    pub const FUSE_HOST_PUNCH_INTERVAL_SECS: u64 = 20;
    /// Keepalive on a confirmed direct P2P path so NAT / firewall state stays open.
    /// Host keeps a peer's endpoint while packets keep arriving from it;
    /// Disco from another address takes over only after this much quiet.
    pub const FUSE_HOST_ENDPOINT_QUIET_SECS: u64 = 10;
    pub const FUSE_PINHOLE_KEEPALIVE_SECS: u64 = 25;
    /// A confirmed direct endpoint counts as live this long after its last packet.
    pub const FUSE_DIRECT_FRESH_SECS: u64 = 120;
    /// Client WireGuard packets held while no path is known yet (first handshake).
    pub const FUSE_HELD_WG_PACKETS_MAX: usize = 8;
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

    // --- Smart routing (docs/prd/smart-routing.md, ADR-0017). All are the
    // spec's suggested defaults; per-group overrides come from `runtime.bin`.
    /// Smoothing factor of the latency EWMAs.
    pub const SMART_EWMA_ALPHA: f64 = 0.2;
    /// Half-life of node x site success / failure counts.
    pub const SMART_SITE_HALF_LIFE_MS: u64 = 10 * 60 * 1000;
    /// Half-life of node-wide success / failure counts.
    pub const SMART_NODE_HALF_LIFE_MS: u64 = 30 * 60 * 1000;
    /// Node x site entries kept (about 2,000 sites x 20 nodes); least recently used go first.
    pub const SMART_MAX_SITE_ENTRIES: usize = 40_000;
    /// Site samples at which site and node-wide figures weigh the same.
    pub const SMART_SHRINK_K: f64 = 5.0;
    /// Assumed latency of a node with no samples (provisional, Q17).
    pub const SMART_UNKNOWN_LATENCY_MS: f64 = 800.0;
    /// Cost of a failure, turning success rate into milliseconds.
    pub const SMART_FAILURE_PENALTY_MS: f64 = 3000.0;
    /// A candidate must be this much cheaper than the current node to replace it.
    pub const SMART_SWITCH_THRESHOLD: f64 = 0.2;
    /// One in this many ordinary selections tries a healthy node that has
    /// no samples for the site yet (exploration; owner approved
    /// 2026-12-17). The site's remembered choice does not change because of it.
    pub const SMART_EXPLORE_EVERY: u64 = 20;
    /// Explorations awaiting their result, kept so a success does not
    /// become the site's choice.
    pub const SMART_EXPLORE_PENDING_MAX: usize = 16;
    /// A node is explored for a site until it has this many samples there.
    pub const SMART_EXPLORE_SAMPLES: u32 = 10;
    /// Minimum stay on a node for one site after a switch (unless it fails).
    pub const SMART_MIN_DWELL_MS: u64 = 60_000;
    /// Retries on other nodes for one connection.
    pub const SMART_MAX_RETRIES: u8 = 2;
    /// Client bytes kept for replay until the remote's first byte.
    pub const SMART_REPLAY_BUFFER_BYTES: usize = 16 * 1024;
    /// Adaptive connect timeout bounds (3 x recent p95).
    pub const SMART_CONNECT_TIMEOUT_MIN_MS: u64 = 1500;
    pub const SMART_CONNECT_TIMEOUT_MAX_MS: u64 = 5000;
    /// Node marked dead after this many node failures on 2+ sites within the window.
    pub const SMART_DEAD_FAILS: usize = 3;
    pub const SMART_DEAD_MIN_SITES: usize = 2;
    pub const SMART_DEAD_WINDOW_MS: u64 = 30_000;
    /// Recovery probe backoff: first wait, doubled per failed probe, capped.
    pub const SMART_BACKOFF_BASE_MS: u64 = 30_000;
    pub const SMART_BACKOFF_MAX_MS: u64 = 30 * 60 * 1000;
    /// Active probe rounds per group: at most one per period, on Wi-Fi / cellular.
    pub const SMART_PROBE_ROUND_WIFI_MS: u64 = 10 * 60 * 1000;
    pub const SMART_PROBE_ROUND_CELL_MS: u64 = 30 * 60 * 1000;
    /// A node with no sample for this long counts as stale.
    pub const SMART_STALE_MS: u64 = 10 * 60 * 1000;
    /// Stale candidates probed per round.
    pub const SMART_PROBE_TOP_N: usize = 5;
    /// No active probing once user traffic has been quiet this long.
    pub const SMART_IDLE_STOP_MS: u64 = 2 * 60 * 1000;
    /// Stats written to disk at most this often.
    pub const SMART_STATS_FLUSH_MS: u64 = 5 * 60 * 1000;
    /// Flows above this size feed the throughput estimate.
    pub const SMART_THROUGHPUT_MIN_BYTES: u64 = 256 * 1024;
    /// Sites whose typical flow exceeds this add a transfer-time term.
    pub const SMART_DOWNLOAD_SITE_BYTES: f64 = 1024.0 * 1024.0;
    /// UDP flow moves to the next node after this long without a reply.
    pub const SMART_UDP_NO_REPLY_MS: u64 = 1000;
    /// Best nodes per group probed right after a network change.
    pub const SMART_NETCHANGE_PROBE_TOP: usize = 3;
    /// A wake after this long asleep is handled like a network change.
    pub const SMART_WAKE_AS_NETCHANGE_MS: u64 = 60_000;
    /// At most one failover notification per group in this period.
    /// Candidates kept in a decision record's smart part (spec S8 shows a short list).
    pub const SMART_TRACE_CANDIDATES: usize = 8;
    pub const SMART_NOTIFY_MIN_INTERVAL_MS: u64 = 10 * 60 * 1000;

    // ---- HTTPS decryption (M4.15, ADR-0022) ----
    /// Leaf certificates kept per run (LRU); emptied under memory pressure.
    pub const MITM_LEAF_CACHE: usize = 64;
    /// Validity of an issued leaf. Apple refuses TLS server certificates
    /// valid for more than 825 days; a short life also limits a leaked leaf.
    pub const MITM_LEAF_VALIDITY_DAYS: i64 = 365;
    /// How long a host that refused our certificate is passed through (Q41).
    pub const MITM_BYPASS_SECS: u64 = 3600;
    /// Refusals within the window that start a bypass (Q41).
    pub const MITM_PIN_REJECTS: u8 = 2;
    /// Window in which refusals are counted together.
    pub const MITM_PIN_WINDOW_SECS: u64 = 600;
    /// A decrypted connection closed this soon after the handshake without
    /// a single request byte counts as a refusal.
    pub const MITM_PIN_QUICK_CLOSE_MS: u64 = 2_000;
    /// Hosts tracked for refusals, bypasses and the h2-only note.
    pub const MITM_MAX_TRACKED_HOSTS: usize = 256;
    /// Time allowed for the ClientHello and each TLS handshake.
    pub const MITM_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
    /// Bytes read while looking for a complete ClientHello.
    pub const MITM_CLIENT_HELLO_MAX: usize = 64 * 1024;
    /// Buffer of the in-memory pipe between the tunnel and a MITM session.
    pub const MITM_PIPE_BUFFER: usize = TCP_BUFFER_DEFAULT;

    // HTTP/1.1 engine (M4.15 T5, ADR-0022).
    /// Largest request / response head.
    pub const HTTP_HEAD_MAX: usize = 64 * 1024;
    /// Most header lines in one head.
    pub const HTTP_MAX_HEADERS: usize = 128;
    /// Longest chunk-size or trailer line.
    pub const HTTP_CHUNK_LINE_MAX: usize = 4 * 1024;
    /// Bytes read from a socket at a time.
    pub const HTTP_READ_PIECE: usize = 16 * 1024;
    /// Largest body held for a body rewrite (also the decompressed size).
    /// Mirrors `http_body_buffer_kib_max = 2048` (Q36), which the maintainer
    /// adds to `budgets.toml`; larger bodies pass through unchanged.
    pub const HTTP_BODY_BUFFER_MAX: usize = 2048 * 1024;
    /// Bodies buffered at the same time; further ones pass through.
    pub const HTTP_BODY_BUFFERS: usize = 2;
    /// A kept-alive connection with no new request is closed after this.
    pub const HTTP_IDLE_TIMEOUT_SECS: u64 = 300;
    /// Time allowed to open the upstream for a request.
    pub const HTTP_DIAL_TIMEOUT_MS: u64 = 10_000;
    /// Rules compiled per generation; the rest are skipped.
    pub const HTTP_MAX_RULES: usize = 4096;
    /// Longest pattern or regex accepted from a rule.
    pub const HTTP_REGEX_MAX_LEN: usize = 2048;
    /// Compiled size limit of one regex (`regex-lite`).
    pub const HTTP_REGEX_SIZE_MAX: usize = 256 * 1024;
    /// Largest Map Local file served.
    pub const HTTP_MAP_LOCAL_MAX: u64 = 2048 * 1024;

    // IPC v1.5 request records (M4.15 T6, IPC_PROTOCOL §3 / §4).
    /// Requests kept for `GetHttpRecords`; the oldest is dropped when full.
    /// Metadata only, about 0.8 KiB each at most.
    pub const HTTP_RECORD_CAPACITY: usize = 200;
    /// Longest URL kept in a record (bytes, cut on a character boundary).
    pub const HTTP_RECORD_URL_MAX: usize = 512;
    /// Most rule labels kept in a record.
    pub const HTTP_RECORD_REWRITES_MAX: usize = 16;
    /// Most script runs kept in a record.
    pub const HTTP_RECORD_SCRIPTS_MAX: usize = 8;
    /// Largest encoded `GetHttpRecords` answer (bytes); oldest records are
    /// left out first so the answer always fits one IPC frame (256 KiB),
    /// now that every request through the engine is recorded (owner F2).
    pub const HTTP_RECORD_RESPONSE_BYTES_MAX: usize = 192 * 1024;

    // Scripts in the data plane (M4.15 T11, ADR-0023 / 0024, Q36 / Q38 / Q42).
    /// Script entries compiled per generation; the rest are skipped.
    pub const SCRIPT_MAX_ENTRIES: usize = 256;
    /// Largest script file read from `gen-N/scripts/`.
    pub const SCRIPT_SOURCE_MAX: u64 = 4 * 1024 * 1024;
    /// `script_store.bin`: total of every partition name, key and value.
    pub const SCRIPT_STORE_TOTAL_MAX: usize = 1024 * 1024;
    /// `script_store.bin`: largest single value.
    pub const SCRIPT_STORE_VALUE_MAX: usize = 256 * 1024;
    /// Notifications one script may post per [`SCRIPT_NOTIFY_WINDOW_SECS`] (Q42).
    pub const SCRIPT_NOTIFY_PER_WINDOW: usize = 3;
    /// Window of the notification limit.
    pub const SCRIPT_NOTIFY_WINDOW_SECS: u64 = 60;
    /// Scripts tracked by the notification limit; the oldest is forgotten.
    pub const SCRIPT_NOTIFY_TRACKED: usize = 256;
    /// Event-log lines written per run (`console.*` and errors); the rest
    /// are counted in one more line.
    pub const SCRIPT_LOG_LINES_PER_RUN: usize = 20;
    /// Longest event-log line from a script (bytes, after redaction).
    pub const SCRIPT_LOG_LINE_MAX: usize = 1024;
    /// `$httpClient` / `$task.fetch`: redirects followed.
    pub const SCRIPT_FETCH_REDIRECTS: usize = 5;
    /// Longest wait of the cron scheduler, so a new generation is seen soon.
    pub const SCRIPT_CRON_RECHECK_SECS: u64 = 60;
    /// How far ahead a cron expression is searched for its next time.
    pub const SCRIPT_CRON_HORIZON_DAYS: i64 = 366 * 5;
}

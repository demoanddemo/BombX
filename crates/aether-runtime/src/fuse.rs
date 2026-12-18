//! Fuse device-mesh runtime types carried in `runtime.bin` schema 6 and
//! `shared/state/fuse_endpoints.bin` (M4.16 T2, ADR-0027).
//!
//! Private X25519 keys are NEVER stored here: the data plane reads the local
//! private key directly from the OS Keychain (SPEC §5.8).

use serde::{Deserialize, Serialize};

/// Role of the local device in Fuse (Q48: first version macOS Host, iOS Client).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FuseRole {
    #[default]
    Client,
    Host,
}

/// One authorized remote Fuse peer compiled into `runtime.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FusePeerRuntime {
    pub device_id: String,
    pub display_name: String,
    /// Remote X25519 static public key (32 bytes).
    pub public_key: [u8; 32],
    /// Assigned virtual IPv4 inside `100.127.0.0/16` (used for `<device>.fuse`).
    pub virtual_ip: [u8; 4],
    /// Whether this peer allows accessing its LAN CIDRs (or vice versa on Host).
    pub allow_lan_access: bool,
    /// Whether this peer allows acting as an internet exit node.
    pub allow_exit_node: bool,
    /// Advertised LAN CIDRs reachable via this peer (e.g. `192.168.1.0/24`).
    pub lan_cidrs: Vec<String>,
    /// Optional user-selected UDP-capable proxy group for L3 relay fallback (Q50).
    pub relay_group: Option<String>,
    /// Static/fallback `ip:port` endpoints (e.g. from QR pairing).
    pub static_endpoints: Vec<String>,
}

/// Runtime Fuse configuration compiled into `runtime.bin` schema 6.
/// `None` on `RuntimeProfile` when Fuse is disabled (zero data-plane overhead).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseRuntimeConfig {
    pub enabled: bool,
    pub device_id: String,
    pub display_name: String,
    pub role: FuseRole,
    /// Local UDP listen port for WireGuard + Disco (0 = ephemeral on Client).
    pub listen_port: u16,
    /// Local virtual IPv4 inside `100.127.0.0/16`.
    pub virtual_ip: [u8; 4],
    pub allow_lan_access: bool,
    pub allow_exit_node: bool,
    /// Global default UDP proxy group for L3 relay fallback (None = disabled, Q50).
    pub default_relay_group: Option<String>,
    pub peers: Vec<FusePeerRuntime>,
}

/// Live endpoint update for one peer written to `shared/state/fuse_endpoints.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FusePeerEndpoints {
    pub device_id: String,
    pub lan_endpoints: Vec<String>,
    pub wan_endpoints: Vec<String>,
    pub updated_at_ms: u64,
}

/// Snapshot of live Fuse peer endpoints published atomically by the control
/// plane (`write-temp + rename`) so IP changes do not require rebuilding `runtime.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseEndpointsState {
    pub generation: u64,
    pub updated_at_ms: u64,
    pub peers: Vec<FusePeerEndpoints>,
}

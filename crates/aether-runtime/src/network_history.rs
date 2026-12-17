//! `shared/state/network_history.json` (M4.14 follow-up, Q34, provisional):
//! the networks the tunnel has been on and the per-network policy switches.
//! Written by the data plane when the network or the policy changes; read by
//! the control plane for the Wi-Fi rules page. Unknown fields are ignored and
//! missing ones default, so either side can be older.

use serde::{Deserialize, Serialize};

/// Path below the shared directory.
pub const NETWORK_HISTORY_FILE: &str = "state/network_history.json";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkHistoryFile {
    /// The network now, `None` before the shell reported one.
    pub current: Option<NetworkNow>,
    /// Wi-Fi networks seen, most recent first.
    pub wifi: Vec<SeenWifi>,
    /// Network and policy changes, newest first.
    pub events: Vec<NetworkEvent>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkNow {
    /// `"wifi"`, `"cellular"` or `"other"` (Wi-Fi with an unknown name, or wired).
    pub kind: String,
    pub ssid: Option<String>,
    pub since_ms: u64,
    /// Name of the per-network policy in effect, if any.
    pub policy: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SeenWifi {
    pub ssid: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// How many times the tunnel joined it.
    pub times: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkEvent {
    pub t_ms: u64,
    /// `"network"` (joined a network) or `"policy"` (policy in effect changed).
    pub kind: String,
    pub network_kind: String,
    pub ssid: Option<String>,
    /// Policy in effect after this event.
    pub policy: Option<String>,
}

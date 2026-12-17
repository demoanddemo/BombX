//! Records the networks the tunnel joins and per-network policy switches in
//! `shared/state/network_history.json` (format: `aether_runtime::network_history`,
//! Q34 provisional). Written only when something changes, by temp file +
//! rename; a failed write loses history, never traffic.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use aether_runtime::network_history::{
    NETWORK_HISTORY_FILE, NetworkEvent, NetworkHistoryFile, NetworkNow, SeenWifi,
};

use crate::limits::{NET_HISTORY_MAX_EVENTS, NET_HISTORY_MAX_WIFI};

pub const KIND_WIFI: &str = "wifi";
pub const KIND_CELLULAR: &str = "cellular";
pub const KIND_OTHER: &str = "other";

/// In-memory history plus where it is saved.
#[derive(Debug)]
pub struct NetworkHistory {
    path: PathBuf,
    state: Mutex<NetworkHistoryFile>,
}

impl NetworkHistory {
    /// Loads the existing file under `shared_dir` (or starts empty).
    #[must_use]
    pub fn open(shared_dir: &Path) -> Self {
        let path = shared_dir.join(NETWORK_HISTORY_FILE);
        let state = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<NetworkHistoryFile>(&b).ok())
            .unwrap_or_default();
        Self {
            path,
            state: Mutex::new(state),
        }
    }

    /// Wi-Fi or cellular from the path monitor. Leaving cellular for a path
    /// that is not cellular counts as "other" until a Wi-Fi name arrives.
    pub fn set_cellular(&self, cellular: bool, now_ms: u64) {
        self.change(now_ms, |cur| {
            if cellular {
                Some((KIND_CELLULAR, None))
            } else if cur.is_none_or(|c| c.kind == KIND_CELLULAR) {
                Some((KIND_OTHER, None))
            } else {
                None
            }
        });
    }

    /// The Wi-Fi name, `None` when unknown or not on Wi-Fi.
    pub fn set_wifi(&self, ssid: Option<String>, now_ms: u64) {
        let ssid = ssid.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        self.change(now_ms, |cur| match ssid {
            Some(name) => Some((KIND_WIFI, Some(name))),
            None if cur.is_some_and(|c| c.kind == KIND_WIFI) => Some((KIND_OTHER, None)),
            None => None,
        });
    }

    /// The policy in effect changed (from the `netpolicy` switch hook).
    pub fn set_policy(&self, policy: Option<String>, now_ms: u64) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let cur = st.current.get_or_insert_with(|| NetworkNow {
            kind: KIND_OTHER.to_string(),
            since_ms: now_ms,
            ..NetworkNow::default()
        });
        if cur.policy == policy {
            return;
        }
        cur.policy.clone_from(&policy);
        let ev = NetworkEvent {
            t_ms: now_ms,
            kind: "policy".to_string(),
            network_kind: cur.kind.clone(),
            ssid: cur.ssid.clone(),
            policy,
        };
        push_event(&mut st, ev);
        self.save(&st);
    }

    /// A copy of the history as it is now.
    #[must_use]
    pub fn snapshot(&self) -> NetworkHistoryFile {
        self.state.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// `decide` gets the current network and returns the new `(kind, ssid)`,
    /// or `None` to leave it. A different network is recorded.
    fn change(
        &self,
        now_ms: u64,
        decide: impl FnOnce(Option<&NetworkNow>) -> Option<(&'static str, Option<String>)>,
    ) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let Some((kind, ssid)) = decide(st.current.as_ref()) else {
            return;
        };
        if st
            .current
            .as_ref()
            .is_some_and(|c| c.kind == kind && c.ssid == ssid)
        {
            return;
        }
        let policy = st.current.as_ref().and_then(|c| c.policy.clone());
        st.current = Some(NetworkNow {
            kind: kind.to_string(),
            ssid: ssid.clone(),
            since_ms: now_ms,
            policy: policy.clone(),
        });
        if let Some(name) = &ssid {
            if let Some(pos) = st.wifi.iter().position(|w| &w.ssid == name) {
                let mut w = st.wifi.remove(pos);
                w.last_seen_ms = now_ms;
                w.times = w.times.saturating_add(1);
                st.wifi.insert(0, w);
            } else {
                st.wifi.insert(
                    0,
                    SeenWifi {
                        ssid: name.clone(),
                        first_seen_ms: now_ms,
                        last_seen_ms: now_ms,
                        times: 1,
                    },
                );
                st.wifi.truncate(NET_HISTORY_MAX_WIFI);
            }
        }
        let ev = NetworkEvent {
            t_ms: now_ms,
            kind: "network".to_string(),
            network_kind: kind.to_string(),
            ssid,
            policy,
        };
        push_event(&mut st, ev);
        self.save(&st);
    }

    fn save(&self, st: &NetworkHistoryFile) {
        let Ok(bytes) = serde_json::to_vec(st) else {
            return;
        };
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = self.path.with_extension("json.tmp");
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &self.path);
        }
    }
}

fn push_event(st: &mut NetworkHistoryFile, ev: NetworkEvent) {
    st.events.insert(0, ev);
    st.events.truncate(NET_HISTORY_MAX_EVENTS);
}

static GLOBAL: OnceLock<NetworkHistory> = OnceLock::new();

/// Starts the process-wide history under `shared_dir` (once per process).
pub fn init_global(shared_dir: &Path) {
    let _ = GLOBAL.set(NetworkHistory::open(shared_dir));
}

/// The process-wide history, if started.
pub fn global() -> Option<&'static NetworkHistory> {
    GLOBAL.get()
}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

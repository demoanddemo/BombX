//! M4.14 follow-up (Q34): the tunnel's record of networks and policy switches.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_engine::limits::{NET_HISTORY_MAX_EVENTS, NET_HISTORY_MAX_WIFI};
use aether_engine::nethistory::NetworkHistory;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("aether-nethistory-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn records_changes_once_and_survives_restart() {
    let d = dir("basic");
    let h = NetworkHistory::open(&d);
    // The shell reports Wi-Fi name, then the path, repeatedly.
    h.set_wifi(Some("Home".into()), 1_000);
    h.set_cellular(false, 1_001);
    h.set_wifi(Some("Home".into()), 1_002);
    h.set_policy(Some("在家直连".into()), 1_500);
    h.set_policy(Some("在家直连".into()), 1_600);
    h.set_cellular(true, 2_000);
    h.set_policy(None, 2_100);
    h.set_wifi(None, 2_200);
    h.set_cellular(false, 3_000);
    h.set_wifi(Some("Office".into()), 3_001);
    h.set_wifi(Some("Home".into()), 4_000);

    let s = h.snapshot();
    let cur = s.current.clone().unwrap();
    assert_eq!(
        (cur.kind.as_str(), cur.ssid.as_deref()),
        ("wifi", Some("Home"))
    );
    assert_eq!(cur.since_ms, 4_000);
    let names: Vec<_> = s.wifi.iter().map(|w| (w.ssid.as_str(), w.times)).collect();
    assert_eq!(names, vec![("Home", 2), ("Office", 1)]);
    let ev: Vec<_> = s
        .events
        .iter()
        .rev()
        .map(|e| {
            (
                e.kind.as_str(),
                e.network_kind.as_str(),
                e.ssid.as_deref(),
                e.policy.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        ev,
        vec![
            ("network", "wifi", Some("Home"), None),
            ("policy", "wifi", Some("Home"), Some("在家直连")),
            ("network", "cellular", None, Some("在家直连")),
            ("policy", "cellular", None, None),
            ("network", "other", None, None),
            ("network", "wifi", Some("Office"), None),
            ("network", "wifi", Some("Home"), None),
        ]
    );

    let again = NetworkHistory::open(&d);
    assert_eq!(again.snapshot(), s, "reloaded from the file");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn lists_are_capped() {
    let d = dir("cap");
    let h = NetworkHistory::open(&d);
    for i in 0..(NET_HISTORY_MAX_WIFI as u64 + 10) {
        h.set_wifi(Some(format!("net-{i}")), 10 + i);
    }
    for i in 0..(NET_HISTORY_MAX_EVENTS as u64) {
        h.set_policy(Some(format!("p{}", i % 2)), 1_000 + i);
    }
    let s = h.snapshot();
    assert_eq!(s.wifi.len(), NET_HISTORY_MAX_WIFI);
    assert_eq!(s.wifi[0].ssid, format!("net-{}", NET_HISTORY_MAX_WIFI + 9));
    assert_eq!(s.events.len(), NET_HISTORY_MAX_EVENTS);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_broken_file_starts_empty() {
    let d = dir("broken");
    std::fs::create_dir_all(d.join("state")).unwrap();
    std::fs::write(d.join("state/network_history.json"), b"{not json").unwrap();
    let h = NetworkHistory::open(&d);
    assert!(h.snapshot().current.is_none());
    h.set_cellular(true, 5);
    assert!(NetworkHistory::open(&d).snapshot().current.is_some());
    let _ = std::fs::remove_dir_all(&d);
}

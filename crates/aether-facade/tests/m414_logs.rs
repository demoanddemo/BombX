//! M4.14 T7: the app side of the persistent log (ADR-0020) — settings file,
//! day list, filtered pages, export and delete. Day files are written here
//! the way the tunnel writes them.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, LogKind, LogSettings};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn facade() -> (ControlPlaneFacade, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m414-logs-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    let shared = base.join("shared");
    let f = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    (f, shared.join("logs"))
}

fn plant(logs: &std::path::Path) {
    std::fs::create_dir_all(logs).unwrap();
    std::fs::write(
        logs.join("2026-12-16.jsonl"),
        r#"{"t":1,"k":"event","lvl":"info","msg":"隧道已启动"}
"#,
    )
    .unwrap();
    std::fs::write(
        logs.join("2026-12-17.jsonl"),
        concat!(
            r#"{"t":10,"k":"event","lvl":"info","msg":"网络切换：Wi-Fi 或有线"}"#,
            "\n",
            r#"{"t":20,"k":"conn","lvl":"info","msg":"www.example.com:443","host":"www.example.com","port":443,"udp":false,"chain":["Proxy","HK 01"],"up":100,"down":2000,"ms":350}"#,
            "\n",
            r#"{"t":30,"k":"conn","lvl":"warn","msg":"api.example.org:443","chain":["DIRECT"],"up":1,"down":0,"ms":5000,"err":"connect timeout"}"#,
            "\n",
            r#"{"t":40,"k":"event","lvl":"info","msg":"网络规则生效：Home"}"#,
            "\n",
            // A torn last line (the tunnel was killed mid-write) is skipped.
            r#"{"t":50,"k":"ev"#,
        ),
    )
    .unwrap();
    std::fs::write(logs.join("settings.json"), "{}").unwrap();
    std::fs::write(logs.join("junk.jsonl"), "x").unwrap();
}

#[test]
fn settings_default_and_round_trip() {
    let (f, logs) = facade();
    let d = f.get_log_settings();
    assert!(d.events_enabled);
    assert!(
        !d.connections_enabled,
        "connection log is off by default (Q27)"
    );
    assert_eq!(d.retention_days, 3);

    let s = LogSettings {
        events_enabled: true,
        connections_enabled: true,
        retention_days: 7,
        utc_offset_minutes: 480,
    };
    f.set_log_settings(s.clone()).unwrap();
    assert_eq!(f.get_log_settings(), s);
    // The tunnel reads the same keys.
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(logs.join("settings.json")).unwrap()).unwrap();
    assert_eq!(raw["connections"], true);
    assert_eq!(raw["retention_days"], 7);
    assert_eq!(raw["utc_offset_minutes"], 480);

    let mut bad = s;
    bad.retention_days = 5;
    assert!(f.set_log_settings(bad).is_err());
}

#[test]
fn days_pages_and_filters() {
    let (f, logs) = facade();
    plant(&logs);
    let days: Vec<String> = f.list_log_days().into_iter().map(|d| d.day).collect();
    assert_eq!(days, vec!["2026-12-17", "2026-12-16"]);

    let all = f.read_log("2026-12-17".into(), None, None, 0, 100).unwrap();
    assert_eq!(all.total, 4);
    let ts: Vec<u64> = all.entries.iter().map(|e| e.t_ms).collect();
    assert_eq!(ts, vec![40, 30, 20, 10], "newest first");
    let conn = &all.entries[2];
    assert_eq!(conn.kind, LogKind::Connection);
    assert_eq!(conn.chain, vec!["Proxy".to_string(), "HK 01".to_string()]);
    assert_eq!(
        (conn.upload_bytes, conn.download_bytes, conn.duration_ms),
        (100, 2000, 350)
    );

    let conns = f
        .read_log("2026-12-17".into(), Some(LogKind::Connection), None, 0, 100)
        .unwrap();
    assert_eq!(conns.total, 2);
    let timeout = f
        .read_log("2026-12-17".into(), None, Some("TIMEOUT".into()), 0, 100)
        .unwrap();
    assert_eq!(timeout.total, 1);
    assert_eq!(timeout.entries[0].error.as_deref(), Some("connect timeout"));
    let hk = f
        .read_log("2026-12-17".into(), None, Some("hk 01".into()), 0, 100)
        .unwrap();
    assert_eq!(hk.total, 1, "keyword matches the chain too");

    let page = f.read_log("2026-12-17".into(), None, None, 1, 2).unwrap();
    assert_eq!(page.total, 4);
    assert_eq!(
        page.entries.iter().map(|e| e.t_ms).collect::<Vec<_>>(),
        vec![30, 20]
    );

    let none = f.read_log("2026-01-01".into(), None, None, 0, 10).unwrap();
    assert_eq!(none.total, 0);
    assert!(f.read_log("../etc".into(), None, None, 0, 10).is_err());
}

#[test]
fn export_redacts_and_delete_clears() {
    let (f, logs) = facade();
    plant(&logs);
    std::fs::write(
        logs.join("2026-12-15.jsonl"),
        "{\"t\":5,\"k\":\"event\",\"lvl\":\"error\",\"msg\":\"x\",\"password\":\"leak-me\"}\n",
    )
    .unwrap();
    let one = f.export_log(Some("2026-12-17".into())).unwrap();
    assert_eq!(one.lines().count(), 5);
    let all = f.export_log(None).unwrap();
    assert!(!all.contains("leak-me"), "{all}");
    assert!(
        all.find("\"t\":5").unwrap() < all.find("\"t\":10").unwrap(),
        "oldest day first"
    );

    assert_eq!(f.delete_logs().unwrap(), 3);
    assert!(f.list_log_days().is_empty());
    assert!(logs.join("settings.json").exists(), "settings stay");
}

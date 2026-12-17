//! M4.14 T7: persistent log writer (ADR-0020) — redaction before anything
//! reaches disk, settings from the control plane, day files, retention and
//! the size cap.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use aether_engine::limits;
use aether_engine::logfile::{
    ConnRecord, Level, LogFileSettings, LogWriter, SETTINGS_FILE, day_of,
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// 2026-12-17T12:00:00Z
const NOON: u64 = 1_797_508_800_000;
const DAY_MS: u64 = 86_400_000;

fn temp_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "aether-logfile-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_settings(dir: &Path, s: &LogFileSettings) {
    std::fs::write(dir.join(SETTINGS_FILE), serde_json::to_vec(s).unwrap()).unwrap();
}

fn read_day(dir: &Path, day: &str) -> String {
    std::fs::read_to_string(dir.join(format!("{day}.jsonl"))).unwrap_or_default()
}

#[test]
fn day_dates_follow_the_offset() {
    assert_eq!(day_of(0, 0), "1970-01-01");
    assert_eq!(day_of(NOON, 0), "2026-12-17");
    // 20:00Z is already the next day in UTC+8.
    assert_eq!(day_of(NOON + 8 * 3_600_000, 8 * 60), "2026-12-18");
    assert_eq!(day_of(NOON + 8 * 3_600_000, 0), "2026-12-17");
    assert_eq!(day_of(NOON - 13 * 3_600_000, -5 * 60), "2026-12-16");
    assert_eq!(day_of(951_782_400_000, 0), "2000-02-29");
}

#[test]
fn planted_secrets_never_reach_the_file() {
    let dir = temp_dir();
    let w = LogWriter::new(&dir);
    w.event(
        Level::Error,
        "dial failed: password=hunter2-planted token: tok-planted ss://user:pw-planted@198.51.100.1:8388",
        NOON,
    );
    write_settings(
        &dir,
        &LogFileSettings {
            connections: true,
            ..LogFileSettings::default()
        },
    );
    w.flush();
    w.connection(
        &ConnRecord {
            host: "trojan://secret-planted@203.0.113.9".to_string(),
            port: 443,
            error: Some(r#"{"uuid":"uuid-planted"}"#.to_string()),
            ..ConnRecord::default()
        },
        NOON,
    );
    w.flush();
    let text = read_day(&dir, "2026-12-17");
    assert_eq!(text.lines().count(), 2, "{text}");
    for secret in [
        "hunter2-planted",
        "tok-planted",
        "pw-planted",
        "secret-planted",
        "uuid-planted",
    ] {
        assert!(!text.contains(secret), "{secret} leaked:\n{text}");
    }
    assert!(text.contains("[REDACTED]"));
    for line in text.lines() {
        serde_json::from_str::<serde_json::Value>(line).expect("each line is JSON");
    }
}

#[test]
fn defaults_record_events_but_not_connections() {
    let dir = temp_dir();
    let w = LogWriter::new(&dir);
    assert_eq!(w.settings(), LogFileSettings::default());
    w.event(Level::Info, "隧道已启动", NOON);
    w.connection(
        &ConnRecord {
            host: "example.com".to_string(),
            port: 443,
            ..ConnRecord::default()
        },
        NOON,
    );
    w.flush();
    let text = read_day(&dir, "2026-12-17");
    assert_eq!(text.lines().count(), 1);
    let v: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(v["k"], "event");
    assert_eq!(v["lvl"], "info");
    assert_eq!(v["msg"], "隧道已启动");
    assert_eq!(v["t"], NOON);

    // Events off: nothing more is written.
    write_settings(
        &dir,
        &LogFileSettings {
            events: false,
            ..LogFileSettings::default()
        },
    );
    w.flush();
    w.event(Level::Info, "ignored", NOON);
    w.flush();
    assert_eq!(read_day(&dir, "2026-12-17").lines().count(), 1);
}

#[test]
fn lines_go_to_their_own_day_and_old_days_are_removed() {
    let dir = temp_dir();
    // Files from 5 and 2 days before, and junk that is not a day file.
    std::fs::write(dir.join("2026-12-12.jsonl"), "{}\n").unwrap();
    std::fs::write(dir.join("2026-12-15.jsonl"), "{}\n").unwrap();
    std::fs::write(dir.join("notes.txt"), "keep").unwrap();
    write_settings(
        &dir,
        &LogFileSettings {
            retention_days: 3,
            ..LogFileSettings::default()
        },
    );
    let w = LogWriter::new(&dir);
    w.event(Level::Info, "a", NOON - DAY_MS);
    w.event(Level::Info, "b", NOON);
    w.flush();
    assert!(read_day(&dir, "2026-12-16").contains("\"a\""));
    assert!(read_day(&dir, "2026-12-17").contains("\"b\""));
    assert!(!dir.join("2026-12-12.jsonl").exists(), "older than 3 days");
    assert!(dir.join("2026-12-15.jsonl").exists(), "within 3 days");
    assert!(dir.join("notes.txt").exists());
}

#[test]
fn size_cap_drops_lines_instead_of_growing() {
    let dir = temp_dir();
    // Another day already fills the budget; it is today, so cleanup keeps it.
    let big = vec![b'x'; usize::try_from(limits::LOG_TOTAL_MAX_BYTES).unwrap()];
    std::fs::write(dir.join("2026-12-17.jsonl"), &big).unwrap();
    let w = LogWriter::new(&dir);
    w.event(Level::Info, "over the cap", NOON);
    w.flush();
    assert_eq!(w.dropped(), 1);
    let len = std::fs::metadata(dir.join("2026-12-17.jsonl"))
        .unwrap()
        .len();
    assert_eq!(len, limits::LOG_TOTAL_MAX_BYTES);
}

#[test]
fn a_full_buffer_is_written_without_waiting() {
    let dir = temp_dir();
    let w = LogWriter::new(&dir);
    let msg = "m".repeat(1024);
    for _ in 0..(limits::LOG_BUFFER_BYTES / 1024 + 2) {
        w.event(Level::Info, &msg, NOON);
    }
    assert!(
        !read_day(&dir, "2026-12-17").is_empty(),
        "written before any flush call"
    );
}

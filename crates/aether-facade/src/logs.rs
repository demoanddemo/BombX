//! Reading side of the persistent log (M4.14 T7, ADR-0020). The tunnel
//! (`aether_engine::logfile`) writes `shared/logs/YYYY-MM-DD.jsonl`; this
//! module, in the UI process, writes the settings file and reads, filters,
//! exports and deletes day files. It must not link `aether-engine`, so the
//! settings layout is mirrored here (same JSON keys).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aether_storage::LogRedactor;
use serde::{Deserialize, Serialize};

use crate::{AetherError, ErrorCode, LogDay, LogEntry, LogKind, LogPage, LogSettings};

const SETTINGS_FILE: &str = "settings.json";
/// Lines returned by one `read_log` call at most.
pub const MAX_PAGE: u32 = 500;

#[derive(Serialize, Deserialize)]
#[serde(default)]
struct FileSettings {
    events: bool,
    connections: bool,
    retention_days: u32,
    utc_offset_minutes: i32,
}

impl Default for FileSettings {
    fn default() -> Self {
        Self {
            events: true,
            connections: false,
            retention_days: 3,
            utc_offset_minutes: 0,
        }
    }
}

fn io_err(e: impl std::fmt::Display) -> AetherError {
    AetherError::new(ErrorCode::InternalError, e.to_string(), true)
}

fn invalid(msg: impl Into<String>) -> AetherError {
    AetherError::new(ErrorCode::InvalidArgument, msg, false)
}

#[must_use]
pub fn dir(shared_dir: &str) -> PathBuf {
    Path::new(shared_dir).join("logs")
}

fn is_day(day: &str) -> bool {
    let b = day.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

#[must_use]
pub fn get_settings(shared_dir: &str) -> LogSettings {
    let f = fs::read(dir(shared_dir).join(SETTINGS_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice::<FileSettings>(&b).ok())
        .unwrap_or_default();
    LogSettings {
        events_enabled: f.events,
        connections_enabled: f.connections,
        retention_days: if matches!(f.retention_days, 1 | 3 | 7) {
            f.retention_days
        } else {
            3
        },
        utc_offset_minutes: f.utc_offset_minutes,
    }
}

/// Writes the settings file by temp + rename; the tunnel picks it up within
/// one flush period.
pub fn set_settings(shared_dir: &str, s: &LogSettings) -> Result<(), AetherError> {
    if !matches!(s.retention_days, 1 | 3 | 7) {
        return Err(invalid("日志保留天数只能是 1、3 或 7 天"));
    }
    if !(-14 * 60..=14 * 60).contains(&s.utc_offset_minutes) {
        return Err(invalid("时区偏移不对"));
    }
    let d = dir(shared_dir);
    fs::create_dir_all(&d).map_err(io_err)?;
    let body = serde_json::to_vec(&FileSettings {
        events: s.events_enabled,
        connections: s.connections_enabled,
        retention_days: s.retention_days,
        utc_offset_minutes: s.utc_offset_minutes,
    })
    .map_err(io_err)?;
    let tmp = d.join(".settings.json.tmp");
    fs::File::create(&tmp)
        .and_then(|mut f| f.write_all(&body))
        .map_err(io_err)?;
    fs::rename(&tmp, d.join(SETTINGS_FILE)).map_err(io_err)
}

/// Day files, newest first.
#[must_use]
pub fn list_days(shared_dir: &str) -> Vec<LogDay> {
    let Ok(rd) = fs::read_dir(dir(shared_dir)) else {
        return Vec::new();
    };
    let mut v: Vec<LogDay> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let day = name.strip_suffix(".jsonl")?.to_string();
            is_day(&day).then(|| LogDay {
                day,
                bytes: e.metadata().map_or(0, |m| m.len()),
            })
        })
        .collect();
    v.sort_by(|a, b| b.day.cmp(&a.day));
    v
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Line {
    t: u64,
    k: String,
    lvl: String,
    msg: String,
    chain: Vec<String>,
    up: u64,
    down: u64,
    ms: u64,
    err: Option<String>,
}

fn to_entry(l: Line) -> LogEntry {
    LogEntry {
        t_ms: l.t,
        kind: if l.k == "conn" {
            LogKind::Connection
        } else {
            LogKind::Event
        },
        level: if l.lvl.is_empty() {
            "info".to_string()
        } else {
            l.lvl
        },
        message: l.msg,
        chain: l.chain,
        upload_bytes: l.up,
        download_bytes: l.down,
        duration_ms: l.ms,
        error: l.err,
    }
}

fn day_text(shared_dir: &str, day: &str) -> Result<String, AetherError> {
    if !is_day(day) {
        return Err(invalid(format!("日期格式应为 YYYY-MM-DD：{day}")));
    }
    match fs::read(dir(shared_dir).join(format!("{day}.jsonl"))) {
        Ok(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(io_err(e)),
    }
}

/// Lines of `day`, newest first, filtered by kind and keyword (case
/// insensitive, on message, chain and error). A torn last line is skipped.
pub fn read(
    shared_dir: &str,
    day: &str,
    kind: Option<LogKind>,
    keyword: Option<&str>,
    offset: u32,
    limit: u32,
) -> Result<LogPage, AetherError> {
    let text = day_text(shared_dir, day)?;
    let kw = keyword
        .map(|k| k.trim().to_lowercase())
        .filter(|k| !k.is_empty());
    let matching: Vec<LogEntry> = text
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Line>(l).ok())
        .map(to_entry)
        .filter(|e| kind.is_none_or(|k| e.kind == k))
        .filter(|e| {
            kw.as_deref().is_none_or(|k| {
                e.message.to_lowercase().contains(k)
                    || e.chain.iter().any(|c| c.to_lowercase().contains(k))
                    || e.error
                        .as_deref()
                        .is_some_and(|x| x.to_lowercase().contains(k))
            })
        })
        .collect();
    let total = u32::try_from(matching.len()).unwrap_or(u32::MAX);
    let entries = matching
        .into_iter()
        .skip(offset as usize)
        .take(limit.clamp(1, MAX_PAGE) as usize)
        .collect();
    Ok(LogPage { entries, total })
}

/// The raw lines of `day` (or of every day, oldest first), redacted once
/// more for sharing.
pub fn export(shared_dir: &str, day: Option<&str>) -> Result<String, AetherError> {
    let days: Vec<String> = match day {
        Some(d) => vec![d.to_string()],
        None => {
            let mut v: Vec<String> = list_days(shared_dir).into_iter().map(|d| d.day).collect();
            v.reverse();
            v
        }
    };
    let mut out = String::new();
    for d in days {
        out.push_str(&day_text(shared_dir, &d)?);
    }
    Ok(LogRedactor::redact(&out))
}

/// Deletes every day file (settings stay).
pub fn delete_all(shared_dir: &str) -> Result<u32, AetherError> {
    let mut n = 0u32;
    for d in list_days(shared_dir) {
        fs::remove_file(dir(shared_dir).join(format!("{}.jsonl", d.day))).map_err(io_err)?;
        n += 1;
    }
    Ok(n)
}

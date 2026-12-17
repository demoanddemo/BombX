//! Persistent log (M4.14 T7, ADR-0020).
//!
//! `shared/logs/YYYY-MM-DD.jsonl` (local date), one JSON object per line:
//! `{"t":<ms>,"k":"event"|"conn","lvl":..,"msg":..,..}`. Every text value
//! is redacted before it is buffered; the buffer (≤ `LOG_BUFFER_BYTES`) is written
//! when full or every `LOG_FLUSH_SECS`. A failed write drops the lines and
//! counts them; forwarding never waits on the log.
//!
//! The control plane writes `shared/logs/settings.json` (what to record,
//! how many days to keep, the UTC offset for file dates); the writer
//! re-reads it when it changes. Reading and exporting live in the control
//! plane.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::limits;

// The redactor is shared with `aether-storage` by source, not by crate:
// the data plane must not link `aether-storage` (SPEC §3.2). One file, two
// builds (provisional, Q31).
#[allow(dead_code, clippy::indexing_slicing)]
#[path = "../../aether-storage/src/redactor.rs"]
mod redactor;

pub use redactor::REDACTED_PLACEHOLDER;

/// Settings file name inside the log directory.
pub const SETTINGS_FILE: &str = "settings.json";

/// What to record; written by the control plane (ADR-0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogFileSettings {
    pub events: bool,
    pub connections: bool,
    pub retention_days: u32,
    /// Local time minus UTC, for file dates.
    pub utc_offset_minutes: i32,
}

impl Default for LogFileSettings {
    fn default() -> Self {
        Self {
            events: true,
            connections: false,
            retention_days: limits::LOG_DEFAULT_RETENTION_DAYS,
            utc_offset_minutes: 0,
        }
    }
}

/// Severity of an event line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// One finished connection, for the connection log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnRecord {
    pub host: String,
    pub port: u16,
    pub udp: bool,
    pub rule: Option<u32>,
    pub chain: Vec<String>,
    pub up: u64,
    pub down: u64,
    pub ms: u64,
    pub error: Option<String>,
}

/// Redacts credentials from a log line (URL userinfo, `password=` and the
/// other keys of SPEC §5.4).
#[must_use]
pub fn redact(line: &str) -> String {
    redactor::LogRedactor::redact(line)
}

#[derive(Debug)]
struct State {
    dir: PathBuf,
    settings: LogFileSettings,
    settings_mtime: Option<SystemTime>,
    buf: String,
    /// Day of the lines in `buf`.
    buf_day: Option<String>,
    last_flush: Instant,
    /// Day cleanup last ran for.
    cleaned_day: Option<String>,
    dropped: u64,
}

/// Buffered day-file writer.
#[derive(Debug)]
pub struct LogWriter {
    state: Mutex<State>,
}

static GLOBAL: OnceLock<LogWriter> = OnceLock::new();

/// Starts the process-wide writer in `dir` (`shared/logs`). Later calls are
/// ignored.
pub fn init_global(dir: &Path) {
    let _ = GLOBAL.set(LogWriter::new(dir));
}

/// The process-wide writer, if started.
pub fn global() -> Option<&'static LogWriter> {
    GLOBAL.get()
}

/// Records an event line on the process-wide writer (no-op if not started).
pub fn event(level: Level, msg: &str) {
    if let Some(w) = global() {
        w.event(level, msg, now_ms());
    }
}

/// Records a finished connection on the process-wide writer.
pub fn connection(rec: &ConnRecord) {
    if let Some(w) = global() {
        w.connection(rec, now_ms());
    }
}

/// Writes buffered lines of the process-wide writer now.
pub fn flush() {
    if let Some(w) = global() {
        w.flush();
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// `YYYY-MM-DD` of a Unix time in ms shifted by `offset_minutes`.
#[must_use]
pub fn day_of(t_ms: u64, offset_minutes: i32) -> String {
    let secs = i64::try_from(t_ms / 1000).unwrap_or(i64::MAX);
    let local = secs.saturating_add(i64::from(offset_minutes).saturating_mul(60));
    let days = local.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Howard Hinnant's days-to-civil algorithm (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `true` for `YYYY-MM-DD.jsonl`.
#[must_use]
pub fn is_day_file(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".jsonl") else {
        return false;
    };
    let b = stem.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

impl LogWriter {
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        let mut st = State {
            dir: dir.to_path_buf(),
            settings: LogFileSettings::default(),
            settings_mtime: None,
            buf: String::new(),
            buf_day: None,
            last_flush: Instant::now(),
            cleaned_day: None,
            dropped: 0,
        };
        reload_settings(&mut st);
        Self {
            state: Mutex::new(st),
        }
    }

    /// Current settings (after re-reading the file if it changed).
    #[must_use]
    pub fn settings(&self) -> LogFileSettings {
        self.state.lock().map_or_else(
            |_| LogFileSettings::default(),
            |mut st| {
                reload_settings(&mut st);
                st.settings.clone()
            },
        )
    }

    /// Lines dropped because a write failed or the size cap was reached.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.state.lock().map_or(0, |st| st.dropped)
    }

    pub fn event(&self, level: Level, msg: &str, t_ms: u64) {
        let line = serde_json::json!({
            "t": t_ms,
            "k": "event",
            "lvl": level.as_str(),
            "msg": redact(msg),
        });
        self.push(&line.to_string(), t_ms, false);
    }

    pub fn connection(&self, rec: &ConnRecord, t_ms: u64) {
        let mut line = serde_json::json!({
            "t": t_ms,
            "k": "conn",
            "lvl": if rec.error.is_some() { "warn" } else { "info" },
            "msg": redact(&format!("{}:{}", rec.host, rec.port)),
            "host": redact(&rec.host),
            "port": rec.port,
            "udp": rec.udp,
            "chain": rec.chain.iter().map(|c| redact(c)).collect::<Vec<_>>(),
            "up": rec.up,
            "down": rec.down,
            "ms": rec.ms,
        });
        if let Some(obj) = line.as_object_mut() {
            if let Some(r) = rec.rule {
                obj.insert("rule".to_string(), r.into());
            }
            if let Some(e) = &rec.error {
                obj.insert("err".to_string(), redact(e).into());
            }
        }
        self.push(&line.to_string(), t_ms, true);
    }

    fn push(&self, line: &str, t_ms: u64, is_conn: bool) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let wanted = if is_conn {
            st.settings.connections
        } else {
            st.settings.events
        };
        if !wanted {
            return;
        }
        let day = day_of(t_ms, st.settings.utc_offset_minutes);
        if st.buf_day.as_deref().is_some_and(|d| d != day) {
            write_out(&mut st);
        }
        st.buf_day = Some(day);
        // Values were redacted one by one (a JSON string hides `key=value`
        // from the redactor); this pass catches URL userinfo in the rest.
        st.buf.push_str(&redact(line));
        st.buf.push('\n');
        if st.buf.len() >= limits::LOG_BUFFER_BYTES
            || st.last_flush.elapsed().as_secs() >= limits::LOG_FLUSH_SECS
        {
            write_out(&mut st);
        }
    }

    /// Writes buffered lines now and re-reads the settings if they changed.
    pub fn flush(&self) {
        if let Ok(mut st) = self.state.lock() {
            reload_settings(&mut st);
            write_out(&mut st);
        }
    }
}

fn reload_settings(st: &mut State) {
    let path = st.dir.join(SETTINGS_FILE);
    let mtime = fs::metadata(&path).and_then(|m| m.modified()).ok();
    if mtime == st.settings_mtime {
        return;
    }
    st.settings_mtime = mtime;
    st.settings = fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<LogFileSettings>(&b).ok())
        .unwrap_or_default();
    if !matches!(st.settings.retention_days, 1 | 3 | 7) {
        st.settings.retention_days = limits::LOG_DEFAULT_RETENTION_DAYS;
    }
}

fn write_out(st: &mut State) {
    st.last_flush = Instant::now();
    let Some(day) = st.buf_day.clone() else {
        return;
    };
    if st.buf.is_empty() {
        return;
    }
    let lines = st.buf.matches('\n').count() as u64;
    if st.cleaned_day.as_deref() != Some(day.as_str()) {
        cleanup(&st.dir, &day, st.settings.retention_days);
        st.cleaned_day = Some(day.clone());
    }
    let total = dir_size(&st.dir);
    let ok = total.saturating_add(st.buf.len() as u64) <= limits::LOG_TOTAL_MAX_BYTES
        && fs::create_dir_all(&st.dir).is_ok()
        && OpenOptions::new()
            .create(true)
            .append(true)
            .open(st.dir.join(format!("{day}.jsonl")))
            .and_then(|mut f| f.write_all(st.buf.as_bytes()))
            .is_ok();
    if !ok {
        st.dropped = st.dropped.saturating_add(lines);
    }
    st.buf.clear();
}

fn day_files(dir: &Path) -> Vec<(String, u64)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<(String, u64)> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            is_day_file(&name).then(|| (name, e.metadata().map_or(0, |m| m.len())))
        })
        .collect();
    v.sort();
    v
}

fn dir_size(dir: &Path) -> u64 {
    day_files(dir).iter().map(|(_, n)| n).sum()
}

/// Deletes day files older than `retention_days` (counting `today`), then
/// the oldest until the rest fit in `LOG_TOTAL_MAX_BYTES` with room to spare.
fn cleanup(dir: &Path, today: &str, retention_days: u32) {
    let files = day_files(dir);
    // Today's file name minus (retention - 1) days, compared as strings.
    let keep_from = days_before(today, retention_days.saturating_sub(1));
    let mut kept: Vec<(String, u64)> = Vec::new();
    for (name, size) in files {
        if keep_from.as_deref().is_some_and(|k| name.as_str() < k) {
            let _ = fs::remove_file(dir.join(&name));
        } else {
            kept.push((name, size));
        }
    }
    let budget = limits::LOG_TOTAL_MAX_BYTES / 4 * 3;
    let mut total: u64 = kept.iter().map(|(_, n)| n).sum();
    for (name, size) in &kept {
        if total <= budget || name.starts_with(today) {
            break;
        }
        let _ = fs::remove_file(dir.join(name));
        total = total.saturating_sub(*size);
    }
}

/// `YYYY-MM-DD` of `n` days before `day`, as the file name prefix.
fn days_before(day: &str, n: u32) -> Option<String> {
    let mut it = day.split('-').map(str::parse::<i64>);
    let (Some(Ok(y)), Some(Ok(m)), Some(Ok(d))) = (it.next(), it.next(), it.next()) else {
        return None;
    };
    let days = days_from_civil(y, m, d) - i64::from(n);
    let (y, m, d) = civil_from_days(days);
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

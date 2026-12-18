//! Cron scripts in the tunnel (plan §2.4): expressions, due times, and the
//! scheduler task.
//!
//! Expressions have five fields (`minute hour day month weekday`) or six
//! (a leading `second`), each `*`, a number, a range `a-b`, a step `*/n` or
//! `a-b/n`, or a comma list of those; months and weekdays also take
//! three-letter English names, and weekday 7 is Sunday. When both day and
//! weekday are restricted a time matches either (classic cron). Times are
//! the user's local time: UTC shifted by the offset the control plane writes
//! into the log settings.
//!
//! The scheduler only exists while the tunnel runs (so nothing runs with the
//! VPN off). A time that comes up under memory pressure or in Low Power Mode
//! is skipped and the script waits for its next time.

use std::sync::Arc;
use std::time::Duration;

use aether_runtime::HttpScriptKind;

use super::{ScriptRuntime, ScriptSource, flavor_of};
use crate::generation::{GenerationStore, LoadedGeneration};
use crate::limits;
use crate::logfile::{self, Level};

/// One parsed field: allowed values as a bit set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Field {
    bits: u64,
    /// Written as `*` (or `*/1`): matters for the day / weekday rule.
    any: bool,
}

impl Field {
    fn has(self, v: u32) -> bool {
        v < 64 && self.bits & (1u64 << v) != 0
    }
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn value(s: &str, min: u32, max: u32, names: &[&str], name_base: u32) -> Option<u32> {
    if let Ok(v) = s.parse::<u32>() {
        return (min..=max).contains(&v).then_some(v);
    }
    let lower = s.to_ascii_lowercase();
    names
        .iter()
        .position(|n| *n == lower)
        .and_then(|i| u32::try_from(i).ok())
        .map(|i| i + name_base)
}

fn field(s: &str, min: u32, max: u32, names: &[&str], name_base: u32) -> Option<Field> {
    let mut bits = 0u64;
    let mut any = false;
    for part in s.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, st)) => (r, st.parse::<u32>().ok().filter(|n| *n > 0)?),
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" {
            if step == 1 {
                any = true;
            }
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (
                value(a, min, max, names, name_base)?,
                value(b, min, max, names, name_base)?,
            )
        } else {
            let v = value(range, min, max, names, name_base)?;
            // `5/15` means from 5 to the end in steps of 15.
            (v, if part.contains('/') { max } else { v })
        };
        if lo > hi {
            return None;
        }
        let mut v = lo;
        while v <= hi {
            bits |= 1u64 << v;
            v += step;
        }
    }
    (bits != 0).then_some(Field { bits, any })
}

/// A parsed cron expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    second: Field,
    minute: Field,
    hour: Field,
    day: Field,
    month: Field,
    weekday: Field,
}

/// A local calendar time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Civil {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    /// 0 = Sunday.
    weekday: u32,
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_secs(secs: i64) -> Civil {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let as_u32 = |v: i64| u32::try_from(v).unwrap_or(0);
    Civil {
        year,
        month: as_u32(month),
        day: as_u32(day),
        hour: as_u32(rem / 3600),
        minute: as_u32(rem % 3600 / 60),
        second: as_u32(rem % 60),
        weekday: as_u32((days + 4).rem_euclid(7)),
    }
}

impl CronExpr {
    /// Parses a five- or six-field expression; `None` when it is not one.
    #[must_use]
    pub fn parse(expr: &str) -> Option<Self> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        let (second, rest) = match parts.len() {
            5 => (
                Field {
                    bits: 1,
                    any: false,
                },
                &parts[..],
            ),
            6 => (field(parts[0], 0, 59, &[], 0)?, &parts[1..]),
            _ => return None,
        };
        let mut weekday = field(rest[4], 0, 7, &DAYS, 0)?;
        if weekday.has(7) {
            weekday.bits = (weekday.bits & !(1 << 7)) | 1;
        }
        Some(Self {
            second,
            minute: field(rest[0], 0, 59, &[], 0)?,
            hour: field(rest[1], 0, 23, &[], 0)?,
            day: field(rest[2], 1, 31, &[], 0)?,
            month: field(rest[3], 1, 12, &MONTHS, 1)?,
            weekday,
        })
    }

    fn day_matches(&self, c: &Civil) -> bool {
        let d = self.day.has(c.day);
        let w = self.weekday.has(c.weekday);
        match (self.day.any, self.weekday.any) {
            (true, true) => true,
            (true, false) => w,
            (false, true) => d,
            (false, false) => d || w,
        }
    }

    /// The first matching time strictly after `after_ms` (Unix ms), with
    /// local time = UTC + `offset_minutes`. `None` when nothing matches
    /// within [`limits::SCRIPT_CRON_HORIZON_DAYS`] (for example 31 February).
    #[must_use]
    pub fn next_after(&self, after_ms: u64, offset_minutes: i32) -> Option<u64> {
        let offset = i64::from(offset_minutes) * 60;
        let start = i64::try_from(after_ms / 1000).ok()? + 1;
        let end = start + limits::SCRIPT_CRON_HORIZON_DAYS * 86_400;
        let mut t = start + offset;
        while t < end + offset {
            let c = civil_from_secs(t);
            if !self.month.has(c.month) {
                // First day of the next month.
                let (y, m) = if c.month == 12 {
                    (c.year + 1, 1)
                } else {
                    (c.year, c.month + 1)
                };
                t = days_from_civil(y, m, 1) * 86_400;
                continue;
            }
            if !self.day_matches(&c) {
                t = (t.div_euclid(86_400) + 1) * 86_400;
                continue;
            }
            if !self.hour.has(c.hour) {
                t = (t.div_euclid(3600) + 1) * 3600;
                continue;
            }
            if !self.minute.has(c.minute) {
                t = (t.div_euclid(60) + 1) * 60;
                continue;
            }
            if !self.second.has(c.second) {
                t += 1;
                continue;
            }
            return u64::try_from(t - offset).ok().map(|s| s * 1000);
        }
        None
    }
}

/// One cron script of a generation.
#[derive(Debug, Clone)]
pub struct CronJob {
    pub expr: CronExpr,
    pub script: ScriptSource,
}

/// The cron scripts of `loaded`; entries with an expression that does not
/// parse or a file that is not there are skipped.
#[must_use]
pub fn cron_jobs(loaded: &LoadedGeneration) -> Vec<CronJob> {
    let Some(http) = loaded.profile.http.as_ref() else {
        return Vec::new();
    };
    http.scripts
        .iter()
        .filter(|s| s.kind == HttpScriptKind::Cron)
        .take(limits::SCRIPT_MAX_ENTRIES)
        .filter_map(|s| {
            let expr = CronExpr::parse(s.cron.as_deref()?)?;
            let path = loaded
                .dir
                .as_deref()?
                .join(aether_runtime::gen_file_rel_path(
                    aether_runtime::GenFileDir::Scripts,
                    &s.sha256,
                )?);
            Some(CronJob {
                expr,
                script: ScriptSource {
                    name: s.name.clone(),
                    path,
                    flavor: flavor_of(s.origin),
                    argument: s.argument.clone(),
                    timeout_ms: s.timeout_ms,
                    binary_body: s.binary_body_mode,
                },
            })
        })
        .collect()
}

/// Jobs with a time in `(from_ms, to_ms]`, each once, in list order.
#[must_use]
pub fn due_jobs(jobs: &[CronJob], from_ms: u64, to_ms: u64, offset_minutes: i32) -> Vec<&CronJob> {
    jobs.iter()
        .filter(|j| {
            j.expr
                .next_after(from_ms, offset_minutes)
                .is_some_and(|t| t <= to_ms)
        })
        .collect()
}

fn offset_minutes() -> i32 {
    logfile::global().map_or(0, |w| w.settings().utc_offset_minutes)
}

/// Runs the cron scripts of the generation in use until the handle is
/// dropped. Waits at most [`limits::SCRIPT_CRON_RECHECK_SECS`] at a time so
/// a new generation, a new UTC offset or a clock change is seen soon.
pub fn spawn_scheduler(
    handle: &tokio::runtime::Handle,
    generations: Arc<GenerationStore>,
    runtime: Arc<ScriptRuntime>,
) -> CronHandle {
    let task = handle.spawn(async move {
        let mut last = crate::mitm::now_ms();
        let mut cached: Option<(Arc<LoadedGeneration>, Vec<CronJob>)> = None;
        loop {
            let current = generations.current();
            let fresh = match (&cached, &current) {
                (Some((old, _)), Some(new)) => !Arc::ptr_eq(old, new),
                (None, None) => false,
                _ => true,
            };
            if fresh {
                cached = current.map(|g| {
                    let jobs = cron_jobs(&g);
                    (g, jobs)
                });
            }
            let jobs = cached.as_ref().map_or(&[][..], |(_, j)| j.as_slice());
            let offset = offset_minutes();
            let now = crate::mitm::now_ms();
            let next = jobs
                .iter()
                .filter_map(|j| j.expr.next_after(last, offset))
                .min();
            let recheck = now + limits::SCRIPT_CRON_RECHECK_SECS * 1000;
            let wake = next.map_or(recheck, |n| n.min(recheck));
            if wake > now {
                tokio::time::sleep(Duration::from_millis(wake - now)).await;
            }
            let now = crate::mitm::now_ms();
            // A clock set back: start counting from the new time.
            let from = if now < last { now } else { last };
            let due: Vec<CronJob> = due_jobs(jobs, from, now, offset)
                .into_iter()
                .cloned()
                .collect();
            last = now;
            for job in due {
                if let Some(why) = runtime.defer_reason() {
                    logfile::event(
                        Level::Info,
                        &format!("定时脚本「{}」{why}，推迟到下一次", job.script.name),
                    );
                    continue;
                }
                let _ = runtime.run_cron(&job.script).await;
            }
        }
    });
    CronHandle { task }
}

/// Stops the scheduler when dropped.
#[derive(Debug)]
pub struct CronHandle {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CronHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip() {
        for days in [-1_000_000i64, -1, 0, 1, 11_016, 20_440, 2_000_000] {
            let c = civil_from_secs(days * 86_400 + 3723);
            assert_eq!(days_from_civil(c.year, c.month, c.day), days);
            assert_eq!((c.hour, c.minute, c.second), (1, 2, 3));
        }
        // 2026-12-18 is a Friday.
        let c = civil_from_secs(days_from_civil(2026, 12, 18) * 86_400);
        assert_eq!((c.year, c.month, c.day, c.weekday), (2026, 12, 18, 5));
    }
}

//! Scripts in the data plane (M4.15 T11, ADR-0023 / 0024, plan §2.4).
//!
//! [`ScriptRuntime`] owns the one script engine of the tunnel and what a
//! script can reach: the network ([`net`], through the rules), the encrypted
//! store ([`store`]) and the notification callback to the PacketTunnel shell
//! (at most [`limits::SCRIPT_NOTIFY_PER_WINDOW`] per script per minute, the
//! rest dropped and counted, Q42). The HTTP engine runs request / response
//! scripts through it; [`cron`] runs the cron scripts.
//!
//! Nothing is resident until a script runs: the engine's worker thread and
//! QuickJS runtime start on the first run and stop after 30 s idle. Under
//! `Warning` memory pressure (or worse) no script runs and messages pass
//! unchanged. Every failure passes the original message on.
//!
//! `console.*` lines and script errors go to the persistent event log
//! (redacted, each cut at [`limits::SCRIPT_LOG_LINE_MAX`]).

pub mod cron;
pub mod net;
pub mod store;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use aether_ipc::IpcScriptExec;
use aether_runtime::HttpScriptOrigin;
use aether_script::{
    MemoryStore, NoNetwork, ScriptEngine, ScriptError, ScriptFlavor, ScriptHost, ScriptInput,
    ScriptKind, ScriptNetwork, ScriptNotifier, ScriptOutput, ScriptStore,
};

use crate::limits;
use crate::logfile::{self, Level};

pub use aether_script::ScriptNotification;

/// Receives the notifications scripts post (the PacketTunnel shell shows
/// them as local notifications). Called on the script worker thread; must
/// return quickly.
pub trait ScriptEventSink: Send + Sync {
    fn notify(&self, script: &str, notification: &ScriptNotification);
}

/// A script file and how to run it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptSource {
    pub name: String,
    /// `gen-N/scripts/<sha256>.js`.
    pub path: PathBuf,
    pub flavor: ScriptFlavor,
    pub argument: Option<String>,
    pub timeout_ms: u32,
    pub binary_body: bool,
}

impl ScriptSource {
    /// The file's text; `None` when it is missing, too large or not UTF-8.
    fn read(&self) -> Option<String> {
        let meta = std::fs::metadata(&self.path).ok()?;
        if meta.len() > limits::SCRIPT_SOURCE_MAX {
            return None;
        }
        String::from_utf8(std::fs::read(&self.path).ok()?).ok()
    }
}

/// Which app's API a script of `origin` sees (Q39).
#[must_use]
pub fn flavor_of(origin: HttpScriptOrigin) -> ScriptFlavor {
    match origin {
        HttpScriptOrigin::Surge => ScriptFlavor::Surge,
        HttpScriptOrigin::QuantumultX => ScriptFlavor::QuantumultX,
        HttpScriptOrigin::Loon => ScriptFlavor::Loon,
    }
}

/// What one run came to, for the request record and the event log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Timeout,
    Error,
    SkippedPressure,
    SkippedBusy,
    /// The body was larger than the entry's `max-size` (or the engine limit),
    /// or could not be held.
    SkippedBody,
}

impl Outcome {
    /// The `IpcScriptExec::outcome` text.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::Error => "error",
            Self::SkippedPressure => "skipped-pressure",
            Self::SkippedBusy => "skipped-busy",
            Self::SkippedBody => "skipped-body",
        }
    }

    fn of(e: &ScriptError) -> Self {
        match e {
            ScriptError::Busy | ScriptError::QueueTimeout => Self::SkippedBusy,
            ScriptError::Timeout => Self::Timeout,
            ScriptError::BodyTooLarge => Self::SkippedBody,
            ScriptError::OutOfMemory
            | ScriptError::Exception(_)
            | ScriptError::InvalidInput(_)
            | ScriptError::Internal(_) => Self::Error,
        }
    }
}

/// A record entry for a run that did not happen.
#[must_use]
pub fn skipped(name: &str, phase: &str, outcome: Outcome) -> IpcScriptExec {
    IpcScriptExec {
        script_name: name.to_string(),
        phase: phase.to_string(),
        elapsed_ms: 0,
        outcome: outcome.as_str().to_string(),
        error: None,
    }
}

/// Redacted and cut to [`limits::SCRIPT_LOG_LINE_MAX`] on a char boundary.
fn log_line(s: &str) -> String {
    let mut out = logfile::redact(s);
    if out.len() > limits::SCRIPT_LOG_LINE_MAX {
        let mut end = limits::SCRIPT_LOG_LINE_MAX;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

#[derive(Default)]
struct NotifyLimiter {
    /// Recent post times per script, oldest script first.
    recent: HashMap<String, VecDeque<Instant>>,
    order: VecDeque<String>,
    dropped: HashMap<String, u64>,
}

impl NotifyLimiter {
    fn admit(&mut self, script: &str, now: Instant) -> bool {
        let window = Duration::from_secs(limits::SCRIPT_NOTIFY_WINDOW_SECS);
        if !self.recent.contains_key(script) {
            if self.order.len() >= limits::SCRIPT_NOTIFY_TRACKED
                && let Some(old) = self.order.pop_front()
            {
                self.recent.remove(&old);
            }
            self.order.push_back(script.to_string());
            self.recent.insert(script.to_string(), VecDeque::new());
        }
        let Some(times) = self.recent.get_mut(script) else {
            return false;
        };
        while times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= window)
        {
            times.pop_front();
        }
        if times.len() >= limits::SCRIPT_NOTIFY_PER_WINDOW {
            if self.dropped.len() < limits::SCRIPT_NOTIFY_TRACKED
                || self.dropped.contains_key(script)
            {
                *self.dropped.entry(script.to_string()).or_default() += 1;
            }
            return false;
        }
        times.push_back(now);
        true
    }
}

struct Shared {
    network: RwLock<Arc<dyn ScriptNetwork>>,
    store: RwLock<Arc<dyn ScriptStore>>,
    sink: RwLock<Option<Arc<dyn ScriptEventSink>>>,
    limiter: Mutex<NotifyLimiter>,
    dropped_total: AtomicU64,
}

/// Forwards to whatever network is set now.
struct NetworkFwd(Arc<Shared>);
impl ScriptNetwork for NetworkFwd {
    fn fetch(
        &self,
        req: aether_script::FetchRequest,
    ) -> Result<aether_script::FetchResponse, String> {
        let net = self.0.network.read().map(|n| Arc::clone(&n));
        match net {
            Ok(n) => n.fetch(req),
            Err(_) => Err("network unavailable".to_string()),
        }
    }
}

/// Forwards to whatever store is set now.
struct StoreFwd(Arc<Shared>);
impl StoreFwd {
    fn store(&self) -> Option<Arc<dyn ScriptStore>> {
        self.0.store.read().ok().map(|s| Arc::clone(&s))
    }
}
impl ScriptStore for StoreFwd {
    fn get(&self, partition: &str, key: &str) -> Option<String> {
        self.store()?.get(partition, key)
    }
    fn set(&self, partition: &str, key: &str, value: Option<&str>) -> bool {
        self.store().is_some_and(|s| s.set(partition, key, value))
    }
    fn clear(&self, partition: &str) -> bool {
        self.store().is_some_and(|s| s.clear(partition))
    }
}

/// Rate limit, then the sink.
struct NotifierFwd(Arc<Shared>);
impl ScriptNotifier for NotifierFwd {
    fn notify(&self, script: &str, notification: ScriptNotification) {
        let admitted = self
            .0
            .limiter
            .lock()
            .is_ok_and(|mut l| l.admit(script, Instant::now()));
        if !admitted {
            if self.0.dropped_total.fetch_add(1, Ordering::Relaxed) == 0 {
                logfile::event(
                    Level::Info,
                    &format!(
                        "脚本「{}」通知太频繁，每分钟最多 {} 条，多出的已丢弃",
                        log_line(script),
                        limits::SCRIPT_NOTIFY_PER_WINDOW
                    ),
                );
            }
            return;
        }
        let sink = self.0.sink.read().ok().and_then(|s| s.clone());
        if let Some(sink) = sink {
            sink.notify(script, &notification);
        }
    }
}

/// The script engine of the tunnel and its host.
pub struct ScriptRuntime {
    shared: Arc<Shared>,
    encrypted_store: RwLock<Option<Arc<store::EncryptedScriptStore>>>,
    engine: OnceLock<ScriptEngine>,
    low_power: AtomicBool,
}

impl std::fmt::Debug for ScriptRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptRuntime")
            .field("resident", &self.is_resident())
            .finish_non_exhaustive()
    }
}

impl Default for ScriptRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ScriptRuntime {
    /// No network, an in-memory store, no notification sink.
    #[must_use]
    pub fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                network: RwLock::new(Arc::new(NoNetwork)),
                store: RwLock::new(Arc::new(MemoryStore::default())),
                sink: RwLock::new(None),
                limiter: Mutex::new(NotifyLimiter::default()),
                dropped_total: AtomicU64::new(0),
            }),
            encrypted_store: RwLock::new(None),
            engine: OnceLock::new(),
            low_power: AtomicBool::new(false),
        }
    }

    /// The tunnel's runtime (what the HTTP engine and the cron scheduler use).
    #[must_use]
    pub fn global() -> Arc<Self> {
        static GLOBAL: OnceLock<Arc<ScriptRuntime>> = OnceLock::new();
        Arc::clone(GLOBAL.get_or_init(|| Arc::new(Self::new())))
    }

    pub fn set_network(&self, network: Arc<dyn ScriptNetwork>) {
        if let Ok(mut n) = self.shared.network.write() {
            *n = network;
        }
    }

    pub fn set_store(&self, store: Arc<dyn ScriptStore>) {
        if let Ok(mut s) = self.shared.store.write() {
            *s = store;
        }
        if let Ok(mut enc) = self.encrypted_store.write() {
            *enc = None;
        }
    }

    /// Sets the encrypted persistent store and retains a typed handle for
    /// `ListScriptStoreKeys` / `ClearScriptStore` IPC requests (M4.15 T13).
    pub fn set_encrypted_store(&self, store: Arc<store::EncryptedScriptStore>) {
        if let Ok(mut s) = self.shared.store.write() {
            *s = Arc::clone(&store) as Arc<dyn ScriptStore>;
        }
        if let Ok(mut enc) = self.encrypted_store.write() {
            *enc = Some(store);
        }
    }

    /// Lists stored keys (names + byte lengths only, never values).
    #[must_use]
    pub fn list_store_keys(&self, script_name: Option<&str>) -> Vec<aether_ipc::IpcScriptStoreKey> {
        let Some(enc) = self.encrypted_store.read().ok().and_then(|g| g.clone()) else {
            return Vec::new();
        };
        enc.keys()
            .into_iter()
            .filter(|k| script_name.is_none_or(|n| k.script == n))
            .map(|k| aether_ipc::IpcScriptStoreKey {
                script_name: k.script,
                key: k.key,
                bytes: u32::try_from(k.value_len).unwrap_or(u32::MAX),
            })
            .collect()
    }

    /// Clears one script's partition or the whole store when `script_name` is `None`.
    pub fn clear_store(&self, script_name: Option<&str>) -> bool {
        if let Some(enc) = self.encrypted_store.read().ok().and_then(|g| g.clone()) {
            return match script_name {
                Some(name) => <store::EncryptedScriptStore as ScriptStore>::clear(&enc, name),
                None => enc.clear_all(),
            };
        }
        if let Some(name) = script_name
            && let Some(s) = self.store()
        {
            return s.clear(name);
        }
        true
    }

    /// Handles v1.5 script IPC requests (`RunScriptNow`, `ListScriptStoreKeys`,
    /// `ClearScriptStore`) in the data plane (M4.15 T13).
    pub async fn handle_ipc(
        self: &Arc<Self>,
        req: &aether_ipc::IpcRequest,
        generations: &crate::generation::GenerationStore,
    ) -> Option<Result<aether_ipc::IpcResponse, (aether_ipc::IpcErrorCode, String)>> {
        match req {
            aether_ipc::IpcRequest::ListScriptStoreKeys { script_name } => {
                let entries = self.list_store_keys(script_name.as_deref());
                Some(Ok(aether_ipc::IpcResponse::ScriptStoreKeys { entries }))
            }
            aether_ipc::IpcRequest::ClearScriptStore { script_name } => {
                if self.clear_store(script_name.as_deref()) {
                    Some(Ok(aether_ipc::IpcResponse::Ack))
                } else {
                    Some(Err((
                        aether_ipc::IpcErrorCode::Internal,
                        "failed to clear script store".to_string(),
                    )))
                }
            }
            aether_ipc::IpcRequest::RunScriptNow { script_name } => {
                let Some(loaded) = generations.current() else {
                    return Some(Err((
                        aether_ipc::IpcErrorCode::BadRequest,
                        "no active generation".to_string(),
                    )));
                };
                let Some(entry) = loaded
                    .profile
                    .http
                    .as_ref()
                    .and_then(|h| h.scripts.iter().find(|s| s.name == *script_name))
                    .cloned()
                else {
                    return Some(Err((
                        aether_ipc::IpcErrorCode::BadRequest,
                        format!("script not found: {script_name}"),
                    )));
                };
                let Some(dir) = loaded.dir.as_ref() else {
                    return Some(Err((
                        aether_ipc::IpcErrorCode::Internal,
                        "generation directory unavailable".to_string(),
                    )));
                };
                let path = dir.join("scripts").join(format!("{}.js", entry.sha256));
                let Ok(source) = std::fs::read_to_string(&path) else {
                    return Some(Err((
                        aether_ipc::IpcErrorCode::Internal,
                        "script body file missing".to_string(),
                    )));
                };
                let mut input =
                    ScriptInput::cron(entry.name.clone(), source, flavor_of(entry.origin));
                input.argument = entry.argument.clone();
                input.timeout_ms = Some(entry.timeout_ms);
                let rt = Arc::clone(self);
                let name_copy = entry.name.clone();
                let started = Instant::now();
                let res = tokio::task::spawn_blocking(move || rt.run_blocking(input)).await;
                let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
                match res {
                    Ok(Ok(out)) => {
                        let logs: Vec<String> = out
                            .logs
                            .into_iter()
                            .take(50)
                            .map(|l| crate::logfile::redact(&l))
                            .collect();
                        Some(Ok(aether_ipc::IpcResponse::ScriptRun {
                            result: aether_ipc::IpcScriptRunResult {
                                script_name: name_copy,
                                elapsed_ms,
                                outcome: if out.done_called {
                                    "ok".to_string()
                                } else {
                                    "pass".to_string()
                                },
                                logs,
                            },
                        }))
                    }
                    Ok(Err(err)) => Some(Ok(aether_ipc::IpcResponse::ScriptRun {
                        result: aether_ipc::IpcScriptRunResult {
                            script_name: name_copy,
                            elapsed_ms,
                            outcome: format!("error: {}", crate::logfile::redact(&err.to_string())),
                            logs: Vec::new(),
                        },
                    })),
                    Err(e) => Some(Err((
                        aether_ipc::IpcErrorCode::Internal,
                        format!("script worker join error: {e}"),
                    ))),
                }
            }
            _ => None,
        }
    }

    /// The store scripts use now.
    #[must_use]
    pub fn store(&self) -> Option<Arc<dyn ScriptStore>> {
        self.shared.store.read().ok().map(|s| Arc::clone(&s))
    }

    /// The notification callback (Q42); `None` drops notifications.
    pub fn set_event_sink(&self, sink: Option<Arc<dyn ScriptEventSink>>) {
        if let Ok(mut s) = self.shared.sink.write() {
            *s = sink;
        }
    }

    /// Notifications dropped by the per-script limit, and per script.
    #[must_use]
    pub fn notifications_dropped(&self) -> (u64, Vec<(String, u64)>) {
        let per = self.shared.limiter.lock().map_or_else(
            |_| Vec::new(),
            |l| {
                let mut v: Vec<_> = l.dropped.iter().map(|(k, n)| (k.clone(), *n)).collect();
                v.sort();
                v
            },
        );
        (self.shared.dropped_total.load(Ordering::Relaxed), per)
    }

    /// Low Power Mode from the shell: cron scripts wait while it is on.
    pub fn set_low_power(&self, on: bool) {
        self.low_power.store(on, Ordering::Relaxed);
    }

    /// Why a cron script should wait now, if it should.
    #[must_use]
    pub fn defer_reason(&self) -> Option<&'static str> {
        if crate::mitm::MitmRuntime::global().pressure_warning() {
            Some("遇到内存压力")
        } else if self.low_power.load(Ordering::Relaxed) {
            Some("在低电量模式下")
        } else {
            None
        }
    }

    /// Request / response scripts are skipped now (memory pressure `Warning`
    /// or worse).
    #[must_use]
    pub fn scripts_paused() -> bool {
        crate::mitm::MitmRuntime::global().pressure_warning()
    }

    /// Whether the engine's worker (and possibly a QuickJS runtime) exists.
    #[must_use]
    pub fn is_resident(&self) -> bool {
        self.engine.get().is_some_and(ScriptEngine::is_resident)
    }

    fn engine(&self) -> &ScriptEngine {
        self.engine.get_or_init(|| {
            ScriptEngine::new(ScriptHost {
                network: Arc::new(NetworkFwd(Arc::clone(&self.shared))),
                store: Arc::new(StoreFwd(Arc::clone(&self.shared))),
                notifier: Arc::new(NotifierFwd(Arc::clone(&self.shared))),
            })
        })
    }

    /// Runs `input` and waits (blocking), writing its log lines and any
    /// failure to the event log.
    pub fn run_blocking(&self, input: ScriptInput) -> Result<ScriptOutput, ScriptError> {
        let name = input.name.clone();
        let result = self.engine().run(input);
        log_run(&name, &result);
        result
    }

    /// [`Self::run_blocking`] on a blocking thread of the tokio runtime.
    pub async fn run(self: &Arc<Self>, input: ScriptInput) -> Result<ScriptOutput, ScriptError> {
        let rt = Arc::clone(self);
        match tokio::task::spawn_blocking(move || rt.run_blocking(input)).await {
            Ok(r) => r,
            Err(_) => Err(ScriptError::Internal("script task failed".to_string())),
        }
    }

    /// Runs one HTTP script; the record entry comes back with the output.
    pub async fn run_http(
        self: &Arc<Self>,
        src: &ScriptSource,
        kind: ScriptKind,
        request: aether_script::ScriptRequest,
        response: Option<aether_script::ScriptResponse>,
    ) -> (IpcScriptExec, Option<ScriptOutput>) {
        let phase = if kind == ScriptKind::Response {
            "response"
        } else {
            "request"
        };
        let started = Instant::now();
        let Some(source) = src.read() else {
            logfile::event(
                Level::Warn,
                &format!("脚本「{}」的文件读不到，已跳过", log_line(&src.name)),
            );
            let mut rec = skipped(&src.name, phase, Outcome::Error);
            rec.error = Some("script file missing".to_string());
            return (rec, None);
        };
        let input = ScriptInput {
            name: src.name.clone(),
            source,
            flavor: src.flavor,
            kind,
            argument: src.argument.clone(),
            request: Some(request),
            response,
            binary_body: src.binary_body,
            timeout_ms: Some(src.timeout_ms),
        };
        let result = self.run(input).await;
        let elapsed = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        match result {
            Ok(out) => {
                let rec = IpcScriptExec {
                    script_name: src.name.clone(),
                    phase: phase.to_string(),
                    elapsed_ms: elapsed,
                    outcome: Outcome::Ok.as_str().to_string(),
                    error: out.errors.first().map(|e| log_line(e)),
                };
                (rec, Some(out))
            }
            Err(e) => {
                let rec = IpcScriptExec {
                    script_name: src.name.clone(),
                    phase: phase.to_string(),
                    elapsed_ms: elapsed,
                    outcome: Outcome::of(&e).as_str().to_string(),
                    error: Some(log_line(&e.to_string())),
                };
                (rec, None)
            }
        }
    }

    /// Runs a cron script now.
    pub async fn run_cron(
        self: &Arc<Self>,
        src: &ScriptSource,
    ) -> Result<ScriptOutput, ScriptError> {
        let Some(source) = src.read() else {
            logfile::event(
                Level::Warn,
                &format!("定时脚本「{}」的文件读不到，已跳过", log_line(&src.name)),
            );
            return Err(ScriptError::InvalidInput("script file missing".to_string()));
        };
        let mut input = ScriptInput::cron(src.name.clone(), source, src.flavor);
        input.argument = src.argument.clone();
        input.timeout_ms = Some(src.timeout_ms);
        input.binary_body = src.binary_body;
        self.run(input).await
    }
}

/// Writes a run's `console.*` lines, errors and failure to the event log.
fn log_run(name: &str, result: &Result<ScriptOutput, ScriptError>) {
    let shown = log_line(name);
    match result {
        Ok(out) => {
            let mut written = 0usize;
            let lines = out
                .logs
                .iter()
                .map(|l| (Level::Info, l))
                .chain(out.errors.iter().map(|e| (Level::Warn, e)));
            let total = out.logs.len() + out.errors.len();
            for (level, line) in lines {
                if written >= limits::SCRIPT_LOG_LINES_PER_RUN {
                    break;
                }
                logfile::event(level, &log_line(&format!("脚本「{shown}」：{line}")));
                written += 1;
            }
            let more = (total - written) as u64 + u64::from(out.logs_dropped);
            if more > 0 {
                logfile::event(
                    Level::Info,
                    &format!("脚本「{shown}」：另有 {more} 行日志未记录"),
                );
            }
        }
        Err(e) => {
            let what = match e {
                ScriptError::Busy | ScriptError::QueueTimeout => {
                    "排队的脚本太多，这次没跑，报文原样放行".to_string()
                }
                ScriptError::Timeout => "运行超时，报文原样放行".to_string(),
                ScriptError::OutOfMemory => "内存超出上限，报文原样放行".to_string(),
                other => format!("运行出错，报文原样放行：{other}"),
            };
            logfile::event(Level::Warn, &log_line(&format!("脚本「{shown}」{what}")));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn limiter_allows_three_per_minute_per_script() {
        let mut l = NotifyLimiter::default();
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(l.admit("a", t0));
        }
        assert!(!l.admit("a", t0));
        assert!(l.admit("b", t0), "another script has its own budget");
        assert!(l.admit("a", t0 + Duration::from_secs(61)));
        assert_eq!(l.dropped.get("a"), Some(&1));
    }

    #[test]
    fn log_lines_are_cut_on_a_char_boundary() {
        let s = "好".repeat(1000);
        let out = log_line(&s);
        assert!(out.len() <= limits::SCRIPT_LOG_LINE_MAX);
        assert!(out.chars().all(|c| c == '好'));
    }
}

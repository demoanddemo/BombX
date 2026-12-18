//! `aether-script`: the sandboxed script engine (ADR-0023, plan M4.15 §2.4).
//!
//! Runs Surge / Quantumult X / Loon scripts on QuickJS-ng (through `rquickjs`).
//!
//! - **One script at a time.** A single worker thread owns the QuickJS runtime and
//!   takes jobs from a short queue; when the queue is full, or a job waited too
//!   long, [`ScriptEngine::run`] returns [`ScriptError::Busy`] /
//!   [`ScriptError::QueueTimeout`] and the caller passes the original message on.
//! - **Fresh context per run.** Every run gets a new context that is destroyed
//!   when the run ends; the runtime itself (and the worker thread) is released
//!   after [`limits::IDLE_RELEASE`] without work, so nothing stays resident when
//!   no script is enabled or running.
//! - **Limits.** Heap ([`limits::HEAP_LIMIT_BYTES`]), run time
//!   ([`limits::TIMEOUT_MS_MAX`], a script may ask for less, never more), body
//!   size ([`limits::BODY_MAX_BYTES`]), at most [`limits::MAX_REQUESTS`] network
//!   requests per run.
//! - **Sandbox.** No file system, no `require`, no module loader, no remote code.
//!   Network, storage and notifications come in through the traits in
//!   [`ScriptHost`]; this crate does not depend on `aether-engine`.
//! - **Identity by source (Q39 (a)).** A script sees the globals of the app it
//!   came from ([`ScriptFlavor`]), so `Env.js`-style detection takes the branch
//!   its author tested.

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

mod run;

/// Limits. The three budget numbers mirror `budgets.toml` (Q36, owner approved
/// 2026-12-18); `tests/budgets.rs` fails if they drift apart.
pub mod limits {
    use std::time::Duration;

    /// QuickJS heap limit per run. Mirrors `ios_script_heap_mib_max = 6`.
    pub const HEAP_LIMIT_BYTES: usize = 6 * 1024 * 1024;
    /// Longest run. Mirrors `script_timeout_ms_max = 2000`. A script's own
    /// `timeout=` can only lower it.
    pub const TIMEOUT_MS_MAX: u32 = 2000;
    /// Largest body handed to or taken from a script, and largest `ungzip`
    /// output. Mirrors `http_body_buffer_kib_max = 2048`.
    pub const BODY_MAX_BYTES: usize = 2048 * 1024;
    /// Network requests one run may start (`$httpClient` / `$task.fetch`).
    pub const MAX_REQUESTS: u32 = 8;
    /// Requests in flight at once. The worker runs them one after another, so
    /// the real figure is 1; kept as a named bound for the data-plane host.
    pub const MAX_CONCURRENT_REQUESTS: u32 = 2;
    /// Timers pending at once in one run.
    pub const MAX_TIMERS: usize = 64;
    /// Jobs waiting behind the one that runs.
    pub const QUEUE_DEPTH: usize = 4;
    /// A job that waited longer than this is not run.
    pub const QUEUE_WAIT: Duration = Duration::from_millis(1000);
    /// Runtime and worker thread are released after this long without work.
    pub const IDLE_RELEASE: Duration = Duration::from_secs(30);
    /// QuickJS stack limit; the worker thread gets [`WORKER_STACK_BYTES`].
    pub const JS_STACK_BYTES: usize = 512 * 1024;
    /// Stack of the worker thread.
    pub const WORKER_STACK_BYTES: usize = 1024 * 1024;
    /// Longest single log line or error message kept (ADR-0020 truncation).
    pub const LOG_LINE_MAX_BYTES: usize = 1024;
    /// Log lines kept per run; later ones are counted, not kept.
    pub const LOG_LINES_MAX: usize = 100;
    /// Largest value `$persistentStore` / `$prefs` accepts (plan §2.4).
    pub const STORE_VALUE_MAX_BYTES: usize = 256 * 1024;
    /// Longest script source accepted.
    pub const SOURCE_MAX_BYTES: usize = 4 * 1024 * 1024;
}

// ---------------------------------------------------------------------------
// Input / output types
// ---------------------------------------------------------------------------

/// Which app's API a script sees (Q39 (a)). Scripts from Surge, Shadowrocket or
/// an unknown source get [`ScriptFlavor::Surge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ScriptFlavor {
    #[default]
    Surge,
    QuantumultX,
    Loon,
}

impl ScriptFlavor {
    fn tag(self) -> &'static str {
        match self {
            Self::Surge => "surge",
            Self::QuantumultX => "qx",
            Self::Loon => "loon",
        }
    }
}

/// What the script is run for. QX `script-request-header` / `-body` and
/// `script-echo-response` are [`ScriptKind::Request`]; `script-response-*` is
/// [`ScriptKind::Response`]; `cron` and `[task_local]` are [`ScriptKind::Cron`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptKind {
    Request,
    Response,
    Cron,
}

impl ScriptKind {
    fn tag(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
            Self::Cron => "cron",
        }
    }

    fn script_type(self) -> &'static str {
        match self {
            Self::Request => "http-request",
            Self::Response => "http-response",
            Self::Cron => "cron",
        }
    }
}

/// The request a script sees as `$request`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScriptRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    /// `None` when the script was not configured with `requires-body`.
    pub body: Option<Vec<u8>>,
}

/// The response a script sees as `$response`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScriptResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// One run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptInput {
    /// Script name; also the storage partition (plan §2.4).
    pub name: String,
    pub source: String,
    pub flavor: ScriptFlavor,
    pub kind: ScriptKind,
    /// `argument=` from the script entry.
    pub argument: Option<String>,
    /// Required for [`ScriptKind::Request`] and [`ScriptKind::Response`].
    pub request: Option<ScriptRequest>,
    /// Required for [`ScriptKind::Response`].
    pub response: Option<ScriptResponse>,
    /// Surge / Loon `binary-body-mode`: bodies are `Uint8Array`, not strings.
    /// (QX always offers both `body` and `bodyBytes`.)
    pub binary_body: bool,
    /// `timeout=` from the script entry, in milliseconds; capped at
    /// [`limits::TIMEOUT_MS_MAX`].
    pub timeout_ms: Option<u32>,
}

impl ScriptInput {
    /// A run with no request or response, for `cron` / `[task_local]`.
    pub fn cron(name: impl Into<String>, source: impl Into<String>, flavor: ScriptFlavor) -> Self {
        Self {
            name: name.into(),
            source: source.into(),
            flavor,
            kind: ScriptKind::Cron,
            argument: None,
            request: None,
            response: None,
            binary_body: false,
            timeout_ms: None,
        }
    }
}

/// Fields a request script changed; `None` keeps the original.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestChange {
    pub url: Option<String>,
    pub method: Option<String>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<Vec<u8>>,
}

/// Fields a response script changed; `None` keeps the original.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResponseChange {
    pub status: Option<u16>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<Vec<u8>>,
}

/// A response made up by a request script (Surge / Loon `{response: …}`, QX
/// echo response).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyntheticResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// What to do with the message after the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptAction {
    /// Send the original on (also: `$done()`, `$done({})`, cron scripts, a
    /// script that ended without calling `$done`).
    Pass,
    Request(RequestChange),
    Response(ResponseChange),
    Respond(SyntheticResponse),
}

/// Result of a run that finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptOutput {
    pub action: ScriptAction,
    /// Whether the script called `$done`. A request / response script that ran
    /// out of work without it gets [`ScriptAction::Pass`].
    pub done_called: bool,
    /// `console.*` lines, each cut at [`limits::LOG_LINE_MAX_BYTES`].
    pub logs: Vec<String>,
    /// Log lines dropped beyond [`limits::LOG_LINES_MAX`].
    pub logs_dropped: u32,
    /// Exceptions that did not stop the run (for example, thrown in a callback
    /// after `$done`), each cut at [`limits::LOG_LINE_MAX_BYTES`].
    pub errors: Vec<String>,
    pub requests_made: u32,
    pub notifications: u32,
    pub elapsed: Duration,
    /// QuickJS heap in use when the run ended, before the context was freed.
    pub heap_used_bytes: u64,
}

/// Why a run produced no result. In every case the caller passes the original
/// message on unchanged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScriptError {
    #[error("script queue is full")]
    Busy,
    #[error("script waited too long in the queue")]
    QueueTimeout,
    #[error("script ran past its time limit")]
    Timeout,
    #[error("script ran out of memory")]
    OutOfMemory,
    #[error("script error: {0}")]
    Exception(String),
    #[error("body larger than the script limit")]
    BodyTooLarge,
    #[error("invalid script input: {0}")]
    InvalidInput(String),
    #[error("script engine failure: {0}")]
    Internal(String),
}

// ---------------------------------------------------------------------------
// Host traits
// ---------------------------------------------------------------------------

/// A request a script started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// Surge `policy`, Loon `node`, QX `opts.policy`.
    pub policy: Option<String>,
    /// The script's own timeout, already capped by the time the run has left.
    pub timeout: Duration,
    pub auto_redirect: bool,
}

/// The answer to a [`FetchRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FetchResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Network for `$httpClient` / `$task.fetch`. In the data plane this goes
/// through the rule engine (plan §2.4); it must return within `req.timeout`.
pub trait ScriptNetwork: Send + Sync {
    /// Performs the request. The error string is handed to the script.
    fn fetch(&self, req: FetchRequest) -> Result<FetchResponse, String>;
}

/// `$persistentStore` / `$prefs`, partitioned by script name.
pub trait ScriptStore: Send + Sync {
    fn get(&self, partition: &str, key: &str) -> Option<String>;
    /// `None` removes the key. Returns whether the value was stored.
    fn set(&self, partition: &str, key: &str, value: Option<&str>) -> bool;
    /// Removes every key of the partition (QX `removeAllValues`).
    fn clear(&self, partition: &str) -> bool;
}

/// A notification a script posted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScriptNotification {
    pub title: String,
    pub subtitle: String,
    pub body: String,
    pub open_url: Option<String>,
    pub media_url: Option<String>,
}

/// `$notification.post` / `$notify`. Rate limiting per script (Q42) is the
/// host's job, because it spans runs.
pub trait ScriptNotifier: Send + Sync {
    fn notify(&self, script: &str, notification: ScriptNotification);
}

/// Everything a script can reach outside its context.
#[derive(Clone)]
pub struct ScriptHost {
    pub network: Arc<dyn ScriptNetwork>,
    pub store: Arc<dyn ScriptStore>,
    pub notifier: Arc<dyn ScriptNotifier>,
}

impl ScriptHost {
    /// No network, an in-memory store, notifications dropped. For syntax checks
    /// and "try with a sample" runs in the control plane.
    pub fn offline() -> Self {
        Self {
            network: Arc::new(NoNetwork),
            store: Arc::new(MemoryStore::default()),
            notifier: Arc::new(NoNotifier),
        }
    }
}

/// A [`ScriptNetwork`] that refuses every request.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNetwork;

impl ScriptNetwork for NoNetwork {
    fn fetch(&self, _req: FetchRequest) -> Result<FetchResponse, String> {
        Err("network is not available here".to_owned())
    }
}

/// A [`ScriptNotifier`] that drops notifications.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNotifier;

impl ScriptNotifier for NoNotifier {
    fn notify(&self, _script: &str, _notification: ScriptNotification) {}
}

/// An in-memory [`ScriptStore`].
#[derive(Debug, Default)]
pub struct MemoryStore {
    map: Mutex<HashMap<(String, String), String>>,
}

impl MemoryStore {
    fn map(&self) -> MutexGuard<'_, HashMap<(String, String), String>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl ScriptStore for MemoryStore {
    fn get(&self, partition: &str, key: &str) -> Option<String> {
        self.map()
            .get(&(partition.to_owned(), key.to_owned()))
            .cloned()
    }

    fn set(&self, partition: &str, key: &str, value: Option<&str>) -> bool {
        let k = (partition.to_owned(), key.to_owned());
        match value {
            Some(v) => {
                self.map().insert(k, v.to_owned());
            }
            None => {
                self.map().remove(&k);
            }
        }
        true
    }

    fn clear(&self, partition: &str) -> bool {
        self.map().retain(|(p, _), _| p != partition);
        true
    }
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

/// Engine settings. Every limit can only be lowered below [`limits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    pub heap_limit_bytes: usize,
    pub timeout_ms_max: u32,
    pub queue_depth: usize,
    pub queue_wait: Duration,
    pub idle_release: Duration,
    /// `$environment.system` (Surge), e.g. `iOS` or `macOS`.
    pub system: String,
    /// `$environment.language` (Surge).
    pub language: String,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            heap_limit_bytes: limits::HEAP_LIMIT_BYTES,
            timeout_ms_max: limits::TIMEOUT_MS_MAX,
            queue_depth: limits::QUEUE_DEPTH,
            queue_wait: limits::QUEUE_WAIT,
            idle_release: limits::IDLE_RELEASE,
            system: "iOS".to_owned(),
            language: "zh-Hans".to_owned(),
        }
    }
}

impl EngineConfig {
    fn clamped(mut self) -> Self {
        self.heap_limit_bytes = self.heap_limit_bytes.min(limits::HEAP_LIMIT_BYTES);
        self.timeout_ms_max = self.timeout_ms_max.min(limits::TIMEOUT_MS_MAX);
        self.queue_depth = self.queue_depth.clamp(1, limits::QUEUE_DEPTH);
        self.queue_wait = self.queue_wait.min(limits::QUEUE_WAIT);
        self.idle_release = self.idle_release.min(limits::IDLE_RELEASE);
        self
    }
}

type Reply = Result<ScriptOutput, ScriptError>;

struct Job {
    input: ScriptInput,
    enqueued: Instant,
    reply: mpsc::Sender<Reply>,
}

struct Worker {
    tx: SyncSender<Job>,
    thread: JoinHandle<()>,
}

/// The script engine. Cheap to create: no thread or QuickJS runtime exists
/// until the first run, and both go away after [`EngineConfig::idle_release`].
pub struct ScriptEngine {
    host: ScriptHost,
    config: Arc<EngineConfig>,
    worker: Mutex<Option<Worker>>,
}

impl ScriptEngine {
    pub fn new(host: ScriptHost) -> Self {
        Self::with_config(host, EngineConfig::default())
    }

    pub fn with_config(host: ScriptHost, config: EngineConfig) -> Self {
        Self {
            host,
            config: Arc::new(config.clamped()),
            worker: Mutex::new(None),
        }
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Runs one script and waits for the result. Blocking: call it from a
    /// thread that may block (for example `spawn_blocking`).
    pub fn run(&self, input: ScriptInput) -> Result<ScriptOutput, ScriptError> {
        validate(&input)?;
        // One retry covers a worker that exited for idleness just as the job
        // was handed to it.
        let mut input = Some(input);
        for _ in 0..2 {
            let Some(job_input) = input.take() else { break };
            let (reply_tx, reply_rx) = mpsc::channel();
            let job = Job {
                input: job_input,
                enqueued: Instant::now(),
                reply: reply_tx,
            };
            match self.submit(job) {
                Ok(()) => {}
                Err(Submit::Busy) => return Err(ScriptError::Busy),
                Err(Submit::Gone(job)) => {
                    input = Some(job.input);
                    continue;
                }
            }
            let wait = self.config.queue_wait
                + Duration::from_millis(u64::from(self.config.timeout_ms_max))
                + Duration::from_millis(500);
            return match reply_rx.recv_timeout(wait) {
                Ok(reply) => reply,
                Err(RecvTimeoutError::Timeout) => Err(ScriptError::Timeout),
                Err(RecvTimeoutError::Disconnected) => {
                    Err(ScriptError::Internal("script worker stopped".to_owned()))
                }
            };
        }
        Err(ScriptError::Internal(
            "script worker could not be started".to_owned(),
        ))
    }

    /// Whether a worker thread (and with it possibly a QuickJS runtime) exists.
    pub fn is_resident(&self) -> bool {
        self.lock_worker()
            .as_ref()
            .is_some_and(|w| !w.thread.is_finished())
    }

    /// Stops the worker now; the next run starts a new one.
    pub fn shutdown(&self) {
        let worker = self.lock_worker().take();
        if let Some(w) = worker {
            drop(w.tx);
            let _ = w.thread.join();
        }
    }

    fn lock_worker(&self) -> MutexGuard<'_, Option<Worker>> {
        self.worker.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn submit(&self, job: Job) -> Result<(), Submit> {
        let mut guard = self.lock_worker();
        if guard.as_ref().is_none_or(|w| w.thread.is_finished()) {
            *guard = Some(self.spawn_worker().map_err(|_| Submit::Busy)?);
        }
        let Some(worker) = guard.as_ref() else {
            return Err(Submit::Busy);
        };
        match worker.tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(Submit::Busy),
            Err(TrySendError::Disconnected(job)) => {
                *guard = None;
                Err(Submit::Gone(Box::new(job)))
            }
        }
    }

    fn spawn_worker(&self) -> std::io::Result<Worker> {
        let (tx, rx) = mpsc::sync_channel::<Job>(self.config.queue_depth);
        let host = self.host.clone();
        let config = Arc::clone(&self.config);
        let thread = std::thread::Builder::new()
            .name("aether-script".to_owned())
            .stack_size(limits::WORKER_STACK_BYTES)
            .spawn(move || worker_loop(&rx, &host, &config))?;
        Ok(Worker { tx, thread })
    }
}

impl Drop for ScriptEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

enum Submit {
    Busy,
    Gone(Box<Job>),
}

fn worker_loop(rx: &Receiver<Job>, host: &ScriptHost, config: &EngineConfig) {
    let mut runner: Option<run::Runner> = None;
    loop {
        let job = match rx.recv_timeout(config.idle_release) {
            Ok(job) => job,
            // Idle or engine dropped: free the runtime and end the thread.
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return,
        };
        if job.enqueued.elapsed() > config.queue_wait {
            let _ = job.reply.send(Err(ScriptError::QueueTimeout));
            continue;
        }
        if runner.is_none() {
            match run::Runner::new(config) {
                Ok(r) => runner = Some(r),
                Err(e) => {
                    let _ = job.reply.send(Err(e));
                    continue;
                }
            }
        }
        let Some(r) = runner.as_ref() else { continue };
        let reply = r.run(job.input, host, config);
        // QuickJS may not give back everything after running out of memory;
        // start the next run on a new runtime.
        if matches!(
            reply,
            Err(ScriptError::OutOfMemory | ScriptError::Internal(_))
        ) {
            runner = None;
        }
        let _ = job.reply.send(reply);
    }
}

fn validate(input: &ScriptInput) -> Result<(), ScriptError> {
    if input.source.len() > limits::SOURCE_MAX_BYTES {
        return Err(ScriptError::InvalidInput(
            "script source is too large".to_owned(),
        ));
    }
    let too_big =
        |b: &Option<Vec<u8>>| b.as_ref().is_some_and(|b| b.len() > limits::BODY_MAX_BYTES);
    if input.request.as_ref().is_some_and(|r| too_big(&r.body))
        || input.response.as_ref().is_some_and(|r| too_big(&r.body))
    {
        return Err(ScriptError::BodyTooLarge);
    }
    match input.kind {
        ScriptKind::Request if input.request.is_none() => Err(ScriptError::InvalidInput(
            "a request script needs a request".to_owned(),
        )),
        ScriptKind::Response if input.request.is_none() || input.response.is_none() => {
            Err(ScriptError::InvalidInput(
                "a response script needs a request and a response".to_owned(),
            ))
        }
        _ => Ok(()),
    }
}

/// Parses `source` without running it. For the control plane's script editor
/// and import checks. Returns the syntax error message.
pub fn check_syntax(source: &str) -> Result<(), String> {
    if source.len() > limits::SOURCE_MAX_BYTES {
        return Err("script source is too large".to_owned());
    }
    run::check_syntax(source, &EngineConfig::default())
}

/// Cuts `s` to at most `max` bytes on a character boundary.
fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

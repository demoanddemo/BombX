//! One run on the worker thread: fresh context, prelude, user script, then the
//! event loop (promise jobs, script requests one at a time, timers) until
//! `$done`, the deadline, or nothing is left to do.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::Read;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rquickjs::context::EvalOptions;
use rquickjs::function::Opt;
use rquickjs::{Context, Ctx, Function, Object, Runtime, TypedArray, Value};
use serde_json::{Value as Json, json};

use crate::{
    EngineConfig, FetchRequest, RequestChange, ResponseChange, ScriptAction, ScriptError,
    ScriptHost, ScriptInput, ScriptKind, ScriptNotification, ScriptOutput, SyntheticResponse,
    limits, truncate,
};

const PRELUDE: &str = include_str!("prelude.js");

/// Versions shown to scripts that check them (`$environment['surge-version']`,
/// `$loon`). Recent enough for scripts that require a minimum version.
const SURGE_VERSION: &str = "5.20.0";
const SURGE_BUILD: &str = "3000";
const LOON_VERSION: &str = "3.2.0";
const LOON_BUILD: &str = "800";

/// Longest notification text field kept.
const NOTIFY_TEXT_MAX: usize = 4096;

pub(crate) struct Runner {
    rt: Runtime,
    deadline: Rc<Cell<Instant>>,
    tripped: Rc<Cell<bool>>,
    rejections: Rc<RefCell<Vec<String>>>,
}

impl Runner {
    pub(crate) fn new(config: &EngineConfig) -> Result<Self, ScriptError> {
        let rt = Runtime::new().map_err(|e| ScriptError::Internal(e.to_string()))?;
        rt.set_memory_limit(config.heap_limit_bytes);
        rt.set_max_stack_size(limits::JS_STACK_BYTES);
        let deadline = Rc::new(Cell::new(Instant::now()));
        let tripped = Rc::new(Cell::new(false));
        {
            let deadline = Rc::clone(&deadline);
            let tripped = Rc::clone(&tripped);
            rt.set_interrupt_handler(Some(Box::new(move || {
                if Instant::now() >= deadline.get() {
                    tripped.set(true);
                    true
                } else {
                    false
                }
            })));
        }
        let rejections = Rc::new(RefCell::new(Vec::new()));
        {
            let rejections = Rc::clone(&rejections);
            rt.set_host_promise_rejection_tracker(Some(Box::new(
                move |_ctx, _promise, reason, is_handled| {
                    if !is_handled {
                        let mut r = rejections.borrow_mut();
                        if r.len() < limits::LOG_LINES_MAX {
                            r.push(truncate(
                                format!("unhandled rejection: {}", describe(&reason)),
                                limits::LOG_LINE_MAX_BYTES,
                            ));
                        }
                    }
                },
            )));
        }
        Ok(Self {
            rt,
            deadline,
            tripped,
            rejections,
        })
    }

    pub(crate) fn run(
        &self,
        input: ScriptInput,
        host: &ScriptHost,
        config: &EngineConfig,
    ) -> Result<ScriptOutput, ScriptError> {
        let start = Instant::now();
        let timeout_ms = input
            .timeout_ms
            .map_or(config.timeout_ms_max, |t| t.min(config.timeout_ms_max))
            .max(1);
        let deadline = start + Duration::from_millis(u64::from(timeout_ms));
        self.deadline.set(deadline);
        self.tripped.set(false);
        self.rejections.borrow_mut().clear();

        let prelude_input = prelude_input(&input, config);
        let ScriptInput {
            name,
            source,
            request,
            response,
            ..
        } = input;
        let state = Rc::new(RefCell::new(RunState {
            name,
            bodies: [request.and_then(|r| r.body), response.and_then(|r| r.body)],
            ..RunState::default()
        }));

        let result = match Context::full(&self.rt) {
            Ok(ctx) => {
                let r = ctx.with(|ctx| {
                    drive(
                        &ctx,
                        &source,
                        prelude_input,
                        host,
                        &state,
                        deadline,
                        &self.tripped,
                    )
                });
                // Measured before the context goes, so it covers the run.
                let used = self.rt.memory_usage().memory_used_size;
                drop(ctx);
                (r, used)
            }
            Err(rquickjs::Error::Allocation) => (Err(ScriptError::OutOfMemory), 0),
            Err(e) => (Err(ScriptError::Internal(e.to_string())), 0),
        };
        let (result, used) = result;
        let heap_used = u64::try_from(used).unwrap_or(0);
        self.rt.run_gc();
        // Nothing of the run may outlive it.
        self.deadline.set(Instant::now());

        let mut st = state.take();
        st.errors.append(&mut self.rejections.borrow_mut());
        finish(result, st, start, heap_used)
    }
}

#[derive(Default)]
struct RunState {
    name: String,
    /// `[request body, response body]`.
    bodies: [Option<Vec<u8>>; 2],
    done: Option<(String, Option<Vec<u8>>)>,
    fetches: VecDeque<(i32, Result<FetchRequest, String>)>,
    requests_made: u32,
    /// `(due, id)`; ids grow, so ties run in the order they were set.
    timers: Vec<(Instant, i32)>,
    next_id: i32,
    logs: Vec<String>,
    logs_dropped: u32,
    errors: Vec<String>,
    notifications: u32,
    oom: bool,
}

impl RunState {
    fn next_id(&mut self) -> i32 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.next_id
    }

    fn take_earliest_timer(&mut self) -> Option<(Instant, i32)> {
        let i = self
            .timers
            .iter()
            .enumerate()
            .min_by_key(|(_, (due, id))| (*due, *id))
            .map(|(i, _)| i)?;
        Some(self.timers.swap_remove(i))
    }

    fn push_error(&mut self, msg: String) {
        if msg.contains("out of memory") {
            self.oom = true;
        }
        if self.errors.len() < limits::LOG_LINES_MAX {
            self.errors.push(truncate(msg, limits::LOG_LINE_MAX_BYTES));
        }
    }
}

fn prelude_input(input: &ScriptInput, config: &EngineConfig) -> Json {
    let (version, build) = match input.flavor {
        crate::ScriptFlavor::Loon => (LOON_VERSION, LOON_BUILD),
        _ => (SURGE_VERSION, SURGE_BUILD),
    };
    let headers = |h: &[(String, String)]| -> Json {
        Json::Array(h.iter().map(|(k, v)| json!([k, v])).collect())
    };
    json!({
        "flavor": input.flavor.tag(),
        "kind": input.kind.tag(),
        "scriptType": input.kind.script_type(),
        "binary": input.binary_body,
        "name": input.name,
        "argument": input.argument,
        "version": version,
        "build": build,
        "language": config.language,
        "system": config.system,
        "request": input.request.as_ref().filter(|_| input.kind != ScriptKind::Cron).map(|r| json!({
            "url": r.url,
            "method": r.method,
            "headers": headers(&r.headers),
            "hasBody": r.body.is_some(),
        })),
        "response": input.response.as_ref().filter(|_| input.kind == ScriptKind::Response).map(|r| json!({
            "status": r.status,
            "headers": headers(&r.headers),
            "hasBody": r.body.is_some(),
        })),
    })
}

fn eval_options(filename: &str) -> EvalOptions {
    let mut o = EvalOptions::default();
    o.global = true;
    o.strict = false;
    o.promise = false;
    o.filename = Some(filename.to_owned());
    o
}

fn internal(e: &rquickjs::Error) -> ScriptError {
    match e {
        rquickjs::Error::Allocation => ScriptError::OutOfMemory,
        e => ScriptError::Internal(e.to_string()),
    }
}

/// Records the error of a call into script code (an exception thrown by the
/// script, or the interrupt / out-of-memory error QuickJS raises).
fn note<T>(ctx: &Ctx<'_>, st: &Rc<RefCell<RunState>>, r: rquickjs::Result<T>) {
    match r {
        Ok(_) => {}
        Err(rquickjs::Error::Exception) => {
            let v = ctx.catch();
            if v.is_null() {
                // QuickJS raises an exception with no value when it cannot even
                // allocate the "out of memory" error.
                st.borrow_mut().oom = true;
            } else {
                st.borrow_mut().push_error(describe(&v));
            }
        }
        Err(rquickjs::Error::Allocation) => st.borrow_mut().oom = true,
        Err(e) => st.borrow_mut().push_error(e.to_string()),
    }
}

/// `message` plus `stack` of an error object, or the value as a string.
fn describe(v: &Value<'_>) -> String {
    if let Some(obj) = v.as_object() {
        let message: Option<String> = obj.get("message").ok();
        let name: Option<String> = obj.get("name").ok();
        if let Some(message) = message {
            let mut s = match name {
                Some(n) if !n.is_empty() => format!("{n}: {message}"),
                _ => message,
            };
            if let Ok(Some(stack)) = obj.get::<_, Option<String>>("stack") {
                let stack = stack.trim_end();
                if !stack.is_empty() {
                    s.push('\n');
                    s.push_str(stack);
                }
            }
            return s;
        }
    }
    if let Some(s) = v.as_string() {
        return s.to_string().unwrap_or_default();
    }
    if v.is_undefined() {
        return "undefined".to_owned();
    }
    if v.is_null() {
        return "null".to_owned();
    }
    v.get::<rquickjs::Coerced<String>>()
        .map(|c| c.0)
        .unwrap_or_else(|_| "error".to_owned())
}

/// Bytes of a string (UTF-8), `Uint8Array` or `ArrayBuffer`.
fn value_bytes(v: &Value<'_>) -> Option<Vec<u8>> {
    if let Some(s) = v.as_string() {
        return s.to_string().ok().map(String::into_bytes);
    }
    let obj = v.as_object()?;
    if let Some(ta) = obj.as_typed_array::<u8>() {
        return ta.as_bytes().map(<[u8]>::to_vec);
    }
    if let Some(ab) = obj.as_array_buffer() {
        return ab.as_bytes().map(<[u8]>::to_vec);
    }
    None
}

fn bytes_value<'js>(ctx: &Ctx<'js>, bytes: Vec<u8>) -> rquickjs::Result<Value<'js>> {
    Ok(TypedArray::<u8>::new(ctx.clone(), bytes)?.into_value())
}

fn headers_json(h: &[(String, String)]) -> Json {
    Json::Array(h.iter().map(|(k, v)| json!([k, v])).collect())
}

fn is_http_url(url: &str) -> bool {
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn header_ok(k: &str, v: &str) -> bool {
    !k.is_empty()
        && !k.bytes().any(|b| b <= b' ' || b == b':' || b == 0x7f)
        && !v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn parse_headers(j: Option<&Json>, errors: &mut Vec<String>) -> Option<Vec<(String, String)>> {
    let arr = j?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for pair in arr {
        let (Some(k), Some(v)) = (
            pair.get(0).and_then(Json::as_str),
            pair.get(1).and_then(Json::as_str),
        ) else {
            continue;
        };
        if header_ok(k, v) {
            out.push((k.to_owned(), v.to_owned()));
        } else {
            errors.push(truncate(
                format!("header dropped: {k}"),
                limits::LOG_LINE_MAX_BYTES,
            ));
        }
    }
    Some(out)
}

fn parse_fetch(meta: &str, body: Option<Vec<u8>>) -> Result<FetchRequest, String> {
    let j: Json = serde_json::from_str(meta).map_err(|_| "invalid request".to_owned())?;
    let url = j
        .get("url")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_owned();
    if !is_http_url(&url) {
        return Err(format!("unsupported URL: {}", truncate(url, 200)));
    }
    let method = j
        .get("method")
        .and_then(Json::as_str)
        .unwrap_or("GET")
        .to_owned();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("invalid method".to_owned());
    }
    if body
        .as_ref()
        .is_some_and(|b| b.len() > limits::BODY_MAX_BYTES)
    {
        return Err("request body too large".to_owned());
    }
    let mut dropped = Vec::new();
    let headers = parse_headers(j.get("headers"), &mut dropped).unwrap_or_default();
    let timeout_ms = j
        .get("timeoutMs")
        .and_then(Json::as_u64)
        .unwrap_or(u64::from(limits::TIMEOUT_MS_MAX));
    Ok(FetchRequest {
        method,
        url,
        headers,
        body,
        policy: j.get("policy").and_then(Json::as_str).map(str::to_owned),
        timeout: Duration::from_millis(timeout_ms),
        auto_redirect: j
            .get("autoRedirect")
            .and_then(Json::as_bool)
            .unwrap_or(true),
    })
}

fn ungzip(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let limit = u64::try_from(limits::BODY_MAX_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    flate2::read::GzDecoder::new(data)
        .take(limit)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= limits::BODY_MAX_BYTES).then_some(out)
}

/// The native functions the prelude gets as `B`. Only the prelude sees them.
fn make_bridge<'js>(
    ctx: &Ctx<'js>,
    host: &ScriptHost,
    st: &Rc<RefCell<RunState>>,
) -> rquickjs::Result<Object<'js>> {
    let b = Object::new(ctx.clone())?;
    let partition = st.borrow().name.clone();

    let s = Rc::clone(st);
    b.set(
        "done",
        Function::new(ctx.clone(), move |json: String, body: Opt<Value<'js>>| {
            let mut s = s.borrow_mut();
            if s.done.is_none() {
                let body = body.0.as_ref().and_then(value_bytes);
                s.done = Some((json, body));
            }
        })?,
    )?;

    let s = Rc::clone(st);
    b.set(
        "fetch",
        Function::new(
            ctx.clone(),
            move |meta: String, body: Opt<Value<'js>>| -> i32 {
                let mut s = s.borrow_mut();
                if s.requests_made >= limits::MAX_REQUESTS {
                    return -1;
                }
                s.requests_made += 1;
                let req = parse_fetch(&meta, body.0.as_ref().and_then(value_bytes));
                let id = s.next_id();
                s.fetches.push_back((id, req));
                id
            },
        )?,
    )?;

    let s = Rc::clone(st);
    b.set(
        "text",
        Function::new(ctx.clone(), move |which: usize| -> Option<String> {
            let s = s.borrow();
            let body = s.bodies.get(which)?.as_ref()?;
            Some(String::from_utf8_lossy(body).into_owned())
        })?,
    )?;

    let s = Rc::clone(st);
    b.set(
        "bytes",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, which: usize| -> rquickjs::Result<Value<'js>> {
                let body = s.borrow().bodies.get(which).cloned().flatten();
                match body {
                    Some(b) => bytes_value(&ctx, b),
                    None => Ok(Value::new_undefined(ctx)),
                }
            },
        )?,
    )?;

    b.set(
        "decode",
        Function::new(ctx.clone(), |v: Value<'js>| -> String {
            value_bytes(&v)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        })?,
    )?;

    let store = Arc::clone(&host.store);
    let p = partition.clone();
    b.set(
        "get",
        Function::new(ctx.clone(), move |key: String| -> Option<String> {
            store.get(&p, &key)
        })?,
    )?;

    let store = Arc::clone(&host.store);
    let p = partition.clone();
    b.set(
        "set",
        Function::new(
            ctx.clone(),
            move |key: String, value: Option<String>| -> bool {
                if value
                    .as_ref()
                    .is_some_and(|v| v.len() > limits::STORE_VALUE_MAX_BYTES)
                {
                    return false;
                }
                store.set(&p, &key, value.as_deref())
            },
        )?,
    )?;

    let store = Arc::clone(&host.store);
    let p = partition.clone();
    b.set(
        "clear",
        Function::new(ctx.clone(), move || -> bool { store.clear(&p) })?,
    )?;

    let notifier = Arc::clone(&host.notifier);
    let s = Rc::clone(st);
    b.set(
        "notify",
        Function::new(
            ctx.clone(),
            move |title: String,
                  subtitle: String,
                  body: String,
                  open: Option<String>,
                  media: Option<String>| {
                let name = {
                    let mut s = s.borrow_mut();
                    s.notifications += 1;
                    s.name.clone()
                };
                notifier.notify(
                    &name,
                    ScriptNotification {
                        title: truncate(title, NOTIFY_TEXT_MAX),
                        subtitle: truncate(subtitle, NOTIFY_TEXT_MAX),
                        body: truncate(body, NOTIFY_TEXT_MAX),
                        open_url: open.map(|u| truncate(u, NOTIFY_TEXT_MAX)),
                        media_url: media.map(|u| truncate(u, NOTIFY_TEXT_MAX)),
                    },
                );
            },
        )?,
    )?;

    let s = Rc::clone(st);
    b.set(
        "log",
        Function::new(ctx.clone(), move |line: String| {
            let mut s = s.borrow_mut();
            if s.logs.len() < limits::LOG_LINES_MAX {
                s.logs.push(truncate(line, limits::LOG_LINE_MAX_BYTES));
            } else {
                s.logs_dropped = s.logs_dropped.saturating_add(1);
            }
        })?,
    )?;

    b.set(
        "ungzip",
        Function::new(
            ctx.clone(),
            |ctx: Ctx<'js>, data: Value<'js>| -> rquickjs::Result<Value<'js>> {
                match value_bytes(&data).and_then(|b| ungzip(&b)) {
                    Some(out) => bytes_value(&ctx, out),
                    None => Ok(Value::new_undefined(ctx)),
                }
            },
        )?,
    )?;

    let s = Rc::clone(st);
    b.set(
        "timer",
        Function::new(ctx.clone(), move |ms: f64| -> i32 {
            let mut s = s.borrow_mut();
            if s.timers.len() >= limits::MAX_TIMERS {
                return -1;
            }
            let ms = if ms.is_finite() && ms > 0.0 {
                ms.min(86_400_000.0)
            } else {
                0.0
            };
            let due = Instant::now() + Duration::from_secs_f64(ms / 1000.0);
            let id = s.next_id();
            s.timers.push((due, id));
            id
        })?,
    )?;

    let s = Rc::clone(st);
    b.set(
        "cancel",
        Function::new(ctx.clone(), move |id: i32| {
            s.borrow_mut().timers.retain(|(_, t)| *t != id);
        })?,
    )?;

    Ok(b)
}

fn drive<'js>(
    ctx: &Ctx<'js>,
    source: &str,
    prelude_input: Json,
    host: &ScriptHost,
    st: &Rc<RefCell<RunState>>,
    deadline: Instant,
    tripped: &Cell<bool>,
) -> Result<(), ScriptError> {
    let bridge = make_bridge(ctx, host, st).map_err(|e| internal(&e))?;
    let prelude: Function<'js> = ctx
        .eval_with_options(PRELUDE, eval_options("<aether-prelude>"))
        .map_err(|e| internal(&e))?;
    let input = ctx
        .json_parse(prelude_input.to_string())
        .map_err(|e| internal(&e))?;
    let ctl: Object<'js> = match prelude.call((bridge, input)) {
        Ok(ctl) => ctl,
        Err(rquickjs::Error::Exception) => {
            let v = ctx.catch();
            return Err(if tripped.get() {
                ScriptError::Timeout
            } else {
                ScriptError::Internal(describe(&v))
            });
        }
        Err(e) => return Err(internal(&e)),
    };
    let fire: Function<'js> = ctl.get("fire").map_err(|e| internal(&e))?;
    let deliver: Function<'js> = ctl.get("deliver").map_err(|e| internal(&e))?;

    let name = st.borrow().name.clone();
    note(
        ctx,
        st,
        ctx.eval_with_options::<(), _>(source, eval_options(&name)),
    );

    loop {
        if st.borrow().done.is_some() {
            return Ok(());
        }
        if tripped.get() || Instant::now() >= deadline {
            return Err(ScriptError::Timeout);
        }
        if st.borrow().oom {
            return Err(ScriptError::OutOfMemory);
        }
        if ctx.execute_pending_job() {
            continue;
        }

        let next = st.borrow_mut().fetches.pop_front();
        if let Some((id, req)) = next {
            let outcome = req.and_then(|mut req| {
                let remaining = deadline.saturating_duration_since(Instant::now());
                req.timeout = req.timeout.min(remaining);
                host.network.fetch(req)
            });
            if Instant::now() >= deadline {
                return Err(ScriptError::Timeout);
            }
            let null = Value::new_null(ctx.clone());
            let call = match outcome {
                Ok(resp) if resp.body.len() > limits::BODY_MAX_BYTES => {
                    deliver.call::<_, ()>((id, "response body too large", null.clone(), null))
                }
                Ok(resp) => {
                    let meta =
                        json!({ "status": resp.status, "headers": headers_json(&resp.headers) });
                    match bytes_value(ctx, resp.body) {
                        Ok(bytes) => deliver.call::<_, ()>((id, null, meta.to_string(), bytes)),
                        Err(e) => Err(e),
                    }
                }
                Err(msg) => deliver.call::<_, ()>((id, msg, null.clone(), null)),
            };
            note(ctx, st, call);
            continue;
        }

        let next = st.borrow_mut().take_earliest_timer();
        if let Some((due, id)) = next {
            if due > deadline {
                // It could only fire after the limit; the run cannot finish in time.
                return Err(ScriptError::Timeout);
            }
            let wait = due.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
            note(ctx, st, fire.call::<_, ()>((id,)));
            continue;
        }

        // Nothing pending and no `$done`.
        return Ok(());
    }
}

fn finish(
    result: Result<(), ScriptError>,
    st: RunState,
    start: Instant,
    heap_used: u64,
) -> Result<ScriptOutput, ScriptError> {
    result?;
    let RunState {
        done,
        requests_made,
        logs,
        logs_dropped,
        mut errors,
        notifications,
        oom,
        ..
    } = st;
    let done_called = done.is_some();
    if !done_called {
        if oom {
            return Err(ScriptError::OutOfMemory);
        }
        if let Some(first) = errors.first() {
            return Err(ScriptError::Exception(first.clone()));
        }
    }
    let action = match done {
        None => ScriptAction::Pass,
        Some((json, body)) => parse_done(&json, body, &mut errors)?,
    };
    Ok(ScriptOutput {
        action,
        done_called,
        logs,
        logs_dropped,
        errors,
        requests_made,
        notifications,
        elapsed: start.elapsed(),
        heap_used_bytes: heap_used,
    })
}

fn parse_done(
    json: &str,
    body: Option<Vec<u8>>,
    errors: &mut Vec<String>,
) -> Result<ScriptAction, ScriptError> {
    if body
        .as_ref()
        .is_some_and(|b| b.len() > limits::BODY_MAX_BYTES)
    {
        return Err(ScriptError::BodyTooLarge);
    }
    let j: Json = serde_json::from_str(json)
        .map_err(|_| ScriptError::Internal("unreadable $done result".to_owned()))?;
    let status = |errors: &mut Vec<String>| -> Option<u16> {
        let s = j.get("status")?.as_u64()?;
        match u16::try_from(s) {
            Ok(s) if (100..=999).contains(&s) => Some(s),
            _ => {
                errors.push(format!("invalid status ignored: {s}"));
                None
            }
        }
    };
    let action = match j.get("k").and_then(Json::as_str) {
        Some("request") => {
            let url = match j.get("url").and_then(Json::as_str) {
                Some(u) if is_http_url(u) => Some(u.to_owned()),
                Some(u) => {
                    errors.push(truncate(
                        format!("invalid URL ignored: {u}"),
                        limits::LOG_LINE_MAX_BYTES,
                    ));
                    None
                }
                None => None,
            };
            let method = match j.get("method").and_then(Json::as_str) {
                Some(m) if !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphabetic()) => {
                    Some(m.to_ascii_uppercase())
                }
                Some(m) => {
                    errors.push(truncate(
                        format!("invalid method ignored: {m}"),
                        limits::LOG_LINE_MAX_BYTES,
                    ));
                    None
                }
                None => None,
            };
            let headers = parse_headers(j.get("headers"), errors);
            ScriptAction::Request(RequestChange {
                url,
                method,
                headers,
                body,
            })
        }
        Some("response") => {
            let status = status(errors);
            let headers = parse_headers(j.get("headers"), errors);
            ScriptAction::Response(ResponseChange {
                status,
                headers,
                body,
            })
        }
        Some("respond") => {
            let status = status(errors).unwrap_or(200);
            let headers = parse_headers(j.get("headers"), errors).unwrap_or_default();
            ScriptAction::Respond(SyntheticResponse {
                status,
                headers,
                body: body.unwrap_or_default(),
            })
        }
        _ => ScriptAction::Pass,
    };
    Ok(action)
}

/// Compiles `source` as a function body (`new Function`), which parses it
/// without running it.
pub(crate) fn check_syntax(source: &str, config: &EngineConfig) -> Result<(), String> {
    let runner = Runner::new(config).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_millis(u64::from(config.timeout_ms_max));
    runner.deadline.set(deadline);
    let ctx = Context::full(&runner.rt).map_err(|e| e.to_string())?;
    let r = ctx.with(|ctx| -> Result<(), String> {
        let compile: Function<'_> = ctx
            .eval_with_options(
                "(function (s) { new Function(s); })",
                eval_options("<aether-check>"),
            )
            .map_err(|e| e.to_string())?;
        match compile.call::<_, ()>((source,)) {
            Ok(()) => Ok(()),
            Err(rquickjs::Error::Exception) => {
                Err(truncate(describe(&ctx.catch()), limits::LOG_LINE_MAX_BYTES))
            }
            Err(e) => Err(e.to_string()),
        }
    });
    drop(ctx);
    r
}

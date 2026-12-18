//! Sandbox and resource limits (ADR-0023 §2–3): fresh context per run, timeout
//! interrupt, heap limit, single queue, idle release, request / body limits,
//! error handling.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aether_script::{
    EngineConfig, ScriptAction, ScriptError, ScriptFlavor::Surge, ScriptOutput, check_syntax,
    limits,
};
use common::*;

fn busy(ms: u64) -> String {
    format!("const t = Date.now(); while (Date.now() - t < {ms}) {{}} $done();")
}

#[test]
fn every_run_gets_a_fresh_context() {
    let r = rig();
    ok(
        &r,
        cron_input(
            Surge,
            "globalThis.leak = 1; Object.prototype.polluted = true; $done();",
        ),
    );
    let out = ok(
        &r,
        cron_input(Surge, "console.log(typeof leak, ({}).polluted); $done();"),
    );
    assert_eq!(first_log(&out), "undefined undefined");
}

#[test]
fn no_loader_no_require_no_dynamic_import() {
    let r = rig();
    let src = r#"
        import('https://evil.example/x.js').then(() => console.log('loaded'), (e) => console.log('refused'))
            .then(() => $done());
    "#;
    let out = ok(&r, cron_input(Surge, src));
    assert_eq!(first_log(&out), "refused");
}

#[test]
fn infinite_loop_hits_the_timeout_and_the_engine_recovers() {
    let r = rig();
    let mut input = cron_input(Surge, "while (true) {}");
    input.timeout_ms = Some(200);
    let t = Instant::now();
    assert_eq!(r.engine.run(input), Err(ScriptError::Timeout));
    let took = t.elapsed();
    assert!(
        took >= Duration::from_millis(190) && took < Duration::from_millis(1500),
        "{took:?}"
    );
    let out = ok(&r, cron_input(Surge, "console.log('alive'); $done();"));
    assert_eq!(first_log(&out), "alive");
}

#[test]
fn a_script_cannot_raise_the_timeout() {
    let r = rig();
    let mut input = cron_input(Surge, "while (true) {}");
    input.timeout_ms = Some(60_000);
    let t = Instant::now();
    assert_eq!(r.engine.run(input), Err(ScriptError::Timeout));
    let took = t.elapsed();
    let max = Duration::from_millis(u64::from(limits::TIMEOUT_MS_MAX));
    assert!(
        took >= max - Duration::from_millis(20) && took < max + Duration::from_millis(800),
        "{took:?}"
    );
}

#[test]
fn a_timer_past_the_deadline_times_out_without_waiting() {
    let r = rig();
    let mut input = cron_input(Surge, "setTimeout(() => $done(), 5000);");
    input.timeout_ms = Some(300);
    let t = Instant::now();
    assert_eq!(r.engine.run(input), Err(ScriptError::Timeout));
    assert!(t.elapsed() < Duration::from_millis(200));
}

#[test]
fn slow_network_counts_against_the_timeout() {
    let r = rig();
    *r.net.delay.lock().unwrap() = Duration::from_secs(5);
    let mut input = cron_input(
        Surge,
        "$httpClient.get('https://slow.example/', () => $done());",
    );
    input.timeout_ms = Some(300);
    let t = Instant::now();
    assert_eq!(r.engine.run(input), Err(ScriptError::Timeout));
    assert!(t.elapsed() < Duration::from_millis(1000));
    assert!(r.net.seen()[0].timeout <= Duration::from_millis(300));
}

#[test]
fn heap_limit_stops_a_greedy_script_and_the_engine_recovers() {
    let r = rig();
    let src = "const a = []; while (true) { a.push(new Array(10000).fill('x' + a.length)); }";
    assert_eq!(
        r.engine.run(cron_input(Surge, src)),
        Err(ScriptError::OutOfMemory)
    );
    let out = ok(&r, cron_input(Surge, "console.log('alive'); $done();"));
    assert_eq!(first_log(&out), "alive");
}

#[test]
fn a_half_mib_json_body_fits_the_heap() {
    let r = rig();
    let mut items = String::from("[");
    for i in 0..10_000 {
        if i > 0 {
            items.push(',');
        }
        items.push_str(&format!(
            "{{\"id\":{i},\"title\":\"item number {i}\",\"ad\":{}}}",
            i % 3 == 0
        ));
    }
    items.push(']');
    assert!(items.len() > 450 * 1024, "{}", items.len());
    let src = "const a = JSON.parse($response.body).filter((x) => !x.ad); $done({ body: JSON.stringify(a) });";
    let out = ok(&r, resp_input(Surge, src, Some(items.as_bytes())));
    assert!(out.heap_used_bytes <= limits::HEAP_LIMIT_BYTES as u64);
    assert!(body_text(&out.action).starts_with("[{\"id\":1,"));
}

#[test]
fn a_one_mib_json_body_of_small_objects_fits_or_runs_out_of_memory() {
    // Recorded for T12 / [H] 4: whether a ~1 MiB JSON body of 20 000 small
    // objects fits the 6 MiB heap depends on how the platform's allocator
    // counts block sizes (out of memory on Linux x86_64, fits on macOS
    // arm64). Either way the result is the right body or `OutOfMemory`,
    // never another error, and the engine keeps working.
    let r = rig();
    let mut items = String::from("[");
    for i in 0..20_000 {
        if i > 0 {
            items.push(',');
        }
        items.push_str(&format!(
            "{{\"id\":{i},\"title\":\"item number {i}\",\"ad\":{}}}",
            i % 3 == 0
        ));
    }
    items.push(']');
    let src = "const a = JSON.parse($response.body).filter((x) => !x.ad); $done({ body: JSON.stringify(a) });";
    match r.engine.run(resp_input(Surge, src, Some(items.as_bytes()))) {
        Ok(out) => {
            assert!(out.heap_used_bytes <= limits::HEAP_LIMIT_BYTES as u64);
            let body = body_text(&out.action);
            assert!(
                body.starts_with("[{\"id\":1,"),
                "{}",
                body.chars().take(40).collect::<String>()
            );
            assert_eq!(body.matches("\"id\":").count(), 13_333);
            eprintln!("1 MiB JSON fits, heap used {} bytes", out.heap_used_bytes);
        }
        Err(e) => {
            assert_eq!(e, ScriptError::OutOfMemory);
            eprintln!("1 MiB JSON ran out of memory");
        }
    }
    assert_eq!(
        first_log(&ok(&r, cron_input(Surge, "console.log('alive'); $done();"))),
        "alive"
    );
}

#[test]
fn a_json_body_needing_more_than_the_heap_runs_out_of_memory() {
    // Just under the 2 MiB body limit, about 690 000 empty objects: tens of
    // MiB once parsed on any platform, far over the 6 MiB heap.
    let r = rig();
    let n = (limits::BODY_MAX_BYTES - 16) / 3;
    let mut items = String::with_capacity(n * 3 + 2);
    items.push('[');
    for i in 0..n {
        if i > 0 {
            items.push(',');
        }
        items.push_str("{}");
    }
    items.push(']');
    assert!(items.len() <= limits::BODY_MAX_BYTES);
    let src = "const a = JSON.parse($response.body); $done({ body: String(a.length) });";
    assert_eq!(
        r.engine.run(resp_input(Surge, src, Some(items.as_bytes()))),
        Err(ScriptError::OutOfMemory)
    );
    assert_eq!(
        first_log(&ok(&r, cron_input(Surge, "console.log('alive'); $done();"))),
        "alive"
    );
}

#[test]
fn deep_recursion_is_a_script_error_not_a_crash() {
    let r = rig();
    let err = r
        .engine
        .run(cron_input(
            Surge,
            "function f(n) { return f(n + 1) + 1; } f(0);",
        ))
        .unwrap_err();
    let ScriptError::Exception(msg) = err else {
        panic!("{err:?}")
    };
    assert!(
        msg.contains("stack overflow") || msg.contains("RangeError"),
        "{msg}"
    );
}

#[test]
fn single_queue_full_is_busy() {
    let r = Arc::new(rig_with(EngineConfig {
        queue_depth: 1,
        ..EngineConfig::default()
    }));
    let a = {
        let r = r.clone();
        thread::spawn(move || r.engine.run(cron_input(Surge, &busy(600))))
    };
    thread::sleep(Duration::from_millis(150));
    let b = {
        let r = r.clone();
        thread::spawn(move || r.engine.run(cron_input(Surge, "$done();")))
    };
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        r.engine.run(cron_input(Surge, "$done();")),
        Err(ScriptError::Busy)
    );
    assert!(a.join().unwrap().is_ok());
    assert!(b.join().unwrap().is_ok());
}

#[test]
fn a_job_that_waited_too_long_is_skipped() {
    let r = Arc::new(rig_with(EngineConfig {
        queue_wait: Duration::from_millis(200),
        ..EngineConfig::default()
    }));
    let a = {
        let r = r.clone();
        thread::spawn(move || r.engine.run(cron_input(Surge, &busy(600))))
    };
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        r.engine.run(cron_input(Surge, "$done();")),
        Err(ScriptError::QueueTimeout)
    );
    assert!(a.join().unwrap().is_ok());
}

#[test]
fn runtime_is_released_when_idle_and_comes_back() {
    let r = rig_with(EngineConfig {
        idle_release: Duration::from_millis(100),
        ..EngineConfig::default()
    });
    assert!(
        !r.engine.is_resident(),
        "nothing resident before the first run"
    );
    ok(&r, cron_input(Surge, "$done();"));
    assert!(r.engine.is_resident());
    thread::sleep(Duration::from_millis(400));
    assert!(!r.engine.is_resident(), "released after idle");
    let out = ok(&r, cron_input(Surge, "console.log('back'); $done();"));
    assert_eq!(first_log(&out), "back");
}

#[test]
fn config_cannot_raise_limits() {
    let r = rig_with(EngineConfig {
        heap_limit_bytes: usize::MAX,
        timeout_ms_max: u32::MAX,
        queue_depth: 1000,
        queue_wait: Duration::from_secs(3600),
        idle_release: Duration::from_secs(3600),
        ..EngineConfig::default()
    });
    let c = r.engine.config();
    assert_eq!(c.heap_limit_bytes, limits::HEAP_LIMIT_BYTES);
    assert_eq!(c.timeout_ms_max, limits::TIMEOUT_MS_MAX);
    assert_eq!(c.queue_depth, limits::QUEUE_DEPTH);
    assert_eq!(c.queue_wait, limits::QUEUE_WAIT);
    assert_eq!(c.idle_release, limits::IDLE_RELEASE);
}

#[test]
fn at_most_eight_requests_per_run() {
    let r = rig();
    for i in 0..10 {
        r.net.ok(&format!("https://n.example/{i}"), 200, &[], b"");
    }
    let src = r#"
        const res = [];
        for (let i = 0; i < 10; i++) {
            $httpClient.get('https://n.example/' + i, (err) => {
                res.push(err || 'ok');
                if (res.length === 10) { console.log(res.join(',')); $done(); }
            });
        }
    "#;
    let out = ok(&r, cron_input(Surge, src));
    assert_eq!(
        first_log(&out),
        "request limit reached,request limit reached,ok,ok,ok,ok,ok,ok,ok,ok"
    );
    assert_eq!(out.requests_made, limits::MAX_REQUESTS);
    assert_eq!(r.net.seen().len(), 8);
}

#[test]
fn only_http_urls_and_clean_headers_leave_the_sandbox() {
    let r = rig();
    let src = r#"
        $httpClient.get({ url: 'file:///etc/passwd' }, (err) => {
            console.log(err);
            $done({ headers: { Good: 'v', 'Bad': 'x\r\nInjected: 1', 'Sp ace': 'v' } });
        });
    "#;
    let out = ok(&r, req_input(Surge, src, None));
    assert_eq!(first_log(&out), "unsupported URL: file:///etc/passwd");
    assert!(r.net.seen().is_empty());
    let ScriptAction::Request(c) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(c.headers, Some(hdrs(&[("Good", "v")])));
    assert_eq!(out.errors.len(), 2, "{:?}", out.errors);
}

#[test]
fn bodies_over_the_limit_are_refused() {
    let r = rig();
    let big = vec![b'a'; limits::BODY_MAX_BYTES + 1];
    assert_eq!(
        r.engine.run(resp_input(Surge, "$done();", Some(&big))),
        Err(ScriptError::BodyTooLarge)
    );
    let src = "$done({ body: 'a'.repeat(2 * 1024 * 1024 + 1) });";
    assert_eq!(
        r.engine.run(resp_input(Surge, src, Some(b"x"))),
        Err(ScriptError::BodyTooLarge)
    );
}

#[test]
fn store_values_over_the_limit_are_refused() {
    let r = rig();
    let src = "console.log($persistentStore.write('a'.repeat(256 * 1024 + 1), 'k'), $persistentStore.read('k')); $done();";
    assert_eq!(first_log(&ok(&r, cron_input(Surge, src))), "false null");
}

#[test]
fn exceptions_and_missing_done() {
    let r = rig();
    // Thrown before $done: the run fails, the caller passes the original.
    let err = r.engine.run(req_input(Surge, "null.x;", None)).unwrap_err();
    assert!(
        matches!(&err, ScriptError::Exception(m) if m.contains("TypeError")),
        "{err:?}"
    );
    let err = r
        .engine
        .run(req_input(Surge, "this is not javascript", None))
        .unwrap_err();
    assert!(
        matches!(&err, ScriptError::Exception(m) if m.contains("SyntaxError")),
        "{err:?}"
    );

    // Thrown in a callback after $done: the result stands, the error is kept.
    let src = "setTimeout(() => { throw new Error('late'); }, 0); Promise.resolve().then(() => $done({ body: 'x' }));";
    let out = ok(&r, req_input(Surge, src, None));
    assert!(out.done_called);
    assert_eq!(body_text(&out.action), "x");

    // Ran out of work without $done: pass the original.
    let out = ok(&r, req_input(Surge, "const x = 1;", None));
    assert_eq!(out.action, ScriptAction::Pass);
    assert!(!out.done_called);

    // An unhandled rejection is reported.
    let out: ScriptOutput = ok(
        &r,
        req_input(
            Surge,
            "Promise.reject(new Error('nope')); setTimeout(() => $done(), 0);",
            None,
        ),
    );
    assert!(
        out.errors.iter().any(|e| e.contains("nope")),
        "{:?}",
        out.errors
    );
}

#[test]
fn logs_are_capped_and_truncated() {
    let r = rig();
    let src =
        "console.log('x'.repeat(5000)); for (let i = 0; i < 200; i++) console.log(i); $done();";
    let out = ok(&r, cron_input(Surge, src));
    assert_eq!(out.logs.len(), limits::LOG_LINES_MAX);
    assert_eq!(out.logs[0].len(), limits::LOG_LINE_MAX_BYTES);
    assert_eq!(out.logs_dropped, 101);
}

#[test]
fn syntax_check() {
    assert_eq!(
        check_syntax("const a = 1; $done({ body: `${a}` });"),
        Ok(())
    );
    let err = check_syntax("function (").unwrap_err();
    assert!(err.contains("SyntaxError"), "{err}");
    // Parsing does not run anything.
    assert_eq!(check_syntax("while (true) {}"), Ok(()));
}

#[test]
fn invalid_input_is_refused() {
    let r = rig();
    let mut input = req_input(Surge, "$done();", None);
    input.request = None;
    assert!(matches!(
        r.engine.run(input),
        Err(ScriptError::InvalidInput(_))
    ));
}

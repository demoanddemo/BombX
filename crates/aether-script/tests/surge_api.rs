//! Surge API surface (plan M4.15 §2.4): every global a Surge script can use.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aether_script::{ScriptAction, ScriptFlavor::Surge, ScriptKind};
use common::*;

#[test]
fn request_script_changes_url_headers_and_body() {
    let r = rig();
    let src = r#"
        const h = $request.headers;
        h['X-Token'] = 'abc';
        delete h['User-Agent'];
        const body = JSON.parse($request.body);
        body.vip = true;
        $done({ url: $request.url.replace('/v1/', '/v2/'), headers: h, body: JSON.stringify(body) });
    "#;
    let out = ok(&r, req_input(Surge, src, Some(br#"{"vip":false}"#)));
    assert!(out.done_called);
    let ScriptAction::Request(c) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(
        c.url.as_deref(),
        Some("https://api.example.com/v2/feed?x=1")
    );
    let h = c.headers.clone().unwrap();
    assert!(h.contains(&("X-Token".to_owned(), "abc".to_owned())));
    assert!(!h.iter().any(|(k, _)| k == "User-Agent"));
    assert_eq!(body_text(&out.action), r#"{"vip":true}"#);
}

#[test]
fn request_script_answers_with_its_own_response() {
    let r = rig();
    let src = r#"$done({ response: { status: 200, headers: { 'Content-Type': 'text/plain' }, body: 'blocked' } });"#;
    let out = ok(&r, req_input(Surge, src, None));
    let ScriptAction::Respond(resp) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(resp.status, 200);
    assert_eq!(resp.headers, hdrs(&[("Content-Type", "text/plain")]));
    assert_eq!(resp.body, b"blocked");
}

#[test]
fn empty_done_passes_the_original() {
    let r = rig();
    for src in ["$done()", "$done({})", "$done(null)"] {
        let out = ok(&r, req_input(Surge, src, None));
        assert_eq!(out.action, ScriptAction::Pass, "{src}");
        assert!(out.done_called);
    }
}

#[test]
fn response_script_rewrites_json_and_status() {
    let r = rig();
    let src = r#"
        let o = JSON.parse($response.body);
        o.ads = [];
        o.status_seen = $response.status;
        $done({ status: 201, body: JSON.stringify(o) });
    "#;
    let out = ok(&r, resp_input(Surge, src, Some(br#"{"ads":[1,2],"x":1}"#)));
    let ScriptAction::Response(c) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(c.status, Some(201));
    assert_eq!(c.headers, None);
    assert_eq!(
        body_text(&out.action),
        r#"{"ads":[],"x":1,"status_seen":200}"#
    );
}

#[test]
fn binary_body_mode_gives_and_takes_uint8array() {
    let r = rig();
    let src = r#"
        const b = $response.body;
        if (!(b instanceof Uint8Array)) throw new Error('not bytes: ' + typeof b);
        const out = new Uint8Array(b.length + 1);
        out.set(b, 0);
        out[b.length] = 0xff;
        $done({ body: out.subarray(1) });
    "#;
    let mut input = resp_input(Surge, src, Some(&[0x08, 0x96, 0x01, 0x00]));
    input.binary_body = true;
    let out = ok(&r, input);
    let ScriptAction::Response(c) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(c.body.as_deref(), Some(&[0x96, 0x01, 0x00, 0xff][..]));
}

#[test]
fn http_client_all_methods_with_callbacks() {
    let r = rig();
    r.net
        .ok("https://h.example/get", 200, &[("X-A", "1")], b"{\"n\":1}");
    r.net.ok("https://h.example/post", 201, &[], b"made");
    r.net.route(
        "https://h.example/fail",
        Err("connection refused".to_owned()),
    );
    let src = r#"
        const seen = [];
        $httpClient.get({ url: 'https://h.example/get', headers: { A: 'b' }, policy: 'Proxy', timeout: 1 }, (err, resp, data) => {
            seen.push(['get', err, resp.status, resp.headers['X-A'], JSON.parse(data).n]);
            $httpClient.post({ url: 'https://h.example/post', body: 'payload' }, (err, resp, data) => {
                seen.push(['post', err, resp.status, data]);
                $httpClient.put('https://h.example/fail', (err, resp, data) => {
                    seen.push(['put', err, resp, data]);
                    let n = 0;
                    const next = () => { if (++n === 4) { console.log(JSON.stringify(seen)); $done(); } };
                    $httpClient.delete('https://h.example/fail', next);
                    $httpClient.head('https://h.example/fail', next);
                    $httpClient.patch('https://h.example/fail', next);
                    $httpClient.options('https://h.example/fail', next);
                });
            });
        });
    "#;
    let out = ok(&r, cron_input(Surge, src));
    assert_eq!(
        first_log(&out),
        r#"[["get",null,200,"1",1],["post",null,201,"made"],["put","connection refused",null,null]]"#
    );
    let seen = r.net.seen();
    let methods: Vec<&str> = seen.iter().map(|s| s.method.as_str()).collect();
    assert_eq!(
        methods,
        ["GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS"]
    );
    assert_eq!(seen[0].policy.as_deref(), Some("Proxy"));
    assert_eq!(seen[0].headers, hdrs(&[("A", "b")]));
    assert!(
        seen[0].timeout <= std::time::Duration::from_millis(1000),
        "{:?}",
        seen[0].timeout
    );
    assert_eq!(seen[1].body.as_deref(), Some(&b"payload"[..]));
    assert_eq!(out.requests_made, 7);
}

#[test]
fn http_client_binary_mode_returns_bytes() {
    let r = rig();
    r.net.ok("https://h.example/bin", 200, &[], &[0, 1, 2, 255]);
    let src = r#"
        $httpClient.get({ url: 'https://h.example/bin', 'binary-mode': true }, (err, resp, data) => {
            console.log(data instanceof Uint8Array, Array.from(data).join(','));
            $done();
        });
    "#;
    let out = ok(&r, cron_input(Surge, src));
    assert_eq!(first_log(&out), "true 0,1,2,255");
}

#[test]
fn persistent_store_is_partitioned_by_script_name() {
    let r = rig();
    let write =
        r#"console.log($persistentStore.write('v1', 'k'), $persistentStore.read('k')); $done();"#;
    let out = ok(&r, cron_input(Surge, write));
    assert_eq!(first_log(&out), "true v1");

    let mut other = cron_input(
        Surge,
        r#"console.log(String($persistentStore.read('k'))); $done();"#,
    );
    other.name = "other-script".to_owned();
    assert_eq!(first_log(&ok(&r, other)), "null");

    let del = r#"$persistentStore.write(null, 'k'); console.log(String($persistentStore.read('k'))); $done();"#;
    assert_eq!(first_log(&ok(&r, cron_input(Surge, del))), "null");
}

#[test]
fn notification_post_reaches_the_host() {
    let r = rig();
    let src = r#"
        $notification.post('Title', 'Sub', 'Body', { 'open-url': 'https://o.example', 'media-url': 'https://m.example/a.png' });
        $notification.post('T2', '', 'B2', 'https://legacy.example');
        $done();
    "#;
    let out = ok(&r, cron_input(Surge, src));
    assert_eq!(out.notifications, 2);
    let notes = r.notes.0.lock().unwrap();
    assert_eq!(notes[0].0, "test-script");
    assert_eq!(notes[0].1.title, "Title");
    assert_eq!(notes[0].1.subtitle, "Sub");
    assert_eq!(notes[0].1.body, "Body");
    assert_eq!(notes[0].1.open_url.as_deref(), Some("https://o.example"));
    assert_eq!(
        notes[0].1.media_url.as_deref(),
        Some("https://m.example/a.png")
    );
    assert_eq!(
        notes[1].1.open_url.as_deref(),
        Some("https://legacy.example")
    );
}

#[test]
fn argument_environment_and_script_info() {
    let r = rig();
    let src = r#"
        console.log($argument, typeof $environment['surge-version'], $environment.system, $script.name, $script.type, $script.startTime instanceof Date);
        $done();
    "#;
    let mut input = req_input(Surge, src, None);
    input.argument = Some("a=1&b=2".to_owned());
    let out = ok(&r, input);
    assert_eq!(
        first_log(&out),
        "a=1&b=2 string iOS test-script http-request true"
    );

    let out = ok(
        &r,
        cron_input(
            Surge,
            "console.log(typeof $argument, $script.type); $done();",
        ),
    );
    assert_eq!(first_log(&out), "undefined cron");
}

#[test]
fn utils_ungzip() {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(b"hello gzip").unwrap();
    let gz = enc.finish().unwrap();
    let r = rig();
    let src = r#"
        const out = $utils.ungzip($response.body);
        console.log(String.fromCharCode.apply(null, out), $utils.ungzip(new Uint8Array([1, 2, 3])));
        $done();
    "#;
    let mut input = resp_input(Surge, src, Some(&gz));
    input.binary_body = true;
    let out = ok(&r, input);
    assert_eq!(first_log(&out), "hello gzip null");
}

#[test]
fn console_and_timers() {
    let r = rig();
    let src = r#"
        const order = [];
        setTimeout(() => order.push('b'), 30);
        const t = setTimeout(() => order.push('never'), 10);
        setTimeout((x) => order.push(x), 0, 'a');
        clearTimeout(t);
        setTimeout(() => { console.log(order.join('')); console.warn({ k: 1 }); console.error('e'); $done(); }, 50);
    "#;
    let out = ok(&r, cron_input(Surge, src));
    assert_eq!(out.logs, ["ab", r#"[warn] {"k":1}"#, "[error] e"]);
}

#[test]
fn surge_identity_has_no_other_apps_globals() {
    let r = rig();
    let src = r#"console.log(typeof $task, typeof $prefs, typeof $notify, typeof $loon, typeof $httpClient, typeof $persistentStore); $done();"#;
    let out = ok(&r, cron_input(Surge, src));
    assert_eq!(
        first_log(&out),
        "undefined undefined undefined undefined object object"
    );
}

#[test]
fn cron_done_ends_the_run() {
    let r = rig();
    let out = ok(
        &r,
        cron_input(Surge, "setTimeout(() => console.log('late'), 10); $done();"),
    );
    assert_eq!(out.action, ScriptAction::Pass);
    assert!(out.logs.is_empty());
    assert_eq!(cron_input(Surge, "").kind, ScriptKind::Cron);
}

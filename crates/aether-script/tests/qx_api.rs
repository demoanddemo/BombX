//! Quantumult X API surface (plan M4.15 §2.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aether_script::{ScriptAction, ScriptFlavor::QuantumultX as Qx};
use common::*;

#[test]
fn task_fetch_resolves_and_rejects() {
    let r = rig();
    r.net.ok(
        "https://q.example/a",
        200,
        &[("Set-Cookie", "s=1")],
        b"{\"ok\":true}",
    );
    r.net
        .route("https://q.example/down", Err("timed out".to_owned()));
    let src = r#"
        (async () => {
            const resp = await $task.fetch({ url: 'https://q.example/a', method: 'POST', headers: { K: 'v' }, body: 'x=1', opts: { policy: 'direct' } });
            const bytes = new Uint8Array(resp.bodyBytes);
            let failed;
            try { await $task.fetch({ url: 'https://q.example/down' }); } catch (e) { failed = e.error; }
            console.log(resp.statusCode, resp.headers['Set-Cookie'], JSON.parse(resp.body).ok, bytes.length, failed);
            $done();
        })();
    "#;
    let out = ok(&r, cron_input(Qx, src));
    assert_eq!(first_log(&out), "200 s=1 true 11 timed out");
    let seen = r.net.seen();
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].policy.as_deref(), Some("direct"));
    assert_eq!(seen[0].body.as_deref(), Some(&b"x=1"[..]));
    assert_eq!(seen[1].method, "GET");
}

#[test]
fn task_fetch_sends_body_bytes() {
    let r = rig();
    r.net.ok("https://q.example/pb", 200, &[], b"");
    let src = r#"
        $task.fetch({ url: 'https://q.example/pb', method: 'POST', bodyBytes: new Uint8Array([9, 8, 7]).buffer }).then(() => $done());
    "#;
    ok(&r, cron_input(Qx, src));
    assert_eq!(r.net.seen()[0].body.as_deref(), Some(&[9u8, 8, 7][..]));
}

#[test]
fn prefs_read_write_remove_and_clear() {
    let r = rig();
    let src = r#"
        const a = $prefs.setValueForKey('1', 'a');
        $prefs.setValueForKey('2', 'b');
        const got = $prefs.valueForKey('a');
        $prefs.removeValueForKey('a');
        const gone = $prefs.valueForKey('a');
        const b = $prefs.valueForKey('b');
        $prefs.removeAllValues();
        console.log(a, got, gone, b, $prefs.valueForKey('b'));
        $done();
    "#;
    let out = ok(&r, cron_input(Qx, src));
    assert_eq!(first_log(&out), "true 1 null 2 null");
}

#[test]
fn notify_with_options() {
    let r = rig();
    let src = r#"$notify('T', 'S', 'M', { 'open-url': 'https://o.example', 'media-url': 'https://m.example' }); $done();"#;
    let out = ok(&r, cron_input(Qx, src));
    assert_eq!(out.notifications, 1);
    let notes = r.notes.0.lock().unwrap();
    assert_eq!(notes[0].1.title, "T");
    assert_eq!(notes[0].1.body, "M");
    assert_eq!(notes[0].1.open_url.as_deref(), Some("https://o.example"));
    assert_eq!(notes[0].1.media_url.as_deref(), Some("https://m.example"));
}

#[test]
fn echo_response_from_a_request_script() {
    let r = rig();
    let src = r#"$done({ status: 'HTTP/1.1 302 Found', headers: { Location: 'https://elsewhere.example/' } });"#;
    let out = ok(&r, req_input(Qx, src, None));
    let ScriptAction::Respond(resp) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(resp.status, 302);
    assert_eq!(
        resp.headers,
        hdrs(&[("Location", "https://elsewhere.example/")])
    );
    assert!(resp.body.is_empty());
}

#[test]
fn response_has_status_code_status_line_body_and_body_bytes() {
    let r = rig();
    let src = r#"
        const bytes = new Uint8Array($response.bodyBytes);
        console.log($response.statusCode, $response.status, $response.body, bytes[0]);
        $done({ body: $response.body.replace('ad', 'no') });
    "#;
    let out = ok(&r, resp_input(Qx, src, Some(b"ad")));
    assert_eq!(first_log(&out), "200 HTTP/1.1 200 OK ad 97");
    assert_eq!(body_text(&out.action), "no");
}

#[test]
fn body_bytes_out_wins_over_body() {
    let r = rig();
    let src = r#"$done({ body: 'ignored', bodyBytes: new Uint8Array([1, 2]).buffer, status: 'HTTP/1.1 206 Partial Content' });"#;
    let out = ok(&r, resp_input(Qx, src, Some(b"x")));
    let ScriptAction::Response(c) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(c.status, Some(206));
    assert_eq!(c.body.as_deref(), Some(&[1u8, 2][..]));
}

#[test]
fn request_header_script_without_body() {
    let r = rig();
    let src = r#"
        console.log(typeof $request.body, $request.method);
        $request.headers['Cookie'] = 'c=1';
        $done({ headers: $request.headers });
    "#;
    let out = ok(&r, req_input(Qx, src, None));
    assert_eq!(first_log(&out), "undefined GET");
    let ScriptAction::Request(c) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert!(
        c.headers
            .as_ref()
            .unwrap()
            .contains(&("Cookie".to_owned(), "c=1".to_owned()))
    );
    assert_eq!(c.body, None);
}

#[test]
fn qx_identity_has_no_other_apps_globals() {
    let r = rig();
    let src = r#"console.log(typeof $httpClient, typeof $persistentStore, typeof $notification, typeof $loon, typeof $environment, typeof $utils, typeof $task, typeof $prefs, typeof $notify); $done();"#;
    let out = ok(&r, cron_input(Qx, src));
    assert_eq!(
        first_log(&out),
        "undefined undefined undefined undefined undefined undefined object object function"
    );
}

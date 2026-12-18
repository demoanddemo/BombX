//! Loon API surface (plan M4.15 §2.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use aether_script::{ScriptAction, ScriptFlavor::Loon};
use common::*;

#[test]
fn loon_globals() {
    let r = rig();
    let src = r#"console.log($loon, typeof $environment, typeof $task, typeof $httpClient, $script.name); $done();"#;
    let out = ok(&r, cron_input(Loon, src));
    assert_eq!(
        first_log(&out),
        "Loon 3.2.0 (800) undefined undefined object test-script"
    );
}

#[test]
fn http_client_uses_node_and_millisecond_timeout() {
    let r = rig();
    r.net.ok("https://l.example/x", 200, &[], b"body!");
    let src = r#"
        $httpClient.get({ url: 'https://l.example/x', node: 'HK 01', timeout: 500 }, (err, resp, data) => {
            console.log(err, resp.status, resp.body, data);
            $done();
        });
    "#;
    let out = ok(&r, cron_input(Loon, src));
    assert_eq!(first_log(&out), "null 200 body! body!");
    let seen = r.net.seen();
    assert_eq!(seen[0].policy.as_deref(), Some("HK 01"));
    assert!(seen[0].timeout <= Duration::from_millis(500));
}

#[test]
fn store_and_notification() {
    let r = rig();
    let src = r#"
        $persistentStore.write('tok', 'token');
        $notification.post('T', 'S', 'C', { openUrl: 'https://o.example', mediaUrl: 'https://m.example' });
        console.log($persistentStore.read('token'));
        $done();
    "#;
    let out = ok(&r, cron_input(Loon, src));
    assert_eq!(first_log(&out), "tok");
    let notes = r.notes.0.lock().unwrap();
    assert_eq!(notes[0].1.open_url.as_deref(), Some("https://o.example"));
    assert_eq!(notes[0].1.media_url.as_deref(), Some("https://m.example"));
}

#[test]
fn request_and_response_shapes() {
    let r = rig();
    let out = ok(
        &r,
        req_input(
            Loon,
            r#"$done({ response: { status: 404, body: '' } });"#,
            None,
        ),
    );
    let ScriptAction::Respond(resp) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(resp.status, 404);

    let src = r#"$done({ status: $response.status, body: $response.body + '!' });"#;
    let out = ok(&r, resp_input(Loon, src, Some(b"ok")));
    let ScriptAction::Response(c) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(c.status, Some(200));
    assert_eq!(c.body.as_deref(), Some(&b"ok!"[..]));
}

#[test]
fn binary_body_mode() {
    let r = rig();
    let src = r#"$done({ body: $response.body.subarray(0, 2) });"#;
    let mut input = resp_input(Loon, src, Some(&[5, 6, 7]));
    input.binary_body = true;
    let out = ok(&r, input);
    let ScriptAction::Response(c) = &out.action else {
        panic!("{:?}", out.action)
    };
    assert_eq!(c.body.as_deref(), Some(&[5u8, 6][..]));
}

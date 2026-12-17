//! Regression: a subscription refresh whose body parses but carries no usable
//! node (an empty Clash list, an error page with a link in it, a URI list of
//! broken entries) must not wipe the nodes the subscription already had.
//! Bodies live in `test-fixtures/subscriptions/regression/`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn temp_base() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aether-empty-refresh-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ))
}

fn facade(base: &std::path::Path) -> ControlPlaneFacade {
    ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap()
}

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions/regression")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Serves `bodies[n]` (HTTP 200) for the n-th request; the last one repeats.
fn serve(bodies: Vec<String>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = AtomicUsize::new(0);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let n = hits.fetch_add(1, Ordering::SeqCst);
            let body = bodies.get(n).or(bodies.last()).cloned().unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/sub")
}

const GOOD: &str = "trojan://fixture-pass@192.0.2.10:443?sni=example.com#HK\n\
                    trojan://fixture-pass@192.0.2.11:443?sni=example.com#JP\n";

fn assert_refresh_keeps_nodes(bad_fixture: &str) {
    let url = serve(vec![GOOD.to_string(), fixture(bad_fixture)]);
    let base = temp_base();
    let facade = facade(&base);
    let sub = facade.add_subscription_url(url, None, None).unwrap();
    assert_eq!(sub.node_count, 2);

    let err = facade
        .refresh_subscription(sub.profile_id.clone())
        .expect_err(bad_fixture);
    assert!(
        err.message.contains("0"),
        "{bad_fixture}: message should say no nodes came back: {}",
        err.message
    );

    let listed = facade.list_subscriptions().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].node_count, 2, "{bad_fixture}: old nodes kept");
    assert_eq!(listed[0].updated_at_ms, sub.updated_at_ms, "{bad_fixture}");
    let report = facade
        .get_subscription_report(sub.profile_id.clone())
        .unwrap()
        .unwrap();
    assert!(report.error.is_some(), "{bad_fixture}: failure recorded");
    assert_eq!(report.node_count, 2);

    // Survives a restart: the stored body is still the good one.
    drop(facade);
    let facade = self::facade(&base);
    assert_eq!(facade.list_subscriptions().unwrap()[0].node_count, 2);
    let names: Vec<String> = facade
        .list_nodes(None)
        .unwrap()
        .into_iter()
        .map(|n| n.name)
        .collect();
    assert!(
        names.contains(&"HK".to_string()),
        "{bad_fixture}: {names:?}"
    );
}

#[test]
fn empty_clash_list_keeps_previous_nodes() {
    assert_refresh_keeps_nodes("empty-proxies.yaml");
}

#[test]
fn error_page_with_link_keeps_previous_nodes() {
    assert_refresh_keeps_nodes("error-page-with-link.html");
}

#[test]
fn all_broken_uri_list_keeps_previous_nodes() {
    assert_refresh_keeps_nodes("all-broken-uris.txt");
}

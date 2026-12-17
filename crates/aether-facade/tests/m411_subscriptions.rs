//! M4.11: subscription rename, URL dedupe, unique node names, update report,
//! automatic updates (local HTTP subscription server).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

/// macOS clocks have µs resolution: parallel tests can share `nanos`.
static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ErrorCode, ParseWarningCode};

struct Env {
    base: PathBuf,
}

impl Env {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "aether-m411-{}-{nanos}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        Self { base }
    }

    fn facade(&self) -> ControlPlaneFacade {
        ControlPlaneFacade::init(
            self.base.join("data").to_string_lossy().to_string(),
            self.base.join("shared").to_string_lossy().to_string(),
            self.base.join("ipc.sock").to_string_lossy().to_string(),
        )
        .unwrap()
    }
}

/// Serves `bodies[n]` for the n-th request (the last one repeats); an empty
/// body answers 500. Returns the URL and the hit counter.
fn serve(bodies: Vec<String>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let n = hits_srv.fetch_add(1, Ordering::SeqCst);
            let body = bodies.get(n).or(bodies.last()).cloned().unwrap_or_default();
            let resp = if body.is_empty() {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    (format!("http://127.0.0.1:{port}/sub"), hits)
}

fn trojan(pass: &str, port: u16, name: &str) -> String {
    format!("trojan://{pass}@127.0.0.1:{port}?sni=example.com#{name}\n")
}

#[test]
fn report_lists_changes_duplicates_and_renamed_nodes() {
    let first = [
        trojan("p1", 1001, "HK"),
        trojan("p1", 1001, "HK copy"),
        trojan("p2", 1002, "HK"),
        trojan("p3", 1003, "JP"),
    ]
    .concat();
    let second = [trojan("p1", 1001, "HK"), trojan("p4", 1004, "US")].concat();
    let (url, hits) = serve(vec![first, second]);
    let env = Env::new();
    let facade = env.facade();

    let sub = facade
        .add_subscription_url(url.clone(), Some("Provider".into()), None)
        .unwrap();
    assert_eq!(sub.node_count, 3, "identical node skipped");
    let report = facade
        .get_subscription_report(sub.profile_id.clone())
        .unwrap()
        .unwrap();
    assert!(report.error.is_none());
    assert_eq!(report.duplicates_skipped, 1);
    assert_eq!(report.renamed_duplicates, 1);
    assert_eq!(
        report.added_nodes,
        vec!["HK".to_string(), "HK 2".to_string(), "JP".to_string()]
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == ParseWarningCode::DuplicateNode)
    );

    // Same URL (trailing slash) again: refreshes the existing subscription.
    let again = facade
        .add_subscription_url(format!("{url}/"), None, None)
        .unwrap();
    assert_eq!(again.profile_id, sub.profile_id);
    assert_eq!(facade.list_subscriptions().unwrap().len(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let report = facade
        .get_subscription_report(sub.profile_id.clone())
        .unwrap()
        .unwrap();
    assert_eq!(report.added_nodes, vec!["US".to_string()]);
    assert_eq!(
        report.removed_nodes,
        vec!["HK 2".to_string(), "JP".to_string()]
    );
    assert_eq!((report.added_total, report.removed_total), (1, 2));
}

#[test]
fn rename_survives_refresh_and_restart() {
    let (url, _) = serve(vec![trojan("p1", 1001, "HK")]);
    let env = Env::new();
    let facade = env.facade();
    let sub = facade.add_subscription_url(url, None, None).unwrap();

    assert_eq!(
        facade
            .rename_subscription(sub.profile_id.clone(), "  ".into())
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        facade
            .rename_subscription("nope".into(), "X".into())
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    let renamed = facade
        .rename_subscription(sub.profile_id.clone(), "家里机场".into())
        .unwrap();
    assert_eq!(renamed.name, "家里机场");
    assert_eq!(
        facade
            .refresh_subscription(sub.profile_id.clone())
            .unwrap()
            .name,
        "家里机场"
    );
    drop(facade);
    let facade = env.facade();
    let listed = facade.list_subscriptions().unwrap();
    assert_eq!(listed[0].name, "家里机场");
}

#[test]
fn due_subscriptions_update_and_failures_are_recorded() {
    let (url, hits) = serve(vec![
        trojan("p1", 1001, "HK"),
        trojan("p1", 1001, "HK"),
        String::new(),
    ]);
    let env = Env::new();
    let facade = env.facade();
    assert_eq!(facade.get_subscription_auto_update_hours().unwrap(), 24);
    assert_eq!(
        facade
            .set_subscription_auto_update_hours(169)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    let sub = facade.add_subscription_url(url, None, None).unwrap();

    // Fresh: nothing due.
    assert!(facade.refresh_due_subscriptions().unwrap().is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Age the subscription by two days, restart.
    drop(facade);
    let age = |env: &Env| {
        let store =
            aether_storage::Storage::open(env.base.join("data").join("control.sqlite")).unwrap();
        let mut stored = store.load_subscription(&sub.profile_id).unwrap().unwrap();
        stored.updated_at_ms -= 2 * 24 * 3_600_000;
        store.save_subscription_full(&stored).unwrap();
    };
    age(&env);
    let facade = env.facade();
    let reports = facade.refresh_due_subscriptions().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].error.is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(
        facade.refresh_due_subscriptions().unwrap().is_empty(),
        "just updated"
    );

    // Off: never due.
    drop(facade);
    age(&env);
    let facade = env.facade();
    facade.set_subscription_auto_update_hours(0).unwrap();
    assert!(facade.refresh_due_subscriptions().unwrap().is_empty());

    // Failure (server 500): recorded, old nodes kept.
    facade.set_subscription_auto_update_hours(1).unwrap();
    let reports = facade.refresh_due_subscriptions().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].error.is_some(), "{:?}", reports[0]);
    assert_eq!(facade.list_subscriptions().unwrap()[0].node_count, 1);
}

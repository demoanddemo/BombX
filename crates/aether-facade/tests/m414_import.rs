//! M4.14 T3: QX / Loon remote node lists are fetched and kept for later
//! recompiles; skipped sections are reported (local HTTP server).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn base() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aether-m414-imp-{}-{nanos}-{}",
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

/// Serves `body` for every request; returns the base URL.
fn serve(body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/list")
}

fn names(f: &ControlPlaneFacade) -> Vec<String> {
    f.list_nodes(None)
        .unwrap()
        .into_iter()
        .map(|n| n.name)
        .collect()
}

#[test]
fn quanx_remote_list_is_fetched_reported_and_kept() {
    let url = serve(
        "shadowsocks=198.51.100.120:8388, method=aes-256-gcm, password=r1, tag=Remote HK 1\n\
         trojan=198.51.100.121:443, password=r2, over-tls=true, tag=Remote JP 1\n"
            .to_string(),
    );
    let doc = format!(
        "[server_remote]\n{url}, tag=Airport, enabled=true\nhttp://127.0.0.1:9/dead, tag=Dead\n\
         [server_local]\ntrojan=203.0.113.30:443, password=p, over-tls=true, tag=Local JP\n\
         [policy]\nstatic = Pick, resource-tag-regex=Airport, Local JP\n\
         [filter_local]\nhost-suffix, example.org, Pick\nfinal, Pick\n\
         [rewrite_local]\n^https://a url reject\n[mitm]\nhostname = a.example\n"
    );
    let dir = base();
    let f = facade(&dir);
    let report = f.import_subscription(doc, None).unwrap();
    assert_eq!(report.imported_nodes, 3);
    assert_eq!(report.remote_lists_total, 2);
    assert_eq!(report.remote_lists_fetched, 1);
    // M4.15 T16: rewrite_local and mitm are now imported rather than skipped.
    assert!(report.skipped_sections.is_empty());
    assert_eq!(report.imported_http_rules, 1);
    assert_eq!(report.imported_mitm_hosts, 1);
    let got = names(&f);
    assert!(got.contains(&"Remote HK 1".to_string()), "{got:?}");
    drop(f);

    // A fresh start re-parses the stored document with the cached list.
    let again = facade(&dir);
    let got = names(&again);
    assert!(got.contains(&"Remote JP 1".to_string()), "{got:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn loon_remote_proxy_is_fetched() {
    let url = serve("JP Remote = trojan,198.51.100.130,443,\"r1\"\n".to_string());
    let doc = format!(
        "[Remote Proxy]\nAirport = {url},udp=true,enabled=true\n\
         [Proxy Group]\nPick = select,Airport,DIRECT\n\
         [Rule]\nFINAL,Pick\n[Plugin]\nhttps://example.com/a.plugin, enabled=true\n"
    );
    let dir = base();
    let f = facade(&dir);
    let report = f.import_subscription(doc, None).unwrap();
    assert_eq!(report.imported_nodes, 1);
    assert_eq!(report.remote_lists_fetched, 1);
    // M4.15 T16: [Plugin] is now parsed as a remote module reference rather than skipped.
    assert!(report.skipped_sections.is_empty());
    assert_eq!(report.remote_modules_total, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

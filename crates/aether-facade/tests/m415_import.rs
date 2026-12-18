#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aether-m415-imp-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn serve_once_map(routes: Vec<(&'static str, &'static str)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buf = [0u8; 4096];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let resp = match routes.iter().find(|(p, _)| *p == path) {
                Some((_, body)) => format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                ),
                None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
            };
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}")
}

#[test]
fn quanx_config_imports_http_mitm_and_remote_rewrite_as_module() {
    let base = serve_once_map(vec![(
        "/ads.snippet",
        "#!name=QX Remote Ads\nhostname = ads.example.net\n^https://ads\\.example\\.net/ad url reject-img\n",
    )]);
    let doc = format!(
        r#"[server_local]
trojan=203.0.113.10:443, password=p, over-tls=true, tag=JP 1

[policy]
static = Proxy, JP 1, direct

[filter_local]
host-suffix, example.com, Proxy
final, direct

[rewrite_local]
^https://api\.example\.com/ad url reject-200

[rewrite_remote]
{base}/ads.snippet, tag=RemoteAds, enabled=true

[task_local]
0 8 * * * https://scripts.example.com/daily.js, tag=DailyCheck, enabled=true

[mitm]
hostname = api.example.com
"#
    );

    let dir = unique_dir("qx");
    let facade = ControlPlaneFacade::init(
        dir.join("data").to_string_lossy().into_owned(),
        dir.join("shared").to_string_lossy().into_owned(),
        dir.join("ipc.sock").to_string_lossy().into_owned(),
    )
    .expect("init");

    let report = facade.import_subscription(doc, None).expect("import");
    assert!(report.skipped_sections.is_empty());
    assert_eq!(report.imported_http_rules, 1);
    assert_eq!(report.imported_scripts, 1);
    assert_eq!(report.imported_mitm_hosts, 1);
    assert_eq!(report.remote_modules_total, 1);
    assert_eq!(report.remote_modules_imported, 1);
    assert!(!report.has_embedded_ca);

    let mods = facade.list_modules().expect("modules");
    assert_eq!(mods.len(), 1);
    assert_eq!(mods[0].name, "RemoteAds");
    assert!(mods[0].enabled);

    // Compile and verify config HTTP rule + MITM landed in runtime.bin!
    let _summary = facade
        .compile_and_activate(report.profile_id)
        .expect("compile");
    let current = std::fs::read_to_string(dir.join("shared").join("current")).expect("current");
    let rt_path = dir.join("shared").join(current.trim()).join("runtime.bin");
    let rt_bytes = std::fs::read(&rt_path).expect("read runtime.bin");
    let rt = aether_runtime::decode_runtime_profile(&rt_bytes).expect("decode");
    let http = rt.http.expect("http section present");
    assert!(http.mitm.hostnames.iter().any(|h| h == "api.example.com"));
    assert!(http.mitm.hostnames.iter().any(|h| h == "ads.example.net"));
    assert!(http.rules.len() >= 2);
}

#[test]
fn loon_config_imports_plugin_preserving_enabled_false_and_flags_embedded_ca() {
    let base = serve_once_map(vec![(
        "/demo.plugin",
        "#!name=Loon Plugin\n[Rewrite]\n^https://ad\\.example\\.org/ reject\n[MITM]\nhostname = ad.example.org\n",
    )]);
    let doc = format!(
        r#"[Proxy]
Demo = trojan, 203.0.113.20, 443, "secret"

[Proxy Group]
Proxy = select, Demo, DIRECT

[Rule]
FINAL, DIRECT

[Rewrite]
^https://banner\.example\.org/ reject-200

[Plugin]
{base}/demo.plugin, enabled=false, tag=DisabledPlugin

[MITM]
hostname = banner.example.org
ca-p12 = AAAA
ca-passphrase = pass
"#
    );

    let dir = unique_dir("loon");
    let facade = ControlPlaneFacade::init(
        dir.join("data").to_string_lossy().into_owned(),
        dir.join("shared").to_string_lossy().into_owned(),
        dir.join("ipc.sock").to_string_lossy().into_owned(),
    )
    .expect("init");

    let report = facade.import_subscription(doc, None).expect("import");
    assert!(report.skipped_sections.is_empty());
    assert_eq!(report.imported_http_rules, 1);
    assert_eq!(report.imported_mitm_hosts, 1);
    assert_eq!(report.remote_modules_total, 1);
    assert_eq!(report.remote_modules_imported, 1);
    // Embedded CA is flagged for separate confirmation, NEVER auto-imported.
    assert!(report.has_embedded_ca);

    let mods = facade.list_modules().expect("modules");
    assert_eq!(mods.len(), 1);
    assert_eq!(mods[0].name, "DisabledPlugin");
    assert!(!mods[0].enabled);
}

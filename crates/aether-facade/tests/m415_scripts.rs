//! M4.15 T10: script entries of the active profile are downloaded by the
//! control plane, kept with their SHA-256, refreshed on
//! `script-update-interval`, and published as `gen-N/scripts/<sha>.js`
//! (local HTTP server).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
#![cfg(feature = "control-plane")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;
use aether_runtime::{HttpScriptKind, HttpScriptOrigin, RuntimeProfile};
use sha2::{Digest, Sha256};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn base() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aether-m415-scr-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ))
}

fn facade(base: &Path) -> ControlPlaneFacade {
    ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap()
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Status and body served for each path.
type Routes = Arc<Mutex<HashMap<String, (u16, Vec<u8>)>>>;

/// A local server whose answer per path can change during a test.
#[derive(Clone)]
struct Server {
    port: u16,
    routes: Routes,
    hits: Arc<Mutex<HashMap<String, usize>>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = Server {
            port,
            routes: Arc::default(),
            hits: Arc::default(),
        };
        let s = server.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut sock) = stream else { break };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                *s.hits.lock().unwrap().entry(path.clone()).or_default() += 1;
                let (status, body) = s
                    .routes
                    .lock()
                    .unwrap()
                    .get(&path)
                    .cloned()
                    .unwrap_or((404, b"not found".to_vec()));
                let mut resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                resp.extend_from_slice(&body);
                let _ = sock.write_all(&resp);
            }
        });
        server
    }

    fn set(&self, path: &str, status: u16, body: &[u8]) {
        self.routes
            .lock()
            .unwrap()
            .insert(path.to_string(), (status, body.to_vec()));
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn hits(&self, path: &str) -> usize {
        self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
    }
}

fn current_dir(shared: &Path) -> PathBuf {
    let current = std::fs::read_to_string(shared.join("current")).unwrap();
    shared.join(current.trim())
}

/// Imports `doc`, compiles it, and returns the published profile and
/// generation directory.
fn import_and_compile(dir: &Path, f: &ControlPlaneFacade, doc: String) -> (String, RuntimeProfile) {
    let rep = f.import_subscription(doc, None).unwrap();
    let (profile, _) = compile(dir, f, &rep.profile_id);
    (rep.profile_id, profile)
}

fn compile(dir: &Path, f: &ControlPlaneFacade, profile_id: &str) -> (RuntimeProfile, PathBuf) {
    f.compile_and_activate(profile_id.to_string()).unwrap();
    let gen_dir = current_dir(&dir.join("shared"));
    let bytes = std::fs::read(gen_dir.join("runtime.bin")).unwrap();
    (
        aether_runtime::decode_runtime_profile(&bytes).unwrap(),
        gen_dir,
    )
}

const SURGE_HEAD: &str = "[Proxy]\nHK SS = ss, 198.51.100.21, 8388, encrypt-method=aes-256-gcm, password=p\n\
[Proxy Group]\nProxy = select, HK SS\n[Rule]\nFINAL,Proxy\n";

#[test]
fn surge_scripts_are_downloaded_and_published() {
    let srv = Server::start();
    let coupon = b"$done({ body: $response.body.replace('a', 'b') });".to_vec();
    let checkin = b"$notification.post('t', '', ''); $done();".to_vec();
    srv.set("/coupon.js", 200, &coupon);
    srv.set("/checkin.js", 200, &checkin);
    let doc = format!(
        "{SURGE_HEAD}[Script]\n\
         Coupon = type=http-response,pattern=^https://api\\.example\\.com/,requires-body=1,script-path={},timeout=1\n\
         Check In = type=cron,cronexp=\"0 8 * * *\",script-path={},argument=x=1\n\
         Again = type=generic,script-path={}\n",
        srv.url("/coupon.js"),
        srv.url("/checkin.js"),
        srv.url("/coupon.js"),
    );
    let dir = base();
    let f = facade(&dir);
    let (_, profile) = import_and_compile(&dir, &f, doc);
    let http = profile.http.expect("script section");
    assert_eq!(http.scripts.len(), 3);
    let s = &http.scripts;
    assert_eq!(s[0].name, "Coupon");
    assert_eq!(s[0].kind, HttpScriptKind::HttpResponse);
    assert_eq!(s[0].origin, HttpScriptOrigin::Surge);
    assert_eq!(s[0].sha256, sha(&coupon));
    assert!(s[0].requires_body);
    assert_eq!(s[0].timeout_ms, 1000);
    assert_eq!(s[1].kind, HttpScriptKind::Cron);
    assert_eq!(s[1].cron.as_deref(), Some("0 8 * * *"));
    assert_eq!(s[1].argument.as_deref(), Some("x=1"));
    assert_eq!(s[2].sha256, sha(&coupon));
    // One download per URL, however many entries use it.
    assert_eq!(srv.hits("/coupon.js"), 1);

    let gen_dir = current_dir(&dir.join("shared"));
    assert_eq!(
        std::fs::read(gen_dir.join(format!("scripts/{}.js", sha(&coupon)))).unwrap(),
        coupon
    );
    assert_eq!(
        std::fs::read(gen_dir.join(format!("scripts/{}.js", sha(&checkin)))).unwrap(),
        checkin
    );
    assert_eq!(
        std::fs::read_dir(gen_dir.join("scripts")).unwrap().count(),
        2
    );
}

#[test]
fn quanx_and_loon_entries_carry_their_origin() {
    let srv = Server::start();
    let body = b"$done({});".to_vec();
    srv.set("/q.js", 200, &body);
    srv.set("/t.js", 200, &body);
    srv.set("/l.js", 200, &body);

    let qx = format!(
        "[server_local]\ntrojan=203.0.113.30:443, password=p, over-tls=true, tag=Local JP\n\
         [policy]\nstatic = Pick, Local JP\n[filter_local]\nfinal, Pick\n\
         [rewrite_local]\n^https://q\\.example\\.com/ url script-request-body {}\n\
         [task_local]\n0 8,20 * * * {}, tag=Daily, enabled=true\n",
        srv.url("/q.js"),
        srv.url("/t.js"),
    );
    let dir = base();
    let f = facade(&dir);
    let (_, profile) = import_and_compile(&dir, &f, qx);
    let s = profile.http.expect("scripts").scripts;
    assert_eq!(s.len(), 2, "{s:?}");
    assert!(s.iter().all(|x| x.origin == HttpScriptOrigin::QuantumultX));
    assert_eq!(s[0].kind, HttpScriptKind::HttpRequest);
    assert!(s[0].requires_body);
    assert_eq!(s[1].name, "Daily");
    assert_eq!(s[1].cron.as_deref(), Some("0 8,20 * * *"));

    let loon = format!(
        "[Proxy]\nJP Trojan = trojan,203.0.113.30,443,\"pw\",tls-name=jp.example.com\n\
         [Proxy Group]\nPick = select,JP Trojan\n[Rule]\nFINAL,Pick\n\
         [Script]\nhttp-response ^https://l\\.example\\.com/ script-path={}, requires-body=true, tag=Loon One\n",
        srv.url("/l.js"),
    );
    let dir = base();
    let f = facade(&dir);
    let (_, profile) = import_and_compile(&dir, &f, loon);
    let s = profile.http.expect("scripts").scripts;
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].name, "Loon One");
    assert_eq!(s[0].origin, HttpScriptOrigin::Loon);
}

#[test]
fn a_kept_body_is_reused_until_the_interval_passes() {
    let srv = Server::start();
    let v1 = b"// v1\n$done({});".to_vec();
    srv.set("/a.js", 200, &v1);
    let doc = format!(
        "{SURGE_HEAD}[Script]\nA = type=generic,script-path={}\n",
        srv.url("/a.js")
    );
    let dir = base();
    let f = facade(&dir);
    let (id, profile) = import_and_compile(&dir, &f, doc);
    assert_eq!(profile.http.unwrap().scripts[0].sha256, sha(&v1));

    // The server goes away; the default interval (a day) has not passed, so
    // the next compile neither asks nor loses the script.
    srv.set("/a.js", 500, b"down");
    let (profile, gen_dir) = compile(&dir, &f, &id);
    assert_eq!(srv.hits("/a.js"), 1);
    assert_eq!(profile.http.unwrap().scripts[0].sha256, sha(&v1));
    assert!(gen_dir.join(format!("scripts/{}.js", sha(&v1))).is_file());
}

#[test]
fn interval_zero_refreshes_and_a_failure_keeps_the_last_good_body() {
    let srv = Server::start();
    let v1 = b"// v1\n$done({});".to_vec();
    let v2 = b"// v2\n$done({});".to_vec();
    srv.set("/a.js", 200, &v1);
    let doc = format!(
        "{SURGE_HEAD}[Script]\nA = type=generic,script-path={},script-update-interval=0\n",
        srv.url("/a.js")
    );
    let dir = base();
    let f = facade(&dir);
    let (id, profile) = import_and_compile(&dir, &f, doc);
    assert_eq!(profile.http.unwrap().scripts[0].sha256, sha(&v1));

    srv.set("/a.js", 200, &v2);
    let (profile, gen_dir) = compile(&dir, &f, &id);
    assert_eq!(srv.hits("/a.js"), 2);
    assert_eq!(profile.http.unwrap().scripts[0].sha256, sha(&v2));
    assert!(gen_dir.join(format!("scripts/{}.js", sha(&v2))).is_file());

    // A failed refresh keeps v2 in use…
    srv.set("/a.js", 500, b"down");
    let (profile, _) = compile(&dir, &f, &id);
    assert_eq!(srv.hits("/a.js"), 3);
    assert_eq!(profile.http.unwrap().scripts[0].sha256, sha(&v2));

    // …and the URL is not asked again right away.
    let (profile, _) = compile(&dir, &f, &id);
    assert_eq!(srv.hits("/a.js"), 3);
    assert_eq!(profile.http.unwrap().scripts[0].sha256, sha(&v2));
}

#[test]
fn a_script_that_cannot_be_downloaded_is_left_out_and_the_rest_publish() {
    let srv = Server::start();
    let ok = b"$done({});".to_vec();
    srv.set("/ok.js", 200, &ok);
    srv.set("/big.js", 200, &vec![b'/'; 4 * 1024 * 1024 + 1]);
    srv.set("/bin.js", 200, &[0xff, 0xfe, 0x00, 0x80]);
    let doc = format!(
        "{SURGE_HEAD}[Script]\n\
         Missing = type=generic,script-path={}\n\
         Big = type=generic,script-path={}\n\
         Binary = type=generic,script-path={}\n\
         Ok = type=generic,script-path={}\n",
        srv.url("/missing.js"),
        srv.url("/big.js"),
        srv.url("/bin.js"),
        srv.url("/ok.js"),
    );
    let dir = base();
    let f = facade(&dir);
    let (_, profile) = import_and_compile(&dir, &f, doc);
    let s = profile.http.expect("scripts").scripts;
    assert_eq!(s.len(), 1, "{s:?}");
    assert_eq!(s[0].name, "Ok");
    assert_eq!(s[0].sha256, sha(&ok));
    assert_eq!(srv.hits("/missing.js"), 1);
}

#[test]
fn disabled_entries_and_local_files_are_not_fetched() {
    let srv = Server::start();
    srv.set("/off.js", 200, b"$done({});");
    let doc = format!(
        "[Proxy]\nJP Trojan = trojan,203.0.113.30,443,\"pw\",tls-name=jp.example.com\n\
         [Proxy Group]\nPick = select,JP Trojan\n[Rule]\nFINAL,Pick\n\
         [Script]\n\
         generic script-path={}, tag=Off, enable=false\n\
         generic script-path=local.js, tag=Local\n",
        srv.url("/off.js"),
    );
    let dir = base();
    let f = facade(&dir);
    let (_, profile) = import_and_compile(&dir, &f, doc);
    assert!(profile.http.is_none_or(|h| h.scripts.is_empty()));
    assert_eq!(srv.hits("/off.js"), 0);
}

#[test]
fn a_profile_without_scripts_publishes_no_script_files() {
    let dir = base();
    let f = facade(&dir);
    let (_, profile) = import_and_compile(&dir, &f, SURGE_HEAD.to_string());
    assert!(profile.http.is_none());
    let gen_dir = current_dir(&dir.join("shared"));
    assert!(!gen_dir.join("scripts").exists());
}

#[test]
fn scripts_of_the_active_config_join_the_node_profile() {
    let srv = Server::start();
    let body = b"$done({});".to_vec();
    srv.set("/cfg.js", 200, &body);
    let dir = base();
    let f = facade(&dir);
    let nodes = f.import_subscription(SURGE_HEAD.to_string(), None).unwrap();
    let cfg = format!(
        "[General]\ndns-server = 223.5.5.5\n[Rule]\nFINAL,DIRECT\n\
         [Script]\nFrom Config = type=generic,script-path={}\n",
        srv.url("/cfg.js")
    );
    f.import_subscription(cfg, None).unwrap();
    let (profile, gen_dir) = compile(&dir, &f, &nodes.profile_id);
    let s = profile.http.expect("scripts").scripts;
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].name, "From Config");
    assert!(gen_dir.join(format!("scripts/{}.js", sha(&body))).is_file());
}

#[test]
fn t13_list_enable_argument_and_dry_run_test_script() {
    use aether_facade::ScriptTestInput;

    let srv = Server::start();
    let body = br#"
        console.log("arg=" + $argument);
        const obj = JSON.parse($response.body);
        obj.stripped = true;
        $done({ body: JSON.stringify(obj) });
    "#;
    srv.set("/strip.js", 200, body);
    let doc = format!(
        "{SURGE_HEAD}[Script]\n\
         StripAds = type=http-response,pattern=^https://api\\.example\\.com/,requires-body=1,script-path={}\n",
        srv.url("/strip.js")
    );
    let dir = base();
    let f = facade(&dir);
    let _ = import_and_compile(&dir, &f, doc);

    let list = f.list_scripts().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "StripAds");
    assert_eq!(list[0].kind, "http-response");
    assert!(list[0].enabled);
    assert!(list[0].downloaded);

    // Override argument and dry-run test offline.
    let updated = f
        .set_script_argument("StripAds".into(), Some("mode=strict".into()))
        .unwrap();
    assert_eq!(updated[0].argument.as_deref(), Some("mode=strict"));

    let run = f
        .test_script(ScriptTestInput {
            script_name: "StripAds".into(),
            url: "https://api.example.com/feed".into(),
            method: "GET".into(),
            headers: Vec::new(),
            body: Some(r#"{"ok":1}"#.into()),
            status: 200,
            argument: None,
        })
        .unwrap();
    assert_eq!(run.outcome, "modified");
    assert!(run.logs.iter().any(|l| l.contains("arg=mode=strict")));

    // Disable script and confirm it drops out of the compiled generation.
    let disabled = f.set_script_enabled("StripAds".into(), false).unwrap();
    assert!(!disabled[0].enabled);
    let gen_dir = current_dir(&dir.join("shared"));
    let rt = aether_runtime::decode_runtime_profile(
        &std::fs::read(gen_dir.join("runtime.bin")).unwrap(),
    )
    .unwrap();
    assert!(rt.http.is_none_or(|h| h.scripts.is_empty()));
}

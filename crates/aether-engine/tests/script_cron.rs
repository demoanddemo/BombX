//! M4.15 T11: cron scripts in the tunnel, `$httpClient` through the router,
//! the store and the notification callback with its rate limit (plan §2.4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aether_engine::outbound::{BoxedStream, TargetAddr};
use aether_engine::scripting::cron::{CronExpr, cron_jobs, due_jobs};
use aether_engine::scripting::net::{EngineNetwork, ScriptRouter};
use aether_engine::scripting::store::EncryptedScriptStore;
use aether_engine::scripting::{ScriptEventSink, ScriptNotification, ScriptRuntime, ScriptSource};
use aether_engine::{EngineError, GenerationStore};
use aether_rules::{CompileOptions, SourceRule, compile_rules};
use aether_runtime::{
    HttpEngineConfig, HttpScript, HttpScriptKind, HttpScriptOrigin, RuntimeDnsConfig,
    RuntimeProfile, encode_runtime_profile,
};
use aether_script::{ScriptFlavor, ScriptStore};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MIN: u64 = 60_000;
/// 2026-12-18T00:30:00Z (08:30 in UTC+8).
const DEC18_0030Z: u64 = 1_797_553_800_000;
/// 2026-12-19T00:00:00Z.
const DEC19_0000Z: u64 = 1_797_638_400_000;
/// 2026-12-01T00:00:00Z (a Tuesday).
const DEC01_0000Z: u64 = 1_796_083_200_000;
const DAY: u64 = 24 * 60 * MIN;

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bombx-script-cron-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------------------------------------------------------------- expressions

#[test]
fn expressions_parse_and_find_the_next_time() {
    let daily = CronExpr::parse("0 8 * * *").unwrap();
    // 08:30 local (UTC+8) → tomorrow 08:00 local.
    assert_eq!(daily.next_after(DEC18_0030Z, 480), Some(DEC19_0000Z));
    // In UTC the same expression is today 08:00Z.
    assert_eq!(
        daily.next_after(DEC18_0030Z, 0),
        Some(DEC18_0030Z - 30 * MIN + 8 * 60 * MIN)
    );

    // Day of month and weekday both restricted: either one matches.
    let either = CronExpr::parse("0 0 13 * 5").unwrap();
    assert_eq!(
        either.next_after(DEC01_0000Z, 0),
        Some(DEC01_0000Z + 3 * DAY)
    ); // Fri 4th
    assert_eq!(
        either.next_after(DEC01_0000Z + 10 * DAY, 0),
        Some(DEC01_0000Z + 12 * DAY)
    ); // Sun 13th

    // Names, weekday 7 = Sunday, steps, ranges and a seconds field.
    let named = CronExpr::parse("30 9 * dec sun").unwrap();
    let seven = CronExpr::parse("30 9 * 12 7").unwrap();
    assert_eq!(
        named.next_after(DEC01_0000Z, 0),
        seven.next_after(DEC01_0000Z, 0)
    );
    assert_eq!(
        named.next_after(DEC01_0000Z, 0),
        Some(DEC01_0000Z + 5 * DAY + 9 * 60 * MIN + 30 * MIN)
    );
    let every_15 = CronExpr::parse("*/15 9-10 * * mon-fri").unwrap();
    assert_eq!(
        every_15.next_after(DEC01_0000Z, 0),
        Some(DEC01_0000Z + 9 * 60 * MIN)
    );
    let secs = CronExpr::parse("*/30 * * * * *").unwrap();
    assert_eq!(secs.next_after(DEC01_0000Z, 0), Some(DEC01_0000Z + 30_000));

    for bad in [
        "",
        "* * *",
        "61 * * * *",
        "* 24 * * *",
        "a b c d e",
        "* * 31 2 *",
        "*/0 * * * *",
    ] {
        let parsed = CronExpr::parse(bad);
        assert!(
            parsed.is_none() || parsed.unwrap().next_after(DEC01_0000Z, 0).is_none(),
            "{bad}"
        );
    }
}

// ---------------------------------------------------------------- generation

fn write_generation(shared: &Path, scripts: &[(&str, &str, &[u8])]) {
    let dir = shared.join("gen-000001");
    std::fs::create_dir_all(dir.join("scripts")).unwrap();
    let mut http = HttpEngineConfig::default();
    for (name, cron, js) in scripts {
        std::fs::write(dir.join(format!("scripts/{}.js", hex(js))), js).unwrap();
        http.scripts.push(HttpScript {
            name: (*name).to_string(),
            kind: HttpScriptKind::Cron,
            pattern: None,
            sha256: hex(js),
            requires_body: false,
            binary_body_mode: false,
            max_size: 0,
            timeout_ms: 1000,
            argument: None,
            origin: HttpScriptOrigin::Surge,
            cron: Some((*cron).to_string()),
        });
    }
    let profile = RuntimeProfile {
        generation: 1,
        profile_id: "p".into(),
        nodes: Vec::new(),
        groups: Vec::new(),
        default_group_id: None,
        dns: RuntimeDnsConfig::default(),
        network_policies: Vec::new(),
        http: Some(http),
        fuse: None,
    };
    std::fs::write(
        dir.join("runtime.bin"),
        encode_runtime_profile(&profile).unwrap(),
    )
    .unwrap();
    let compiled = compile_rules(
        &[SourceRule::Final {
            target: "DIRECT".into(),
        }],
        &CompileOptions {
            generation: 1,
            ..Default::default()
        },
    )
    .unwrap();
    std::fs::write(dir.join("rules.arule"), compiled.bytes).unwrap();
    std::fs::write(shared.join("current"), "gen-000001\n").unwrap();
}

#[test]
fn cron_jobs_come_from_the_generation_and_fall_due() {
    let shared = temp("gen");
    write_generation(
        &shared,
        &[
            ("morning", "0 8 * * *", b"$done()"),
            ("bad", "not a cron", b"$done(1)"),
            ("hourly", "0 * * * *", b"$done(2)"),
        ],
    );
    let store = GenerationStore::new();
    store.reload(&shared, Some(1)).unwrap();
    let loaded = store.current().unwrap();
    let jobs = cron_jobs(&loaded);
    let names: Vec<_> = jobs.iter().map(|j| j.script.name.as_str()).collect();
    assert_eq!(names, ["morning", "hourly"]);
    assert!(
        jobs[0]
            .script
            .path
            .starts_with(shared.join("gen-000001").join("scripts"))
    );
    assert_eq!(jobs[0].script.flavor, ScriptFlavor::Surge);

    // 07:59 → 08:01 UTC: both fall due once; 08:01 → 08:30: none.
    let at = |h: u64, m: u64| DEC18_0030Z - 30 * MIN + (h * 60 + m) * MIN;
    let due: Vec<_> = due_jobs(&jobs, at(7, 59), at(8, 1), 0)
        .iter()
        .map(|j| j.script.name.clone())
        .collect();
    assert_eq!(due, ["morning", "hourly"]);
    assert!(due_jobs(&jobs, at(8, 1), at(8, 30), 0).is_empty());
}

// ---------------------------------------------------------------- running

struct Router {
    origin: SocketAddr,
    seen: Mutex<Vec<(TargetAddr, Option<String>)>>,
}

#[async_trait]
impl ScriptRouter for Router {
    async fn dial(
        &self,
        target: &TargetAddr,
        policy: Option<&str>,
    ) -> Result<BoxedStream, EngineError> {
        self.seen
            .lock()
            .unwrap()
            .push((target.clone(), policy.map(str::to_string)));
        if policy == Some("REJECT") {
            return Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "rejected by rule",
            )));
        }
        Ok(Box::new(TcpStream::connect(self.origin).await?))
    }
}

/// Answers every request with `hello` and records the request bytes.
async fn origin() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let seen = Arc::clone(&seen2);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tcp.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&got).into_owned());
                let _ = tcp
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
            });
        }
    });
    (addr, seen)
}

#[derive(Default)]
struct Sink(Mutex<Vec<(String, ScriptNotification)>>);

impl ScriptEventSink for Sink {
    fn notify(&self, script: &str, n: &ScriptNotification) {
        self.0.lock().unwrap().push((script.to_string(), n.clone()));
    }
}

fn source(dir: &Path, name: &str, js: &str) -> ScriptSource {
    let path = dir.join(format!("{name}.js"));
    std::fs::write(&path, js).unwrap();
    ScriptSource {
        name: name.to_string(),
        path,
        flavor: ScriptFlavor::Surge,
        argument: None,
        timeout_ms: 2000,
        binary_body: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cron_script_fetches_stores_and_notifies_within_the_limit() {
    let dir = temp("run");
    let (addr, requests) = origin().await;
    let router = Arc::new(Router {
        origin: addr,
        seen: Mutex::new(Vec::new()),
    });
    let rt = Arc::new(ScriptRuntime::new());
    rt.set_network(Arc::new(EngineNetwork::new(
        Arc::clone(&router) as Arc<dyn ScriptRouter>,
        tokio::runtime::Handle::current(),
    )));
    let store = Arc::new(EncryptedScriptStore::new(
        EncryptedScriptStore::path_in(&dir),
        &[3u8; 32],
    ));
    std::fs::create_dir_all(dir.join("state")).unwrap();
    rt.set_store(Arc::clone(&store) as Arc<dyn ScriptStore>);
    let sink = Arc::new(Sink::default());
    rt.set_event_sink(Some(Arc::clone(&sink) as Arc<dyn ScriptEventSink>));

    let src = source(
        &dir,
        "checkin",
        r#"
        $httpClient.get({ url: 'http://cron.test/data', headers: { 'X-A': '1' } }, (err, resp, body) => {
          if (err) { console.log('failed ' + err); $done(); return; }
          $persistentStore.write(body, 'last');
          for (let i = 0; i < 5; i++) $notification.post('t' + i, 's', body);
          console.log('status ' + resp.status);
          $httpClient.get({ url: 'http://blocked.test/', policy: 'REJECT' }, (e2) => {
            $persistentStore.write(e2 ? 'refused' : 'passed', 'second');
            $done();
          });
        });
        "#,
    );
    let out = rt.run_cron(&src).await.unwrap();
    assert!(out.done_called, "{:?}", out.errors);
    assert_eq!(out.requests_made, 2);
    assert!(
        out.logs.iter().any(|l| l.contains("status 200")),
        "{:?}",
        out.logs
    );

    // Through the router: the rules for the first, the named policy for the second.
    let seen = router.seen.lock().unwrap().clone();
    assert_eq!(seen[0], (TargetAddr::Domain("cron.test".into(), 80), None));
    assert_eq!(seen[1].1.as_deref(), Some("REJECT"));
    let first = requests.lock().unwrap()[0].clone();
    assert!(first.starts_with("GET /data HTTP/1.1\r\n"), "{first}");
    assert!(first.contains("Host: cron.test"), "{first}");
    assert!(first.contains("X-A: 1"), "{first}");

    // Stored in the script's own partition, encrypted on disk.
    assert_eq!(store.get("checkin", "last").as_deref(), Some("hello"));
    assert_eq!(store.get("checkin", "second").as_deref(), Some("refused"));

    // Three notifications a minute per script reach the shell; the rest are counted.
    let got = sink.0.lock().unwrap().clone();
    assert_eq!(got.len(), 3);
    assert!(got.iter().all(|(s, n)| s == "checkin" && n.body == "hello"));
    assert_eq!(got[0].1.title, "t0");
    let (total, per_script) = rt.notifications_dropped();
    assert_eq!(total, 2);
    assert_eq!(per_script, vec![("checkin".to_string(), 2)]);

    // Another script has its own allowance.
    let other = source(
        &dir,
        "other",
        r#"$notification.post('x', '', 'y'); $done();"#,
    );
    rt.run_cron(&other).await.unwrap();
    assert_eq!(sink.0.lock().unwrap().len(), 4);

    // No sink: nothing delivered, nothing fails.
    rt.set_event_sink(None);
    rt.run_cron(&other).await.unwrap();
    assert_eq!(sink.0.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn low_power_defers_cron_and_a_missing_file_is_an_error() {
    let rt = Arc::new(ScriptRuntime::new());
    assert_eq!(rt.defer_reason(), None);
    rt.set_low_power(true);
    assert!(rt.defer_reason().is_some());
    rt.set_low_power(false);
    assert_eq!(rt.defer_reason(), None);

    let gone = ScriptSource {
        name: "gone".into(),
        path: temp("gone").join("missing.js"),
        flavor: ScriptFlavor::Surge,
        argument: None,
        timeout_ms: 1000,
        binary_body: false,
    };
    assert!(rt.run_cron(&gone).await.is_err());
    // Nothing ran, so the engine never started.
    assert!(!rt.is_resident());
}

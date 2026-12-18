//! M4.15 T11: request / response scripts in the HTTP engine (plan §2.4).
//!
//! The script runtime and the memory-pressure level are process-wide, so
//! every test holds [`LOCK`] and uses its own connection id for records.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_engine::EngineError;
use aether_engine::http::message::{
    BodyReader, Conn, RequestHead, ResponseHead, read_body_limited,
};
use aether_engine::http::{
    EngineConfig, HttpDialer, HttpRecordLog, HttpRules, Mode, RuleChain, serve,
};
use aether_engine::mitm::MitmRuntime;
use aether_engine::outbound::{BoxedStream, TargetAddr};
use aether_ipc::{IpcScriptExec, PressureLevel};
use aether_runtime::{HttpEngineConfig, HttpScript, HttpScriptKind, HttpScriptOrigin};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};

const HOST: &str = "example.test";

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------- origin

/// Requests the origin received, with their bodies.
type Seen = Arc<Mutex<Vec<(RequestHead, Vec<u8>)>>>;

struct Origin {
    addr: SocketAddr,
    seen: Seen,
}

impl Origin {
    fn seen(&self) -> Vec<(RequestHead, Vec<u8>)> {
        self.seen.lock().unwrap().clone()
    }
}

fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

const JSON: &[u8] = br#"{"ads":[1,2],"x":1}"#;

/// `/gz`: the JSON gzipped; `/chunked`: `hello world` chunked; anything
/// else: the JSON with `Content-Length`.
async fn origin() -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let seen = Arc::clone(&seen2);
            tokio::spawn(async move {
                let mut conn = Conn::new(tcp, Vec::new());
                while let Ok(Some(raw)) = conn.read_head().await {
                    let head = RequestHead::parse(&raw).unwrap();
                    let mut reader = BodyReader::new(head.framing().unwrap());
                    let body = read_body_limited(&mut conn, &mut reader, 8 << 20)
                        .await
                        .unwrap()
                        .unwrap();
                    let path = head.target.clone();
                    seen.lock().unwrap().push((head, body));
                    let reply = match path.as_str() {
                        "/gz" => response(
                            "200 OK",
                            &[("Content-Encoding", "gzip"), ("Content-Type", "application/json")],
                            &gzip(JSON),
                        ),
                        "/chunked" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec(),
                        _ => response("200 OK", &[("Content-Type", "application/json")], JSON),
                    };
                    if conn.io.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Origin { addr, seen }
}

struct ToOrigin(SocketAddr);

#[async_trait]
impl HttpDialer for ToOrigin {
    async fn dial(&self, _t: &TargetAddr, _ua: Option<&str>) -> Result<BoxedStream, EngineError> {
        Ok(Box::new(TcpStream::connect(self.0).await?))
    }
}

// ---------------------------------------------------------------- scripts

/// One script in a fresh generation directory.
struct Script {
    kind: HttpScriptKind,
    pattern: &'static str,
    source: &'static str,
    requires_body: bool,
    max_size: u32,
    timeout_ms: u32,
}

impl Script {
    fn req(source: &'static str) -> Self {
        Self {
            kind: HttpScriptKind::HttpRequest,
            pattern: "^http://example\\.test/",
            source,
            requires_body: true,
            max_size: 1 << 20,
            timeout_ms: 1000,
        }
    }
    fn resp(source: &'static str) -> Self {
        Self {
            kind: HttpScriptKind::HttpResponse,
            ..Self::req(source)
        }
    }
}

fn gen_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bombx-script-http-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("scripts")).unwrap();
    dir
}

fn chain(tag: &str, scripts: Vec<Script>) -> RuleChain {
    let dir = gen_dir(tag);
    let mut cfg = HttpEngineConfig::default();
    for (i, s) in scripts.into_iter().enumerate() {
        let sha = format!("{:064x}", i + 1);
        std::fs::write(dir.join(format!("scripts/{sha}.js")), s.source).unwrap();
        cfg.scripts.push(HttpScript {
            name: format!("{tag}-{i}"),
            kind: s.kind,
            pattern: Some(s.pattern.to_string()),
            sha256: sha,
            requires_body: s.requires_body,
            binary_body_mode: false,
            max_size: s.max_size,
            timeout_ms: s.timeout_ms,
            argument: None,
            origin: HttpScriptOrigin::Surge,
            cron: None,
        });
    }
    RuleChain(vec![Arc::new(HttpRules::compile_config(&cfg, Some(&dir)))])
}

fn session(rules: RuleChain, origin: SocketAddr, conn_id: u64) -> Conn<DuplexStream> {
    let cfg = EngineConfig {
        rules,
        mode: Mode::Origin {
            tls: false,
            host: Some(HOST.to_string()),
            target: TargetAddr::Domain(HOST.to_string(), 80),
        },
        skip_verify: false,
        conn_id: Some(conn_id),
    };
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        serve(server, Vec::new(), cfg, Arc::new(ToOrigin(origin)), None).await;
    });
    Conn::new(client, Vec::new())
}

async fn read_response<S: AsyncRead + Unpin>(
    conn: &mut Conn<S>,
    method: &str,
) -> (ResponseHead, Vec<u8>) {
    let raw = tokio::time::timeout(Duration::from_secs(10), conn.read_head())
        .await
        .expect("response in time")
        .unwrap()
        .expect("a response");
    let head = ResponseHead::parse(&raw).unwrap();
    let mut reader = BodyReader::new(head.framing(method).unwrap());
    let body = read_body_limited(conn, &mut reader, 8 << 20)
        .await
        .unwrap()
        .unwrap();
    (head, body)
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    method: &str,
    path: &str,
    body: &[u8],
) -> (ResponseHead, Vec<u8>) {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    conn.io.write_all(req.as_bytes()).await.unwrap();
    conn.io.write_all(body).await.unwrap();
    read_response(conn, method).await
}

/// The script entries of every record of `conn_id`, once `n` records are in.
async fn scripts_of(conn_id: u64, n: usize) -> Vec<IpcScriptExec> {
    for _ in 0..100 {
        let recs: Vec<_> = HttpRecordLog::global()
            .recent(u16::MAX)
            .into_iter()
            .filter(|r| r.conn_id == conn_id)
            .collect();
        if recs.len() >= n {
            return recs.into_iter().flat_map(|r| r.scripts).collect();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no record for connection {conn_id}");
}

// ---------------------------------------------------------------- tests

#[tokio::test]
async fn request_script_changes_url_headers_and_body() {
    let _g = LOCK.lock().await;
    let o = origin().await;
    let rules = chain(
        "req",
        vec![Script::req(
            r#"
            const h = $request.headers;
            h['X-Token'] = 'abc';
            $done({ url: $request.url.replace('/a', '/b'), headers: h, body: $request.body + '!' });
            "#,
        )],
    );
    let mut c = session(rules, o.addr, 9_311_001);
    let (h, body) = send(&mut c, "POST", "/a", b"hi").await;
    assert_eq!(h.status, 200);
    assert_eq!(body, JSON);
    let (head, sent) = o.seen().pop().unwrap();
    assert_eq!(head.target, "/b");
    assert_eq!(head.headers.get("x-token"), Some("abc"));
    assert_eq!(head.headers.get("content-length"), Some("3"));
    assert_eq!(sent, b"hi!");
    let execs = scripts_of(9_311_001, 1).await;
    assert_eq!(execs.len(), 1);
    assert_eq!(execs[0].phase, "request");
    assert_eq!(execs[0].outcome, "ok");

    // Keep-alive: the next request on the same connection runs it again.
    let (_, _) = send(&mut c, "POST", "/a", b"yo").await;
    assert_eq!(o.seen().pop().unwrap().1, b"yo!");
}

#[tokio::test]
async fn request_script_can_answer_by_itself() {
    let _g = LOCK.lock().await;
    let o = origin().await;
    let rules = chain(
        "answer",
        vec![Script::req(
            r#"$done({ response: { status: 403, headers: { 'X-Blocked': '1' }, body: 'blocked' } });"#,
        )],
    );
    let mut c = session(rules, o.addr, 9_311_002);
    let (h, body) = send(&mut c, "POST", "/ad", b"payload").await;
    assert_eq!(h.status, 403);
    assert_eq!(h.headers.get("x-blocked"), Some("1"));
    assert_eq!(body, b"blocked");
    assert!(o.seen().is_empty(), "the origin is never asked");
    // The body was read, so the connection is still usable.
    let (h, _) = send(&mut c, "GET", "/again", b"").await;
    assert_eq!(h.status, 403);
}

#[tokio::test]
async fn response_script_rewrites_a_gzipped_json_body() {
    let _g = LOCK.lock().await;
    let o = origin().await;
    let rules = chain(
        "gz",
        vec![Script::resp(
            r#"
            const o = JSON.parse($response.body);
            o.ads = [];
            $done({ status: 201, body: JSON.stringify(o) });
            "#,
        )],
    );
    let mut c = session(rules, o.addr, 9_311_003);
    let (h, body) = send(&mut c, "GET", "/gz", b"").await;
    assert_eq!(h.status, 201);
    assert_eq!(h.headers.get("content-encoding"), None);
    assert_eq!(body, br#"{"ads":[],"x":1}"#);
    // The engine asked only for codings it can decode.
    let (head, _) = o.seen().pop().unwrap();
    let ae = head.headers.get("accept-encoding").unwrap_or("");
    assert!(!ae.contains("br"), "{ae}");
    let execs = scripts_of(9_311_003, 1).await;
    assert_eq!(execs[0].phase, "response");
    assert_eq!(execs[0].outcome, "ok");
}

#[tokio::test]
async fn header_only_response_script_keeps_the_body_streaming() {
    let _g = LOCK.lock().await;
    let o = origin().await;
    let mut s = Script::resp(
        r#"const h = $response.headers; h['X-Script'] = 'yes'; $done({ headers: h });"#,
    );
    s.requires_body = false;
    let mut c = session(chain("hdr", vec![s]), o.addr, 9_311_004);
    let (h, body) = send(&mut c, "GET", "/chunked", b"").await;
    assert_eq!(h.headers.get("x-script"), Some("yes"));
    assert_eq!(h.headers.get("transfer-encoding"), Some("chunked"));
    assert_eq!(body, b"hello world");
}

#[tokio::test]
async fn body_past_max_size_skips_the_script() {
    let _g = LOCK.lock().await;
    let o = origin().await;
    let mut s = Script::resp(r#"$done({ body: 'changed' });"#);
    s.max_size = 4;
    let mut c = session(chain("max", vec![s]), o.addr, 9_311_005);
    let (_, body) = send(&mut c, "GET", "/json", b"").await;
    assert_eq!(body, JSON);
    let execs = scripts_of(9_311_005, 1).await;
    assert_eq!(execs[0].outcome, "skipped-body");
}

#[tokio::test]
async fn timeout_and_exception_pass_the_original() {
    let _g = LOCK.lock().await;
    let o = origin().await;
    let mut slow = Script::req(r#"while (true) {}"#);
    slow.timeout_ms = 200;
    let throws = Script::resp(r#"throw new Error('boom');"#);
    let mut c = session(chain("fail", vec![slow, throws]), o.addr, 9_311_006);
    let (h, body) = send(&mut c, "POST", "/p", b"keep").await;
    assert_eq!(h.status, 200);
    assert_eq!(body, JSON);
    assert_eq!(o.seen().pop().unwrap().1, b"keep");
    let execs = scripts_of(9_311_006, 1).await;
    assert_eq!(execs.len(), 2);
    assert_eq!(execs[0].outcome, "timeout");
    assert_eq!(execs[1].outcome, "error");
    assert!(execs[1].error.as_deref().unwrap_or("").contains("boom"));
}

#[tokio::test]
async fn memory_pressure_skips_every_script() {
    let _g = LOCK.lock().await;
    let o = origin().await;
    let rules = chain(
        "pressure",
        vec![
            Script::req(r#"$done({ body: 'req' });"#),
            Script::resp(r#"$done({ body: 'resp' });"#),
        ],
    );
    MitmRuntime::global().set_pressure(PressureLevel::Warning);
    let mut c = session(rules, o.addr, 9_311_007);
    let (_, body) = send(&mut c, "POST", "/p", b"orig").await;
    MitmRuntime::global().set_pressure(PressureLevel::Normal);
    assert_eq!(body, JSON);
    assert_eq!(o.seen().pop().unwrap().1, b"orig");
    let execs = scripts_of(9_311_007, 1).await;
    assert_eq!(execs.len(), 2);
    assert!(execs.iter().all(|e| e.outcome == "skipped-pressure"));
}

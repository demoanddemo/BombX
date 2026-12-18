//! M4.15 T5: the HTTP/1.1 engine on loopback (ADR-0022).
//!
//! A small origin server built on the engine's own message parser records
//! what reaches it. Clients talk to the engine directly (origin mode, as for
//! TUN port 80 and decrypted HTTPS), through the plain-HTTP wrapper for port
//! 80, through the local proxy (proxy mode with the M4.5 rules), and through
//! HTTPS decryption.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_engine::http::message::{
    BodyReader, Conn, Framing, RequestHead, ResponseHead, read_body_limited,
};
use aether_engine::http::{
    EngineConfig, HttpDialer, HttpRules, Mode, RuleChain, TRANSPARENT_GIF_1X1, serve,
};
use aether_engine::inbound::{LocalInboundConfig, start_mixed_inbound};
use aether_engine::mitm::{MitmPolicy, MitmRuntime};
use aether_engine::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use aether_engine::rewrite::{RewriteAction, RewriteRule};
use aether_engine::{EngineError, GenerationStore, SelectionStore};
use aether_runtime::{
    HttpAction, HttpHeaderOp, HttpMapBody, HttpMapLocal, HttpMitmConfig, HttpPhase,
    HttpRegexReplace, HttpRejectKind, HttpRule,
};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};

const HOST: &str = "example.test";

// ---------------------------------------------------------------- origin

#[derive(Debug, Clone)]
struct Seen {
    head: RequestHead,
    body: Vec<u8>,
    conn: usize,
}

struct Origin {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    conns: Arc<AtomicUsize>,
}

impl Origin {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    fn last(&self) -> Seen {
        self.seen()
            .last()
            .cloned()
            .expect("a request reached the origin")
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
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

/// Answers by path:
/// - `/chunked`: a chunked body `hello world`;
/// - `/gzip`, `/deflate`, `/br`: `{"ad":true}` in that coding;
/// - `/big`: 3 MiB of `a`;
/// - `/ws`: `101`, then echoes raw bytes;
/// - `/close`: body until close;
/// - anything else: `origin:<path>` with `Content-Length`.
async fn origin() -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let conns = Arc::new(AtomicUsize::new(0));
    let (seen2, conns2) = (Arc::clone(&seen), Arc::clone(&conns));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let id = conns2.fetch_add(1, Ordering::SeqCst) + 1;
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
                    let is_head = head.method == "HEAD";
                    seen.lock().unwrap().push(Seen {
                        head,
                        body: body.clone(),
                        conn: id,
                    });
                    let json = br#"{"ad":true}"#;
                    let reply = match path.as_str() {
                        "/chunked" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec(),
                        "/gzip" => response("200 OK", &[("Content-Encoding", "gzip"), ("Content-Type", "application/json")], &gzip(json)),
                        "/deflate" => response("200 OK", &[("Content-Encoding", "deflate")], &zlib(json)),
                        "/br" => response("200 OK", &[("Content-Encoding", "br")], json),
                        "/big" => response("200 OK", &[], &vec![b'a'; 3 << 20]),
                        "/echo" => response("200 OK", &[], &body),
                        "/ws" => {
                            let _ = conn.io.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await;
                            let mut io = conn.io;
                            let mut buf = [0u8; 64];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            return;
                        }
                        "/close" => {
                            let _ = conn.io.write_all(b"HTTP/1.1 200 OK\r\n\r\nuntil close").await;
                            return;
                        }
                        p => response("200 OK", &[("X-Origin", "1"), ("Set-Cookie", "track=1")], format!("origin:{p}").as_bytes()),
                    };
                    // A response to HEAD has the headers only.
                    let reply = match (is_head, reply.windows(4).position(|w| w == b"\r\n\r\n")) {
                        (true, Some(end)) => reply[..end + 4].to_vec(),
                        _ => reply,
                    };
                    if conn.io.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Origin { addr, seen, conns }
}

// ---------------------------------------------------------------- client side

/// Sends every dial to the origin, or to `other` for `other.test`.
struct TestDialer {
    origin: SocketAddr,
    other: Option<SocketAddr>,
    dials: AtomicUsize,
    last: Mutex<Option<TargetAddr>>,
}

impl TestDialer {
    fn new(origin: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            origin,
            other: None,
            dials: AtomicUsize::new(0),
            last: Mutex::new(None),
        })
    }
}

#[async_trait]
impl HttpDialer for TestDialer {
    async fn dial(
        &self,
        target: &TargetAddr,
        _ua: Option<&str>,
    ) -> Result<BoxedStream, EngineError> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().unwrap() = Some(target.clone());
        let addr = match target {
            TargetAddr::Domain(d, _) if d == "other.test" => self.other.unwrap_or(self.origin),
            _ => self.origin,
        };
        Ok(Box::new(TcpStream::connect(addr).await?))
    }
}

fn rule(pattern: &str, action: HttpAction) -> HttpRule {
    HttpRule {
        pattern: pattern.to_string(),
        action,
        source: "test".to_string(),
    }
}

fn chain(rules: &[HttpRule]) -> RuleChain {
    RuleChain(vec![Arc::new(HttpRules::compile(rules, None))])
}

fn origin_cfg(rules: RuleChain) -> EngineConfig {
    EngineConfig {
        rules,
        mode: Mode::Origin {
            tls: false,
            host: Some(HOST.to_string()),
            target: TargetAddr::Domain(HOST.to_string(), 80),
        },
        skip_verify: false,
        conn_id: None,
    }
}

/// An engine session on an in-memory pipe; returns the client end.
fn session(cfg: EngineConfig, dialer: Arc<TestDialer>) -> Conn<DuplexStream> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        serve(server, Vec::new(), cfg, dialer, None).await;
    });
    Conn::new(client, Vec::new())
}

async fn read_response<S: AsyncRead + Unpin>(
    conn: &mut Conn<S>,
    method: &str,
) -> (ResponseHead, Vec<u8>) {
    let raw = tokio::time::timeout(Duration::from_secs(5), conn.read_head())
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

async fn get<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    path: &str,
    extra: &str,
) -> (ResponseHead, Vec<u8>) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\n{extra}\r\n");
    conn.io.write_all(req.as_bytes()).await.unwrap();
    read_response(conn, "GET").await
}

async fn closed<S: AsyncRead + Unpin>(conn: &mut Conn<S>) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(5), conn.read_head()).await,
        Ok(Ok(None) | Err(_))
    )
}

// ---------------------------------------------------------------- framing

#[tokio::test]
async fn keep_alive_reuses_one_upstream_and_framing_is_kept() {
    let o = origin().await;
    let dialer = TestDialer::new(o.addr);
    let mut c = session(origin_cfg(RuleChain::default()), Arc::clone(&dialer));

    let (h, body) = get(&mut c, "/a", "").await;
    assert_eq!(h.status, 200);
    assert_eq!(body, b"origin:/a");

    // Chunked response passes through re-chunked.
    let (h, body) = get(&mut c, "/chunked", "").await;
    assert_eq!(h.framing("GET"), Some(Framing::Chunked));
    assert_eq!(body, b"hello world");

    // Content-Length request body.
    c.io.write_all(b"POST /echo HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nabcde")
        .await
        .unwrap();
    let (_, body) = read_response(&mut c, "POST").await;
    assert_eq!(body, b"abcde");

    // Chunked request body arrives chunked.
    c.io.write_all(
        b"POST /echo HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let (_, body) = read_response(&mut c, "POST").await;
    assert_eq!(body, b"xyz");
    assert_eq!(o.last().head.framing(), Some(Framing::Chunked));

    // HEAD has no body even with Content-Length.
    c.io.write_all(b"HEAD /h HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .unwrap();
    let (h, body) = read_response(&mut c, "HEAD").await;
    assert_eq!(h.headers.get("content-length"), Some("9"));
    assert!(body.is_empty());

    let (_, body) = get(&mut c, "/last", "").await;
    assert_eq!(body, b"origin:/last");
    assert_eq!(dialer.dials.load(Ordering::SeqCst), 1, "one upstream");
    assert!(o.seen().iter().all(|s| s.conn == 1));
    assert_eq!(o.conns.load(Ordering::SeqCst), 1);

    // `Connection: close` ends the session after the response.
    let (_, body) = get(&mut c, "/bye", "Connection: close\r\n").await;
    assert_eq!(body, b"origin:/bye");
    assert!(closed(&mut c).await);
}

#[tokio::test]
async fn body_until_close_ends_the_session() {
    let o = origin().await;
    let mut c = session(origin_cfg(RuleChain::default()), TestDialer::new(o.addr));
    c.io.write_all(b"GET /close HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c.io.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(rest).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.ends_with("until close"));
}

#[tokio::test]
async fn expect_100_continue_is_answered_and_stripped() {
    let o = origin().await;
    let mut c = session(origin_cfg(RuleChain::default()), TestDialer::new(o.addr));
    c.io.write_all(
        b"POST /echo HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n",
    )
    .await
    .unwrap();
    let raw = tokio::time::timeout(Duration::from_secs(5), c.read_head())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ResponseHead::parse(&raw).unwrap().status, 100);
    c.io.write_all(b"body").await.unwrap();
    let (h, body) = read_response(&mut c, "POST").await;
    assert_eq!(h.status, 200);
    assert_eq!(body, b"body");
    assert!(o.last().head.headers.get("expect").is_none());
}

#[tokio::test]
async fn websocket_upgrade_passes_bytes_unchanged() {
    let o = origin().await;
    let rules = chain(&[rule(
        "^http://example\\.test/",
        HttpAction::Header {
            phase: HttpPhase::Request,
            op: HttpHeaderOp::Add {
                name: "X-Seen".into(),
                value: "1".into(),
            },
        },
    )]);
    let mut c = session(origin_cfg(rules), TestDialer::new(o.addr));
    c.io.write_all(
        b"GET /ws HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x02hi",
    )
    .await
    .unwrap();
    let raw = c.read_head().await.unwrap().unwrap();
    assert_eq!(ResponseHead::parse(&raw).unwrap().status, 101);
    let mut got = c.take_buffered();
    while got.len() < 4 {
        let mut buf = [0u8; 16];
        let n = c.io.read(&mut buf).await.unwrap();
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, b"\x81\x02hi", "frame sent with the request is echoed");
    c.io.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut buf = [0u8; 18];
    c.io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"GET / HTTP/1.1\r\n\r\n", "no HTTP parsing after 101");
    assert_eq!(o.last().head.headers.get("x-seen"), Some("1"));
}

#[tokio::test]
async fn malformed_requests_get_400_and_no_upstream() {
    let o = origin().await;
    let dialer = TestDialer::new(o.addr);
    let mut c = session(origin_cfg(RuleChain::default()), Arc::clone(&dialer));
    c.io.write_all(b"GET / HTTP/1.1\r\nContent-Length: 1, 2\r\n\r\n")
        .await
        .unwrap();
    let (h, _) = read_response(&mut c, "GET").await;
    assert_eq!(h.status, 400);
    assert!(closed(&mut c).await);
    assert_eq!(dialer.dials.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------- URL actions

#[tokio::test]
async fn reject_family_answers_locally_and_closes() {
    let o = origin().await;
    let kinds = [
        (HttpRejectKind::Reject, 404, None, &b""[..]),
        (HttpRejectKind::Reject200, 200, None, b""),
        (
            HttpRejectKind::RejectImg,
            200,
            Some("image/gif"),
            TRANSPARENT_GIF_1X1,
        ),
        (
            HttpRejectKind::RejectDict,
            200,
            Some("application/json"),
            b"{}",
        ),
        (
            HttpRejectKind::RejectArray,
            200,
            Some("application/json"),
            b"[]",
        ),
        (HttpRejectKind::RejectVideo, 200, Some("video/mp4"), b""),
    ];
    for (kind, status, ctype, body) in kinds {
        let dialer = TestDialer::new(o.addr);
        let rules = chain(&[rule("^http://example\\.test/ad", HttpAction::Reject(kind))]);
        let mut c = session(origin_cfg(rules), Arc::clone(&dialer));
        let (h, got) = get(&mut c, "/ad/1", "").await;
        assert_eq!(h.status, status, "{kind:?}");
        assert_eq!(h.headers.get("content-type"), ctype, "{kind:?}");
        assert_eq!(got, body, "{kind:?}");
        assert_eq!(h.headers.get("connection"), Some("close"));
        assert!(closed(&mut c).await);
        assert_eq!(dialer.dials.load(Ordering::SeqCst), 0, "{kind:?}");
    }

    let rules = chain(&[rule(
        "^http://example\\.test/ad",
        HttpAction::Reject(HttpRejectKind::RejectDrop),
    )]);
    let mut c = session(origin_cfg(rules), TestDialer::new(o.addr));
    c.io.write_all(b"GET /ad HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .unwrap();
    let mut rest = Vec::new();
    c.io.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "dropped without a response");
}

#[tokio::test]
async fn first_url_rule_wins_and_redirect_uses_groups() {
    let o = origin().await;
    let rules = chain(&[
        rule(
            "^http://example\\.test/old/(.*)$",
            HttpAction::Redirect {
                status: 307,
                location: "https://new.test/$1".into(),
            },
        ),
        rule(
            "^http://example\\.test/old/",
            HttpAction::Reject(HttpRejectKind::Reject),
        ),
    ]);
    let mut c = session(origin_cfg(rules), TestDialer::new(o.addr));
    let (h, _) = get(&mut c, "/old/p?q=1", "").await;
    assert_eq!(h.status, 307);
    assert_eq!(h.reason, "Temporary Redirect");
    assert_eq!(h.headers.get("location"), Some("https://new.test/p?q=1"));
}

#[tokio::test]
async fn url_rewrite_changes_path_or_host() {
    let o = origin().await;
    let other = origin().await;
    let dialer = Arc::new(TestDialer {
        origin: o.addr,
        other: Some(other.addr),
        dials: AtomicUsize::new(0),
        last: Mutex::new(None),
    });
    let rules = chain(&[
        rule(
            "^http://example\\.test/v1/",
            HttpAction::UrlRewrite {
                url: "http://example.test/v2/".into(),
            },
        ),
        rule(
            "^http://example\\.test/away",
            HttpAction::UrlRewrite {
                url: "http://other.test:8080/here".into(),
            },
        ),
    ]);
    let mut c = session(origin_cfg(rules), Arc::clone(&dialer));
    let (_, body) = get(&mut c, "/v1/x", "").await;
    assert_eq!(body, b"origin:/v2/x");
    assert_eq!(o.last().head.headers.get("host"), Some(HOST));

    let (_, body) = get(&mut c, "/away?k=v", "").await;
    assert_eq!(body, b"origin:/here?k=v");
    let seen = other.last();
    assert_eq!(seen.head.headers.get("host"), Some("other.test:8080"));
    assert_eq!(
        dialer.last.lock().unwrap().clone(),
        Some(TargetAddr::Domain("other.test".into(), 8080))
    );

    // Back to the original host: the routed connection is dialled again.
    let (_, body) = get(&mut c, "/z", "").await;
    assert_eq!(body, b"origin:/z");
    assert_eq!(dialer.dials.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn map_local_answers_and_keeps_the_connection() {
    let o = origin().await;
    let dir = std::env::temp_dir().join(format!("bombx-maplocal-{}", std::process::id()));
    let sha = "ab".repeat(32);
    std::fs::create_dir_all(dir.join("http")).unwrap();
    std::fs::write(dir.join("http").join(&sha), b"from file").unwrap();
    let map = |body: HttpMapBody, headers: Vec<(String, String)>| {
        HttpAction::MapLocal(HttpMapLocal {
            body,
            status: 200,
            headers,
        })
    };
    let rules = RuleChain(vec![Arc::new(HttpRules::compile(
        &[
            rule(
                "/inline$",
                map(
                    HttpMapBody::Inline(b"{\"ok\":1}".to_vec()),
                    vec![("Content-Type".into(), "application/json".into())],
                ),
            ),
            rule("/gif$", map(HttpMapBody::TinyGif, Vec::new())),
            rule("/empty$", map(HttpMapBody::Empty, Vec::new())),
            rule(
                "/file$",
                map(
                    HttpMapBody::File {
                        sha256: sha.clone(),
                    },
                    Vec::new(),
                ),
            ),
            rule(
                "/gone$",
                map(
                    HttpMapBody::File {
                        sha256: "cd".repeat(32),
                    },
                    Vec::new(),
                ),
            ),
        ],
        Some(&dir),
    ))]);
    let dialer = TestDialer::new(o.addr);
    let mut c = session(origin_cfg(rules), Arc::clone(&dialer));

    // Request body is read and dropped before the local answer.
    c.io.write_all(b"POST /inline HTTP/1.1\r\nHost: example.test\r\nContent-Length: 3\r\n\r\nxyz")
        .await
        .unwrap();
    let (h, body) = read_response(&mut c, "POST").await;
    assert_eq!(body, b"{\"ok\":1}");
    assert_eq!(h.headers.get("content-type"), Some("application/json"));
    let (h, body) = get(&mut c, "/gif", "").await;
    assert_eq!(body, TRANSPARENT_GIF_1X1);
    assert_eq!(h.headers.get("content-type"), Some("image/gif"));
    let (_, body) = get(&mut c, "/empty", "").await;
    assert!(body.is_empty());
    let (_, body) = get(&mut c, "/file", "").await;
    assert_eq!(body, b"from file");
    assert_eq!(dialer.dials.load(Ordering::SeqCst), 0);
    // Missing file: the server answers instead.
    let (_, body) = get(&mut c, "/gone", "").await;
    assert_eq!(body, b"origin:/gone");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- headers and bodies

#[tokio::test]
async fn header_rules_apply_in_order_on_both_sides() {
    let o = origin().await;
    let hdr = |phase, op| HttpAction::Header { phase, op };
    let rules = chain(&[
        rule(
            "^http://example\\.test/",
            hdr(
                HttpPhase::Request,
                HttpHeaderOp::Add {
                    name: "X-Added".into(),
                    value: "a".into(),
                },
            ),
        ),
        rule(
            "^http://example\\.test/",
            hdr(
                HttpPhase::Request,
                HttpHeaderOp::Del {
                    name: "Cookie".into(),
                },
            ),
        ),
        rule(
            "^http://example\\.test/",
            hdr(
                HttpPhase::Request,
                HttpHeaderOp::Replace {
                    name: "User-Agent".into(),
                    value: "bombx".into(),
                },
            ),
        ),
        rule(
            "^http://example\\.test/",
            hdr(
                HttpPhase::Request,
                HttpHeaderOp::Replace {
                    name: "X-Absent".into(),
                    value: "no".into(),
                },
            ),
        ),
        rule(
            "^http://example\\.test/",
            hdr(
                HttpPhase::Request,
                HttpHeaderOp::ReplaceRegex {
                    name: "X-Added".into(),
                    regex: "^a$".into(),
                    replacement: "b".into(),
                },
            ),
        ),
        rule(
            "^http://example\\.test/",
            hdr(
                HttpPhase::Request,
                HttpHeaderOp::BlockRegex {
                    regex: "X-Trace: [^\\r\\n]*".into(),
                    replacement: "X-Trace: hidden".into(),
                },
            ),
        ),
        rule(
            "^http://example\\.test/",
            hdr(
                HttpPhase::Response,
                HttpHeaderOp::Del {
                    name: "Set-Cookie".into(),
                },
            ),
        ),
        rule(
            "^http://example\\.test/nomatch",
            hdr(
                HttpPhase::Response,
                HttpHeaderOp::Del {
                    name: "X-Origin".into(),
                },
            ),
        ),
    ]);
    let mut c = session(origin_cfg(rules), TestDialer::new(o.addr));
    let (h, _) = get(
        &mut c,
        "/p",
        "Cookie: s=1\r\nUser-Agent: app\r\nX-Trace: 42\r\n",
    )
    .await;
    let seen = o.last().head.headers;
    assert_eq!(seen.get("x-added"), Some("b"));
    assert!(seen.get("cookie").is_none());
    assert_eq!(seen.get("user-agent"), Some("bombx"));
    assert!(seen.get("x-absent").is_none());
    assert_eq!(seen.get("x-trace"), Some("hidden"));
    assert!(h.headers.get("set-cookie").is_none());
    assert_eq!(h.headers.get("x-origin"), Some("1"));
}

fn body_rule(pattern: &str, phase: HttpPhase, from: &str, to: &str) -> HttpRule {
    rule(
        pattern,
        HttpAction::Body {
            phase,
            replacements: vec![HttpRegexReplace {
                regex: from.into(),
                replacement: to.into(),
            }],
        },
    )
}

#[tokio::test]
async fn bodies_are_rewritten_through_gzip_and_deflate() {
    let o = origin().await;
    let rules = chain(&[
        body_rule(
            "/(gzip|deflate|br|echo|big)$",
            HttpPhase::Response,
            "\"ad\":true",
            "\"ad\":false",
        ),
        body_rule("/echo$", HttpPhase::Request, "secret", "public"),
        body_rule("/big$", HttpPhase::Response, "a", "b"),
    ]);
    let mut c = session(origin_cfg(rules), TestDialer::new(o.addr));

    for path in ["/gzip", "/deflate"] {
        let (h, body) = get(&mut c, path, "Accept-Encoding: br, gzip, deflate\r\n").await;
        assert_eq!(body, br#"{"ad":false}"#, "{path}");
        assert!(h.headers.get("content-encoding").is_none(), "{path}");
        assert_eq!(h.headers.get("content-length"), Some("12"), "{path}");
        assert_eq!(
            o.last().head.headers.get("accept-encoding"),
            Some("gzip, deflate"),
            "only codings the engine can undo"
        );
    }

    // Brotli is not decoded (Q44): passed through as is.
    let (h, body) = get(&mut c, "/br", "Accept-Encoding: br\r\n").await;
    assert_eq!(h.headers.get("content-encoding"), Some("br"));
    assert_eq!(body, br#"{"ad":true}"#);
    assert_eq!(
        o.last().head.headers.get("accept-encoding"),
        Some("identity")
    );

    // Request body, chunked in, rewritten to a Content-Length body.
    c.io.write_all(
        b"POST /echo HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let (_, body) = read_response(&mut c, "POST").await;
    assert_eq!(body, b"public");
    let seen = o.last();
    assert_eq!(seen.body, b"public");
    assert_eq!(seen.head.headers.get("content-length"), Some("6"));
    assert!(seen.head.headers.get("transfer-encoding").is_none());

    // Over the buffer limit: unchanged, nothing lost.
    let (h, body) = get(&mut c, "/big", "").await;
    assert_eq!(h.status, 200);
    assert_eq!(body.len(), 3 << 20);
    assert!(body.iter().all(|&b| b == b'a'));
}

// ---------------------------------------------------------------- entry points

/// Dials the origin whatever the target (stands for a routed node).
struct FixedOutbound(SocketAddr);

#[async_trait]
impl Outbound for FixedOutbound {
    fn id(&self) -> &str {
        "fixed"
    }
    async fn dial_tcp(
        &self,
        _target: &TargetAddr,
        _via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        Ok(Box::new(TcpStream::connect(self.0).await?))
    }
    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::Io(std::io::Error::other("no udp")))
    }
}

fn same(a: &Arc<dyn Outbound>, b: &Arc<dyn Outbound>) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}

#[tokio::test]
async fn tun_port_80_goes_through_the_engine_with_rules_or_mitm_on() {
    let o = origin().await;
    let rt = Arc::new(MitmRuntime::new());
    let inner: Arc<dyn Outbound> = Arc::new(FixedOutbound(o.addr));
    let rules = Arc::new(HttpRules::compile(
        &[rule(
            "^http://example\\.test/ad",
            HttpAction::Reject(HttpRejectKind::RejectDict),
        )],
        None,
    ));

    let none = rt.wrap_with(None, None, Arc::clone(&inner), Some(HOST), 80);
    assert!(same(&none, &inner), "no rules, MITM off: plain relay");
    let mitm_on = || {
        Some(Arc::new(MitmPolicy::from_config(&HttpMitmConfig {
            enabled: true,
            hostnames: vec!["other.test".to_string()],
            skip_server_cert_verify: false,
        })))
    };
    let shown = rt.wrap_with(mitm_on(), None, Arc::clone(&inner), Some(HOST), 80);
    assert!(
        !same(&shown, &inner),
        "MITM on, no rules: engine, for the list"
    );
    let other = rt.wrap_with(mitm_on(), None, Arc::clone(&inner), Some(HOST), 8080);
    assert!(
        same(&other, &inner),
        "MITM on, no rules, not port 80: relay"
    );
    let other_port = rt.wrap_with(
        None,
        Some(Arc::clone(&rules)),
        Arc::clone(&inner),
        Some(HOST),
        8080,
    );
    assert!(same(&other_port, &inner), "only port 80");
    rt.set_pressure(aether_ipc::PressureLevel::Critical);
    let critical = rt.wrap_with(
        None,
        Some(Arc::clone(&rules)),
        Arc::clone(&inner),
        Some(HOST),
        80,
    );
    assert!(same(&critical, &inner), "critical pressure: plain relay");
    let critical = rt.wrap_with(mitm_on(), None, Arc::clone(&inner), Some(HOST), 80);
    assert!(
        same(&critical, &inner),
        "critical pressure, MITM on: plain relay"
    );
    rt.set_pressure(aether_ipc::PressureLevel::Normal);

    let ob = rt.wrap_with(None, Some(rules), Arc::clone(&inner), Some(HOST), 80);
    assert!(!same(&ob, &inner));
    let target = TargetAddr::Domain(HOST.into(), 80);

    let mut c = Conn::new(ob.dial_tcp(&target, None).await.unwrap(), Vec::new());
    let (_, body) = get(&mut c, "/page", "").await;
    assert_eq!(body, b"origin:/page");
    let (h, body) = get(&mut c, "/ad", "").await;
    assert_eq!(h.status, 200);
    assert_eq!(body, b"{}");

    // Not HTTP: bytes pass unchanged.
    let mut s = ob.dial_tcp(&target, None).await.unwrap();
    s.write_all(b"\x00binary\r\n\r\n").await.unwrap();
    s.shutdown().await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut rest)).await;
    assert!(rest.is_empty());
}

#[tokio::test]
async fn local_proxy_keeps_the_m45_rules_and_adds_header_edits() {
    let o = origin().await;
    let cfg = LocalInboundConfig {
        enabled: true,
        port: 0,
        allow_lan: false,
        rewrite_rules: vec![
            RewriteRule {
                id: "dict".into(),
                pattern: "http://ads.example.com/*".into(),
                action: RewriteAction::RejectDict,
                enabled: true,
            },
            RewriteRule {
                id: "off".into(),
                pattern: "*".into(),
                action: RewriteAction::Reject200,
                enabled: false,
            },
            RewriteRule {
                id: "ua".into(),
                pattern: format!("http://{}/*", o.addr),
                action: RewriteAction::HeaderReplace {
                    name: "User-Agent".into(),
                    value: "legacy".into(),
                },
                enabled: true,
            },
            RewriteRule {
                id: "del".into(),
                pattern: format!("http://{}/del*", o.addr),
                action: RewriteAction::HeaderDelete {
                    name: "X-Remove".into(),
                },
                enabled: true,
            },
        ],
    };
    let mut handle = start_mixed_inbound(
        cfg,
        Arc::new(GenerationStore::new()),
        Arc::new(SelectionStore::new()),
    )
    .await
    .unwrap();

    let mut c = Conn::new(
        TcpStream::connect(handle.local_addr).await.unwrap(),
        Vec::new(),
    );
    let req = format!(
        "GET http://{a}/x HTTP/1.1\r\nHost: {a}\r\nProxy-Connection: keep-alive\r\n\r\n",
        a = o.addr
    );
    c.io.write_all(req.as_bytes()).await.unwrap();
    let (_, body) = read_response(&mut c, "GET").await;
    assert_eq!(body, b"origin:/x", "absolute-form becomes origin-form");
    let seen = o.last().head;
    assert_eq!(
        seen.headers.get("user-agent"),
        Some("legacy"),
        "header-replace adds"
    );
    assert!(seen.headers.get("proxy-connection").is_none());

    // Same connection, second request (keep-alive through the proxy).
    let req = format!(
        "GET http://{a}/del HTTP/1.1\r\nHost: {a}\r\nX-Remove: 1\r\nUser-Agent: app\r\n\r\n",
        a = o.addr
    );
    c.io.write_all(req.as_bytes()).await.unwrap();
    let (_, body) = read_response(&mut c, "GET").await;
    assert_eq!(body, b"origin:/del");
    let seen = o.last().head;
    assert!(seen.headers.get("x-remove").is_none(), "header-delete");
    assert_eq!(
        seen.headers.get("user-agent"),
        Some("legacy"),
        "all header rules apply"
    );

    // The M4.5 vector, unchanged: reject-dict answers and closes.
    let mut s = TcpStream::connect(handle.local_addr).await.unwrap();
    s.write_all(b"GET http://ads.example.com/banner HTTP/1.1\r\nHost: ads.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).await.unwrap();
    assert!(r.contains("200 OK") && r.ends_with("{}"));
    handle.stop();
}

#[tokio::test]
async fn decrypted_https_requests_go_through_the_rules() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    // TLS origin: decrypts and forwards to the plain origin.
    let o = origin().await;
    let ck = rcgen::generate_simple_self_signed(vec![HOST.to_string()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let mut scfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    scfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();
    let plain = o.addr;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut back = TcpStream::connect(plain).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut back).await;
            });
        }
    });

    // CA for leaves.
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "bombx test CA");
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&ca_key).unwrap();
    let rt = Arc::new(MitmRuntime::new());
    rt.set_ca(ca.der(), &ca_key.serialize_der()).unwrap();
    let policy = Some(Arc::new(MitmPolicy::from_config(&HttpMitmConfig {
        enabled: true,
        hostnames: vec![HOST.to_string()],
        skip_server_cert_verify: true,
    })));
    let rules = Arc::new(HttpRules::compile(
        &[
            rule(
                "^https://example\\.test/ad",
                HttpAction::Reject(HttpRejectKind::RejectArray),
            ),
            body_rule(
                "^https://example\\.test/gzip",
                HttpPhase::Response,
                "true",
                "false",
            ),
        ],
        None,
    ));
    let inner: Arc<dyn Outbound> = Arc::new(FixedOutbound(tls_addr));
    let ob = rt.wrap_with(policy, Some(rules), inner, Some(HOST), 443);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.der().to_vec())).unwrap();
    let mut ccfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let stream = ob
        .dial_tcp(&TargetAddr::Domain(HOST.into(), 443), None)
        .await
        .unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(ccfg))
        .connect(ServerName::try_from(HOST).unwrap(), stream)
        .await
        .expect("client trusts the leaf");
    let mut c = Conn::new(tls, Vec::new());

    let (_, body) = get(&mut c, "/page", "").await;
    assert_eq!(body, b"origin:/page");
    let (_, body) = get(&mut c, "/gzip", "Accept-Encoding: gzip\r\n").await;
    assert_eq!(body, br#"{"ad":false}"#);
    let (h, body) = get(&mut c, "/ad", "").await;
    assert_eq!(h.status, 200);
    assert_eq!(body, b"[]");
    assert_eq!(o.seen().len(), 2, "the rejected request never left");
}

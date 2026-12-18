//! M4.15 T6: request records (`GetHttpRecords`), MITM status and the MITM
//! part of the decision record (IPC v1.5, ADR-0022).
//!
//! The record log and the decision log are process-wide, so every test uses
//! its own connection ids and only looks at those.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aether_engine::DecisionLog;
use aether_engine::http::message::{BodyReader, Conn, ResponseHead, read_body_limited};
use aether_engine::http::plain::InnerDialer;
use aether_engine::http::{
    EngineConfig, HttpDialer, HttpRecordLog, HttpRules, Mode, RuleChain, handle_ipc, serve,
};
use aether_engine::mitm::{MitmPolicy, MitmRuntime};
use aether_engine::outbound::{DirectOutbound, Outbound, TargetAddr};
use aether_ipc::{
    IpcConnectionSummary, IpcHostSource, IpcHttpRecord, IpcMitmReason, IpcMitmTrace, IpcRequest,
    IpcResponse, IpcRouteKind,
};
use aether_runtime::{
    HttpAction, HttpHeaderOp, HttpMitmConfig, HttpPhase, HttpRejectKind, HttpRule,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "example.test";

// ---------------------------------------------------------------- helpers

/// Plain HTTP origin: every request gets `200 ok` (keep-alive).
async fn http_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut conn = Conn::new(tcp, Vec::new());
                while let Ok(Some(_head)) = conn.read_head().await {
                    let body = b"ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Origin: 1\r\n\r\n",
                        body.len()
                    );
                    if conn.io.write_all(resp.as_bytes()).await.is_err()
                        || conn.io.write_all(body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn rule(pattern: &str, source: &str, action: HttpAction) -> HttpRule {
    HttpRule {
        pattern: pattern.to_string(),
        action,
        source: source.to_string(),
    }
}

fn rules(list: &[HttpRule]) -> Arc<HttpRules> {
    Arc::new(HttpRules::compile(list, None))
}

/// One engine session in origin mode over an in-memory pipe.
fn session(
    rules: RuleChain,
    origin: SocketAddr,
    tls: bool,
    conn_id: Option<u64>,
) -> Conn<tokio::io::DuplexStream> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let cfg = EngineConfig {
        rules,
        mode: Mode::Origin {
            tls,
            host: Some(HOST.to_string()),
            target: TargetAddr::Ip(origin),
        },
        skip_verify: false,
        conn_id,
    };
    let dialer: Arc<dyn HttpDialer> = Arc::new(InnerDialer(Arc::new(DirectOutbound)));
    tokio::spawn(async move {
        serve(server, Vec::new(), cfg, dialer, None).await;
    });
    Conn::new(client, Vec::new())
}

/// Sends one request and reads the response head and its body.
async fn get(
    c: &mut Conn<tokio::io::DuplexStream>,
    path: &str,
    extra: &str,
) -> Option<(ResponseHead, Vec<u8>)> {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\n{extra}\r\n");
    c.io.write_all(req.as_bytes()).await.ok()?;
    let head = tokio::time::timeout(Duration::from_secs(5), c.read_head())
        .await
        .ok()?
        .ok()??;
    let resp = ResponseHead::parse(&head)?;
    let mut reader = BodyReader::new(resp.framing("GET")?);
    let body = read_body_limited(c, &mut reader, 1 << 20)
        .await
        .ok()?
        .ok()?;
    Some((resp, body))
}

fn records_for(conn_id: u64) -> Vec<IpcHttpRecord> {
    HttpRecordLog::global()
        .recent(u16::MAX)
        .into_iter()
        .filter(|r| r.conn_id == conn_id)
        .collect()
}

async fn wait_records(conn_id: u64, n: usize) -> Vec<IpcHttpRecord> {
    for _ in 0..100 {
        let r = records_for(conn_id);
        if r.len() >= n {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    records_for(conn_id)
}

/// A decision-log entry to hang the MITM segment on.
fn logged_conn(host: &str, port: u16) -> u64 {
    let log = DecisionLog::global();
    let conn_id = log.next_conn_id();
    log.begin(
        1,
        IpcConnectionSummary {
            conn_id,
            started_at_ms: 0,
            host: host.to_string(),
            dst_ip: None,
            dst_port: port,
            is_udp: false,
            dns_ms: 0,
            handshake_ms: 0,
            rule_priority: None,
            outbound_chain: vec!["DIRECT".to_string()],
            upload_bytes: 0,
            download_bytes: 0,
            is_active: true,
            error_reason: None,
        },
        IpcHostSource::FakeIpReverse,
        IpcRouteKind::Rules,
    );
    conn_id
}

fn mitm_of(conn_id: u64) -> Option<IpcMitmTrace> {
    DecisionLog::global().get(conn_id).and_then(|t| t.mitm)
}

async fn wait_mitm(conn_id: u64) -> Option<IpcMitmTrace> {
    for _ in 0..100 {
        if let Some(m) = mitm_of(conn_id) {
            return Some(m);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS origin with a self-signed certificate, answering HTTP with `200 ok`.
async fn tls_origin() -> SocketAddr {
    let ck = rcgen::generate_simple_self_signed(vec![HOST.to_string()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut conn = Conn::new(tls, Vec::new());
                while let Ok(Some(_)) = conn.read_head().await {
                    if conn
                        .io
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

struct TestCa {
    der: Vec<u8>,
    key: Vec<u8>,
}

fn test_ca() -> TestCa {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "bombx test CA");
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let cert = params.self_signed(&key).unwrap();
    TestCa {
        der: cert.der().to_vec(),
        key: key.serialize_der(),
    }
}

fn policy(hosts: &[&str], skip_verify: bool) -> Option<Arc<MitmPolicy>> {
    Some(Arc::new(MitmPolicy::from_config(&HttpMitmConfig {
        enabled: true,
        hostnames: hosts.iter().map(|h| (*h).to_string()).collect(),
        skip_server_cert_verify: skip_verify,
    })))
}

fn tls_client(ca: &TestCa, alpn: &[&[u8]]) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.der.clone())).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    TlsConnector::from(Arc::new(cfg))
}

// ---------------------------------------------------------------- records

#[tokio::test]
async fn requests_are_recorded_with_rules_status_and_redacted_url() {
    let origin = http_origin().await;
    let conn_id = DecisionLog::global().next_conn_id();
    let list = rules(&[
        rule(
            "/ad",
            "模块 去广告 #1",
            HttpAction::Reject(HttpRejectKind::Reject),
        ),
        rule(
            ".",
            "配置文件 #2",
            HttpAction::Header {
                phase: HttpPhase::Request,
                op: HttpHeaderOp::Add {
                    name: "X-Test".into(),
                    value: "1".into(),
                },
            },
        ),
        rule(
            "/page",
            "配置文件 #3",
            HttpAction::Header {
                phase: HttpPhase::Response,
                op: HttpHeaderOp::Del {
                    name: "X-Origin".into(),
                },
            },
        ),
    ]);
    let mut c = session(RuleChain(vec![list]), origin, false, Some(conn_id));
    let (h, body) = get(&mut c, "/page?id=7&token=secret", "Cookie: a=b\r\n")
        .await
        .unwrap();
    assert_eq!(h.status, 200);
    assert_eq!(body, b"ok");
    assert!(h.headers.get("x-origin").is_none());
    let (h, _) = get(&mut c, "/ad", "").await.unwrap();
    assert_eq!(h.status, 404);

    let recs = wait_records(conn_id, 2).await;
    assert_eq!(recs.len(), 2, "{recs:?}");
    let first = &recs[0];
    assert_eq!(first.method, "GET");
    assert_eq!(first.url, format!("http://{HOST}/page?id=7&token=***"));
    assert_eq!(first.status, Some(200));
    assert_eq!(first.rewrites, vec!["配置文件 #2", "配置文件 #3"]);
    assert!(!first.decrypted);
    assert!(first.scripts.is_empty());
    let second = &recs[1];
    assert_eq!(second.url, format!("http://{HOST}/ad"));
    assert_eq!(second.status, Some(404));
    assert_eq!(second.rewrites, vec!["模块 去广告 #1"]);
    assert!(second.started_at_ms >= first.started_at_ms);
}

/// Owner's phone check F2: the request list showed nothing without HTTP
/// rules. Every request through the engine is recorded, rules or not.
#[tokio::test]
async fn a_session_without_rules_still_records_its_requests() {
    let origin = http_origin().await;
    let conn_id = DecisionLog::global().next_conn_id();
    let mut c = session(RuleChain::default(), origin, false, Some(conn_id));
    let (h, _) = get(&mut c, "/x?token=secret", "").await.unwrap();
    assert_eq!(h.status, 200);
    let (h, _) = get(&mut c, "/y", "").await.unwrap();
    assert_eq!(h.status, 200);
    let recs = wait_records(conn_id, 2).await;
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].method, "GET");
    assert_eq!(recs[0].status, Some(200));
    assert!(recs[0].url.contains("/x?token="), "{}", recs[0].url);
    assert!(!recs[0].url.contains("secret"));
    assert!(recs[0].rewrites.is_empty());
    assert!(recs[0].scripts.is_empty());
    assert!(!recs[0].decrypted);
    assert!(recs[1].url.ends_with("/y"));
}

#[tokio::test]
async fn ipc_requests_read_records_status_and_clear_bypasses() {
    let origin = http_origin().await;
    let conn_id = DecisionLog::global().next_conn_id();
    let list = rules(&[rule(
        ".",
        "t #1",
        HttpAction::Header {
            phase: HttpPhase::Request,
            op: HttpHeaderOp::Del { name: "X-A".into() },
        },
    )]);
    let mut c = session(RuleChain(vec![list]), origin, false, Some(conn_id));
    get(&mut c, "/one", "").await.unwrap();
    wait_records(conn_id, 1).await;

    let Some(IpcResponse::HttpRecords { records }) =
        handle_ipc(&IpcRequest::GetHttpRecords { limit: 500 }, || 0)
    else {
        panic!("no records response");
    };
    assert!(records.len() <= aether_engine::limits::HTTP_RECORD_CAPACITY);
    assert!(records.iter().any(|r| r.conn_id == conn_id));
    let Some(IpcResponse::HttpRecords { records }) =
        handle_ipc(&IpcRequest::GetHttpRecords { limit: 1 }, || 0)
    else {
        panic!("no records response");
    };
    assert_eq!(records.len(), 1);

    let Some(IpcResponse::MitmStatus { status }) = handle_ipc(&IpcRequest::GetMitmStatus, || 7)
    else {
        panic!("no status response");
    };
    assert_eq!(status.active_hosts, 7);
    assert!(
        handle_ipc(&IpcRequest::ClearMitmBypass { host: None }, || 0) == Some(IpcResponse::Ack)
    );
    assert!(handle_ipc(&IpcRequest::Ping { seq: 1 }, || 0).is_none());
}

#[tokio::test]
async fn mitm_status_lists_ca_bypasses_and_leaf_cache() {
    let ca = test_ca();
    let rt = Arc::new(MitmRuntime::new());
    let s = aether_engine::http::records::mitm_status(&rt, 0);
    assert!(!s.ca_loaded);
    assert_eq!(s.leaf_cache_len, 0);
    rt.set_ca(&ca.der, &ca.key).unwrap();
    let s = aether_engine::http::records::mitm_status(&rt, 3);
    assert!(s.ca_loaded);
    assert_eq!(s.active_hosts, 3);
    assert!(s.bypass.is_empty());
}

// ---------------------------------------------------------------- decision record

#[tokio::test]
async fn verdicts_known_from_the_host_are_written_at_routing_time() {
    let ca = test_ca();
    let rt = Arc::new(MitmRuntime::new());
    let inner: Arc<dyn Outbound> = Arc::new(DirectOutbound);

    // Listed but no CA loaded yet.
    let id = logged_conn(HOST, 443);
    let _ = rt.wrap_with_trace(
        policy(&[HOST], true),
        None,
        Arc::clone(&inner),
        Some(HOST),
        443,
        Some(id),
    );
    let m = mitm_of(id).unwrap();
    assert_eq!(m.reason, IpcMitmReason::NoCa);
    assert!(!m.decrypted);
    assert_eq!(m.host, HOST);

    rt.set_ca(&ca.der, &ca.key).unwrap();
    let id = logged_conn("other.test", 443);
    let _ = rt.wrap_with_trace(
        policy(&[HOST], true),
        None,
        Arc::clone(&inner),
        Some("other.test"),
        443,
        Some(id),
    );
    assert_eq!(mitm_of(id).unwrap().reason, IpcMitmReason::NotListed);

    let id = logged_conn("skip.example.test", 443);
    let _ = rt.wrap_with_trace(
        policy(&["*.example.test", "-skip.example.test"], true),
        None,
        Arc::clone(&inner),
        Some("skip.example.test"),
        443,
        Some(id),
    );
    assert_eq!(mitm_of(id).unwrap().reason, IpcMitmReason::Excluded);

    // A port the list does not cover: no MITM segment.
    let id = logged_conn("other.test", 8443);
    let _ = rt.wrap_with_trace(
        policy(&[HOST], true),
        None,
        Arc::clone(&inner),
        Some("other.test"),
        8443,
        Some(id),
    );
    assert!(mitm_of(id).is_none());

    // No HTTP configuration at all: no segment either.
    let id = logged_conn(HOST, 443);
    let _ = rt.wrap_with_trace(None, None, Arc::clone(&inner), Some(HOST), 443, Some(id));
    assert!(mitm_of(id).is_none());

    // Memory pressure.
    rt.set_pressure(aether_ipc::PressureLevel::Critical);
    let id = logged_conn(HOST, 443);
    let _ = rt.wrap_with_trace(
        policy(&[HOST], true),
        None,
        Arc::clone(&inner),
        Some(HOST),
        443,
        Some(id),
    );
    assert_eq!(mitm_of(id).unwrap().reason, IpcMitmReason::MemoryPressure);
}

#[tokio::test]
async fn port_80_is_marked_plain_http_with_rules_or_mitm_on() {
    let rt = Arc::new(MitmRuntime::new());
    let inner: Arc<dyn Outbound> = Arc::new(DirectOutbound);
    let list = rules(&[rule(
        ".",
        "t #1",
        HttpAction::Reject(HttpRejectKind::Reject),
    )]);

    let id = logged_conn(HOST, 80);
    let _ = rt.wrap_with_trace(
        None,
        Some(list),
        Arc::clone(&inner),
        Some(HOST),
        80,
        Some(id),
    );
    let m = mitm_of(id).unwrap();
    assert_eq!(m.reason, IpcMitmReason::PlainHttp);
    assert!(!m.decrypted);

    let id = logged_conn(HOST, 80);
    let _ = rt.wrap_with_trace(None, None, Arc::clone(&inner), Some(HOST), 80, Some(id));
    assert!(mitm_of(id).is_none(), "no rules, MITM off: no segment");

    // MITM on and no rules: plain HTTP still goes through the engine.
    let id = logged_conn(HOST, 80);
    let _ = rt.wrap_with_trace(
        policy(&["other.test"], false),
        None,
        Arc::clone(&inner),
        Some(HOST),
        80,
        Some(id),
    );
    let m = mitm_of(id).unwrap();
    assert_eq!(m.reason, IpcMitmReason::PlainHttp);
    assert!(!m.decrypted);

    // MITM switched off in the configuration: direct relay again.
    let id = logged_conn(HOST, 80);
    let off = Some(Arc::new(MitmPolicy::from_config(&HttpMitmConfig {
        enabled: false,
        hostnames: vec![HOST.to_string()],
        skip_server_cert_verify: false,
    })));
    let _ = rt.wrap_with_trace(off, None, inner, Some(HOST), 80, Some(id));
    assert!(mitm_of(id).is_none(), "MITM off: no segment");
}

/// Plain HTTP with MITM on and no rules is relayed unchanged and recorded.
#[tokio::test]
async fn plain_http_with_mitm_on_and_no_rules_is_recorded() {
    let origin = http_origin().await;
    let rt = Arc::new(MitmRuntime::new());
    let inner: Arc<dyn Outbound> = Arc::new(DirectOutbound);
    let id = logged_conn(HOST, 80);
    let ob = rt.wrap_with_trace(
        policy(&["other.test"], false),
        None,
        inner,
        Some(HOST),
        80,
        Some(id),
    );
    let stream = ob.dial_tcp(&TargetAddr::Ip(origin), None).await.unwrap();
    let mut c = Conn::new(stream, Vec::new());
    let req = format!("GET /plain HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    c.io.write_all(req.as_bytes()).await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(5), c.read_head())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resp = ResponseHead::parse(&head).unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.headers.get("X-Origin").is_some(), "origin answered");
    let recs = wait_records(id, 1).await;
    assert_eq!(recs.len(), 1);
    assert!(recs[0].url.ends_with("/plain"));
    assert_eq!(recs[0].status, Some(200));
    assert!(!recs[0].decrypted);
}

#[tokio::test]
async fn sni_verdicts_are_written_by_the_session() {
    let origin = tls_origin().await;
    let ca = test_ca();
    let rt = Arc::new(MitmRuntime::new());
    rt.set_ca(&ca.der, &ca.key).unwrap();
    let inner: Arc<dyn Outbound> = Arc::new(DirectOutbound);
    let list = rules(&[rule(
        ".",
        "配置文件 #1",
        HttpAction::Header {
            phase: HttpPhase::Request,
            op: HttpHeaderOp::Add {
                name: "X-Seen".into(),
                value: "1".into(),
            },
        },
    )]);

    // Bare IP: the session reads the SNI, decrypts, and the requests are
    // recorded under the same id as decrypted.
    let id = logged_conn("198.18.0.1", 443);
    let ob = rt.wrap_with_trace(
        policy(&[HOST], true),
        Some(Arc::clone(&list)),
        Arc::clone(&inner),
        None,
        443,
        Some(id),
    );
    let stream = ob.dial_tcp(&TargetAddr::Ip(origin), None).await.unwrap();
    let name = ServerName::try_from(HOST.to_string()).unwrap();
    let mut tls = tls_client(&ca, &[b"http/1.1"])
        .connect(name, stream)
        .await
        .unwrap();
    tls.write_all(format!("GET /s HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
    let m = wait_mitm(id).await.unwrap();
    assert_eq!(m.reason, IpcMitmReason::Decrypted);
    assert!(m.decrypted);
    assert_eq!(m.host, HOST);
    let recs = wait_records(id, 1).await;
    assert_eq!(recs.len(), 1);
    assert!(recs[0].decrypted);
    assert_eq!(recs[0].url, format!("https://{HOST}/s"));
    assert_eq!(recs[0].rewrites, vec!["配置文件 #1"]);
    drop(tls);

    // h2-only client: passed through, marked H2Only.
    let id = logged_conn("198.18.0.2", 443);
    let ob = rt.wrap_with_trace(
        policy(&[HOST], true),
        None,
        Arc::clone(&inner),
        None,
        443,
        Some(id),
    );
    let stream = ob.dial_tcp(&TargetAddr::Ip(origin), None).await.unwrap();
    let name = ServerName::try_from(HOST.to_string()).unwrap();
    // The origin's own certificate is not trusted by this client: the
    // handshake fails, which does not matter here.
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tls_client(&ca, &[b"h2"]).connect(name, stream),
    )
    .await;
    assert_eq!(wait_mitm(id).await.unwrap().reason, IpcMitmReason::H2Only);
}

#[tokio::test]
async fn an_unverifiable_server_certificate_is_recorded() {
    let origin = tls_origin().await;
    let ca = test_ca();
    let rt = Arc::new(MitmRuntime::new());
    rt.set_ca(&ca.der, &ca.key).unwrap();
    let inner: Arc<dyn Outbound> = Arc::new(DirectOutbound);

    // skip-server-cert-verify off: the self-signed origin fails verification.
    let id = logged_conn(HOST, 443);
    let ob = rt.wrap_with_trace(
        policy(&[HOST], false),
        None,
        inner,
        Some(HOST),
        443,
        Some(id),
    );
    let stream = ob.dial_tcp(&TargetAddr::Ip(origin), None).await.unwrap();
    let name = ServerName::try_from(HOST.to_string()).unwrap();
    let tls = tokio::time::timeout(
        Duration::from_secs(5),
        tls_client(&ca, &[b"http/1.1"]).connect(name, stream),
    )
    .await
    .unwrap();
    if let Ok(mut tls) = tls {
        // Our leaf was accepted; the upstream side then fails and closes.
        let mut buf = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await;
    }
    for _ in 0..100 {
        if mitm_of(id).map(|m| m.reason) == Some(IpcMitmReason::UpstreamCertInvalid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let m = mitm_of(id).unwrap();
    assert_eq!(m.reason, IpcMitmReason::UpstreamCertInvalid);
    assert!(!m.decrypted);
    let _ = TcpStream::connect(origin).await; // origin still up
}

/// Every request is recorded now, so a full log of heavy records (long URL,
/// rule labels, script errors) must still fit one IPC frame: the oldest are
/// left out, the newest always kept.
#[test]
fn recent_records_always_fit_one_ipc_frame() {
    let log = HttpRecordLog::with_capacity(200);
    let heavy = |i: u64| IpcHttpRecord {
        conn_id: i,
        started_at_ms: i,
        method: "POST".to_string(),
        url: format!("https://example.test/{}?n={i}", "p".repeat(600)),
        status: Some(200),
        rewrites: (0..16)
            .map(|k| format!("模块规则 {k} {}", "长".repeat(40)))
            .collect(),
        scripts: (0..8)
            .map(|k| aether_ipc::IpcScriptExec {
                script_name: format!("脚本 {k}"),
                phase: "response".to_string(),
                elapsed_ms: 3,
                outcome: "error".to_string(),
                error: Some("错".repeat(300)),
            })
            .collect(),
        decrypted: true,
    };
    for i in 1..=200 {
        log.push(heavy(i));
    }
    let all = log.recent(200);
    assert!(!all.is_empty());
    assert!(all.len() < 200, "heavy records are trimmed");
    assert_eq!(all.last().unwrap().conn_id, 200, "newest kept");
    assert!(
        all.windows(2).all(|w| w[0].conn_id < w[1].conn_id),
        "oldest first"
    );
    let resp = aether_ipc::ServerFrame::Response {
        id: 1,
        body: IpcResponse::HttpRecords { records: all },
    };
    aether_ipc::encode_frame(&resp).expect("fits one frame");

    let small = HttpRecordLog::with_capacity(200);
    for i in 1..=200 {
        let mut r = heavy(i);
        r.url = format!("http://example.test/{i}");
        r.rewrites.clear();
        r.scripts.clear();
        small.push(r);
    }
    assert_eq!(small.recent(200).len(), 200, "small records all returned");
}

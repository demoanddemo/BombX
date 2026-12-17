//! M4.15 T4: HTTPS decryption end to end on loopback (ADR-0022).
//!
//! A local TLS "upstream" with a self-signed certificate stands for the real
//! site. The client goes through `MitmRuntime::wrap` + `DirectOutbound`, the
//! same path the TUN pump and the local inbound use.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aether_engine::mitm::{MitmPolicy, MitmRuntime};
use aether_engine::outbound::{DirectOutbound, Outbound, TargetAddr};
use aether_ipc::PressureLevel;
use aether_runtime::HttpMitmConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "example.test";

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

struct Upstream {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
}

/// TLS server answering every `PING\n` with `PONG\n`.
async fn upstream() -> Upstream {
    let ck = rcgen::generate_simple_self_signed(vec![HOST.to_string(), "other.test".to_string()])
        .unwrap();
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 5];
                while tls.read_exact(&mut buf).await.is_ok() {
                    if &buf == b"PING\n" {
                        let _ = tls.write_all(b"PONG\n").await;
                    }
                }
            });
        }
    });
    Upstream { addr, cert }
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

fn runtime_with_ca(ca: &TestCa) -> Arc<MitmRuntime> {
    let rt = Arc::new(MitmRuntime::new());
    rt.set_ca(&ca.der, &ca.key).unwrap();
    rt
}

fn client(trust: &[CertificateDer<'static>], alpn: &[&[u8]]) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for c in trust {
        roots.add(c.clone()).unwrap();
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    TlsConnector::from(Arc::new(cfg))
}

fn same(a: &Arc<dyn Outbound>, b: &Arc<dyn Outbound>) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}

async fn connect(
    ob: &Arc<dyn Outbound>,
    up: &Upstream,
    tls: &TlsConnector,
    sni: &str,
) -> std::io::Result<tokio_rustls::client::TlsStream<aether_engine::outbound::BoxedStream>> {
    let stream = ob
        .dial_tcp(&TargetAddr::Ip(up.addr), None)
        .await
        .map_err(std::io::Error::other)?;
    let name = ServerName::try_from(sni.to_string()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), tls.connect(name, stream))
        .await
        .map_err(std::io::Error::other)?
}

fn issuer_cn(der: &[u8]) -> String {
    let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
    cert.issuer().to_string()
}

#[tokio::test]
async fn listed_host_is_decrypted_with_a_leaf_from_the_ca() {
    let up = upstream().await;
    let ca = test_ca();
    let rt = runtime_with_ca(&ca);
    let inner: Arc<dyn Outbound> = Arc::new(DirectOutbound);
    let ob = rt.wrap(
        policy(&["*.test"], true),
        Arc::clone(&inner),
        Some(HOST),
        443,
    );
    assert!(!same(&ob, &inner), "a listed host must be wrapped");

    let tls = client(&[CertificateDer::from(ca.der.clone())], &[b"http/1.1"]);
    let mut s = connect(&ob, &up, &tls, HOST)
        .await
        .expect("client trusts the CA");
    let (_, conn) = s.get_ref();
    let peer = conn.peer_certificates().unwrap();
    assert_eq!(peer.len(), 2, "leaf plus CA");
    assert_ne!(
        peer[0].as_ref(),
        up.cert.as_ref(),
        "not the upstream's certificate"
    );
    assert_eq!(peer[1].as_ref(), ca.der.as_slice());
    assert!(issuer_cn(peer[0].as_ref()).contains("bombx test CA"));
    assert_eq!(conn.alpn_protocol(), Some(&b"http/1.1"[..]));

    for _ in 0..3 {
        s.write_all(b"PING\n").await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"PONG\n");
    }
}

#[tokio::test]
async fn bare_ip_connection_uses_the_sni() {
    let up = upstream().await;
    let ca = test_ca();
    let rt = runtime_with_ca(&ca);
    let ob = rt.wrap(policy(&[HOST], true), Arc::new(DirectOutbound), None, 443);
    let tls = client(&[CertificateDer::from(ca.der.clone())], &[b"http/1.1"]);
    let mut s = connect(&ob, &up, &tls, HOST).await.unwrap();
    s.write_all(b"PING\n").await.unwrap();
    let mut buf = [0u8; 5];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"PONG\n");

    // Same wrapper, SNI not on the list: passed through untouched.
    let tls = client(std::slice::from_ref(&up.cert), &[b"http/1.1"]);
    let s = connect(&ob, &up, &tls, "other.test").await.unwrap();
    let peer = s.get_ref().1.peer_certificates().unwrap();
    assert_eq!(peer[0].as_ref(), up.cert.as_ref());
}

#[tokio::test]
async fn upstream_certificate_is_verified_unless_skipped() {
    let up = upstream().await;
    let ca = test_ca();
    let rt = runtime_with_ca(&ca);
    // Self-signed upstream, verification on: the client's side completes,
    // then the connection is closed instead of relaying unverified data.
    let ob = rt.wrap(
        policy(&[HOST], false),
        Arc::new(DirectOutbound),
        Some(HOST),
        443,
    );
    let tls = client(&[CertificateDer::from(ca.der.clone())], &[b"http/1.1"]);
    if let Ok(mut s) = connect(&ob, &up, &tls, HOST).await {
        let _ = s.write_all(b"PING\n").await;
        let mut buf = [0u8; 5];
        let got = tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .expect("closed, not hung");
        assert!(got.is_err(), "no data may come from an unverified upstream");
    }
    // An upstream failure is not the client refusing our certificate.
    assert!(rt.bypass_entries().is_empty());
}

#[tokio::test]
async fn h2_only_client_is_passed_through() {
    let up = upstream().await;
    let ca = test_ca();
    let rt = runtime_with_ca(&ca);
    let ob = rt.wrap(
        policy(&[HOST], true),
        Arc::new(DirectOutbound),
        Some(HOST),
        443,
    );
    // Trusts only the upstream: works only if the bytes go there unchanged.
    let tls = client(std::slice::from_ref(&up.cert), &[b"h2"]);
    let s = connect(&ob, &up, &tls, HOST).await.expect("passed through");
    let (_, conn) = s.get_ref();
    assert_eq!(
        conn.peer_certificates().unwrap()[0].as_ref(),
        up.cert.as_ref()
    );
    assert_eq!(conn.alpn_protocol(), Some(&b"h2"[..]));
}

#[tokio::test]
async fn unlisted_excluded_no_ca_and_critical_pressure_are_not_wrapped() {
    let ca = test_ca();
    let rt = runtime_with_ca(&ca);
    let inner: Arc<dyn Outbound> = Arc::new(DirectOutbound);
    let p = policy(&["*.test", "-skip.test"], true);

    let ob = rt.wrap(p.clone(), Arc::clone(&inner), Some("example.org"), 443);
    assert!(same(&ob, &inner), "not listed");
    let ob = rt.wrap(p.clone(), Arc::clone(&inner), Some("skip.test"), 443);
    assert!(same(&ob, &inner), "excluded");
    let ob = rt.wrap(p.clone(), Arc::clone(&inner), Some(HOST), 8443);
    assert!(same(&ob, &inner), "port not listed");
    let ob = rt.wrap(None, Arc::clone(&inner), Some(HOST), 443);
    assert!(same(&ob, &inner), "MITM off");

    rt.set_pressure(PressureLevel::Critical);
    let ob = rt.wrap(p.clone(), Arc::clone(&inner), Some(HOST), 443);
    assert!(same(&ob, &inner), "critical memory pressure");
    rt.set_pressure(PressureLevel::Normal);
    let ob = rt.wrap(p.clone(), Arc::clone(&inner), Some(HOST), 443);
    assert!(!same(&ob, &inner));

    rt.clear_ca();
    let ob = rt.wrap(p, Arc::clone(&inner), Some(HOST), 443);
    assert!(same(&ob, &inner), "no CA");
}

#[tokio::test]
async fn two_refusals_bypass_the_host() {
    let up = upstream().await;
    let ca = test_ca();
    let rt = runtime_with_ca(&ca);
    let p = policy(&[HOST], true);
    let inner: Arc<dyn Outbound> = Arc::new(DirectOutbound);
    // A "pinning" client: trusts the real certificate only.
    let tls = client(std::slice::from_ref(&up.cert), &[b"http/1.1"]);

    for _ in 0..2 {
        let ob = rt.wrap(p.clone(), Arc::clone(&inner), Some(HOST), 443);
        assert!(!same(&ob, &inner));
        assert!(
            connect(&ob, &up, &tls, HOST).await.is_err(),
            "client refuses the leaf"
        );
    }
    let mut bypassed = false;
    for _ in 0..50 {
        if rt.bypass_entries().iter().any(|e| e.host == HOST) {
            bypassed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(bypassed, "second refusal starts the bypass");

    let ob = rt.wrap(p.clone(), Arc::clone(&inner), Some(HOST), 443);
    assert!(same(&ob, &inner), "bypassed hosts are not wrapped");
    // Without a Fake-IP host the SNI decides, and the bypass still holds.
    let ob = rt.wrap(p.clone(), Arc::clone(&inner), None, 443);
    assert!(
        connect(&ob, &up, &tls, HOST).await.is_ok(),
        "passed through"
    );

    rt.clear_bypass(Some(HOST));
    let ob = rt.wrap(p, Arc::clone(&inner), Some(HOST), 443);
    assert!(!same(&ob, &inner), "decrypting again after clearing");
}

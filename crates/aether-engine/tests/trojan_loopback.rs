#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Loopback TLS tests for Trojan TCP and UDP outbounds (M2b T2).

use std::sync::Arc;

use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::ss2022::{decode_socks5_addr, encode_socks5_addr};
use aether_engine::trojan::{TrojanOutbound, trojan_password_hash};
use aether_runtime::{TlsConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn self_signed_acceptor() -> TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

#[tokio::test]
async fn trojan_tcp_and_udp_loopback_over_tls() {
    let acceptor = self_signed_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_hash = trojan_password_hash("trojan-secret-pw");

    let srv_task = tokio::spawn(async move {
        // 1. Handle TCP connection
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut hdr = [0u8; 58];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[..56], &expected_hash);
        assert_eq!(&hdr[56..58], b"\r\n");

        let mut cmd = [0u8; 1];
        tls.read_exact(&mut cmd).await.unwrap();
        assert_eq!(cmd[0], 0x01);

        // Domain ATYP=0x03 ("example.com":443 -> 1 + 1 + 11 + 2 = 15 bytes) + \r\n
        let mut addr_crlf = [0u8; 17];
        tls.read_exact(&mut addr_crlf).await.unwrap();
        let (target, consumed) = decode_socks5_addr(&addr_crlf).unwrap();
        assert_eq!(target, TargetAddr::Domain("example.com".into(), 443));
        assert_eq!(&addr_crlf[consumed..consumed + 2], b"\r\n");

        let mut payload = [0u8; 10];
        tls.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"trojan-tcp");
        tls.write_all(b"echo-ok!!!").await.unwrap();
        tls.flush().await.unwrap();

        // 2. Handle UDP associate connection
        let (tcp2, _) = listener.accept().await.unwrap();
        let mut tls2 = acceptor.accept(tcp2).await.unwrap();
        let mut hdr2 = [0u8; 58];
        tls2.read_exact(&mut hdr2).await.unwrap();
        assert_eq!(&hdr2[..56], &expected_hash);
        let mut cmd2 = [0u8; 1];
        tls2.read_exact(&mut cmd2).await.unwrap();
        assert_eq!(cmd2[0], 0x03);
        let mut init_addr = [0u8; 17];
        tls2.read_exact(&mut init_addr).await.unwrap();

        // Read 1 UDP frame: [SOCKS5 addr (15B)][len BE (2B)][\r\n][payload (6B)]
        let mut frame = [0u8; 15 + 2 + 2 + 6];
        tls2.read_exact(&mut frame).await.unwrap();
        let (utarget, c) = decode_socks5_addr(&frame).unwrap();
        let ulen = usize::from(u16::from_be_bytes([frame[c], frame[c + 1]]));
        assert_eq!(&frame[c + 2..c + 4], b"\r\n");
        let upayload = &frame[c + 4..c + 4 + ulen];
        assert_eq!(upayload, b"udp-hi");

        // Echo UDP frame back.
        let mut resp = Vec::new();
        encode_socks5_addr(&utarget, &mut resp).unwrap();
        resp.extend_from_slice(&(upayload.len() as u16).to_be_bytes());
        resp.extend_from_slice(b"\r\n");
        resp.extend_from_slice(upayload);
        tls2.write_all(&resp).await.unwrap();
        tls2.flush().await.unwrap();
    });

    let tls_cfg = TlsConfig {
        server_name: Some("localhost".to_string()),
        alpn: Vec::new(),
        insecure: true,
        fingerprint: None,
        reality: None,
    };
    let ob = TrojanOutbound::new(
        "trojan-1".into(),
        TargetAddr::Ip(addr),
        "trojan-secret-pw",
        TransportConfig::Tcp,
        tls_cfg,
        None,
    );

    // TCP roundtrip
    let target = TargetAddr::Domain("example.com".into(), 443);
    let mut stream = ob.dial_tcp(&target, None).await.expect("dial trojan tcp");
    stream.write_all(b"trojan-tcp").await.unwrap();
    stream.flush().await.unwrap();
    let mut rbuf = [0u8; 10];
    stream.read_exact(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf, b"echo-ok!!!");

    // UDP roundtrip
    let udp = ob.dial_udp(&target).await.expect("dial trojan udp");
    udp.send_to(b"udp-hi", &target).await.unwrap();
    let mut ubuf = [0u8; 32];
    let (n, from) = udp.recv_from(&mut ubuf).await.unwrap();
    assert_eq!(&ubuf[..n], b"udp-hi");
    assert_eq!(from, target);

    srv_task.await.unwrap();
}

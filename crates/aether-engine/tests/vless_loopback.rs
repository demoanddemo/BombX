#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Loopback TLS tests for VLESS v0 TCP and UDP outbounds (M2b T3).

use std::sync::Arc;

use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::vless::{VlessOutbound, parse_uuid_bytes};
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
async fn vless_tcp_and_udp_loopback_over_tls() {
    let acceptor = self_signed_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uuid_str = "00000000-0000-4000-8000-000000000011";
    let expected_uuid = parse_uuid_bytes(uuid_str).unwrap();

    let srv_task = tokio::spawn(async move {
        // 1. Handle VLESS TCP
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut fixed = [0u8; 1 + 16 + 1 + 1 + 2 + 1 + 1 + 11]; // ver+uuid+addons+cmd+port+atyp(2)+len(11)+"example.com"
        tls.read_exact(&mut fixed).await.unwrap();
        assert_eq!(fixed[0], 0x00);
        assert_eq!(&fixed[1..17], &expected_uuid);
        assert_eq!(fixed[17], 0x00); // addons len
        assert_eq!(fixed[18], 0x01); // TCP
        assert_eq!(u16::from_be_bytes([fixed[19], fixed[20]]), 443);
        assert_eq!(fixed[21], 0x02); // Domain
        assert_eq!(&fixed[23..34], b"example.com");

        let mut req_body = [0u8; 9];
        tls.read_exact(&mut req_body).await.unwrap();
        assert_eq!(&req_body, b"vless-tcp");

        // Reply with VLESS v0 response header (version=0, addons_len=2, 2 dummy addon bytes) + payload.
        tls.write_all(&[0x00, 0x02, 0xAA, 0xBB]).await.unwrap();
        tls.write_all(b"vless-ok!").await.unwrap();
        tls.flush().await.unwrap();

        // 2. Handle VLESS UDP
        let (tcp2, _) = listener.accept().await.unwrap();
        let mut tls2 = acceptor.accept(tcp2).await.unwrap();
        let mut fixed2 = [0u8; 34];
        tls2.read_exact(&mut fixed2).await.unwrap();
        assert_eq!(fixed2[18], 0x02); // UDP

        let mut ulen = [0u8; 2];
        tls2.read_exact(&mut ulen).await.unwrap();
        let n = usize::from(u16::from_be_bytes(ulen));
        let mut upayload = vec![0u8; n];
        tls2.read_exact(&mut upayload).await.unwrap();
        assert_eq!(&upayload, b"vless-udp");

        // Reply with VLESS header (0 addons) + length-prefixed UDP payload.
        tls2.write_all(&[0x00, 0x00]).await.unwrap();
        tls2.write_all(&(upayload.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tls2.write_all(&upayload).await.unwrap();
        tls2.flush().await.unwrap();
    });

    let tls_cfg = TlsConfig {
        server_name: Some("localhost".to_string()),
        alpn: Vec::new(),
        insecure: true,
        fingerprint: None,
        reality: None,
    };
    let ob = VlessOutbound::new(
        "vless-1".into(),
        TargetAddr::Ip(addr),
        uuid_str,
        TransportConfig::Tcp,
        Some(tls_cfg),
        None,
    )
    .expect("vless outbound");

    let target = TargetAddr::Domain("example.com".into(), 443);
    let mut stream = ob.dial_tcp(&target, None).await.expect("dial vless tcp");
    stream.write_all(b"vless-tcp").await.unwrap();
    stream.flush().await.unwrap();
    let mut rbuf = [0u8; 9];
    stream.read_exact(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf, b"vless-ok!");

    let udp = ob.dial_udp(&target).await.expect("dial vless udp");
    udp.send_to(b"vless-udp", &target).await.unwrap();
    let mut ubuf = [0u8; 32];
    let (n, from) = udp.recv_from(&mut ubuf).await.unwrap();
    assert_eq!(&ubuf[..n], b"vless-udp");
    assert_eq!(from, target);

    srv_task.await.unwrap();
}

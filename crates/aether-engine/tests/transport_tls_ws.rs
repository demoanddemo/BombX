#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Loopback tests for shared TLS (`tokio-rustls`) and WebSocket (RFC 6455) transports.

use std::sync::Arc;

use aether_engine::outbound::TargetAddr;
use aether_engine::transport::dial_transport;
use aether_runtime::{TlsConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn generate_self_signed_tls_acceptor() -> TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    TlsAcceptor::from(Arc::new(server_cfg))
}

#[tokio::test]
async fn tls_plus_websocket_loopback_echo() {
    let acceptor = generate_self_signed_tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();

        // Read HTTP/1.1 Upgrade request.
        let mut req = vec![0u8; 1024];
        let n = tls.read(&mut req).await.unwrap();
        let req_str = String::from_utf8_lossy(&req[..n]);
        assert!(req_str.starts_with("GET /ws-test HTTP/1.1"));
        assert!(req_str.contains("Upgrade: websocket"));

        tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();

        // Read masked client binary frame, unmask, and echo back unmasked binary frame.
        let mut hdr = [0u8; 2];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x82);
        assert_eq!(hdr[1] & 0x80, 0x80);
        let len = usize::from(hdr[1] & 0x7F);
        let mut mask = [0u8; 4];
        tls.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; len];
        tls.read_exact(&mut payload).await.unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }

        let mut resp = vec![0x82, len as u8];
        resp.extend_from_slice(&payload);
        tls.write_all(&resp).await.unwrap();
        tls.flush().await.unwrap();
    });

    let tls_cfg = TlsConfig {
        server_name: Some("localhost".to_string()),
        alpn: vec!["http/1.1".to_string()],
        insecure: true,
        fingerprint: None,
        reality: None,
    };
    let ws_cfg = TransportConfig::Ws {
        path: "/ws-test".to_string(),
        host: Some("localhost".to_string()),
        headers: vec![("X-Custom".to_string(), "1".to_string())],
        max_early_data: None,
        early_data_header_name: None,
    };

    let mut stream = dial_transport(&TargetAddr::Ip(addr), None, &ws_cfg, Some(&tls_cfg))
        .await
        .expect("dial tls+ws");
    stream.write_all(b"hello-over-wss").await.unwrap();
    stream.flush().await.unwrap();

    let mut buf = [0u8; 14];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-over-wss");
    server_task.await.unwrap();
}

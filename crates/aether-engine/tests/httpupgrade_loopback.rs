//! M4.7 T1: HTTPUpgrade transport against an in-process fake server.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;

use aether_engine::outbound::TargetAddr;
use aether_engine::transport::dial_transport;
use aether_runtime::TransportConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Accepts one connection, captures the request head, answers with
/// `response`, then echoes the rest (prefixing `early` before the echo).
async fn fake_server(
    response: &'static str,
    early: &'static [u8],
) -> (SocketAddr, oneshot::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).await.unwrap() == 0 {
                return;
            }
            head.push(b[0]);
        }
        let _ = tx.send(String::from_utf8(head).unwrap());
        // Reply header and early payload in one write, so the client reads them together.
        let mut first = response.as_bytes().to_vec();
        first.extend_from_slice(early);
        s.write_all(&first).await.unwrap();
        let mut buf = [0u8; 4096];
        loop {
            let n = match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            if s.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    (addr, rx)
}

const OK_101: &str =
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

#[tokio::test]
async fn upgrade_then_raw_bytes_with_host_path_and_headers() {
    let (addr, head_rx) = fake_server(OK_101, b"hello").await;
    let transport = TransportConfig::HttpUpgrade {
        path: "tunnel?ed=0".to_string(),
        host: Some("cdn.example.com".to_string()),
        headers: vec![("X-Token".to_string(), "fixture-token".to_string())],
    };
    let mut s = dial_transport(&TargetAddr::Ip(addr), None, &transport, None)
        .await
        .unwrap();

    let head = head_rx.await.unwrap();
    assert!(head.starts_with("GET /tunnel?ed=0 HTTP/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nHost: cdn.example.com\r\n"), "{head}");
    assert!(head.contains("\r\nConnection: Upgrade\r\n"));
    assert!(head.contains("\r\nUpgrade: websocket\r\n"));
    assert!(head.contains("\r\nX-Token: fixture-token\r\n"));
    assert!(
        !head.contains("Sec-WebSocket-Key"),
        "no WebSocket handshake"
    );

    // Bytes sent with the 101 come first, then raw (unframed) echo.
    let mut early = [0u8; 5];
    s.read_exact(&mut early).await.unwrap();
    assert_eq!(&early, b"hello");
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    s.write_all(&payload).await.unwrap();
    let mut back = vec![0u8; payload.len()];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(back, payload);
}

#[tokio::test]
async fn host_defaults_to_server_and_header_can_override() {
    let (addr, head_rx) = fake_server(OK_101, b"").await;
    let transport = TransportConfig::HttpUpgrade {
        path: String::new(),
        host: None,
        headers: vec![("host".to_string(), "front.example.net".to_string())],
    };
    let _s = dial_transport(&TargetAddr::Ip(addr), None, &transport, None)
        .await
        .unwrap();
    let head = head_rx.await.unwrap();
    assert!(head.starts_with("GET / HTTP/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nHost: front.example.net\r\n"), "{head}");
    assert_eq!(
        head.matches("Host:").count() + head.matches("host:").count(),
        1
    );
}

#[tokio::test]
async fn non_101_or_missing_upgrade_header_fails() {
    for resp in [
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n",
    ] {
        let (addr, _rx) = fake_server(resp, b"").await;
        let transport = TransportConfig::HttpUpgrade {
            path: "/".to_string(),
            host: None,
            headers: Vec::new(),
        };
        let err = dial_transport(&TargetAddr::Ip(addr), None, &transport, None).await;
        assert!(err.is_err(), "{resp}");
    }
}

#[tokio::test]
async fn server_closing_early_fails() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        drop(s);
    });
    let transport = TransportConfig::HttpUpgrade {
        path: "/".to_string(),
        host: None,
        headers: Vec::new(),
    };
    assert!(
        dial_transport(&TargetAddr::Ip(addr), None, &transport, None)
            .await
            .is_err()
    );
}

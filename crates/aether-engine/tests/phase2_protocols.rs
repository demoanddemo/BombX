//! M4 T1 Phase 2 protocol loopback & registry verification tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_engine::Outbound;
use aether_engine::outbound::TargetAddr;
use aether_engine::proxy_basic::{HttpProxyOutbound, Socks5Outbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn socks5_and_http_connect_loopback_echo() {
    // 1. Mock SOCKS5 server (no-auth -> CONNECT -> echo)
    let s5_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s5_addr = s5_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = s5_listener.accept().await {
            let mut g = [0u8; 3];
            let _ = sock.read_exact(&mut g).await;
            let _ = sock.write_all(&[0x05, 0x00]).await;
            // Read CONNECT header + IPv4 target (4 + 6 = 10 bytes)
            let mut req = [0u8; 10];
            let _ = sock.read_exact(&mut req).await;
            let _ = sock
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await;
            let mut buf = [0u8; 64];
            if let Ok(n) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let s5 = Socks5Outbound::new("s5".into(), TargetAddr::Ip(s5_addr), None, None, None);
    let mut stream = s5
        .dial_tcp(&TargetAddr::Ip("1.2.3.4:80".parse().unwrap()), None)
        .await
        .unwrap();
    stream.write_all(b"hello-socks5").await.unwrap();
    let mut out = [0u8; 12];
    stream.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"hello-socks5");

    // 2. Mock HTTP CONNECT proxy (200 Connection Established -> echo)
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = http_listener.accept().await {
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let mut buf = [0u8; 64];
            if let Ok(n) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let hp = HttpProxyOutbound::new(
        "http".into(),
        TargetAddr::Ip(http_addr),
        Some("u".into()),
        Some("p".into()),
        None,
        None,
    );
    let mut hstream = hp
        .dial_tcp(&TargetAddr::Domain("example.com".into(), 443), None)
        .await
        .unwrap();
    hstream.write_all(b"hello-http").await.unwrap();
    let mut hout = [0u8; 10];
    hstream.read_exact(&mut hout).await.unwrap();
    assert_eq!(&hout, b"hello-http");
}

//! M4.5 T1 mixed HTTP + SOCKS5 inbound proxy & URL rewrite verification tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use aether_engine::inbound::{LocalInboundConfig, start_mixed_inbound};
use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::proxy_basic::{HttpProxyOutbound, Socks5Outbound};
use aether_engine::rewrite::{RewriteAction, RewriteRule};
use aether_engine::{GenerationStore, SelectionStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn mixed_inbound_handles_socks5_http_connect_and_url_rewrite() {
    // Echo backend server
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let cfg = LocalInboundConfig {
        enabled: true,
        port: 0,
        allow_lan: false,
        rewrite_rules: vec![
            RewriteRule {
                id: "r1".into(),
                pattern: "http://ads.example.com/*".into(),
                action: RewriteAction::RejectDict,
                enabled: true,
            },
            RewriteRule {
                id: "r2".into(),
                pattern: "http://old.example.com/*".into(),
                action: RewriteAction::Redirect302("https://new.example.com/".into()),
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
    let proxy_addr = handle.local_addr;

    // 1. SOCKS5 client through mixed inbound
    let s5 = Socks5Outbound::new("s5".into(), TargetAddr::Ip(proxy_addr), None, None, None);
    let mut s1 = s5.dial_tcp(&TargetAddr::Ip(echo_addr), None).await.unwrap();
    s1.write_all(b"ping-s5").await.unwrap();
    let mut b1 = [0u8; 7];
    s1.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"ping-s5");

    // 2. HTTP CONNECT client through same mixed port
    let hp = HttpProxyOutbound::new(
        "hp".into(),
        TargetAddr::Ip(proxy_addr),
        None,
        None,
        None,
        None,
    );
    let mut s2 = hp.dial_tcp(&TargetAddr::Ip(echo_addr), None).await.unwrap();
    s2.write_all(b"ping-http").await.unwrap();
    let mut b2 = [0u8; 9];
    s2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"ping-http");

    // 3. Plain HTTP request hitting `reject-dict` rewrite rule
    let mut s3 = TcpStream::connect(proxy_addr).await.unwrap();
    s3.write_all(b"GET http://ads.example.com/banner HTTP/1.1\r\nHost: ads.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut r3 = String::new();
    s3.read_to_string(&mut r3).await.unwrap();
    assert!(r3.contains("200 OK") && r3.ends_with("{}"));

    // 4. Plain HTTP request hitting `302` redirect rewrite rule
    let mut s4 = TcpStream::connect(proxy_addr).await.unwrap();
    s4.write_all(b"GET http://old.example.com/page HTTP/1.1\r\nHost: old.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut r4 = String::new();
    s4.read_to_string(&mut r4).await.unwrap();
    assert!(r4.contains("302 Found") && r4.contains("Location: https://new.example.com/"));

    handle.stop();
}

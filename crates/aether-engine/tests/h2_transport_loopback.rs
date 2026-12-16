//! M4.7 T4: H2 (V2Ray `http` / Clash `h2-opts`) transport against an
//! in-process cleartext HTTP/2 server.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aether_engine::outbound::TargetAddr;
use aether_engine::transport::dial_transport;
use aether_runtime::TransportConfig;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

type Head = (String, String, String);

/// Echo server; reports (method, path, authority) per stream. With
/// `status != 200` it answers that status and ends the stream.
async fn server(status: u16) -> (SocketAddr, Arc<AtomicUsize>, mpsc::UnboundedReceiver<Head>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::unbounded_channel();
    let acc = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            acc.fetch_add(1, Ordering::SeqCst);
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut conn = h2::server::handshake(sock).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let _ = tx.send((
                        req.method().to_string(),
                        req.uri().path().to_string(),
                        req.uri()
                            .authority()
                            .map(|a| a.to_string())
                            .unwrap_or_default(),
                    ));
                    tokio::spawn(async move {
                        let resp = http::Response::builder().status(status).body(()).unwrap();
                        if status != 200 {
                            let _ = respond.send_response(resp, true);
                            return;
                        }
                        let mut out = respond.send_response(resp, false).unwrap();
                        let mut body = req.into_body();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            let mut sent = 0;
                            while sent < chunk.len() {
                                out.reserve_capacity(chunk.len() - sent);
                                let cap =
                                    match std::future::poll_fn(|cx| out.poll_capacity(cx)).await {
                                        Some(Ok(n)) => n,
                                        _ => return,
                                    };
                                if cap == 0 {
                                    continue;
                                }
                                let n = cap.min(chunk.len() - sent);
                                out.send_data(chunk.slice(sent..sent + n), false).unwrap();
                                sent += n;
                            }
                        }
                        let _ = out.send_data(Bytes::new(), true);
                    });
                }
            });
        }
    });
    (addr, accepts, rx)
}

fn h2(path: &str, hosts: &[&str]) -> TransportConfig {
    TransportConfig::H2 {
        path: path.to_string(),
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
    }
}

#[tokio::test]
async fn put_with_path_and_host_then_raw_echo() {
    let (addr, _acc, mut heads) = server(200).await;
    let hosts = ["a.example.com", "b.example.com"];
    let mut s = dial_transport(&TargetAddr::Ip(addr), None, &h2("/tun", &hosts), None)
        .await
        .unwrap();
    s.write_all(b"raw bytes, no framing").await.unwrap();
    let mut back = [0u8; 21];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"raw bytes, no framing");
    let (method, path, authority) = heads.recv().await.unwrap();
    assert_eq!(method, "PUT");
    assert_eq!(path, "/tun");
    assert!(hosts.contains(&authority.as_str()), "{authority}");
}

#[tokio::test]
async fn large_payload_half_close_and_pooling() {
    let (addr, accepts, mut heads) = server(200).await;
    let payload: Vec<u8> = (0..786_432u32).map(|i| (i % 241) as u8).collect();
    for _ in 0..2 {
        let s = dial_transport(&TargetAddr::Ip(addr), None, &h2("", &[]), None)
            .await
            .unwrap();
        let (mut rd, mut wr) = tokio::io::split(s);
        let p = payload.clone();
        let w = tokio::spawn(async move {
            wr.write_all(&p).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut back = Vec::new();
        rd.read_to_end(&mut back).await.unwrap();
        w.await.unwrap();
        assert!(back == payload, "echo mismatch ({} bytes)", back.len());
    }
    // Empty path -> "/", no hosts -> the server address as authority.
    let (_, path, authority) = heads.recv().await.unwrap();
    assert_eq!(path, "/");
    assert_eq!(authority, "127.0.0.1");
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "both streams on one connection"
    );
}

#[tokio::test]
async fn non_200_response_is_a_read_error() {
    let (addr, _acc, _heads) = server(404).await;
    let mut s = dial_transport(&TargetAddr::Ip(addr), None, &h2("/x", &[]), None)
        .await
        .unwrap();
    let _ = s.write_all(b"x").await;
    let mut buf = [0u8; 4];
    assert!(s.read(&mut buf).await.is_err());
}

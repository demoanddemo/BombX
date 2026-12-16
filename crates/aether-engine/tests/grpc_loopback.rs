//! M4.7 T3: gRPC (gun) transport against an in-process cleartext HTTP/2
//! server (`h2::server`). Covers request shape, pooling, fragmented and
//! coalesced gun messages, large payloads, half-close and stream reset.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aether_engine::outbound::TargetAddr;
use aether_engine::transport::dial_transport;
use aether_runtime::TransportConfig;
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// Independent gun encoder for the server side.
fn gun(payload: &[u8]) -> Vec<u8> {
    let mut proto = vec![0x0A];
    let mut n = payload.len();
    while n >= 0x80 {
        proto.push((n as u8) | 0x80);
        n >>= 7;
    }
    proto.push(n as u8);
    proto.extend_from_slice(payload);
    let mut out = vec![0];
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(&proto);
    out
}

/// Takes complete gun messages off `buf`, returning their payloads.
fn ungun(buf: &mut BytesMut) -> Vec<u8> {
    let mut out = Vec::new();
    while buf.len() >= 5 {
        let len = u32::from_be_bytes(buf[1..5].try_into().unwrap()) as usize;
        if buf.len() < 5 + len {
            break;
        }
        let msg = buf.split_to(5 + len);
        let proto = &msg[5..];
        assert_eq!(proto[0], 0x0A);
        let (mut v, mut i) = (0usize, 1usize);
        loop {
            let b = proto[i];
            v |= usize::from(b & 0x7f) << (7 * (i - 1));
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        out.extend_from_slice(&proto[i..i + v]);
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Echo every payload, re-framed with the response split oddly.
    Echo,
    /// Reset the stream after the first message.
    Reset,
}

struct Seen {
    tcp_accepts: AtomicUsize,
    heads: mpsc::UnboundedSender<(String, String, String, String)>,
}

async fn server(
    mode: Mode,
) -> (
    SocketAddr,
    Arc<Seen>,
    mpsc::UnboundedReceiver<(String, String, String, String)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let seen = Arc::new(Seen {
        tcp_accepts: AtomicUsize::new(0),
        heads: tx,
    });
    let s2 = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            s2.tcp_accepts.fetch_add(1, Ordering::SeqCst);
            let seen = Arc::clone(&s2);
            tokio::spawn(async move {
                let mut conn = h2::server::handshake(sock).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let h = req.headers();
                    let _ = seen.heads.send((
                        req.uri().path().to_string(),
                        req.uri()
                            .authority()
                            .map(|a| a.to_string())
                            .unwrap_or_default(),
                        h.get("content-type")
                            .map(|v| v.to_str().unwrap().to_string())
                            .unwrap_or_default(),
                        h.get("te")
                            .map(|v| v.to_str().unwrap().to_string())
                            .unwrap_or_default(),
                    ));
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let resp = http::Response::builder()
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut tx = respond.send_response(resp, false).unwrap();
                        let mut buf = BytesMut::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            buf.extend_from_slice(&chunk);
                            let payload = ungun(&mut buf);
                            if payload.is_empty() {
                                continue;
                            }
                            if mode == Mode::Reset {
                                tx.send_reset(h2::Reason::CANCEL);
                                return;
                            }
                            // Re-frame as two messages, and split the wire
                            // bytes at an awkward offset into three DATA frames.
                            let mid = payload.len() / 2;
                            let mut wire = gun(&payload[..mid]);
                            wire.extend_from_slice(&gun(&payload[mid..]));
                            let cuts = [
                                3.min(wire.len()),
                                (wire.len() * 2 / 3).max(3).min(wire.len()),
                            ];
                            let parts =
                                [&wire[..cuts[0]], &wire[cuts[0]..cuts[1]], &wire[cuts[1]..]];
                            for p in parts {
                                if p.is_empty() {
                                    continue;
                                }
                                tx.reserve_capacity(p.len());
                                let mut sent = 0;
                                while sent < p.len() {
                                    let cap = match std::future::poll_fn(|cx| tx.poll_capacity(cx))
                                        .await
                                    {
                                        Some(Ok(n)) => n,
                                        _ => return,
                                    };
                                    let n = cap.min(p.len() - sent);
                                    if n == 0 {
                                        continue;
                                    }
                                    tx.send_data(Bytes::copy_from_slice(&p[sent..sent + n]), false)
                                        .unwrap();
                                    sent += n;
                                }
                            }
                        }
                        // Client half-closed: finish with gRPC trailers.
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        let _ = tx.send_trailers(trailers);
                    });
                }
            });
        }
    });
    (addr, seen, rx)
}

fn grpc(service: &str, authority: Option<&str>) -> TransportConfig {
    TransportConfig::Grpc {
        service_name: service.to_string(),
        authority: authority.map(str::to_string),
    }
}

#[tokio::test]
async fn request_shape_and_echo_with_fragmented_messages() {
    let (addr, _seen, mut heads) = server(Mode::Echo).await;
    let mut s = dial_transport(
        &TargetAddr::Ip(addr),
        None,
        &grpc("svc", Some("cdn.example.com")),
        None,
    )
    .await
    .unwrap();
    s.write_all(b"hello gun").await.unwrap();
    s.flush().await.unwrap();
    let mut back = [0u8; 9];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"hello gun");

    let (path, authority, ct, te) = heads.recv().await.unwrap();
    assert_eq!(path, "/svc/Tun");
    assert_eq!(authority, "cdn.example.com");
    assert_eq!(ct, "application/grpc");
    assert_eq!(te, "trailers");
}

#[tokio::test]
async fn large_payload_and_half_close() {
    let (addr, _seen, _heads) = server(Mode::Echo).await;
    let s = dial_transport(&TargetAddr::Ip(addr), None, &grpc("big", None), None)
        .await
        .unwrap();
    let payload: Vec<u8> = (0..1_048_576u32).map(|i| (i % 253) as u8).collect();
    let (mut rd, mut wr) = tokio::io::split(s);
    let to_send = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&to_send).await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut back = Vec::new();
    rd.read_to_end(&mut back).await.unwrap();
    writer.await.unwrap();
    assert_eq!(back.len(), payload.len());
    assert!(back == payload, "echo mismatch");
}

#[tokio::test]
async fn streams_to_one_node_share_a_connection() {
    let (addr, seen, _heads) = server(Mode::Echo).await;
    let mut a = dial_transport(&TargetAddr::Ip(addr), None, &grpc("svc", None), None)
        .await
        .unwrap();
    let mut b = dial_transport(&TargetAddr::Ip(addr), None, &grpc("svc", None), None)
        .await
        .unwrap();
    for (i, (s, msg)) in [(&mut a, b"one".as_slice()), (&mut b, b"two".as_slice())]
        .into_iter()
        .enumerate()
    {
        let t = std::time::Duration::from_secs(3);
        tokio::time::timeout(t, s.write_all(msg))
            .await
            .unwrap_or_else(|_| panic!("write {i}"))
            .unwrap();
        // No flush on purpose: a write must make progress by itself.
        let mut back = vec![0u8; msg.len()];
        tokio::time::timeout(t, s.read_exact(&mut back))
            .await
            .unwrap_or_else(|_| panic!("read {i}"))
            .unwrap();
        assert_eq!(back, msg);
    }
    assert_eq!(seen.tcp_accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stream_reset_surfaces_as_read_error() {
    let (addr, _seen, _heads) = server(Mode::Reset).await;
    let mut s = dial_transport(&TargetAddr::Ip(addr), None, &grpc("svc", None), None)
        .await
        .unwrap();
    s.write_all(b"x").await.unwrap();
    s.flush().await.unwrap();
    let mut buf = [0u8; 8];
    assert!(s.read(&mut buf).await.is_err());
}

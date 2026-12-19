#![cfg(all(feature = "client", feature = "server"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Transport, version negotiation, bad-length closing, and slow-consumer
//! backpressure tests (`docs/IPC_PROTOCOL.md` §5).

use std::sync::Arc;
use std::time::{Duration, Instant};

use aether_ipc::client::{IpcClient, IpcClientError};
use aether_ipc::server::{
    HandlerFuture, IpcHandler, TelemetryHub, TelemetryQueue, run_server, serve_stream,
};
use aether_ipc::{
    ClientFrame, IpcErrorCode, IpcEvent, IpcRequest, IpcResponse, MAX_FRAME_LEN, PROTOCOL_VERSION,
    SNAPSHOT_LIMIT_MAX, ServerFrame, TELEMETRY_QUEUE_FRAMES, encode_frame_with_version, read_frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct EchoHandler;

impl IpcHandler for EchoHandler {
    fn handle(&self, req: IpcRequest) -> HandlerFuture<'_> {
        Box::pin(async move {
            match req {
                IpcRequest::Ping { seq } => Ok(IpcResponse::Pong { seq }),
                IpcRequest::ReloadRuntime { generation } => {
                    Ok(IpcResponse::ReloadDone { generation })
                }
                IpcRequest::SelectNode { .. } | IpcRequest::TriggerProbe { .. } => {
                    Ok(IpcResponse::Ack)
                }
                IpcRequest::GetHealthSnapshot => {
                    Ok(IpcResponse::HealthSnapshot { nodes: Vec::new() })
                }
                IpcRequest::SubscribeTelemetry { .. } | IpcRequest::UnsubscribeTelemetry => {
                    Ok(IpcResponse::Ack)
                }
                IpcRequest::GetConnectionTrace { .. } => {
                    Ok(IpcResponse::ConnectionTrace { trace: None })
                }
                IpcRequest::GetRecentConnections { .. } => {
                    Ok(IpcResponse::RecentConnections { traces: Vec::new() })
                }
                IpcRequest::GetSmartStatus { .. } => {
                    Ok(IpcResponse::SmartStatus { groups: Vec::new() })
                }
                IpcRequest::GetNodeStats { .. } => Ok(IpcResponse::NodeStats { stats: None }),
                IpcRequest::ProbeNode { node_id, .. } => Ok(IpcResponse::ProbeResult {
                    node_id,
                    handshake_ms: None,
                    full_ms: None,
                }),
                IpcRequest::GetHttpRecords { .. } => Ok(IpcResponse::HttpRecords {
                    records: Vec::new(),
                }),
                IpcRequest::GetMitmStatus => Ok(IpcResponse::MitmStatus {
                    status: aether_ipc::IpcMitmStatus {
                        ca_loaded: false,
                        active_hosts: 0,
                        bypass: Vec::new(),
                        leaf_cache_len: 0,
                    },
                }),
                IpcRequest::ClearMitmBypass { .. } => Ok(IpcResponse::Ack),
                IpcRequest::RunScriptNow { script_name } => Ok(IpcResponse::ScriptRun {
                    result: aether_ipc::IpcScriptRunResult {
                        script_name,
                        elapsed_ms: 0,
                        outcome: "ok".to_string(),
                        logs: Vec::new(),
                    },
                }),
                IpcRequest::ListScriptStoreKeys { .. } => Ok(IpcResponse::ScriptStoreKeys {
                    entries: Vec::new(),
                }),
                IpcRequest::ClearScriptStore { .. } => Ok(IpcResponse::Ack),
                IpcRequest::GetFuseStatus => Ok(IpcResponse::FuseStatus { peers: Vec::new() }),
                IpcRequest::FusePing { device_id } => Ok(IpcResponse::FusePong {
                    device_id,
                    path_kind: "lan".to_string(),
                    rtt_ms: Some(2),
                }),
                IpcRequest::GetFuseSelfEndpoints => Ok(IpcResponse::FuseSelfEndpoints {
                    endpoints: Vec::new(),
                }),
            }
        })
    }
}

fn sample_tick(ts: u64) -> IpcEvent {
    IpcEvent::TrafficTick {
        timestamp_ms: ts,
        upload_bps: 100,
        download_bps: 200,
        total_upload_bytes: ts,
        total_download_bytes: ts * 2,
        active_connections: 1,
        memory_footprint_bytes: 1024 * 1024,
        active_group_score: 90,
    }
}

#[tokio::test]
async fn duplex_request_response_telemetry_and_eof_cleanup() {
    let (client_io, server_io) = tokio::io::duplex(8192);
    let hub = Arc::new(TelemetryHub::new());
    let server_task = tokio::spawn(serve_stream(
        server_io,
        Arc::new(EchoHandler),
        Arc::clone(&hub),
    ));

    let client = IpcClient::from_stream(client_io);
    let resp = client
        .request(IpcRequest::Ping { seq: 77 }, Duration::from_secs(2))
        .await
        .expect("ping");
    assert_eq!(resp, IpcResponse::Pong { seq: 77 });

    // Reject snapshot_limit > SNAPSHOT_LIMIT_MAX with BadRequest.
    let err = client
        .request(
            IpcRequest::SubscribeTelemetry {
                include_connections: true,
                snapshot_limit: SNAPSHOT_LIMIT_MAX + 1,
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        IpcClientError::Remote {
            code: IpcErrorCode::BadRequest,
            ..
        }
    ));

    // Subscribe and receive pushed telemetry.
    assert_eq!(hub.subscriber_count(), 0);
    let ack = client
        .request(
            IpcRequest::SubscribeTelemetry {
                include_connections: true,
                snapshot_limit: 50,
            },
            Duration::from_secs(2),
        )
        .await
        .expect("subscribe");
    assert_eq!(ack, IpcResponse::Ack);
    assert_eq!(hub.subscriber_count(), 1);

    let mut events_rx = client.take_event_receiver().expect("event receiver");
    hub.publish(sample_tick(1234));
    let ev = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
        .await
        .expect("event arrives")
        .expect("some event");
    assert_eq!(ev, sample_tick(1234));

    // Drop client -> server detects EOF and cleans up subscriber immediately.
    drop(client);
    drop(events_rx);
    server_task.await.expect("server exits cleanly");
    assert_eq!(hub.subscriber_count(), 0);
}

#[tokio::test]
async fn server_rejects_bad_length_by_closing_without_error_frame() {
    for bad_len in [0u32, MAX_FRAME_LEN + 1] {
        let (mut client_io, server_io) = tokio::io::duplex(256);
        let hub = Arc::new(TelemetryHub::new());
        let server_task = tokio::spawn(serve_stream(server_io, Arc::new(EchoHandler), hub));

        client_io.write_all(&bad_len.to_be_bytes()).await.unwrap();
        client_io.flush().await.unwrap();

        let mut buf = [0u8; 32];
        let n = client_io.read(&mut buf).await.unwrap();
        assert_eq!(
            n, 0,
            "server must close without sending error frame for len={bad_len}"
        );
        server_task.await.unwrap();
    }
}

#[tokio::test]
async fn version_mismatch_both_directions() {
    // 1. Client sends wrong version -> server replies VersionMismatch with its own version and closes.
    let (mut raw_client, server_io) = tokio::io::duplex(1024);
    let hub = Arc::new(TelemetryHub::new());
    let server_task = tokio::spawn(serve_stream(server_io, Arc::new(EchoHandler), hub));

    let bad_req = encode_frame_with_version(
        &ClientFrame::Request {
            id: 1,
            body: IpcRequest::Ping { seq: 1 },
        },
        PROTOCOL_VERSION.wrapping_add(1),
    )
    .unwrap();
    raw_client.write_all(&bad_req).await.unwrap();

    let reply: ServerFrame = read_frame(&mut raw_client).await.expect("error frame");
    assert!(matches!(
        reply,
        ServerFrame::Error {
            id: None,
            code: IpcErrorCode::VersionMismatch,
            ..
        }
    ));
    let mut eof = [0u8; 16];
    assert_eq!(raw_client.read(&mut eof).await.unwrap(), 0);
    server_task.await.unwrap();

    // 2. Server replies with a different version byte -> client reports ProtocolMismatch without decoding.
    let (client_io, mut fake_server) = tokio::io::duplex(1024);
    let client = IpcClient::from_stream(client_io);
    let server_responder = tokio::spawn(async move {
        let _req: ClientFrame = read_frame(&mut fake_server).await.unwrap();
        let wrong_ver_reply = encode_frame_with_version(
            &ServerFrame::Response {
                id: 1,
                body: IpcResponse::Pong { seq: 1 },
            },
            PROTOCOL_VERSION.wrapping_add(5),
        )
        .unwrap();
        fake_server.write_all(&wrong_ver_reply).await.unwrap();
    });

    let err = client
        .request(IpcRequest::Ping { seq: 1 }, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        IpcClientError::ProtocolMismatch {
            found: PROTOCOL_VERSION.wrapping_add(5),
            expected: PROTOCOL_VERSION
        }
    );
    server_responder.await.unwrap();
}

#[tokio::test]
async fn slow_consumer_never_blocks_publisher_and_caps_queue_depth() {
    // Directly verify TelemetryQueue drops oldest and stays <= TELEMETRY_QUEUE_FRAMES.
    let q = TelemetryQueue::new();
    let start = Instant::now();
    for i in 0..5_000u64 {
        q.push(sample_tick(i));
        assert!(q.len() <= TELEMETRY_QUEUE_FRAMES);
    }
    assert!(start.elapsed() < Duration::from_millis(200));
    assert_eq!(q.len(), TELEMETRY_QUEUE_FRAMES);
    assert_eq!(q.dropped_count(), 5_000 - TELEMETRY_QUEUE_FRAMES as u64);

    // The oldest surviving frame must be `5_000 - TELEMETRY_QUEUE_FRAMES`.
    let oldest = q.recv().await;
    assert_eq!(oldest, sample_tick(5_000 - TELEMETRY_QUEUE_FRAMES as u64));

    // End-to-end slow consumer over a tiny 128-byte duplex buffer: client stops reading,
    // publisher blasts 2,000 events without blocking.
    let (client_io, server_io) = tokio::io::duplex(128);
    let hub = Arc::new(TelemetryHub::new());
    let server_task = tokio::spawn(serve_stream(
        server_io,
        Arc::new(EchoHandler),
        Arc::clone(&hub),
    ));

    let client = IpcClient::from_stream(client_io);
    let _ack = client
        .request(
            IpcRequest::SubscribeTelemetry {
                include_connections: true,
                snapshot_limit: 10,
            },
            Duration::from_secs(2),
        )
        .await
        .expect("subscribe");
    // Deliberately hold events_rx without draining it.
    let _stalled_rx = client.take_event_receiver();

    let t0 = Instant::now();
    for i in 0..2_000u64 {
        hub.publish(sample_tick(i));
    }
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "publish must never block on slow consumer"
    );

    drop(_stalled_rx);
    drop(client);
    server_task.await.unwrap();
}

#[tokio::test]
async fn platform_endpoint_roundtrip() {
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\aether-ipc-test-{}", std::process::id());
    #[cfg(unix)]
    let endpoint = std::env::temp_dir()
        .join(format!("aether-ipc-test-{}.sock", std::process::id()))
        .to_string_lossy()
        .into_owned();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let hub = Arc::new(TelemetryHub::new());
    let ep_clone = endpoint.clone();
    let server_handle =
        tokio::spawn(
            async move { run_server(ep_clone, Arc::new(EchoHandler), hub, shutdown_rx).await },
        );

    // Give listener a brief moment to bind.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = IpcClient::connect(&endpoint)
        .await
        .expect("connect to platform IPC endpoint");
    let resp = client
        .request(
            IpcRequest::ReloadRuntime { generation: 5 },
            Duration::from_secs(2),
        )
        .await
        .expect("reload request");
    assert_eq!(resp, IpcResponse::ReloadDone { generation: 5 });

    drop(client);
    let _ = shutdown_tx.send(());
    server_handle.await.unwrap().expect("server clean shutdown");
}

/// Answers `GetRecentConnections` with more than one frame can hold and every
/// other request like the echo handler.
struct OversizeHandler;

impl IpcHandler for OversizeHandler {
    fn handle(&self, req: IpcRequest) -> HandlerFuture<'_> {
        Box::pin(async move {
            match req {
                IpcRequest::GetRecentConnections { .. } => {
                    let trace = aether_ipc::IpcConnectionTrace {
                        generation: 1,
                        summary: aether_ipc::IpcConnectionSummary {
                            conn_id: 1,
                            started_at_ms: 0,
                            host: "x".repeat(MAX_FRAME_LEN as usize),
                            dst_ip: None,
                            dst_port: 443,
                            is_udp: false,
                            dns_ms: 0,
                            handshake_ms: 0,
                            rule_priority: None,
                            outbound_chain: Vec::new(),
                            upload_bytes: 0,
                            download_bytes: 0,
                            is_active: false,
                            error_reason: None,
                        },
                        host_source: aether_ipc::IpcHostSource::IpLiteral,
                        route_kind: aether_ipc::IpcRouteKind::Rules,
                        resolve: None,
                        fallback_used: false,
                        smart: None,
                        mitm: None,
                    };
                    Ok(IpcResponse::RecentConnections {
                        traces: vec![trace],
                    })
                }
                other => EchoHandler.handle(other).await,
            }
        })
    }
}

/// A response too large for one frame comes back as an error for that
/// request, and the connection stays usable (M4.15 phone check: an oversized
/// connection list used to close the connection, which read as "tunnel not
/// running").
#[cfg(unix)]
#[tokio::test]
async fn oversized_response_becomes_error_and_keeps_connection() {
    let endpoint = std::env::temp_dir()
        .join(format!("aether-ipc-oversize-{}.sock", std::process::id()))
        .to_string_lossy()
        .into_owned();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let hub = Arc::new(TelemetryHub::new());
    let ep_clone = endpoint.clone();
    let server_handle = tokio::spawn(async move {
        run_server(ep_clone, Arc::new(OversizeHandler), hub, shutdown_rx).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = IpcClient::connect(&endpoint).await.expect("connect");
    let err = client
        .request(
            IpcRequest::GetRecentConnections { limit: 200 },
            Duration::from_secs(2),
        )
        .await
        .expect_err("too large to send");
    match err {
        IpcClientError::Remote { code, message } => {
            assert_eq!(code, IpcErrorCode::Internal);
            assert!(message.contains("too large"), "{message}");
        }
        other => panic!("expected a remote error, got {other:?}"),
    }
    let pong = client
        .request(IpcRequest::Ping { seq: 7 }, Duration::from_secs(2))
        .await
        .expect("connection still open");
    assert_eq!(pong, IpcResponse::Pong { seq: 7 });

    drop(client);
    let _ = shutdown_tx.send(());
    server_handle.await.unwrap().expect("server clean shutdown");
}

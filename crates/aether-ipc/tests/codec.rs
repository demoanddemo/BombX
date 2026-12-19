#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_ipc::{
    ClientFrame, IpcCodecError, IpcConnectionSummary, IpcConnectionTrace, IpcErrorCode, IpcEvent,
    IpcHostSource, IpcHttpRecord, IpcMitmBypass, IpcMitmReason, IpcMitmStatus, IpcMitmTrace,
    IpcRequest, IpcResolveTrace, IpcResponse, IpcRouteKind, IpcScriptExec, MAX_FRAME_LEN,
    NodeHealthSnapshot, PROTOCOL_VERSION, PressureLevel, ServerFrame, decode_frame_from_slice,
    encode_frame, encode_frame_with_version, read_frame, write_frame,
};
use tokio::io::AsyncWriteExt;

#[test]
fn roundtrip_every_client_and_server_message_variant() {
    let client_frames = vec![
        ClientFrame::Request {
            id: 1,
            body: IpcRequest::Ping { seq: 42 },
        },
        ClientFrame::Request {
            id: 2,
            body: IpcRequest::ReloadRuntime { generation: 99 },
        },
        ClientFrame::Request {
            id: 3,
            body: IpcRequest::SelectNode {
                group_id: "Proxy".to_string(),
                node_id: "node-hk-01".to_string(),
            },
        },
        ClientFrame::Request {
            id: 4,
            body: IpcRequest::TriggerProbe {
                group_id: Some("Auto".to_string()),
            },
        },
        ClientFrame::Request {
            id: 5,
            body: IpcRequest::TriggerProbe { group_id: None },
        },
        ClientFrame::Request {
            id: 6,
            body: IpcRequest::SubscribeTelemetry {
                include_connections: true,
                snapshot_limit: 200,
            },
        },
        ClientFrame::Request {
            id: 7,
            body: IpcRequest::UnsubscribeTelemetry,
        },
        ClientFrame::Request {
            id: 8,
            body: IpcRequest::GetHealthSnapshot,
        },
        ClientFrame::Request {
            id: 9,
            body: IpcRequest::GetConnectionTrace { conn_id: 77 },
        },
        ClientFrame::Request {
            id: 10,
            body: IpcRequest::GetRecentConnections { limit: 50 },
        },
        ClientFrame::Request {
            id: 11,
            body: IpcRequest::GetSmartStatus {
                group_id: Some("Smart".to_string()),
            },
        },
        ClientFrame::Request {
            id: 12,
            body: IpcRequest::GetNodeStats {
                node_id: "node-hk-01".to_string(),
                site: Some("youtube.com".to_string()),
            },
        },
        ClientFrame::Request {
            id: 13,
            body: IpcRequest::ProbeNode {
                node_id: "node-hk-01".to_string(),
                test_url: None,
            },
        },
        ClientFrame::Request {
            id: 14,
            body: IpcRequest::GetHttpRecords { limit: 100 },
        },
        ClientFrame::Request {
            id: 15,
            body: IpcRequest::GetMitmStatus,
        },
        ClientFrame::Request {
            id: 16,
            body: IpcRequest::ClearMitmBypass {
                host: Some("bank.example.com".to_string()),
            },
        },
        ClientFrame::Request {
            id: 17,
            body: IpcRequest::ClearMitmBypass { host: None },
        },
    ];

    for frame in &client_frames {
        let bytes = encode_frame(frame).expect("encode client frame");
        let (decoded, consumed): (ClientFrame, usize) =
            decode_frame_from_slice(&bytes).expect("decode client frame");
        assert_eq!(consumed, bytes.len());
        assert_eq!(&decoded, frame);
    }

    let server_frames = vec![
        ServerFrame::Response {
            id: 1,
            body: IpcResponse::Pong { seq: 42 },
        },
        ServerFrame::Response {
            id: 2,
            body: IpcResponse::Ack,
        },
        ServerFrame::Response {
            id: 3,
            body: IpcResponse::ReloadDone { generation: 99 },
        },
        ServerFrame::Response {
            id: 4,
            body: IpcResponse::HealthSnapshot {
                nodes: vec![NodeHealthSnapshot {
                    node_id: "node-hk-01".to_string(),
                    score: 92,
                    rtt_ms: Some(38),
                    success_ratio_permille: 995,
                }],
            },
        },
        ServerFrame::Response {
            id: 5,
            body: IpcResponse::ConnectionTrace { trace: None },
        },
        ServerFrame::Response {
            id: 6,
            body: IpcResponse::RecentConnections {
                traces: vec![IpcConnectionTrace {
                    generation: 99,
                    summary: IpcConnectionSummary {
                        conn_id: 8,
                        started_at_ms: 1_700_000_000_456,
                        host: "example.org".to_string(),
                        dst_ip: Some("198.18.0.9".to_string()),
                        dst_port: 443,
                        is_udp: false,
                        dns_ms: 0,
                        handshake_ms: 30,
                        rule_priority: Some(4),
                        outbound_chain: vec!["Proxy".to_string(), "node-hk-01".to_string()],
                        upload_bytes: 0,
                        download_bytes: 0,
                        is_active: true,
                        error_reason: None,
                    },
                    host_source: IpcHostSource::FakeIpReverse,
                    route_kind: IpcRouteKind::Rules,
                    resolve: Some(IpcResolveTrace {
                        candidate_priority: Some(9),
                        resolved_ip: Some("203.0.113.5".to_string()),
                        resolve_ms: 18,
                        error: None,
                    }),
                    fallback_used: false,
                    smart: Some(aether_ipc::IpcSmartTrace {
                        group_id: "Smart".to_string(),
                        site_key: "@youtube".to_string(),
                        reason: aether_ipc::IpcSmartReason::Failover,
                        candidates: vec![aether_ipc::IpcSmartCandidate {
                            node_id: "node-hk-01".to_string(),
                            cost: 120,
                            latency_ms: 80,
                            success_permille: 990,
                            samples: 40,
                            health: "healthy".to_string(),
                        }],
                        chosen_node: Some("node-hk-01".to_string()),
                        retries: vec![aether_ipc::IpcSmartRetry {
                            node_id: "node-sg-01".to_string(),
                            phase: aether_ipc::IpcFailPhase::BeforeFirstByte,
                        }],
                    }),
                    mitm: Some(IpcMitmTrace {
                        decrypted: false,
                        reason: IpcMitmReason::H2Only,
                        host: "example.org".to_string(),
                    }),
                }],
            },
        },
        ServerFrame::Response {
            id: 7,
            body: IpcResponse::SmartStatus {
                groups: vec![aether_ipc::IpcSmartGroupStatus {
                    group_id: "Smart".to_string(),
                    choices: vec![aether_ipc::IpcSmartChoice {
                        site_key: "example.org".to_string(),
                        node_id: "node-hk-01".to_string(),
                    }],
                    nodes: vec![aether_ipc::IpcSmartNodeStats {
                        node_id: "node-hk-01".to_string(),
                        health: "suspect".to_string(),
                        cost: u32::MAX,
                        connect_ms: 40,
                        ttfb_ms: u32::MAX,
                        success_permille: 500,
                        samples: 0,
                        last_sample_ms: 0,
                    }],
                }],
            },
        },
        ServerFrame::Response {
            id: 8,
            body: IpcResponse::NodeStats { stats: None },
        },
        ServerFrame::Response {
            id: 9,
            body: IpcResponse::ProbeResult {
                node_id: "node-hk-01".to_string(),
                handshake_ms: Some(20),
                full_ms: None,
            },
        },
        ServerFrame::Response {
            id: 10,
            body: IpcResponse::HttpRecords {
                records: vec![IpcHttpRecord {
                    conn_id: 8,
                    started_at_ms: 1_700_000_000_789,
                    method: "GET".to_string(),
                    url: "https://example.org/api?token=***".to_string(),
                    status: Some(200),
                    rewrites: vec!["配置文件 #3".to_string()],
                    scripts: vec![IpcScriptExec {
                        script_name: "fix".to_string(),
                        phase: "response".to_string(),
                        elapsed_ms: 12,
                        outcome: "error".to_string(),
                        error: Some("TypeError".to_string()),
                    }],
                    decrypted: true,
                }],
            },
        },
        ServerFrame::Response {
            id: 11,
            body: IpcResponse::MitmStatus {
                status: IpcMitmStatus {
                    ca_loaded: true,
                    active_hosts: 5,
                    bypass: vec![IpcMitmBypass {
                        host: "bank.example.com".to_string(),
                        until_ms: 1_700_003_600_000,
                        reason: "证书固定".to_string(),
                    }],
                    leaf_cache_len: 2,
                },
            },
        },
        ServerFrame::Event {
            event: IpcEvent::TrafficTick {
                timestamp_ms: 1_700_000_000_000,
                upload_bps: 12_345,
                download_bps: 678_900,
                total_upload_bytes: 1_000_000,
                total_download_bytes: 9_000_000,
                active_connections: 17,
                memory_footprint_bytes: 14 * 1024 * 1024,
                active_group_score: 88,
            },
        },
        ServerFrame::Event {
            event: IpcEvent::ConnectionBatch {
                generation: 99,
                events: vec![IpcConnectionSummary {
                    conn_id: 7,
                    started_at_ms: 1_700_000_000_123,
                    host: "example.com".to_string(),
                    dst_ip: Some("203.0.113.10".to_string()),
                    dst_port: 443,
                    is_udp: false,
                    dns_ms: 12,
                    handshake_ms: 45,
                    rule_priority: Some(2),
                    outbound_chain: vec!["node-hk-01".to_string()],
                    upload_bytes: 512,
                    download_bytes: 4096,
                    is_active: true,
                    error_reason: None,
                }],
            },
        },
        ServerFrame::Event {
            event: IpcEvent::MemoryWarning {
                level: PressureLevel::Warning,
                footprint_bytes: 29 * 1024 * 1024,
            },
        },
        ServerFrame::Event {
            event: IpcEvent::MemoryWarning {
                level: PressureLevel::Critical,
                footprint_bytes: 34 * 1024 * 1024,
            },
        },
        ServerFrame::Error {
            id: None,
            code: IpcErrorCode::VersionMismatch,
            message: "expected v1".to_string(),
        },
        ServerFrame::Error {
            id: Some(9),
            code: IpcErrorCode::ValidationFailed,
            message: "checksum mismatch".to_string(),
        },
    ];

    for frame in &server_frames {
        let bytes = encode_frame(frame).expect("encode server frame");
        let (decoded, consumed): (ServerFrame, usize) =
            decode_frame_from_slice(&bytes).expect("decode server frame");
        assert_eq!(consumed, bytes.len());
        assert_eq!(&decoded, frame);
    }
}

/// v1.5 variants are appended: every earlier message keeps its encoding.
#[test]
fn v15_variants_are_appended_at_the_end() {
    let body_tag = |frame: &ClientFrame| -> u8 {
        let bytes = encode_frame(frame).unwrap();
        // [len u32][version][Request = 0][id varint (< 128)][body variant]
        *bytes.get(aether_ipc::FRAME_HEADER_LEN + 2).unwrap()
    };
    let req = |body| ClientFrame::Request { id: 1, body };
    assert_eq!(
        body_tag(&req(IpcRequest::ProbeNode {
            node_id: String::new(),
            test_url: None,
        })),
        11
    );
    assert_eq!(body_tag(&req(IpcRequest::GetHttpRecords { limit: 1 })), 12);
    assert_eq!(body_tag(&req(IpcRequest::GetMitmStatus)), 13);
    assert_eq!(
        body_tag(&req(IpcRequest::ClearMitmBypass { host: None })),
        14
    );

    let resp_tag = |body| -> u8 {
        let bytes = encode_frame(&ServerFrame::Response { id: 1, body }).unwrap();
        *bytes.get(aether_ipc::FRAME_HEADER_LEN + 2).unwrap()
    };
    assert_eq!(resp_tag(IpcResponse::HttpRecords { records: vec![] }), 9);
    assert_eq!(
        resp_tag(IpcResponse::MitmStatus {
            status: IpcMitmStatus {
                ca_loaded: false,
                active_hosts: 0,
                bypass: vec![],
                leaf_cache_len: 0,
            }
        }),
        10
    );
}

/// v1.7 variants follow the v1.6 Fuse variants, roundtrip, and keep earlier tags.
#[test]
fn v17_fuse_self_endpoints_is_appended_and_roundtrips() {
    let req_tag = |body| -> u8 {
        let bytes = encode_frame(&ClientFrame::Request { id: 1, body }).unwrap();
        *bytes.get(aether_ipc::FRAME_HEADER_LEN + 2).unwrap()
    };
    let ping = req_tag(IpcRequest::FusePing {
        device_id: String::new(),
    });
    assert_eq!(req_tag(IpcRequest::GetFuseSelfEndpoints), ping + 1);

    let resp_tag = |body| -> u8 {
        let bytes = encode_frame(&ServerFrame::Response { id: 1, body }).unwrap();
        *bytes.get(aether_ipc::FRAME_HEADER_LEN + 2).unwrap()
    };
    let pong = resp_tag(IpcResponse::FusePong {
        device_id: String::new(),
        path_kind: String::new(),
        rtt_ms: None,
    });
    assert_eq!(
        resp_tag(IpcResponse::FuseSelfEndpoints { endpoints: vec![] }),
        pong + 1
    );

    let frame = ServerFrame::Response {
        id: 7,
        body: IpcResponse::FuseSelfEndpoints {
            endpoints: vec!["203.0.113.5:40000".into(), "[2001:db8::1]:51821".into()],
        },
    };
    let bytes = encode_frame(&frame).unwrap();
    let (decoded, consumed): (ServerFrame, usize) = decode_frame_from_slice(&bytes).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(decoded, frame);
}

#[test]
fn rejects_bad_lengths_truncated_and_version_mismatch() {
    // length == 0
    let zero_len = [0u8, 0, 0, 0, PROTOCOL_VERSION];
    assert_eq!(
        decode_frame_from_slice::<ClientFrame>(&zero_len).unwrap_err(),
        IpcCodecError::InvalidLength { length: 0 }
    );

    // length > MAX_FRAME_LEN
    let huge = (MAX_FRAME_LEN + 1).to_be_bytes();
    let huge_buf = [huge[0], huge[1], huge[2], huge[3], PROTOCOL_VERSION];
    assert_eq!(
        decode_frame_from_slice::<ClientFrame>(&huge_buf).unwrap_err(),
        IpcCodecError::InvalidLength {
            length: MAX_FRAME_LEN + 1
        }
    );

    // Truncated header & payload
    assert!(matches!(
        decode_frame_from_slice::<ClientFrame>(&[0, 0, 0]).unwrap_err(),
        IpcCodecError::TruncatedFrame { .. }
    ));
    let valid = encode_frame(&ClientFrame::Request {
        id: 1,
        body: IpcRequest::Ping { seq: 1 },
    })
    .unwrap();
    assert!(matches!(
        decode_frame_from_slice::<ClientFrame>(&valid[..valid.len() - 1]).unwrap_err(),
        IpcCodecError::TruncatedFrame { .. }
    ));

    // Version mismatch detected BEFORE decoding payload
    let wrong_ver = encode_frame_with_version(
        &ClientFrame::Request {
            id: 1,
            body: IpcRequest::Ping { seq: 1 },
        },
        PROTOCOL_VERSION.wrapping_add(1),
    )
    .unwrap();
    assert_eq!(
        decode_frame_from_slice::<ClientFrame>(&wrong_ver).unwrap_err(),
        IpcCodecError::VersionMismatch {
            found: PROTOCOL_VERSION.wrapping_add(1),
            expected: PROTOCOL_VERSION
        }
    );
}

#[tokio::test]
async fn async_stream_roundtrip_bad_length_and_version_mismatch() {
    let (mut client, mut server) = tokio::io::duplex(4096);
    let req = ClientFrame::Request {
        id: 7,
        body: IpcRequest::Ping { seq: 123 },
    };
    write_frame(&mut client, &req).await.expect("write");
    let got: ClientFrame = read_frame(&mut server).await.expect("read");
    assert_eq!(got, req);

    // Bad length on stream -> rejected immediately without allocating u32::MAX bytes!
    let (mut w, mut r) = tokio::io::duplex(64);
    w.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
    let err = read_frame::<_, ClientFrame>(&mut r).await.unwrap_err();
    assert_eq!(err, IpcCodecError::InvalidLength { length: u32::MAX });

    // Version mismatch on stream
    let (mut w2, mut r2) = tokio::io::duplex(64);
    let bad = encode_frame_with_version(&req, 99).unwrap();
    w2.write_all(&bad).await.unwrap();
    let err2 = read_frame::<_, ClientFrame>(&mut r2).await.unwrap_err();
    assert_eq!(
        err2,
        IpcCodecError::VersionMismatch {
            found: 99,
            expected: PROTOCOL_VERSION
        }
    );

    // Clean EOF
    drop(client);
    assert_eq!(
        read_frame::<_, ClientFrame>(&mut server).await.unwrap_err(),
        IpcCodecError::Eof
    );
}

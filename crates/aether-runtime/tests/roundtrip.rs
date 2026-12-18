#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_runtime::{
    BuiltInTarget, GroupMember, GroupStrategy, HEADER_LEN, MAGIC, ProtocolConfig, ProtocolKind,
    RealityConfig, RuntimeDnsConfig, RuntimeError, RuntimeGroup, RuntimeNode, RuntimeProfile,
    SCHEMA_VERSION, SELECTION_MAGIC, SelectionState, TlsConfig, TransportConfig,
    decode_runtime_profile, decode_selection_state, encode_runtime_profile, encode_selection_state,
    peek_runtime_header, peek_selection_header,
};

fn sample_node(
    id: &str,
    protocol: ProtocolConfig,
    transport: TransportConfig,
    tls: Option<TlsConfig>,
) -> RuntimeNode {
    RuntimeNode {
        id: id.to_string(),
        name: format!("Node {id} 🇭🇰"),
        server: "2001:db8::1".to_string(),
        port: 443,
        region_tag: Some("HK".to_string()),
        detour_node_id: None,
        protocol,
        transport,
        tls,
        udp_enabled: true,
    }
}

fn full_sample_profile(generation: u64) -> RuntimeProfile {
    let tls_reality = TlsConfig {
        server_name: Some("www.example.com".to_string()),
        alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        insecure: false,
        fingerprint: Some("chrome".to_string()),
        reality: Some(RealityConfig {
            public_key: "pub_key_placeholder".to_string(),
            short_id: Some("01234567".to_string()),
            spider_x: Some("/".to_string()),
        }),
    };

    let nodes = vec![
        sample_node(
            "n-vless",
            ProtocolConfig::Vless {
                uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                flow: Some("xtls-rprx-vision".to_string()),
                encryption: Some("none".to_string()),
                packet_encoding: Some("xudp".to_string()),
            },
            TransportConfig::Tcp,
            Some(tls_reality),
        ),
        sample_node(
            "n-vmess",
            ProtocolConfig::Vmess {
                uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                alter_id: 0,
                security: "auto".to_string(),
            },
            TransportConfig::Ws {
                path: "/ws".to_string(),
                host: Some("ws.example.com".to_string()),
                headers: vec![("X-Test".to_string(), "1".to_string())],
                max_early_data: Some(2048),
                early_data_header_name: Some("Sec-WebSocket-Protocol".to_string()),
            },
            Some(TlsConfig::default()),
        ),
        sample_node(
            "n-trojan",
            ProtocolConfig::Trojan {
                password: "secret".to_string(),
            },
            TransportConfig::Grpc {
                service_name: "grpc-svc".to_string(),
                authority: Some("auth.example.com".to_string()),
            },
            Some(TlsConfig::default()),
        ),
        sample_node(
            "n-ss",
            ProtocolConfig::Shadowsocks {
                method: "2022-blake3-aes-128-gcm".to_string(),
                password: "ss-password".to_string(),
                plugin: Some("obfs-local".to_string()),
                plugin_opts: Some("obfs=tls".to_string()),
            },
            TransportConfig::Tcp,
            None,
        ),
        sample_node(
            "n-hy2",
            ProtocolConfig::Hysteria2 {
                password: "hy2-password".to_string(),
                obfs_type: Some("salamander".to_string()),
                obfs_password: Some("salamander-pw".to_string()),
                up_mbps: Some(50),
                down_mbps: Some(200),
                hop_ports: Some("20000-30000".to_string()),
                hop_interval_secs: Some(30),
            },
            TransportConfig::Quic,
            Some(TlsConfig::default()),
        ),
        sample_node(
            "n-tuic",
            ProtocolConfig::Tuic {
                uuid: "33333333-3333-3333-3333-333333333333".to_string(),
                password: "tuic-password".to_string(),
                congestion_control: Some("bbr".to_string()),
                udp_relay_mode: Some("native".to_string()),
                zero_rtt_handshake: true,
            },
            TransportConfig::Quic,
            Some(TlsConfig::default()),
        ),
        sample_node(
            "n-wg",
            ProtocolConfig::WireGuard {
                private_key: "wg-priv".to_string(),
                peer_public_key: "wg-pub".to_string(),
                pre_shared_key: Some("wg-psk".to_string()),
                local_addresses: vec!["10.0.0.2/32".to_string(), "fd00::2/128".to_string()],
                mtu: Some(1280),
                reserved: Some([1, 2, 3]),
            },
            TransportConfig::Tcp,
            None,
        ),
        sample_node(
            "n-socks5",
            ProtocolConfig::Socks5 {
                username: Some("u".to_string()),
                password: Some("p".to_string()),
            },
            TransportConfig::HttpUpgrade {
                path: "/up".to_string(),
                host: Some("up.example.com".to_string()),
                headers: Vec::new(),
            },
            None,
        ),
        sample_node(
            "n-http",
            ProtocolConfig::Http {
                username: None,
                password: None,
            },
            TransportConfig::H2 {
                path: "/h2".to_string(),
                hosts: vec!["h2.example.com".to_string()],
            },
            Some(TlsConfig::default()),
        ),
        RuntimeNode {
            detour_node_id: Some("n-vless".to_string()),
            ..sample_node(
                "n-anytls",
                ProtocolConfig::AnyTls {
                    password: "anytls-password".to_string(),
                    idle_session_check_interval_secs: Some(30),
                    idle_session_timeout_secs: Some(60),
                    min_idle_session: Some(2),
                },
                TransportConfig::Tcp,
                Some(TlsConfig::default()),
            )
        },
    ];

    let groups = vec![
        RuntimeGroup {
            id: "g-auto".to_string(),
            name: "Auto".to_string(),
            strategy: GroupStrategy::SmartAuto,
            members: vec![
                GroupMember::Node("n-vless".to_string()),
                GroupMember::Node("n-hy2".to_string()),
            ],
            test_url: Some("https://www.gstatic.com/generate_204".to_string()),
            interval_secs: Some(300),
            smart: Some(aether_runtime::RuntimeSmartConfig {
                site_scope: aether_runtime::SiteScope::Host,
                site_groups: vec![aether_runtime::RuntimeSiteGroup {
                    suffix: "ytimg.com".to_string(),
                    name: "@video".to_string(),
                }],
                node_weights: vec![aether_runtime::RuntimeNodeWeight {
                    node_id: "n-hy2".to_string(),
                    weight_milli: 1300,
                }],
                switch_threshold_pct: 25,
                min_dwell_s: 90,
                failure_penalty_ms: 2500,
                max_retries: 1,
                pins: vec![aether_runtime::RuntimeSmartPin {
                    site: "netflix.com".to_string(),
                    node_id: "n-vless".to_string(),
                    strict: true,
                }],
                notify_failover: true,
            }),
        },
        RuntimeGroup {
            id: "g-main".to_string(),
            name: "Proxy".to_string(),
            strategy: GroupStrategy::Manual,
            members: vec![
                GroupMember::Group("g-auto".to_string()),
                GroupMember::BuiltIn(BuiltInTarget::Direct),
                GroupMember::BuiltIn(BuiltInTarget::Reject),
                GroupMember::BuiltIn(BuiltInTarget::RejectDrop),
                GroupMember::BuiltIn(BuiltInTarget::Dns),
            ],
            test_url: None,
            interval_secs: None,
            smart: None,
        },
    ];

    RuntimeProfile {
        generation,
        profile_id: "prof-001".to_string(),
        nodes,
        groups,
        default_group_id: Some("g-main".to_string()),
        dns: RuntimeDnsConfig {
            direct_servers: vec!["223.5.5.5".to_string()],
            proxy_servers: vec!["https://1.1.1.1/dns-query".to_string()],
            fake_ip_enabled: true,
            ipv6_enabled: false,
            hosts: vec![aether_runtime::RuntimeHostEntry {
                pattern: "+.router.lan".to_string(),
                ip: "192.168.5.1".to_string(),
            }],
            nameserver_policy: vec![aether_runtime::RuntimeDnsPolicy {
                pattern: "+.corp.example".to_string(),
                servers: vec![
                    "10.0.0.53".to_string(),
                    "quic://dns.example:853".to_string(),
                ],
            }],
            fake_ip_range: Some("28.0.0.0/8".to_string()),
            fake_ip_filter: vec!["+.lan".to_string(), "time.apple.com".to_string()],
        },
        network_policies: Vec::new(),
        http: None,
        fuse: None,
    }
}

#[test]
fn runtime_profile_roundtrip_all_protocols() {
    let profile = full_sample_profile(42);
    let expected_kinds = [
        ProtocolKind::Vless,
        ProtocolKind::Vmess,
        ProtocolKind::Trojan,
        ProtocolKind::Shadowsocks,
        ProtocolKind::Hysteria2,
        ProtocolKind::Tuic,
        ProtocolKind::WireGuard,
        ProtocolKind::Socks5,
        ProtocolKind::Http,
        ProtocolKind::AnyTls,
    ];
    let actual_kinds: Vec<ProtocolKind> = profile
        .nodes
        .iter()
        .map(RuntimeNode::protocol_kind)
        .collect();
    assert_eq!(actual_kinds, expected_kinds);

    let encoded = encode_runtime_profile(&profile).expect("encode succeeds");
    let header = peek_runtime_header(&encoded).expect("header peeks cleanly");
    assert_eq!(header.magic, MAGIC);
    assert_eq!(header.schema_version, SCHEMA_VERSION);
    assert_eq!(header.generation, 42);

    let decoded = decode_runtime_profile(&encoded).expect("decode succeeds");
    assert_eq!(decoded, profile);
}

#[test]
fn selection_state_roundtrip() {
    let state = SelectionState {
        generation: 7,
        selections: vec![("g-main".to_string(), "n-vless".to_string())],
    };
    let encoded = encode_selection_state(&state).expect("encode selection");
    let header = peek_selection_header(&encoded).expect("peek selection");
    assert_eq!(header.magic, SELECTION_MAGIC);
    assert_eq!(header.schema_version, SCHEMA_VERSION);
    assert_eq!(header.generation, 7);

    let decoded = decode_selection_state(&encoded).expect("decode selection");
    assert_eq!(decoded, state);
}

#[test]
fn rejects_truncated_headers() {
    for len in 0..HEADER_LEN {
        let buf = vec![0u8; len];
        let err = decode_runtime_profile(&buf).unwrap_err();
        assert_eq!(
            err,
            RuntimeError::TruncatedHeader {
                actual: len,
                expected: HEADER_LEN
            }
        );
    }
}

#[test]
fn rejects_wrong_magic() {
    let state = SelectionState {
        generation: 1,
        selections: Vec::new(),
    };
    let encoded_selection = encode_selection_state(&state).expect("encode");
    let err = decode_runtime_profile(&encoded_selection).unwrap_err();
    assert_eq!(
        err,
        RuntimeError::InvalidMagic {
            expected: MAGIC,
            found: SELECTION_MAGIC
        }
    );
}

#[test]
fn rejects_wrong_schema_version() {
    let profile = full_sample_profile(1);
    let mut encoded = encode_runtime_profile(&profile).expect("encode");
    let bad_version = SCHEMA_VERSION.wrapping_add(1).to_le_bytes();
    encoded[4] = bad_version[0];
    encoded[5] = bad_version[1];

    let err = decode_runtime_profile(&encoded).unwrap_err();
    assert_eq!(
        err,
        RuntimeError::UnsupportedSchemaVersion {
            found: SCHEMA_VERSION.wrapping_add(1),
            expected: SCHEMA_VERSION
        }
    );
}

#[test]
fn rejects_generation_mismatch() {
    let profile = full_sample_profile(10);
    let mut encoded = encode_runtime_profile(&profile).expect("encode");
    let forged_gen = 99u64.to_le_bytes();
    encoded[6..14].copy_from_slice(&forged_gen);

    let err = decode_runtime_profile(&encoded).unwrap_err();
    assert_eq!(
        err,
        RuntimeError::GenerationMismatch {
            header: 99,
            payload: 10
        }
    );
}

#[test]
fn rejects_trailing_bytes() {
    let profile = full_sample_profile(3);
    let mut encoded = encode_runtime_profile(&profile).expect("encode");
    encoded.extend_from_slice(&[0xDE, 0xAD]);

    let err = decode_runtime_profile(&encoded).unwrap_err();
    assert_eq!(err, RuntimeError::TrailingBytes { count: 2 });
}

#[test]
fn rejects_corrupt_payload_without_panicking() {
    let profile = full_sample_profile(5);
    let encoded = encode_runtime_profile(&profile).expect("encode");
    // Keep only the valid header + 1 byte of truncated payload.
    let truncated = &encoded[..HEADER_LEN + 1];
    let err = decode_runtime_profile(truncated).unwrap_err();
    assert!(matches!(err, RuntimeError::DecodeFailed(_)));
}

#[test]
fn schema4_network_policies_round_trip() {
    use aether_runtime::{NetworkMatch, NetworkMode, RuntimeNetworkPolicy};
    let mut profile = full_sample_profile(11);
    profile.network_policies = vec![
        RuntimeNetworkPolicy {
            name: "Home".to_string(),
            matcher: NetworkMatch::Wifi("Home Wi-Fi".to_string()),
            mode: Some(NetworkMode::Direct),
            selections: Vec::new(),
        },
        RuntimeNetworkPolicy {
            name: "Cell".to_string(),
            matcher: NetworkMatch::Cellular,
            mode: Some(NetworkMode::Global("g-main".to_string())),
            selections: vec![("g-main".to_string(), "DIRECT".to_string())],
        },
        RuntimeNetworkPolicy {
            name: "Any".to_string(),
            matcher: NetworkMatch::AnyWifi,
            mode: Some(NetworkMode::Rule),
            selections: Vec::new(),
        },
    ];
    let encoded = encode_runtime_profile(&profile).expect("encode");
    assert_eq!(
        peek_runtime_header(&encoded).unwrap().schema_version,
        SCHEMA_VERSION
    );
    assert_eq!(decode_runtime_profile(&encoded).expect("decode"), profile);

    // The same profile written by a schema 5 writer: no trailing `fuse`.
    let mut v5 = encoded.clone();
    assert_eq!(v5.pop(), Some(0), "fuse: None encodes as a single 0 byte");
    v5[4..6].copy_from_slice(&5u16.to_le_bytes());
    let decoded5 = decode_runtime_profile(&v5).expect("v5 decodes");
    assert_eq!(decoded5, profile);
    assert!(decoded5.fuse.is_none());

    // The same profile written by a schema 4 writer: no trailing `http` or `fuse`.
    let mut v4 = v5.clone();
    assert_eq!(v4.pop(), Some(0), "http: None encodes as a single 0 byte");
    v4[4..6].copy_from_slice(&4u16.to_le_bytes());
    let decoded = decode_runtime_profile(&v4).expect("v4 decodes");
    assert_eq!(decoded, profile);
    assert!(decoded.http.is_none());
    assert!(decoded.fuse.is_none());
}

#[test]
fn schema3_runtime_bin_still_decodes_without_policies() {
    // A v3 payload is a v6 payload without the trailing `fuse` (None), `http` (None),
    // and the (empty) policy list before them.
    let profile = full_sample_profile(12);
    assert!(profile.network_policies.is_empty());
    assert!(profile.http.is_none());
    assert!(profile.fuse.is_none());
    let mut v3 = encode_runtime_profile(&profile).expect("encode");
    assert_eq!(v3.pop(), Some(0), "fuse: None encodes as a single 0 byte");
    assert_eq!(v3.pop(), Some(0), "http: None encodes as a single 0 byte");
    assert_eq!(v3.pop(), Some(0), "empty Vec encodes as a single 0 byte");
    v3[4..6].copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(decode_runtime_profile(&v3).expect("v3 decodes"), profile);

    // Schema 2 is refused.
    v3[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        decode_runtime_profile(&v3),
        Err(RuntimeError::UnsupportedSchemaVersion { found: 2, .. })
    ));
}

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn sample_http() -> aether_runtime::HttpEngineConfig {
    use aether_runtime::{
        HttpAction, HttpEngineConfig, HttpHeaderOp, HttpMapBody, HttpMapLocal, HttpMitmConfig,
        HttpPhase, HttpRegexReplace, HttpRejectKind, HttpRule, HttpScript, HttpScriptKind,
        HttpScriptOrigin,
    };
    let rule = |pattern: &str, action: HttpAction| HttpRule {
        pattern: pattern.to_string(),
        action,
        source: "fixture module".to_string(),
    };
    HttpEngineConfig {
        mitm: HttpMitmConfig {
            enabled: true,
            hostnames: vec!["api.example.com".into(), "-pinned.example.com".into()],
            skip_server_cert_verify: false,
        },
        rules: vec![
            rule(
                r"^https://ads\.example\.com/",
                HttpAction::Reject(HttpRejectKind::RejectImg),
            ),
            rule(
                r"^https://old\.example\.com/(.*)",
                HttpAction::Redirect {
                    status: 302,
                    location: "https://new.example.com/$1".into(),
                },
            ),
            rule(
                r"^https://api\.example\.com/",
                HttpAction::Header {
                    phase: HttpPhase::Request,
                    op: HttpHeaderOp::ReplaceRegex {
                        name: "User-Agent".into(),
                        regex: r"Fixture/\d+".into(),
                        replacement: "Fixture/2".into(),
                    },
                },
            ),
            rule(
                r"^https://api\.example\.com/feed",
                HttpAction::Body {
                    phase: HttpPhase::Response,
                    replacements: vec![HttpRegexReplace {
                        regex: "ad".into(),
                        replacement: "no".into(),
                    }],
                },
            ),
            rule(
                r"^https://api\.example\.com/a",
                HttpAction::MapLocal(HttpMapLocal {
                    body: HttpMapBody::File { sha256: sha('b') },
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                }),
            ),
            rule(
                r"^https://api\.example\.com/b",
                HttpAction::MapLocal(HttpMapLocal {
                    body: HttpMapBody::Inline(b"{}".to_vec()),
                    status: 200,
                    headers: Vec::new(),
                }),
            ),
            rule(
                r"^https://api\.example\.com/c",
                HttpAction::MapLocal(HttpMapLocal {
                    body: HttpMapBody::File { sha256: sha('b') },
                    status: 404,
                    headers: Vec::new(),
                }),
            ),
        ],
        scripts: vec![
            HttpScript {
                name: "fixture-response".into(),
                kind: HttpScriptKind::HttpResponse,
                pattern: Some(r"^https://api\.example\.com/".into()),
                sha256: sha('a'),
                requires_body: true,
                binary_body_mode: false,
                max_size: 131_072,
                timeout_ms: 1000,
                argument: Some("k=v".into()),
                origin: HttpScriptOrigin::Surge,
                cron: None,
            },
            HttpScript {
                name: "fixture-cron".into(),
                kind: HttpScriptKind::Cron,
                pattern: None,
                sha256: sha('c'),
                requires_body: false,
                binary_body_mode: false,
                max_size: 0,
                timeout_ms: 2000,
                argument: None,
                origin: HttpScriptOrigin::QuantumultX,
                cron: Some("0 8 * * *".into()),
            },
        ],
    }
}

#[test]
fn schema5_http_round_trip() {
    let mut profile = full_sample_profile(13);
    profile.http = Some(sample_http());
    let encoded = encode_runtime_profile(&profile).expect("encode");
    assert_eq!(
        peek_runtime_header(&encoded).unwrap().schema_version,
        SCHEMA_VERSION
    );
    assert_eq!(SCHEMA_VERSION, 6);
    assert_eq!(decode_runtime_profile(&encoded).expect("decode"), profile);

    // A schema 4 reader's layout cannot be decoded from a profile with HTTP
    // config: the header says 6, so it is never read as 4.
    let mut as_v4 = encoded.clone();
    as_v4[4..6].copy_from_slice(&4u16.to_le_bytes());
    assert!(decode_runtime_profile(&as_v4).is_err());
}

#[test]
fn schema6_fuse_and_endpoints_round_trip() {
    use aether_runtime::{
        FuseEndpointsState, FusePeerEndpoints, FusePeerRuntime, FuseRole, FuseRuntimeConfig,
        decode_fuse_endpoints, encode_fuse_endpoints,
    };

    let mut profile = full_sample_profile(21);
    profile.fuse = Some(FuseRuntimeConfig {
        enabled: true,
        device_id: "dev-mac-mini".into(),
        display_name: "MyMacMini".into(),
        role: FuseRole::Host,
        listen_port: 51820,
        virtual_ip: [100, 127, 0, 1],
        allow_lan_access: true,
        allow_exit_node: true,
        default_relay_group: None,
        peers: vec![FusePeerRuntime {
            device_id: "dev-iphone".into(),
            display_name: "MyiPhone".into(),
            public_key: [7u8; 32],
            virtual_ip: [100, 127, 0, 2],
            allow_lan_access: true,
            allow_exit_node: false,
            lan_cidrs: vec!["192.168.30.0/24".into()],
            relay_group: Some("Proxy".into()),
            static_endpoints: vec!["192.168.30.10:51820".into()],
        }],
    });
    let encoded = encode_runtime_profile(&profile).expect("encode v6");
    assert_eq!(peek_runtime_header(&encoded).unwrap().schema_version, 6);
    assert_eq!(
        decode_runtime_profile(&encoded).expect("decode v6"),
        profile
    );

    // `fuse_endpoints.bin` round-trip.
    let eps = FuseEndpointsState {
        generation: 21,
        updated_at_ms: 1_700_000_000_000,
        peers: vec![FusePeerEndpoints {
            device_id: "dev-mac-mini".into(),
            lan_endpoints: vec!["192.168.30.10:51820".into()],
            wan_endpoints: vec!["203.0.113.5:41234".into()],
            updated_at_ms: 1_700_000_000_000,
        }],
    };
    let ep_bytes = encode_fuse_endpoints(&eps).expect("encode endpoints");
    assert_eq!(
        decode_fuse_endpoints(&ep_bytes).expect("decode endpoints"),
        eps
    );
}

#[test]
fn referenced_files_are_deduplicated_in_order() {
    use aether_runtime::GenFileDir;
    let http = sample_http();
    let files = http.referenced_files();
    let (a, b, c) = (sha('a'), sha('b'), sha('c'));
    assert_eq!(
        files,
        vec![
            (GenFileDir::Scripts, a.as_str()),
            (GenFileDir::Scripts, c.as_str()),
            (GenFileDir::Http, b.as_str()),
        ]
    );
}

#[test]
fn gen_file_paths_only_for_lowercase_sha256() {
    use aether_runtime::{GenFileDir, gen_file_rel_path, is_sha256_hex};
    let ok = sha('0');
    assert_eq!(
        gen_file_rel_path(GenFileDir::Scripts, &ok).unwrap(),
        format!("scripts/{ok}.js")
    );
    assert_eq!(
        gen_file_rel_path(GenFileDir::Http, &ok).unwrap(),
        format!("http/{ok}")
    );
    for bad in [
        String::new(),
        sha('A'),
        sha('g'),
        format!("../{}", &ok[3..]),
        ok[1..].to_string(),
        format!("{ok}0"),
    ] {
        assert!(!is_sha256_hex(&bad), "{bad}");
        assert!(gen_file_rel_path(GenFileDir::Http, &bad).is_none());
    }
}

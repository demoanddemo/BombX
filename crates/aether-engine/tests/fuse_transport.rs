//! M4.16 T4: Fuse 3-tier path ladder (L1 LAN -> L2 P2P -> L3 optional UDP proxy
//! relay), idle zero-probe keepalive, STUN IPv4/IPv6 discovery, Disco Ping/Pong
//! hole-punching, and proxy UDP relay fallback.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aether_engine::EngineError;
use aether_engine::fuse::{
    FuseActivePath, FuseInboundDatagram, FusePathChangeReason, FusePathKind, FusePathLadder,
    FuseRelayDialer, FuseUdpTransport, classify_endpoint, parse_stun_binding_response_any,
};
use aether_engine::limits;
use aether_engine::outbound::{TargetAddr, UdpOutboundSocket};
use async_trait::async_trait;
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey, StaticSecret};

fn gen_keypair() -> ([u8; 32], [u8; 32]) {
    let mut priv_k = [0u8; 32];
    getrandom::getrandom(&mut priv_k).unwrap();
    let pub_k = *PublicKey::from(&StaticSecret::from(priv_k)).as_bytes();
    (priv_k, pub_k)
}

#[test]
fn path_ladder_tier_priority_idle_zero_probe_and_relay_default_off() {
    let t0 = Instant::now();
    let lan: SocketAddr = "192.168.1.10:51821".parse().unwrap();
    let wan: SocketAddr = "203.0.113.5:51821".parse().unwrap();
    assert_eq!(classify_endpoint(lan), FusePathKind::LanDirect);
    assert_eq!(classify_endpoint(wan), FusePathKind::P2pDirect);

    // 1. Default relay_group = None: never falls back to L3 when direct fails.
    let mut ladder = FusePathLadder::new(t0, None);
    ladder.add_candidate(wan);
    ladder.add_candidate(lan);

    let mut seq = 0u8;
    let mut next_tx = || {
        seq = seq.wrapping_add(1);
        [seq; 12]
    };

    // Probe round orders L1 LAN first, then L2 WAN.
    let probes = ladder.begin_probe_round(t0, &mut next_tx);
    assert_eq!(probes.len(), 2);
    assert_eq!(probes[0].0, lan);
    assert_eq!(probes[1].0, wan);

    // WAN answers first -> becomes P2pDirect.
    let ch = ladder
        .on_pong(wan, probes[1].1, t0 + Duration::from_millis(35))
        .expect("switch to wan");
    assert_eq!(ch.to.kind(), FusePathKind::P2pDirect);
    assert_eq!(ch.reason, FusePathChangeReason::Pong);

    // LAN answers shortly after -> immediately upgrades to L1 LanDirect.
    let ch2 = ladder
        .on_pong(lan, probes[0].1, t0 + Duration::from_millis(40))
        .expect("upgrade to lan");
    assert_eq!(ch2.to.kind(), FusePathKind::LanDirect);
    assert_eq!(ch2.reason, FusePathChangeReason::TierUpgrade);

    // 2. Idle zero-probe keepalive (ADR-0027 §4): >= 60s without traffic stops probing.
    let t_idle = t0 + Duration::from_secs(limits::FUSE_IDLE_ZERO_PROBE_SECS + 1);
    assert!(ladder.is_idle(t_idle));
    assert!(!ladder.probe_due(t_idle));
    assert!(ladder.begin_probe_round(t_idle, &mut next_tx).is_empty());

    // Recording activity wakes probing immediately.
    ladder.record_activity(t_idle);
    assert!(!ladder.is_idle(t_idle));
    assert!(ladder.probe_due(t_idle));

    // Low Power Mode suppresses probing even right after activity.
    ladder.set_low_power(true);
    assert!(!ladder.probe_due(t_idle));
    ladder.set_low_power(false);

    // 3. Simulate FUSE_MAX_MISSED_PINGS on both direct candidates -> Offline (relay_group = None).
    let mut now = t_idle;
    for _ in 0..limits::FUSE_MAX_MISSED_PINGS {
        let _ = ladder.begin_probe_round(now, &mut next_tx);
        now += Duration::from_secs(limits::FUSE_PING_TIMEOUT_SECS + 1);
        ladder.record_activity(now);
        let _ = ladder.tick(now);
    }
    assert_eq!(*ladder.current(), FuseActivePath::Offline);

    // 4. Enable user-selected relay_group -> falls back to L3 ProxyRelay when direct fails.
    ladder.set_relay_group(Some("HK-UDP".into()));
    let ch_relay = ladder.tick(now).expect("fallback to relay");
    assert_eq!(ch_relay.reason, FusePathChangeReason::RelayFallback);
    assert_eq!(
        ch_relay.to,
        FuseActivePath::Relay {
            group: "HK-UDP".into(),
            target: wan,
            rtt_ms: None,
        }
    );
}

#[test]
fn stun_ipv6_xor_mapped_address_parses() {
    let tx_id = [0x42u8; 12];
    let cookie: u32 = 0x2112_A442;
    let ip = Ipv6Addr::new(0x2001, 0x0db8, 0x85a3, 0, 0, 0x8a2e, 0x0370, 0x7334);
    let port: u16 = 51821;

    let mut mask = [0u8; 16];
    mask[0..4].copy_from_slice(&cookie.to_be_bytes());
    mask[4..16].copy_from_slice(&tx_id);
    let raw = ip.octets();
    let mut xip = [0u8; 16];
    for i in 0..16 {
        xip[i] = raw[i] ^ mask[i];
    }
    let xport = port ^ ((cookie >> 16) as u16);

    let mut resp = Vec::new();
    resp.extend_from_slice(&0x0101u16.to_be_bytes());
    resp.extend_from_slice(&24u16.to_be_bytes());
    resp.extend_from_slice(&cookie.to_be_bytes());
    resp.extend_from_slice(&tx_id);
    resp.extend_from_slice(&0x0020u16.to_be_bytes());
    resp.extend_from_slice(&20u16.to_be_bytes());
    resp.push(0);
    resp.push(0x02); // IPv6
    resp.extend_from_slice(&xport.to_be_bytes());
    resp.extend_from_slice(&xip);

    let parsed = parse_stun_binding_response_any(&resp, &tx_id).unwrap();
    assert_eq!(parsed, SocketAddr::new(IpAddr::V6(ip), port));
}

/// Simple loopback UDP socket implementing `UdpOutboundSocket` for L3 proxy relay tests.
struct LoopbackRelaySocket {
    sock: UdpSocket,
    expected_group: String,
}

#[async_trait]
impl UdpOutboundSocket for LoopbackRelaySocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let _ = &self.expected_group;
        let TargetAddr::Ip(sa) = target else {
            return Err(EngineError::OutboundFailed(
                "relay expects IP target".into(),
            ));
        };
        Ok(self.sock.send_to(payload, *sa).await?)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let (n, from) = self.sock.recv_from(buf).await?;
        Ok((n, TargetAddr::Ip(from)))
    }
}

struct MockRelayDialer;

#[async_trait]
impl FuseRelayDialer for MockRelayDialer {
    async fn dial_udp_relay(
        &self,
        relay_group: &str,
        _target: SocketAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        Ok(Box::new(LoopbackRelaySocket {
            sock,
            expected_group: relay_group.to_string(),
        }))
    }
}

#[tokio::test]
async fn disco_hole_punching_stun_and_l3_proxy_relay_fallback_end_to_end() {
    // 1. Mock local STUN server replying with a reflexive XOR-MAPPED-ADDRESS.
    let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = stun_sock.local_addr().unwrap();
    let expected_reflexive: SocketAddr = "198.51.100.77:54321".parse().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        if let Ok((n, from)) = stun_sock.recv_from(&mut buf).await
            && n >= 20
        {
            let tx_id = &buf[8..20];
            let cookie: u32 = 0x2112_A442;
            let IpAddr::V4(v4) = expected_reflexive.ip() else {
                return;
            };
            let xport = expected_reflexive.port() ^ ((cookie >> 16) as u16);
            let xip = u32::from(v4) ^ cookie;
            let mut resp = Vec::new();
            resp.extend_from_slice(&0x0101u16.to_be_bytes());
            resp.extend_from_slice(&12u16.to_be_bytes());
            resp.extend_from_slice(&cookie.to_be_bytes());
            resp.extend_from_slice(tx_id);
            resp.extend_from_slice(&0x0020u16.to_be_bytes());
            resp.extend_from_slice(&8u16.to_be_bytes());
            resp.push(0);
            resp.push(1);
            resp.extend_from_slice(&xport.to_be_bytes());
            resp.extend_from_slice(&xip.to_be_bytes());
            let _ = stun_sock.send_to(&resp, from).await;
        }
    });

    let (c_priv, c_pub) = gen_keypair();
    let (h_priv, h_pub) = gen_keypair();
    let client = Arc::new(
        FuseUdpTransport::bind(
            "127.0.0.1:0".parse().unwrap(),
            c_priv,
            c_pub,
            Some(Arc::new(MockRelayDialer)),
        )
        .await
        .unwrap(),
    );
    let host = Arc::new(
        FuseUdpTransport::bind("127.0.0.1:0".parse().unwrap(), h_priv, h_pub, None)
            .await
            .unwrap(),
    );
    let host_addr = host.local_addr().unwrap();

    // STUN discovery succeeds against mock STUN server.
    assert_eq!(client.stun_probe(stun_addr).await, Some(expected_reflexive));

    // Spawn Host receive loop: answers Disco Ping automatically and echoes WireGuard ciphertext.
    let host_task = Arc::clone(&host);
    let host_handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut wg_received = 0usize;
        for _ in 0..4 {
            match tokio::time::timeout(Duration::from_secs(2), host_task.recv(&mut buf)).await {
                Ok(Ok(FuseInboundDatagram::DiscoPing { .. })) => {
                    // Transport already replied with encrypted Disco Pong!
                }
                Ok(Ok(FuseInboundDatagram::WireGuard { from, payload, .. })) => {
                    wg_received += 1;
                    // Echo ciphertext back to sender so Client confirms bidirectional flow.
                    let direct_reply = FuseActivePath::Direct {
                        addr: from,
                        kind: FusePathKind::LanDirect,
                        rtt_ms: Some(1),
                    };
                    let _ = host_task.send_wireguard(&direct_reply, &payload).await;
                    if wg_received >= 2 {
                        break;
                    }
                }
                _ => break,
            }
        }
        wg_received
    });

    // 2. Direct P2P / LAN hole-punching via Disco Ping/Pong.
    let t0 = Instant::now();
    let mut ladder = FusePathLadder::new(t0, Some("HK-UDP".into()));
    ladder.add_candidate_with_kind(host_addr, FusePathKind::P2pDirect);
    let tx_id = [0xAAu8; 12];
    let probes = ladder.begin_probe_round(t0, || tx_id);
    assert_eq!(probes, vec![(host_addr, tx_id)]);
    client
        .send_disco_ping(h_pub, host_addr, tx_id)
        .await
        .unwrap();

    let mut buf = [0u8; 2048];
    let dg = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    match dg {
        FuseInboundDatagram::DiscoPong {
            sender_pub,
            from,
            tx_id: got_tx,
            ..
        } => {
            assert_eq!(sender_pub, h_pub);
            assert_eq!(from, host_addr);
            assert_eq!(got_tx, tx_id);
            let ch = ladder.on_pong(from, got_tx, Instant::now()).unwrap();
            assert_eq!(ch.to.kind(), FusePathKind::P2pDirect);
        }
        other => panic!("expected DiscoPong, got {other:?}"),
    }

    // Send a WireGuard ciphertext packet over the direct P2P path and receive echo.
    let wg_msg_1 = b"wg-ciphertext-direct-1";
    client
        .send_wireguard(ladder.current(), wg_msg_1)
        .await
        .unwrap();
    let reply1 = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reply1,
        FuseInboundDatagram::WireGuard {
            from: host_addr,
            payload: wg_msg_1.to_vec(),
            via_relay: false,
        }
    );

    // 3. Simulate symmetric NAT blocking direct path -> automatic L3 ProxyRelay fallback.
    let mut now = Instant::now();
    for i in 0..limits::FUSE_MAX_MISSED_PINGS {
        let _ = ladder.begin_probe_round(now, || [i + 1; 12]);
        now += Duration::from_secs(limits::FUSE_PING_TIMEOUT_SECS + 1);
        ladder.record_activity(now);
        let _ = ladder.tick(now);
    }
    assert_eq!(ladder.current().kind(), FusePathKind::ProxyRelay);

    // Send WireGuard ciphertext over L3 ProxyRelay and receive echo via relay socket.
    let wg_msg_2 = b"wg-ciphertext-relay-2";
    client
        .send_wireguard(ladder.current(), wg_msg_2)
        .await
        .unwrap();
    let reply2 = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reply2,
        FuseInboundDatagram::WireGuard {
            from: host_addr,
            payload: wg_msg_2.to_vec(),
            via_relay: true,
        }
    );

    let host_wg_count = host_handle.await.unwrap();
    assert_eq!(host_wg_count, 2);
}

/// Loopback STUN server answering every Binding Request with the requester's
/// real source address (XOR-MAPPED-ADDRESS), like a public STUN server would.
async fn spawn_echo_stun_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            if n < 20 {
                continue;
            }
            let SocketAddr::V4(from4) = from else {
                continue;
            };
            let cookie: u32 = 0x2112_A442;
            let xport = from4.port() ^ ((cookie >> 16) as u16);
            let xip = u32::from(*from4.ip()) ^ cookie;
            let mut resp = Vec::new();
            resp.extend_from_slice(&0x0101u16.to_be_bytes());
            resp.extend_from_slice(&12u16.to_be_bytes());
            resp.extend_from_slice(&cookie.to_be_bytes());
            resp.extend_from_slice(&buf[8..20]);
            resp.extend_from_slice(&0x0020u16.to_be_bytes());
            resp.extend_from_slice(&8u16.to_be_bytes());
            resp.extend_from_slice(&[0, 1]);
            resp.extend_from_slice(&xport.to_be_bytes());
            resp.extend_from_slice(&xip.to_be_bytes());
            let _ = sock.send_to(&resp, from).await;
        }
    });
    addr
}

/// M4.16 T12: tunnels learn their own public endpoint over their own socket,
/// fall back to the next STUN server when the first stays silent, and the
/// runtime reports it over IPC v1.7 `GetFuseSelfEndpoints`.
#[tokio::test]
async fn tunnels_discover_own_public_endpoints_with_stun_fallback() {
    use aether_engine::fuse::{
        DefaultHostDialer, FuseAuthorizedPeer, FuseHostConfig, FuseHostPolicy, FuseHostServer,
        FuseRuntime, FuseStunServer,
    };
    use aether_ipc::{IpcRequest, IpcResponse};
    use aether_runtime::{FusePeerRuntime, FuseRole, FuseRuntimeConfig};
    use std::net::Ipv4Addr;

    let stun = spawn_echo_stun_server().await;
    // A bound socket that never answers: the prober must move on to `stun`.
    let silent_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent = silent_sock.local_addr().unwrap();
    let servers = vec![FuseStunServer::Addr(silent), FuseStunServer::Addr(stun)];

    let (h_priv, h_pub) = gen_keypair();
    let (c_priv, c_pub) = gen_keypair();

    // Host: its single socket's reflexive address is its own bound address here.
    let host = FuseHostServer::start(
        FuseHostConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            local_priv_key: h_priv,
            local_pub_key: h_pub,
            policy: FuseHostPolicy::new(Ipv4Addr::new(100, 127, 9, 1), false, false, &[]),
            peers: vec![FuseAuthorizedPeer {
                device_id: "phone".into(),
                display_name: "Phone".into(),
                public_key: c_pub,
                virtual_ip: Ipv4Addr::new(100, 127, 9, 2),
            }],
            stun_servers: servers.clone(),
        },
        Arc::new(DefaultHostDialer),
    )
    .await
    .unwrap();

    // Client tunnels via the runtime (as the PacketTunnel starts them).
    let rt = FuseRuntime::new();
    rt.set_stun_servers(servers);
    let cfg = FuseRuntimeConfig {
        enabled: true,
        device_id: "phone".into(),
        display_name: "Phone".into(),
        role: FuseRole::Client,
        listen_port: 0,
        virtual_ip: [100, 127, 9, 2],
        allow_lan_access: false,
        allow_exit_node: false,
        default_relay_group: None,
        peers: vec![FusePeerRuntime {
            device_id: "mac".into(),
            display_name: "Mac".into(),
            public_key: h_pub,
            virtual_ip: [100, 127, 9, 1],
            allow_lan_access: false,
            allow_exit_node: false,
            lan_cidrs: Vec::new(),
            relay_group: None,
            static_endpoints: Vec::new(),
        }],
    };
    rt.sync_config(Some(&cfg), Some(c_priv), None, None)
        .await
        .unwrap();

    // Silent server times out (1.5 s), then the 1 s reactor tick moves on.
    let deadline = Instant::now() + Duration::from_secs(8);
    let host_addr = host.local_udp_addr();
    loop {
        let host_eps = host.self_endpoints();
        let rt_eps = match rt.handle_ipc(&IpcRequest::GetFuseSelfEndpoints).await {
            Some(IpcResponse::FuseSelfEndpoints { endpoints }) => endpoints,
            other => panic!("unexpected {other:?}"),
        };
        if host_eps == vec![host_addr] && !rt_eps.is_empty() {
            assert!(rt_eps.len() <= limits::FUSE_SELF_ENDPOINTS_MAX);
            let parsed: SocketAddr = rt_eps[0].parse().unwrap();
            assert_eq!(parsed.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_ne!(parsed.port(), 0);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no STUN endpoints: host {host_eps:?} runtime {rt_eps:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    drop(silent_sock);
    host.shutdown().await;
    rt.shutdown().await;
}

/// Waits for the next Disco Ping on `t` (auto-answered with a Pong) and
/// returns its sender key, or `None` after `within`.
async fn next_disco_ping(t: &FuseUdpTransport, within: Duration) -> Option<[u8; 32]> {
    let deadline = Instant::now() + within;
    let mut buf = vec![0u8; 2048];
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        match tokio::time::timeout(left, t.recv(&mut buf)).await {
            Ok(Ok(FuseInboundDatagram::DiscoPing { sender_pub, .. })) => return Some(sender_pub),
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

/// M4.16 T13: the Host punches from its listening socket towards a peer's
/// signaled candidates as soon as they arrive (it never did before), and learns
/// the peer's endpoint from the answer; an idle Client also punches towards
/// new Host candidates instead of waiting for traffic.
#[tokio::test]
async fn host_and_idle_client_punch_towards_signaled_candidates() {
    use aether_engine::fuse::{
        DefaultHostDialer, FuseAuthorizedPeer, FuseClientPeerConfig, FuseClientTunnel,
        FuseHostConfig, FuseHostPolicy, FuseHostServer,
    };
    use std::net::Ipv4Addr;

    let (h_priv, h_pub) = gen_keypair();
    let (p_priv, p_pub) = gen_keypair();

    // "Phone" side: a bare Fuse transport standing in for the phone's socket.
    let phone = FuseUdpTransport::bind("127.0.0.1:0".parse().unwrap(), p_priv, p_pub, None)
        .await
        .unwrap();
    let phone_addr = phone.local_addr().unwrap();

    let host = FuseHostServer::start(
        FuseHostConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            local_priv_key: h_priv,
            local_pub_key: h_pub,
            policy: FuseHostPolicy::new(Ipv4Addr::new(100, 127, 8, 1), false, false, &[]),
            peers: vec![FuseAuthorizedPeer {
                device_id: "Phone".into(),
                display_name: "Phone".into(),
                public_key: p_pub,
                virtual_ip: Ipv4Addr::new(100, 127, 8, 2),
            }],
            stun_servers: vec![],
        },
        Arc::new(DefaultHostDialer),
    )
    .await
    .unwrap();

    // Without signaled candidates the Host never sends first.
    assert_eq!(
        next_disco_ping(&phone, Duration::from_millis(800)).await,
        None
    );

    // Signaling delivers the phone's endpoint: the Host punches within one burst tick.
    host.update_peer_endpoints("phone", vec![phone_addr]).await;
    assert_eq!(
        next_disco_ping(&phone, Duration::from_secs(2)).await,
        Some(h_pub)
    );

    // The phone's automatic Pong tells the Host where the phone is.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let st = host.status().await.unwrap();
        if st.first().and_then(|s| s.endpoint.clone()) == Some(phone_addr.to_string()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "host never learned endpoint: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    host.shutdown().await;

    // Client side: no traffic at all (idle), then new Host candidates arrive.
    let (m_priv, m_pub) = gen_keypair();
    let mac = FuseUdpTransport::bind("127.0.0.1:0".parse().unwrap(), m_priv, m_pub, None)
        .await
        .unwrap();
    let mac_addr = mac.local_addr().unwrap();
    let client = FuseClientTunnel::start(
        FuseClientPeerConfig {
            device_id: "mac".into(),
            display_name: "Mac".into(),
            local_priv_key: p_priv,
            local_pub_key: p_pub,
            local_virtual_ip: Ipv4Addr::new(100, 127, 8, 2),
            peer_pub_key: m_pub,
            peer_virtual_ip: Ipv4Addr::new(100, 127, 8, 1),
            initial_endpoints: vec![],
            relay_group: None,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            stun_servers: vec![],
        },
        None,
    )
    .await
    .unwrap();
    // Let the start-up burst (no candidates yet) pass the idle check window.
    tokio::time::sleep(Duration::from_millis(300)).await;
    client.update_endpoints(vec![], vec![mac_addr]).await;
    assert_eq!(
        next_disco_ping(&mac, Duration::from_secs(2)).await,
        Some(p_pub)
    );
}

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

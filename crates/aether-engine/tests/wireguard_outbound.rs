//! End-to-end `WireGuardOutbound` TCP (`smoltcp` over `boringtun`) & UDP loopback test (M2e T2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::tun::{
    IP_PROTO_TCP, IP_PROTO_UDP, TunTcpStack, build_ipv4_udp_packet, parse_ip_meta,
    parse_udp_datagram,
};
use aether_engine::wireguard::{WireGuardConfig, WireGuardOutbound, WireGuardTunnel};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

#[tokio::test]
async fn wireguard_outbound_tcp_and_udp_end_to_end() {
    let client_priv = [0x41u8; 32];
    let server_priv = [0x52u8; 32];
    let client_pub = *PublicKey::from(&StaticSecret::from(client_priv)).as_bytes();
    let server_pub = *PublicKey::from(&StaticSecret::from(server_priv)).as_bytes();

    let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();

    let server_cfg = WireGuardConfig {
        private_key: server_priv,
        peer_public_key: client_pub,
        preshared_key: None,
        local_ipv4: Ipv4Addr::new(10, 0, 0, 1),
        local_ipv6: None,
        mtu: 1280,
        reserved: [0, 0, 0],
    };
    let client_cfg = WireGuardConfig {
        private_key: client_priv,
        peer_public_key: server_pub,
        preshared_key: None,
        local_ipv4: Ipv4Addr::new(10, 0, 0, 2),
        local_ipv6: None,
        mtu: 1280,
        reserved: [0, 0, 0],
    };

    let mut server_wg = WireGuardTunnel::new(&server_cfg, server_udp, server_addr).unwrap();

    // Local WireGuard peer with smoltcp TCP echo + IPv4 UDP echo.
    let server_task = tokio::spawn(async move {
        let start = Instant::now();
        let mut tcp_stack = TunTcpStack::new(1280, false);
        let mut active_handle = None;
        let mut ip_buf = vec![0u8; 4096];
        let mut tick = tokio::time::interval(Duration::from_millis(5));
        let deadline = start + Duration::from_secs(5);
        let mut tcp_echoed = false;
        let mut udp_echoed = false;

        while Instant::now() < deadline && !(tcp_echoed && udp_echoed) {
            tokio::select! {
                res = server_wg.recv_ip_packet(&mut ip_buf) => {
                    if let Ok(Some(n)) = res {
                        let pkt = &ip_buf[..n];
                        if let Some(meta) = parse_ip_meta(pkt) {
                            match meta.proto {
                                IP_PROTO_UDP => {
                                    if let Some((SocketAddr::V4(src), SocketAddr::V4(dst), payload)) = parse_udp_datagram(pkt) {
                                        let reply = build_ipv4_udp_packet(dst, src, payload).unwrap();
                                        server_wg.send_ip_packet(&reply).await.unwrap();
                                        udp_echoed = true;
                                    }
                                }
                                IP_PROTO_TCP => {
                                    tcp_stack.inject_packet(pkt.to_vec());
                                    if let Some(flow) = tcp_stack.next_accepted() {
                                        active_handle = Some(flow.handle);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ = tick.tick() => {}
            }

            for out_pkt in tcp_stack.poll(start.elapsed().as_millis() as i64) {
                server_wg.send_ip_packet(&out_pkt).await.unwrap();
            }
            if let Some(h) = active_handle {
                let mut tmp = [0u8; 1024];
                let n = tcp_stack.recv_tcp(h, &mut tmp);
                if n > 0 {
                    let _ = tcp_stack.send_tcp(h, &tmp[..n]);
                    tcp_echoed = true;
                }
            }
            for out_pkt in tcp_stack.poll(start.elapsed().as_millis() as i64) {
                server_wg.send_ip_packet(&out_pkt).await.unwrap();
            }
        }
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            for out_pkt in tcp_stack.poll(start.elapsed().as_millis() as i64) {
                let _ = server_wg.send_ip_packet(&out_pkt).await;
            }
        }
    });

    let wg_outbound = WireGuardOutbound::new(
        "wg-test".into(),
        TargetAddr::Ip(server_addr),
        client_cfg,
        None,
    );

    // 1. UDP roundtrip over WireGuardOutbound
    let udp_target = TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(10, 0, 0, 1),
        5353,
    )));
    let udp = wg_outbound.dial_udp(&udp_target).await.unwrap();
    udp.send_to(b"wg-outbound-udp", &udp_target).await.unwrap();
    let mut ubuf = [0u8; 64];
    let (un, _) = tokio::time::timeout(Duration::from_secs(3), udp.recv_from(&mut ubuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ubuf[..un], b"wg-outbound-udp");

    // 2. TCP roundtrip over WireGuardOutbound (smoltcp over boringtun)
    let tcp_target = TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(10, 0, 0, 1),
        8080,
    )));
    let mut tcp = wg_outbound.dial_tcp(&tcp_target, None).await.unwrap();
    tcp.write_all(b"wg-outbound-tcp").await.unwrap();
    tcp.flush().await.unwrap();
    let mut tbuf = [0u8; 64];
    let tn = tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut tbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tbuf[..tn], b"wg-outbound-tcp");

    server_task.await.unwrap();
}

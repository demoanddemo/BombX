//! WireGuard (`boringtun`) Noise_IK handshake & bidirectional IP packet loopback test (M2e T1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use aether_engine::tun::{build_ipv4_udp_packet, parse_udp_datagram};
use aether_engine::wireguard::{WireGuardConfig, WireGuardTunnel};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;

#[tokio::test]
async fn wireguard_noise_ik_handshake_and_ipv4_roundtrip_with_psk_and_reserved() {
    let client_priv = [0x11u8; 32];
    let server_priv = [0x22u8; 32];
    let client_pub = *PublicKey::from(&StaticSecret::from(client_priv)).as_bytes();
    let server_pub = *PublicKey::from(&StaticSecret::from(server_priv)).as_bytes();
    let psk = Some([0x33u8; 32]);
    let reserved = [0x0a, 0x0b, 0x0c];

    let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_udp.local_addr().unwrap();

    let server_cfg = WireGuardConfig {
        private_key: server_priv,
        peer_public_key: client_pub,
        preshared_key: psk,
        local_ipv4: Ipv4Addr::new(10, 0, 0, 1),
        local_ipv6: None,
        mtu: 1280,
        reserved,
    };
    let client_cfg = WireGuardConfig {
        private_key: client_priv,
        peer_public_key: server_pub,
        preshared_key: psk,
        local_ipv4: Ipv4Addr::new(10, 0, 0, 2),
        local_ipv6: None,
        mtu: 1280,
        reserved,
    };

    let mut server = WireGuardTunnel::new(&server_cfg, server_udp, client_addr).unwrap();
    let mut client = WireGuardTunnel::new(&client_cfg, client_udp, server_addr).unwrap();

    let server_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            if let Some(n) = server.recv_ip_packet(&mut buf).await.unwrap() {
                let (src, dst, payload) = parse_udp_datagram(&buf[..n]).unwrap();
                assert_eq!(payload, b"hello-wireguard-boringtun");
                let (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) = (src, dst) else {
                    panic!("expected IPv4");
                };
                let reply = build_ipv4_udp_packet(dst_v4, src_v4, b"echo-from-wg-peer").unwrap();
                server.send_ip_packet(&reply).await.unwrap();
                break;
            }
        }
    });

    // Trigger handshake + send IPv4 UDP packet.
    let pkt = build_ipv4_udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40000),
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 5353),
        b"hello-wireguard-boringtun",
    )
    .unwrap();
    client.send_ip_packet(&pkt).await.unwrap();

    // Receive handshake response (completes session and flushes queued IPv4 packet),
    // then receive the server's decrypted IPv4 echo reply.
    let mut rbuf = vec![0u8; 2048];
    let reply_len = loop {
        if let Some(n) = client.recv_ip_packet(&mut rbuf).await.unwrap() {
            break n;
        }
    };
    let (_, _, payload) = parse_udp_datagram(&rbuf[..reply_len]).unwrap();
    assert_eq!(payload, b"echo-from-wg-peer");

    server_task.await.unwrap();
}

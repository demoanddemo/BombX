#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use aether_engine::limits;
use aether_engine::tun::{
    TunTcpStack, UdpNatKey, UdpNatTable, VirtualIpDevice, build_ipv4_udp_packet, parse_udp_datagram,
};
use aether_ipc::PressureLevel;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};

#[test]
fn udp_nat_enforces_lru_capacity_idle_eviction_and_network_change_clear() {
    let mut nat = UdpNatTable::<u32>::with_limits(2, Duration::from_secs(60));
    let t0 = Instant::now();
    let k1 = UdpNatKey {
        src: "172.19.0.2:10001".parse().unwrap(),
        dst: "1.1.1.1:53".parse().unwrap(),
    };
    let k2 = UdpNatKey {
        src: "172.19.0.2:10002".parse().unwrap(),
        dst: "8.8.8.8:53".parse().unwrap(),
    };
    let k3 = UdpNatKey {
        src: "172.19.0.2:10003".parse().unwrap(),
        dst: "9.9.9.9:53".parse().unwrap(),
    };

    *nat.get_or_insert_with(k1, t0, || 1) = 10;
    *nat.get_or_insert_with(k2, t0, || 2) = 20;
    // Touch k1 so k2 becomes LRU.
    assert_eq!(
        nat.get_mut(&k1, t0 + Duration::from_secs(10)),
        Some(&mut 10)
    );

    // Inserting k3 evicts k2.
    nat.get_or_insert_with(k3, t0 + Duration::from_secs(20), || 30);
    assert_eq!(nat.len(), 2);
    assert!(nat.get_mut(&k2, t0 + Duration::from_secs(20)).is_none());

    // Evict entries idle > 60s (k1 was active at +10s, k3 at +20s -> at +75s k1 expires).
    let evicted = nat.evict_idle(t0 + Duration::from_secs(75));
    assert_eq!(evicted, 1);
    assert_eq!(nat.len(), 1);

    // Network change clears all entries.
    nat.clear();
    assert!(nat.is_empty());
}

#[test]
fn ipv4_udp_packet_build_and_parse_roundtrip() {
    let src = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53);
    let dst = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 54321);
    let pkt = build_ipv4_udp_packet(src, dst, b"hello-dns").expect("build udp pkt");
    let (p_src, p_dst, payload) = parse_udp_datagram(&pkt).expect("parse udp pkt");
    assert_eq!(p_src, SocketAddr::V4(src));
    assert_eq!(p_dst, SocketAddr::V4(dst));
    assert_eq!(payload, b"hello-dns");
}

#[test]
fn smoltcp_tun_stack_completes_tcp_handshake_data_transfer_and_pressure_shrink() {
    let mut stack = TunTcpStack::new(1500, false);
    assert_eq!(stack.current_tcp_buffer_size(), limits::TCP_BUFFER_DEFAULT);

    // IPv6 packet MUST be dropped when ipv6_enabled == false.
    let mut fake_v6 = vec![0u8; 40];
    fake_v6[0] = 0x60; // IPv6
    fake_v6[6] = 6; // TCP
    assert!(!stack.inject_packet(fake_v6));

    // Switch to Critical pressure -> new TCP sockets use TCP_BUFFER_CONSTRAINED (16 KiB).
    stack.set_memory_pressure(PressureLevel::Critical);
    assert_eq!(
        stack.current_tcp_buffer_size(),
        limits::TCP_BUFFER_CONSTRAINED
    );

    // Create a virtual client smoltcp stack to drive a real TCP 3-way handshake + payload exchange.
    let mut client_dev = VirtualIpDevice::new(1500);
    let mut client_cfg = Config::new(HardwareAddress::Ip);
    client_cfg.random_seed = 0xC11E_2026;
    let mut client_iface = Interface::new(client_cfg, &mut client_dev, SmolInstant::from_millis(0));
    client_iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(172, 19, 0, 2)),
            30,
        ));
    });
    let _ = client_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(172, 19, 0, 1));

    let mut client_sockets = SocketSet::new(Vec::new());
    let client_sock = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 4096]),
        TcpSocketBuffer::new(vec![0u8; 4096]),
    );
    let client_handle = client_sockets.add(client_sock);
    client_sockets
        .get_mut::<TcpSocket<'static>>(client_handle)
        .connect(
            client_iface.context(),
            (IpAddress::Ipv4(Ipv4Address::new(93, 184, 216, 34)), 80),
            40001,
        )
        .expect("client connect");

    let mut server_handle = None;
    let mut server_received = Vec::new();
    let mut client_received = Vec::new();
    let mut sent_req = false;
    let mut sent_resp = false;

    for step in 0..20i64 {
        let now = step * 10;
        let _ = client_iface.poll(
            SmolInstant::from_millis(now),
            &mut client_dev,
            &mut client_sockets,
        );
        for pkt in client_dev.drain_tx() {
            assert!(stack.inject_packet(pkt));
        }

        let out_pkts = stack.poll(now);
        for pkt in out_pkts {
            client_dev.push_rx(pkt);
        }

        if let Some(flow) = stack.next_accepted() {
            assert_eq!(flow.buffer_size, limits::TCP_BUFFER_CONSTRAINED);
            server_handle = Some(flow.handle);
        }

        // Client sends "GET /" once established.
        let cs = client_sockets.get_mut::<TcpSocket<'static>>(client_handle);
        if cs.may_send() && !sent_req {
            cs.send_slice(b"GET /").unwrap();
            sent_req = true;
        }
        if cs.can_recv() {
            let mut buf = [0u8; 64];
            let n = cs.recv_slice(&mut buf).unwrap();
            client_received.extend_from_slice(&buf[..n]);
        }

        // Server receives "GET /" and replies "200 OK".
        if let Some(sh) = server_handle {
            let mut buf = [0u8; 64];
            let n = stack.recv_tcp(sh, &mut buf);
            if n > 0 {
                server_received.extend_from_slice(&buf[..n]);
            }
            if server_received == b"GET /" && !sent_resp {
                stack.send_tcp(sh, b"200 OK");
                sent_resp = true;
            }
        }

        if client_received == b"200 OK" {
            break;
        }
    }

    assert_eq!(server_received, b"GET /");
    assert_eq!(client_received, b"200 OK");
}

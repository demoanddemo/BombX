//! Deterministic end-to-end tests for `aether_engine::tun::run_tun_pump`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_engine::dns::{QTYPE_A, build_query, extract_answer_ips, is_fake_ip};
use aether_engine::tun::pump::build_test_dns_udp_packet;
use aether_engine::tun::{TunTcpStack, parse_udp_datagram, run_tun_pump};
use aether_engine::{GenerationStore, SelectionStore};
use aether_ipc::server::TelemetryHub;
use tokio::sync::{mpsc, oneshot};

#[tokio::test]
async fn tun_pump_answers_fake_ip_dns_queries_immediately() {
    let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(32);
    let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(32);
    let (stop_tx, stop_rx) = oneshot::channel();

    let tcp_stack = Arc::new(Mutex::new(TunTcpStack::new(1500, false)));
    let generations = Arc::new(GenerationStore::new());
    let selections = Arc::new(SelectionStore::new());
    let telemetry_hub = Arc::new(TelemetryHub::new());

    let pump_task = tokio::spawn(run_tun_pump(
        rx_in,
        tx_out,
        tcp_stack,
        generations,
        selections,
        telemetry_hub,
        stop_rx,
    ));

    let dns_query = build_query(0x1234, "example.com", QTYPE_A).unwrap();
    let src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 54321);
    let dst = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 53);
    let pkt = build_test_dns_udp_packet(src, dst, &dns_query).unwrap();

    tx_in.send(pkt).await.unwrap();

    let reply_pkt = tokio::time::timeout(Duration::from_secs(2), rx_out.recv())
        .await
        .unwrap()
        .unwrap();
    let (reply_src, reply_dst, reply_payload) = parse_udp_datagram(&reply_pkt).unwrap();
    assert_eq!(reply_src, std::net::SocketAddr::V4(dst));
    assert_eq!(reply_dst, std::net::SocketAddr::V4(src));

    let ips = extract_answer_ips(reply_payload);
    assert_eq!(ips.len(), 1);
    assert!(
        is_fake_ip(ips[0]),
        "expected Fake-IP in 198.18.0.0/15, got {}",
        ips[0]
    );

    let _ = stop_tx.send(());
    let _ = pump_task.await;
}

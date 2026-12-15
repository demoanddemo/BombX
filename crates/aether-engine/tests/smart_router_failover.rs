//! Deterministic Smart Router failover & power-saving tests (M3 T1, MILESTONES M3 [A]).
//!
//! Verifies:
//! 1. After primary node fails, new connections switch to secondary within
//!    `failover_switch_ms_max` (2000 ms) while existing connections stay alive.
//! 2. Score-lead switching requires >= 12 points for 2 consecutive probe cycles.
//! 3. Power-saving rules pause active probing on screen-off, low-power mode, or 5m idle.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aether_engine::EngineError;
use aether_engine::outbound::{
    BoxedStream, Outbound, OutboundRegistry, TargetAddr, UdpOutboundSocket,
};
use aether_engine::smart_router::{IDLE_PAUSE_DURATION, SmartRouter, SwitchReason};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct MockEchoOutbound {
    id: String,
    healthy: Arc<AtomicBool>,
}

#[async_trait]
impl Outbound for MockEchoOutbound {
    fn id(&self) -> &str {
        &self.id
    }

    async fn dial_tcp(
        &self,
        _target: &TargetAddr,
        _via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        if !self.healthy.load(Ordering::Relaxed) {
            return Err(EngineError::OutboundFailed(format!(
                "mock node '{}' down",
                self.id
            )));
        }
        let (client, mut server) = tokio::io::duplex(4096);
        let tag = self.id.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok(n) = server.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let mut reply = format!("{tag}:").into_bytes();
                reply.extend_from_slice(&buf[..n]);
                if server.write_all(&reply).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(client))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::OutboundFailed("mock udp unused".into()))
    }
}

#[tokio::test]
async fn smart_router_failover_switches_new_connections_under_budget_without_breaking_existing() {
    let now = Instant::now();
    let primary_healthy = Arc::new(AtomicBool::new(true));
    let secondary_healthy = Arc::new(AtomicBool::new(true));

    let mut reg = OutboundRegistry::new();
    reg.register(Arc::new(MockEchoOutbound {
        id: "node-primary".into(),
        healthy: Arc::clone(&primary_healthy),
    }));
    reg.register(Arc::new(MockEchoOutbound {
        id: "node-secondary".into(),
        healthy: Arc::clone(&secondary_healthy),
    }));

    let mut router = SmartRouter::new(vec!["node-primary".into(), "node-secondary".into()], now);
    // Seed both nodes as healthy initially.
    for _ in 0..3 {
        router.record_probe("node-primary", true, Some(120));
        router.record_probe("node-secondary", true, Some(180));
    }
    assert_eq!(router.active_node(), Some("node-primary"));

    // 1. Open an existing connection through primary.
    let target = TargetAddr::Domain("example.com".into(), 443);
    let (mut existing_conn, _) = reg
        .dial_tcp_with_detour(router.active_node().unwrap(), &target)
        .await
        .unwrap();
    existing_conn.write_all(b"before").await.unwrap();
    let mut buf = [0u8; 64];
    let n = existing_conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"node-primary:before");

    // 2. Primary node fails for new connections -> measure failover latency.
    primary_healthy.store(false, Ordering::Relaxed);
    let failover_start = Instant::now();
    let mut switched_event = None;
    for _ in 0..3 {
        let active_id = router.active_node().unwrap().to_string();
        let res = reg.dial_tcp_with_detour(&active_id, &target).await;
        assert!(res.is_err());
        if let Some(ev) = router.record_real_connection(&active_id, false, None) {
            switched_event = Some(ev);
        }
    }
    let failover_elapsed = failover_start.elapsed();
    let ev = switched_event.expect("expected immediate failover after 3 consecutive failures");
    assert_eq!(ev.from.as_deref(), Some("node-primary"));
    assert_eq!(ev.to, "node-secondary");
    assert_eq!(ev.reason, SwitchReason::ConsecutiveFailures);
    // Budget check: budgets.toml failover_switch_ms_max = 2000 ms.
    assert!(
        failover_elapsed < Duration::from_millis(2000),
        "failover took {failover_elapsed:?} >= 2000ms"
    );

    // 3. New connection goes through secondary node.
    let (mut new_conn, _) = reg
        .dial_tcp_with_detour(router.active_node().unwrap(), &target)
        .await
        .unwrap();
    new_conn.write_all(b"after").await.unwrap();
    let n2 = new_conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n2], b"node-secondary:after");

    // 4. Existing connection on primary is NOT reset and keeps working.
    existing_conn.write_all(b"still-alive").await.unwrap();
    let n3 = existing_conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n3], b"node-primary:still-alive");
}

#[test]
fn smart_router_score_lead_requires_two_cycles_and_respects_power_saving() {
    let start = Instant::now();
    let mut router = SmartRouter::new(vec!["slow".into(), "fast".into()], start);

    // Make `fast` clearly better (>= 12 points ahead of `slow`).
    for _ in 0..5 {
        router.record_probe("slow", true, Some(850));
        router.record_probe("fast", true, Some(100));
    }

    // Cycle 1: leads >= 12 points, but streak = 1 -> must NOT switch yet.
    assert!(router.evaluate_probe_cycle().is_none());
    assert_eq!(router.active_node(), Some("slow"));

    // Cycle 2: streak = 2 -> switches to `fast`.
    let ev = router
        .evaluate_probe_cycle()
        .expect("should switch on 2nd consecutive leading cycle");
    assert_eq!(ev.to, "fast");
    assert_eq!(ev.reason, SwitchReason::ScoreLead);
    assert_eq!(router.active_node(), Some("fast"));

    // Power-saving rules (SPEC §5.3.4).
    assert!(router.should_active_probe(start + Duration::from_secs(10)));
    assert!(!router.should_active_probe(start + IDLE_PAUSE_DURATION));

    router.note_traffic(start + IDLE_PAUSE_DURATION);
    assert!(router.should_active_probe(start + IDLE_PAUSE_DURATION + Duration::from_secs(1)));

    router.set_power_state(false, false); // screen off
    assert!(!router.should_active_probe(start + IDLE_PAUSE_DURATION + Duration::from_secs(2)));

    router.set_power_state(true, true); // low power mode
    assert!(!router.should_active_probe(start + IDLE_PAUSE_DURATION + Duration::from_secs(2)));

    router.set_power_state(true, false);
    assert!(router.should_active_probe(start + IDLE_PAUSE_DURATION + Duration::from_secs(2)));
}

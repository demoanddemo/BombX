//! M4.14 T8: Tailscale direct-path choice (ADR-0021) — lowest RTT, debounced
//! switching, fallback to DERP on missed pings or silence, IPv6 candidates,
//! the candidate cap, network changes, and the status fields.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use aether_engine::limits;
use aether_engine::tailscale::path::{ChangeReason, PathSelector};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn id(n: u8) -> [u8; 12] {
    [n; 12]
}

/// Pings every candidate at `t` and answers each after its RTT (`None` = no pong).
/// Returns the changes, in order.
fn round(
    sel: &mut PathSelector,
    t: Instant,
    rtts: &[(SocketAddr, Option<u64>)],
    seq: &mut u8,
) -> Vec<(Option<SocketAddr>, ChangeReason)> {
    let mut out = Vec::new();
    let (targets, ch) = sel.begin_probe(t);
    if let Some(c) = ch {
        out.push((c.to, c.reason));
    }
    let mut pongs = Vec::new();
    for target in targets {
        *seq = seq.wrapping_add(1);
        sel.record_ping(target, id(*seq), t);
        if let Some((_, Some(ms))) = rtts.iter().find(|(a, _)| *a == target) {
            pongs.push((*ms, id(*seq)));
        }
    }
    pongs.sort();
    for (ms, tx) in pongs {
        if let Some(c) = sel.on_pong(tx, t + Duration::from_millis(ms)) {
            out.push((c.to, c.reason));
        }
    }
    out
}

fn every(n: u64) -> Duration {
    Duration::from_secs(limits::TS_PROBE_INTERVAL_SECS * n)
}

#[test]
fn starts_on_derp_and_takes_the_first_pong() {
    let mut sel = PathSelector::new();
    assert_eq!(sel.current(), None);
    assert_eq!(sel.status().path, "derp");
    assert_eq!(sel.status().last_change_reason, "start");

    let lan = addr("192.168.1.20:41641");
    let wan = addr("203.0.113.5:41641");
    sel.add_candidate(wan);
    sel.add_candidate(lan);
    let t0 = Instant::now();
    assert!(sel.probe_due(t0));
    let mut seq = 0;
    let ch = round(&mut sel, t0, &[(wan, Some(40)), (lan, Some(3))], &mut seq);
    // The LAN pong arrives first.
    assert_eq!(ch, vec![(Some(lan), ChangeReason::Pong)]);
    let st = sel.status();
    assert_eq!(st.path, "direct");
    assert_eq!(st.endpoint.as_deref(), Some("192.168.1.20:41641"));
    assert_eq!(st.rtt_ms, Some(3));
    assert!(!sel.probe_due(t0 + Duration::from_secs(1)));
    assert!(sel.probe_due(t0 + every(1)));
}

#[test]
fn switches_only_when_clearly_faster_twice_in_a_row() {
    let mut sel = PathSelector::new();
    let a = addr("203.0.113.5:41641");
    let b = addr("[2001:db8::5]:41641");
    sel.add_candidate(a);
    let t0 = Instant::now();
    let mut seq = 0;
    round(&mut sel, t0, &[(a, Some(50))], &mut seq);
    assert_eq!(sel.current(), Some(a));

    sel.add_candidate(b);
    // 10% faster: not enough.
    let ch = round(
        &mut sel,
        t0 + every(1),
        &[(a, Some(50)), (b, Some(45))],
        &mut seq,
    );
    assert!(ch.is_empty());
    // 40% faster once: still not enough.
    let ch = round(
        &mut sel,
        t0 + every(2),
        &[(a, Some(50)), (b, Some(30))],
        &mut seq,
    );
    assert!(ch.is_empty());
    // A slower probe in between resets the streak.
    let ch = round(
        &mut sel,
        t0 + every(3),
        &[(a, Some(50)), (b, Some(48))],
        &mut seq,
    );
    assert!(ch.is_empty());
    let ch = round(
        &mut sel,
        t0 + every(4),
        &[(a, Some(50)), (b, Some(30))],
        &mut seq,
    );
    assert!(ch.is_empty());
    // Second faster probe in a row: switch to the IPv6 path.
    let ch = round(
        &mut sel,
        t0 + every(5),
        &[(a, Some(50)), (b, Some(30))],
        &mut seq,
    );
    assert_eq!(ch, vec![(Some(b), ChangeReason::Faster)]);
    assert_eq!(
        sel.status().endpoint.as_deref(),
        Some("[2001:db8::5]:41641")
    );
}

#[test]
fn missed_pings_fall_back_to_derp() {
    let mut sel = PathSelector::new();
    let a = addr("203.0.113.5:41641");
    sel.add_candidate(a);
    let t0 = Instant::now();
    let mut seq = 0;
    round(&mut sel, t0, &[(a, Some(20))], &mut seq);
    assert_eq!(sel.current(), Some(a));

    // Inbound WireGuard keeps the path from going idle meanwhile.
    let mut changes = Vec::new();
    for n in 1..=u64::from(limits::TS_MAX_MISSED_PINGS) + 1 {
        let t = t0 + every(n);
        sel.on_inbound(a, t);
        changes.extend(round(&mut sel, t, &[(a, None)], &mut seq));
    }
    assert_eq!(changes, vec![(None, ChangeReason::MissedPings)]);
    assert_eq!(sel.status().path, "derp");
    assert_eq!(sel.status().last_change_reason, "missed-pings");

    // It answers again: direct again.
    let t = t0 + every(10);
    let ch = round(&mut sel, t, &[(a, Some(20))], &mut seq);
    assert_eq!(ch, vec![(Some(a), ChangeReason::Pong)]);
}

#[test]
fn silence_falls_back_to_derp() {
    let mut sel = PathSelector::new();
    let a = addr("203.0.113.5:41641");
    sel.add_candidate(a);
    let t0 = Instant::now();
    let mut seq = 0;
    round(&mut sel, t0, &[(a, Some(20))], &mut seq);
    assert!(sel.check_idle(t0 + Duration::from_secs(5)).is_none());
    sel.on_inbound(a, t0 + Duration::from_secs(10));
    assert!(sel.check_idle(t0 + Duration::from_secs(25)).is_none());
    let ch = sel
        .check_idle(t0 + Duration::from_secs(10 + limits::TS_DIRECT_IDLE_SECS))
        .unwrap();
    assert_eq!(
        (ch.from, ch.to, ch.reason),
        (Some(a), None, ChangeReason::Idle)
    );
}

#[test]
fn the_peer_reaching_us_first_makes_the_path_direct() {
    let mut sel = PathSelector::new();
    let src = addr("198.51.100.7:50000");
    let t0 = Instant::now();
    let ch = sel.on_inbound(src, t0).unwrap();
    assert_eq!((ch.to, ch.reason), (Some(src), ChangeReason::Inbound));
    assert_eq!(sel.candidates(), vec![src]);
    assert!(sel.on_inbound(src, t0).is_none(), "no change twice");
}

#[test]
fn network_change_starts_over_on_derp() {
    let mut sel = PathSelector::new();
    let a = addr("203.0.113.5:41641");
    sel.add_candidate(a);
    let t0 = Instant::now();
    let mut seq = 0;
    round(&mut sel, t0, &[(a, Some(20))], &mut seq);
    let ch = sel.reset().unwrap();
    assert_eq!((ch.to, ch.reason), (None, ChangeReason::NetworkChange));
    assert!(sel.probe_due(t0), "probe again at once");
    assert_eq!(sel.status().rtt_ms, None);
    assert!(sel.reset().is_none(), "already on DERP: nothing to report");
    // Measurements were forgotten: the old tx id no longer counts.
    assert!(sel.on_pong(id(1), t0).is_none());
}

#[test]
fn candidates_are_capped_and_cleaned() {
    let mut sel = PathSelector::new();
    sel.add_candidate(addr("0.0.0.0:41641"));
    sel.add_candidate(addr("203.0.113.5:0"));
    assert!(sel.candidates().is_empty(), "unspecified address or port 0");

    let first = addr("203.0.113.1:1000");
    sel.add_candidate(first);
    let t0 = Instant::now();
    let mut seq = 0;
    round(&mut sel, t0, &[(first, Some(10))], &mut seq);
    for i in 0..40u16 {
        sel.add_candidate(SocketAddr::from(([198, 51, 100, 1], 2000 + i)));
    }
    let c = sel.candidates();
    assert_eq!(c.len(), limits::TS_MAX_CANDIDATES);
    assert!(c.contains(&first), "the current path is never dropped");
    sel.add_candidate(first);
    assert_eq!(
        sel.candidates().len(),
        limits::TS_MAX_CANDIDATES,
        "deduplicated"
    );
}

#[test]
fn status_snapshot_carries_paths() {
    use aether_engine::tailscale::build_status_snapshot_with_paths;
    use aether_engine::tailscale::control::{TailscaleMapState, TailscalePeer};

    let mut map = TailscaleMapState::default();
    map.peers.push(TailscalePeer {
        name: "home".to_string(),
        node_pubkey: [7; 32],
        addresses: vec!["100.64.0.9/32".to_string()],
        ..TailscalePeer::default()
    });
    map.peers.push(TailscalePeer {
        name: "office".to_string(),
        node_pubkey: [8; 32],
        ..TailscalePeer::default()
    });
    let mut sel = PathSelector::new();
    sel.on_inbound(addr("192.168.1.9:41641"), Instant::now());
    let mut paths = HashMap::new();
    paths.insert([7u8; 32], sel.status());
    let snap = build_status_snapshot_with_paths(&map, None, &paths);
    assert_eq!(snap.peers[0].path, "direct");
    assert_eq!(snap.peers[0].endpoint.as_deref(), Some("192.168.1.9:41641"));
    assert_eq!(snap.peers[0].last_change_reason, "inbound");
    assert_eq!(snap.peers[1].path, "", "no tunnel to that peer");
    let json = serde_json::to_string(&snap).unwrap();
    assert!(json.contains("\"rtt_ms\""));
}

//! Smart routing scenarios 1-8 and acceptance criteria A1-A6 on the
//! in-process fault-injection bench (docs/prd/smart-routing.md, Q15 a).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use aether_engine::limits;
use aether_engine::smart::core::ProbeKind;
use aether_engine::smart::testkit::{SimOutcome, SmartBench};
use aether_engine::smart::{FailPhase, Health, NetKind, PinMode, SmartConfig, SmartPin};

fn ok(connect_ms: u32, ttfb_ms: u32) -> SimOutcome {
    SimOutcome::Ok {
        connect_ms,
        ttfb_ms,
    }
}

fn refused() -> SimOutcome {
    SimOutcome::Fail {
        phase: FailPhase::Connect,
        after_ms: 30,
    }
}

/// Deterministic pseudo-random numbers.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

#[test]
fn scenario1_a1_node_dies_mid_session() {
    let dead_after = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    let d = dead_after.clone();
    let mut b = SmartBench::new(
        "g",
        &["a", "b", "c"],
        SmartConfig::default(),
        Box::new(move |node, _site, now| match node {
            "a" if now >= d.load(std::sync::atomic::Ordering::Relaxed) => refused(),
            "a" => ok(40, 60),
            "b" => ok(80, 80),
            _ => ok(120, 120),
        }),
    );
    for _ in 0..20 {
        let r = b.request("g", "www.github.com");
        assert!(r.ok);
        b.advance(1000);
    }
    assert_eq!(b.request("g", "github.com").node, "a");
    dead_after.store(b.now(), std::sync::atomic::Ordering::Relaxed);
    let r = b.request("g", "github.com");
    assert!(r.ok, "the failed connection is retried on another node");
    assert_ne!(r.node, "a");
    b.advance(500);
    let r = b.request("g", "github.com");
    assert_ne!(
        r.first_choice, "a",
        "A1: the next new connection goes to a working node"
    );
    assert_eq!(r.attempts, 1);
}

#[test]
fn a2_handshake_failure_retried_within_budget() {
    let mut b = SmartBench::new(
        "g",
        &["a", "b", "c"],
        SmartConfig::default(),
        Box::new(|node, _site, _now| match node {
            "a" => SimOutcome::Fail {
                phase: FailPhase::Handshake,
                after_ms: 400,
            },
            "b" => SimOutcome::BlackHole,
            _ => ok(100, 100),
        }),
    );
    let r = b.request("g", "example.com");
    assert!(r.ok);
    assert_eq!(r.node, "c");
    assert!(r.attempts <= 1 + usize::from(limits::SMART_MAX_RETRIES));
    assert!(
        r.elapsed_ms <= 2 * limits::SMART_CONNECT_TIMEOUT_MAX_MS,
        "total {} ms within 2 x connect timeout",
        r.elapsed_ms
    );
}

#[test]
fn a3_thirty_percent_dead_keeps_99_percent_success() {
    let mut rng = Lcg(42);
    let nodes: Vec<String> = (0..20).map(|i| format!("n{i}")).collect();
    let mut dead = std::collections::HashSet::new();
    while dead.len() < 6 {
        dead.insert(format!("n{}", rng.next() % 20));
    }
    let lat: Vec<u32> = (0..20).map(|_| 40 + (rng.next() % 300) as u32).collect();
    let dead2 = dead.clone();
    let refs: Vec<&str> = nodes.iter().map(String::as_str).collect();
    let mut b = SmartBench::new(
        "g",
        &refs,
        SmartConfig::default(),
        Box::new(move |node, _site, _now| {
            if dead2.contains(node) {
                if node.len() % 2 == 0 {
                    refused()
                } else {
                    SimOutcome::BlackHole
                }
            } else {
                let i: usize = node[1..].parse().unwrap();
                ok(lat[i], lat[i])
            }
        }),
    );
    let mut okc = 0;
    let total = 2000;
    for i in 0..total {
        let site = format!("site{}.com", rng.next() % 200);
        let r = b.request("g", &site);
        if r.ok {
            okc += 1;
        }
        if i >= total - 500 {
            assert!(
                !dead.contains(&r.first_choice),
                "dead {} still chosen late",
                r.first_choice
            );
        }
        b.advance(300 + (i % 7) * 50);
    }
    let rate = f64::from(okc) / f64::from(total as u32);
    assert!(rate >= 0.99, "success rate {rate}");
}

#[test]
fn a4_close_nodes_do_not_flap() {
    let mut b = SmartBench::new(
        "g",
        &["a", "b"],
        SmartConfig::default(),
        Box::new(|node, _site, now| {
            // Within 20 % of each other, with alternating jitter.
            let j = ((now / 7000) % 3) as u32 * 8;
            match node {
                "a" => ok(50 + j, 50),
                _ => ok(56 + (16 - j.min(16)), 50),
            }
        }),
    );
    let mut last = String::new();
    let mut switches = 0;
    let start = b.now();
    let mut first = true;
    while b.now() - start < 10 * 60 * 1000 {
        let r = b.request("g", "news.example.com");
        // A one-off exploration (one connection on a node the site has not
        // used, then straight back) is not a switch of the site's choice.
        if r.reason == aether_engine::smart::core::SelectReason::Explore {
            b.advance(2000);
            continue;
        }
        if !first && r.node != last {
            switches += 1;
        }
        first = false;
        last = r.node;
        b.advance(2000);
    }
    assert!(switches <= 1, "switched {switches} times in 10 min");
}

#[test]
fn scenario2_many_nodes_dead_excluded_and_probes_bounded() {
    let mut rng = Lcg(7);
    let nodes: Vec<String> = (0..80).map(|i| format!("n{i}")).collect();
    let dead: std::collections::HashSet<String> = (0..80)
        .filter(|_| rng.next() % 100 < 35)
        .map(|i| format!("n{i}"))
        .collect();
    let dead2 = dead.clone();
    let refs: Vec<&str> = nodes.iter().map(String::as_str).collect();
    let mut b = SmartBench::new(
        "g",
        &refs,
        SmartConfig::default(),
        Box::new(move |node, _s, _n| {
            if dead2.contains(node) {
                refused()
            } else {
                ok(100, 100)
            }
        }),
    );
    let start = b.now();
    let mut late_dead_choices = 0;
    let mut i = 0u64;
    while b.now() - start < 60 * 60 * 1000 {
        let r = b.request("g", &format!("s{}.com", i % 50));
        if b.now() - start > 10 * 60 * 1000 && dead.contains(&r.first_choice) {
            late_dead_choices += 1;
        }
        b.advance(3000);
        i += 1;
    }
    assert_eq!(late_dead_choices, 0, "dead nodes keep being chosen");
    let refresh = b
        .probes_run
        .iter()
        .filter(|(_, t)| t.kind == ProbeKind::Refresh)
        .count();
    // At most 5 per 10-minute round over an hour (7 rounds incl. the first).
    assert!(
        refresh <= 7 * limits::SMART_PROBE_TOP_N,
        "refresh probes {refresh}"
    );
    let recovery = b
        .probes_run
        .iter()
        .filter(|(_, t)| t.kind == ProbeKind::Recovery)
        .count();
    // Exponential backoff: each dead node probed only a handful of times per hour.
    assert!(recovery <= dead.len() * 8, "recovery probes {recovery}");
}

#[test]
fn scenario3_per_site_choice() {
    // Both nodes have a track record: the user pinned Netflix to "hk".
    let cfg = SmartConfig {
        pins: vec![SmartPin {
            site: "netflix.com".into(),
            node: "hk".into(),
            mode: PinMode::Prefer,
        }],
        ..SmartConfig::default()
    };
    let mut b = SmartBench::new(
        "g",
        &["jp", "hk"],
        cfg,
        Box::new(|node, site, _n| match (node, site) {
            ("jp", "@github") => ok(40, 40),
            ("hk", "@github") => ok(150, 150),
            ("jp", "@youtube") => ok(200, 200),
            ("hk", "@youtube") => ok(30, 30),
            _ => ok(60, 60),
        }),
    );
    for _ in 0..60 {
        b.request("g", "www.netflix.com");
        b.request("g", "api.github.com");
        b.request("g", "rr1---sn.googlevideo.com");
        b.advance(5000);
    }
    assert_eq!(b.request("g", "github.com").node, "jp");
    assert_eq!(b.request("g", "www.youtube.com").node, "hk");
}

#[test]
fn scenario4_a5_network_switch_recovers_within_3s() {
    let on_cell = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = on_cell.clone();
    let mut b = SmartBench::new(
        "g",
        &["a", "b", "c"],
        SmartConfig::default(),
        Box::new(move |node, _s, _n| {
            let cell = c.load(std::sync::atomic::Ordering::Relaxed);
            match node {
                // "a" is only reachable from the home network.
                "a" if cell => SimOutcome::BlackHole,
                "a" => ok(30, 40),
                "b" => ok(90, 90),
                _ => ok(150, 150),
            }
        }),
    );
    for _ in 0..30 {
        b.request("g", "example.com");
        b.advance(2000);
    }
    on_cell.store(true, std::sync::atomic::Ordering::Relaxed);
    let switch_at = b.now();
    let tasks = b.core.on_network_change(NetKind::Cellular, switch_at);
    assert!(!tasks.is_empty(), "quick probes after the switch");
    b.run_probes(tasks);
    let r = b.request("g", "example.com");
    assert!(r.ok);
    assert!(
        b.now() - switch_at <= 3000,
        "recovered after {} ms",
        b.now() - switch_at
    );
}

#[test]
fn scenario5_a6_locked_overnight_no_active_probes() {
    let mut b = SmartBench::new(
        "g",
        &["a", "b"],
        SmartConfig::default(),
        Box::new(|_, _, _| ok(50, 50)),
    );
    for _ in 0..10 {
        b.request("g", "example.com");
        b.advance(1000);
    }
    let before = b.probes_run.len();
    let t = b.now();
    b.core.sleep(t);
    for _ in 0..(8 * 60) {
        b.advance(60_000);
    }
    assert_eq!(b.probes_run.len(), before, "A6: no probes while locked");
    // Morning: wake after 8 h behaves like a network change and works at once.
    let t = b.now();
    let tasks = b.core.wake(t);
    b.run_probes(tasks);
    assert!(b.request("g", "example.com").ok);
}

#[test]
fn scenario6_flapping_node_needs_probe_before_return() {
    // "a" drops for a minute every 5 minutes; "b" is steady but slower.
    let mut b = SmartBench::new(
        "g",
        &["a", "b"],
        SmartConfig::default(),
        Box::new(|node, _s, now| match node {
            "a" if (now / 60_000) % 5 == 0 => refused(),
            "a" => ok(40, 40),
            _ => ok(90, 90),
        }),
    );
    let start = b.now();
    let mut was_dead = false;
    let mut i = 0;
    while b.now() - start < 60 * 60 * 1000 {
        let r = b.request("g", &format!("s{}.com", i % 3));
        if r.first_choice == "a" && was_dead {
            // It came back: there must have been a successful probe of "a".
            assert!(
                b.probes_run.iter().any(|(_, t)| t.node == "a"),
                "a returned without a probe"
            );
            was_dead = false;
        }
        if b.core.health_of("a") == Health::Dead {
            was_dead = true;
        }
        b.advance(4000);
        i += 1;
    }
}

#[test]
fn scenario8_group_uses_its_own_test_url() {
    let cfg = SmartConfig {
        test_url: "http://10.0.0.1/health".into(),
        ..SmartConfig::default()
    };
    let mut b = SmartBench::new("intranet", &["x", "y"], cfg, Box::new(|_, _, _| ok(5, 5)));
    b.request("intranet", "git.corp.example");
    assert!(!b.probes_run.is_empty());
    assert!(
        b.probes_run
            .iter()
            .all(|(_, t)| t.test_url == "http://10.0.0.1/health")
    );
}

#[test]
fn exploration_samples_a_known_good_node_without_switching_the_site() {
    let mut b = SmartBench::new(
        "g",
        &["a", "b"],
        SmartConfig::default(),
        Box::new(|node, site, _now| match (node, site) {
            ("a", _) => ok(40, 40),
            // b works and is slower everywhere; it has been used on another site.
            _ => ok(150, 150),
        }),
    );
    // b gets a success on another site (as after a failover there).
    let now = b.now();
    b.core.record_success(
        Some("g"),
        "other.com",
        "b",
        aether_engine::smart::stats::Sample {
            connect_ms: Some(150),
            ttfb_ms: Some(150),
            ok: true,
            ..Default::default()
        },
        now,
    );
    let mut explored = 0;
    for _ in 0..(limits::SMART_EXPLORE_EVERY * 15) {
        let r = b.request("g", "news.example.com");
        assert!(r.ok);
        if r.reason == aether_engine::smart::core::SelectReason::Explore {
            explored += 1;
        }
        b.advance(2000);
    }
    // The site starts on b (the only node with a record). a is known good
    // from probes, so it is explored, one connection in SMART_EXPLORE_EVERY,
    // until it has SMART_EXPLORE_SAMPLES samples for the site; exploration
    // itself never moves the site's choice.
    assert_eq!(explored, limits::SMART_EXPLORE_SAMPLES as usize);
    let r = b.request("g", "news.example.com");
    assert_eq!(r.reason, aether_engine::smart::core::SelectReason::Best);
}

#[test]
fn exploration_never_hands_traffic_to_an_untried_node() {
    let mut b = SmartBench::new(
        "g",
        &["a", "b"],
        SmartConfig::default(),
        Box::new(|node, _site, _now| match node {
            "a" => ok(40, 40),
            _ => refused(),
        }),
    );
    for _ in 0..(limits::SMART_EXPLORE_EVERY * 3) {
        let r = b.request("g", "news.example.com");
        assert_eq!(r.first_choice, "a");
        b.advance(2000);
    }
}

//! Hysteria2 Brutal congestion control & Salamander UDP obfuscation tests (M2d T1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use aether_engine::hysteria2::{
    BrutalConfig, BrutalController, SALAMANDER_SALT_LEN, build_congestion_factory,
    salamander_deobfuscate, salamander_obfuscate,
};
use quinn::congestion::Controller;

#[test]
fn brutal_controller_compensates_packet_loss_and_clamps_to_min_ack_rate() {
    let now = Instant::now();
    // 100 Mbps = 12.5 MB/s; RTT = 50ms -> 2 * BDP = 1.25 MB at 0% loss.
    let cfg = BrutalConfig::from_mbps(100);
    let mut ctrl = BrutalController::new(cfg.target_bps, cfg.max_cwnd, now, 1200);
    let rtt = Duration::from_millis(50);

    // 0% loss (100 KiB acked)
    ctrl.record_ack_sample(now, 100_000, rtt);
    let cwnd_0 = ctrl.window();
    assert!((ctrl.current_ack_rate(now) - 1.0).abs() < 1e-6);

    // 25% loss (75 KiB acked, 25 KiB lost -> ack_rate = 0.75 -> cwnd increases by ~1.33x)
    let t1 = now + Duration::from_secs(6); // fresh window
    ctrl.record_ack_sample(t1, 75_000, rtt);
    ctrl.record_loss_sample(t1, 25_000);
    let cwnd_25 = ctrl.window();
    assert!(
        cwnd_25 > cwnd_0,
        "25% loss should boost cwnd ({cwnd_25} > {cwnd_0})"
    );
    assert!((ctrl.current_ack_rate(t1) - 0.75).abs() < 1e-6);

    // 95% loss -> ack_rate must clamp to 0.2 and cwnd must clamp to <= max_cwnd (4 MiB)
    let t2 = t1 + Duration::from_secs(6);
    ctrl.record_ack_sample(t2, 5_000, rtt);
    ctrl.record_loss_sample(t2, 95_000);
    assert!((ctrl.current_ack_rate(t2) - 0.2).abs() < 1e-6);
    assert!(ctrl.window() <= cfg.max_cwnd);

    // BBR fallback when up_mbps is None or 0
    let bbr = build_congestion_factory(None).build(now, 1200);
    assert!(bbr.window() > 0);
    let bbr_zero = build_congestion_factory(Some(0)).build(now, 1200);
    assert!(bbr_zero.window() > 0);
}

#[test]
fn salamander_obfuscation_roundtrip_and_random_salts() {
    let pass = b"my-salamander-password";
    let plain = b"quic-initial-packet-payload-0123456789";

    let c1 = salamander_obfuscate(pass, plain).unwrap();
    let c2 = salamander_obfuscate(pass, plain).unwrap();
    assert_eq!(c1.len(), SALAMANDER_SALT_LEN + plain.len());
    assert_ne!(c1, c2, "random 8-byte salts should produce unique packets");

    let d1 = salamander_deobfuscate(pass, &c1).unwrap();
    let d2 = salamander_deobfuscate(pass, &c2).unwrap();
    assert_eq!(d1, plain);
    assert_eq!(d2, plain);

    // Wrong password yields different bytes
    let wrong = salamander_deobfuscate(b"wrong-password", &c1).unwrap();
    assert_ne!(wrong, plain);

    // Truncated packet (<= 8 bytes) rejected
    assert!(salamander_deobfuscate(pass, &[0u8; 8]).is_err());
}

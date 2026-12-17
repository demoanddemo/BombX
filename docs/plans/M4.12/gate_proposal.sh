#!/usr/bin/env bash
# Proposed Milestone 4.12 gate (review and copy to scripts/gates/m4_12.sh).
# Smart routing (docs/prd/smart-routing.md, S1-S11, A1-A10).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_12
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "smart stats model: EWMA, half-life decay, site keys, entry cap, persistence + decay on reload (S1)" \
  cargo test -p aether-engine smart::stats

step "[A]" "passive measurement: one case per failure class (S2)" \
  cargo test -p aether-engine smart::measure

step "[A]" "fault-injection scenarios 1-8 + A1 A2 A3 A4 A6 A9 (S3-S8, deterministic clock)" \
  cargo test -p aether-engine --test smart_scenarios

step "[A]" "A8: 2,000 sites x 20 nodes stats table < 4 MiB (Q16)" \
  cargo run -q --release -p aether-engine --example smart_stats_bench -- --sites 2000 --nodes 20 --max-mib 4

step "[A]" "IPC v1.4 codec round-trip (smart trace, status, probe, pin)" \
  cargo test -p aether-ipc --test codec

step "[A]" "smart group import: Surge / mihomo smart mapping, url-test upgrade, import report (S9)" \
  cargo test -p aether-facade --test m412_smart_import

step "[A]" "facade smart_status / node_stats / pin / unpin / probe (S10)" \
  cargo test -p aether-facade --test m412_smart_facade

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

step "[A]" "feature isolation" \
  ./scripts/check_feature_isolation.sh

human "A5: on the iPhone, walk from Wi-Fi to 5G while browsing; pages work again within 3 s without reconnecting"
human "A6: lock the iPhone for 8 h with the tunnel on; exported extension log shows no active probes"
human "A7: alternate nights BombX vs Surge (same iPhone, subscription, rules, Wi-Fi), >= 3 nights each; BombX median drain <= Surge"
human "Scenario 7: open a request's details; it shows the node, the reason, and each candidate's handshake and full latency"
human "Scenario 8: an intranet smart group with its own test-url probes that URL, not Google"
finish

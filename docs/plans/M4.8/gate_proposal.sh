#!/usr/bin/env bash
# Proposed Milestone 4.8 gate (review and copy to scripts/gates/m4_8.sh).
# Rule debugger decision chain: data-plane decision log + IPC v1.2 + control-plane rule tables (ADR-0015).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_8
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-ipc round-trip incl. GetConnectionTrace / GetRecentConnections (IPC_PROTOCOL v1.2)" \
  cargo test -p aether-ipc

step "[A]" "aether-engine decision log: bounded, drop-oldest, dial-time resolve trace" \
  cargo test -p aether-engine --test decision_log

step "[A]" "aether-facade decision chain: rule text, skipped rules, group/node, simulator agrees; pinned-rule regression" \
  cargo test -p aether-facade --test m48_decision_trace

step "[A]" "aether-facade full regression" \
  cargo test -p aether-facade

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

human "Real device: any connection in Data > Inspector shows its decision chain (host source, DNS, matched rule highlighted, skipped rules expandable, group, node, timings) within 3 taps"
human "Real device: the same domain in the Rule Debugger simulator names the same rule as the real connection (the chain shows 'simulator agrees')"
finish

#!/usr/bin/env bash
# Proposed Milestone 2b gate (review and copy to scripts/gates/m2b.sh).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m2b
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-engine Trojan + VLESS (TLS) loopback tests" \
  cargo test -p aether-engine

if have docker && docker info >/dev/null 2>&1; then
  step "[A]" "Trojan + VLESS interop against reference xray/sing-box container" \
    cargo test -p aether-engine --test interop_m2b -- --ignored
else
  skip "[A]" "Trojan + VLESS reference server interop" "requires Docker daemon"
fi

human "Re-run M2a real-device load script (docs/plans/M2a/load_script.md) with Trojan & VLESS TLS: steady <= $(budget ios_tunnel_steady_mib_target) MiB, peak <= $(budget ios_tunnel_peak_mib_target) MiB, zero Jetsam"
finish

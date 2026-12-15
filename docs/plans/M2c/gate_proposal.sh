#!/usr/bin/env bash
# Proposed Milestone 2c gate (review and copy to scripts/gates/m2c.sh).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m2c
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-engine uTLS fingerprint, REALITY & XTLS-Vision loopback tests" \
  cargo test -p aether-engine

if have docker && docker info >/dev/null 2>&1; then
  step "[A]" "VLESS REALITY + XTLS-Vision + uTLS interop against reference xray container" \
    cargo test -p aether-engine --test interop_m2c -- --ignored
else
  skip "[A]" "VLESS REALITY reference xray interop" "requires Docker daemon"
fi

human "Re-run M2a real-device load script (docs/plans/M2a/load_script.md) with VLESS REALITY + XTLS-Vision: steady <= $(budget ios_tunnel_steady_mib_target) MiB, peak <= $(budget ios_tunnel_peak_mib_target) MiB, zero Jetsam"
finish

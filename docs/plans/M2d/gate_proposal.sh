#!/usr/bin/env bash
# Proposed Milestone 2d gate (review and copy to scripts/gates/m2d.sh).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m2d
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-engine Hysteria2 Brutal/BBR, Salamander & QUIC loopback tests" \
  cargo test -p aether-engine

if have docker && docker info >/dev/null 2>&1; then
  step "[A]" "Hysteria2 interop against official tobyxdd/hysteria container" \
    cargo test -p aether-engine --test interop_m2d -- --ignored
else
  skip "[A]" "Hysteria2 official server interop" "requires Docker daemon"
fi

human "Re-run M2a real-device load script (docs/plans/M2a/load_script.md) with Hysteria2 (monitor QUIC buffers): steady <= $(budget ios_tunnel_steady_mib_target) MiB, peak <= $(budget ios_tunnel_peak_mib_target) MiB, zero Jetsam"
finish

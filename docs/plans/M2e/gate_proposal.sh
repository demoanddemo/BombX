#!/usr/bin/env bash
# Proposed Milestone 2e gate (review and copy to scripts/gates/m2e.sh).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m2e
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-engine WireGuard (boringtun) loopback TCP & UDP tests" \
  cargo test -p aether-engine

if [[ "$(uname -s)" == "Linux" && "${EUID:-1}" -eq 0 ]] && have wireguard-go; then
  step "[A]" "WireGuard netns interop against wireguard-go" \
    cargo test -p aether-engine --test interop_m2e -- --ignored
else
  skip "[A]" "WireGuard netns wireguard-go interop" "requires Linux root + wireguard-go"
fi

human "Re-run M2a real-device load script (docs/plans/M2a/load_script.md) with WireGuard: steady <= $(budget ios_tunnel_steady_mib_target) MiB, peak <= $(budget ios_tunnel_peak_mib_target) MiB, zero Jetsam"
finish

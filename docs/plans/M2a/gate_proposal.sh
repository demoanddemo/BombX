#!/usr/bin/env bash
# Proposed Milestone 2a gate (review and copy to scripts/gates/m2a.sh).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m2a
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-ipc protocol tests (roundtrip, bounds, version mismatch, backpressure)" \
  cargo test -p aether-ipc --all-features
step "[A]" "aether-engine unit & loopback integration tests (runtime, DNS/Fake-IP, TUN/smoltcp, SS-2022)" \
  cargo test -p aether-engine

if have cargo-fuzz && rustup toolchain list 2>/dev/null | grep -q nightly; then
  fuzz_ipc() {
    local secs; secs="$(budget m1_fuzz_seconds_per_target)"
    [ -d "crates/aether-ipc/fuzz" ] || { echo "no fuzz targets in crates/aether-ipc"; return 1; }
    (cd crates/aether-ipc && cargo +nightly fuzz run ipc_decode -- -max_total_time="$secs")
  }
  step "[A]" "fuzz ipc_decode zero crashes" fuzz_ipc
else
  skip "[A]" "fuzz ipc_decode" "needs nightly toolchain + cargo-fuzz"
fi

if [ "$(uname -s)" = "Linux" ] && have ip && have ssserver && [ "$(id -u)" -eq 0 ]; then
  step "[A]" "Linux netns e2e: engine -> SS-2022 -> local ssserver HTTP" \
    cargo test -p aether-engine --test netns_ss2022 -- --ignored
else
  skip "[A]" "Linux netns e2e (SS-2022)" "requires Linux root + ip netns + ssserver"
fi

human "Real-device load script (docs/plans/M2a/load_script.md): steady phys_footprint <= $(budget ios_tunnel_steady_mib_target) MiB, peak <= $(budget ios_tunnel_peak_mib_target) MiB, zero Jetsam"
human "Network switch recovery <= $(budget network_switch_recovery_ms_max) ms; first packet <= $(budget tun_first_packet_ms_target) ms; packet capture confirms zero DNS / IPv6 leaks"
finish

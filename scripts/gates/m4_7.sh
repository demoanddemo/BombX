#!/usr/bin/env bash
# Proposed Milestone 4.7 gate (review and copy to scripts/gates/m4_7.sh).
# gRPC (gun) / H2 / HTTPUpgrade transports over a shared, iOS-bounded HTTP/2 pool (ADR-0013).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_7
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "HTTP/2 pool unit tests (bounded windows / streams, reconnect)" \
  cargo test -p aether-engine --lib transport::h2pool

step "[A]" "HTTPUpgrade loopback" \
  cargo test -p aether-engine --test httpupgrade_loopback

step "[A]" "gRPC (gun) loopback: framing, fragmentation, half-close, reset" \
  cargo test -p aether-engine --test grpc_loopback

step "[A]" "H2 transport loopback" \
  cargo test -p aether-engine --test h2_transport_loopback

step "[A]" "aether-ir transport field fixtures (Clash / sing-box / URI / .conf)" \
  cargo test -p aether-ir

step "[A]" "aether-facade regression incl. export of gRPC / H2 / HTTPUpgrade nodes" \
  cargo test -p aether-facade

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

if [ -n "${AETHER_INTEROP_SINGBOX_BIN:-}" ] && [ -n "${AETHER_INTEROP_XRAY_BIN:-}" ]; then
  step "[A]" "Interop vs local official xray + sing-box binaries: VLESS/VMess/Trojan x gRPC/H2/HTTPUpgrade x TCP/UDP, VLESS REALITY + gRPC" \
    cargo test -p aether-engine --test interop_m47 -- --ignored --test-threads=1
elif have docker && docker info >/dev/null 2>&1; then
  step "[A]" "Docker interop vs official xray + sing-box: VLESS/VMess/Trojan x gRPC/H2/HTTPUpgrade x TCP/UDP, VLESS REALITY + gRPC" \
    cargo test -p aether-engine --test interop_m47 -- --ignored --test-threads=1
else
  skip "[A]" "interop_m47" "requires a running Docker daemon or AETHER_INTEROP_SINGBOX_BIN + AETHER_INTEROP_XRAY_BIN"
fi

human "Real device: browse + Network Lab speedtest through one real gRPC node and one real H2 node; connection list shows the expected node"
human "Real device memory with 20 gRPC nodes and 50 concurrent streams: steady <= $(budget ios_tunnel_steady_mib_target) MiB, peak <= $(budget ios_tunnel_peak_mib_target) MiB, zero Jetsam"
finish

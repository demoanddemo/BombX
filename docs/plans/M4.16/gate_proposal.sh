#!/usr/bin/env bash
# Proposed Milestone 4.16 gate (review and copy to scripts/gates/m4_16.sh).
# Fuse device mesh: WireGuard data plane, LAN / P2P / optional UDP proxy relay,
# zero-server CloudKit/QR signaling, FUSE: rule target (docs/plans/M4.16.md, ADR-0027).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_16
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "FUSE: / DEVICE: rule parsing, *.fuse recognition, and export roundtrip (T1)" \
  cargo test -p aether-ir --test fuse_rules

step "[A]" "rules.arule compiler handles FUSE:<device> target (T1)" \
  cargo test -p aether-rules

step "[A]" "runtime.bin schema 6 codec; schema 3/4/5 backward compatibility (T2)" \
  cargo test -p aether-runtime

step "[A]" "IPC v1.6 codec (GetFuseStatus, FusePing) (T2)" \
  cargo test -p aether-ipc

step "[A]" "Fuse Keychain keygen/rotation, peer storage, and QR pairing codec (T3)" \
  bash -c "cargo test -p aether-storage && cargo test -p aether-facade --test m416_fuse_store"

step "[A]" "Fuse 3-tier path ladder: LAN direct, simulated NAT hole-punching, proxy UDP relay fallback (T4)" \
  cargo test -p aether-engine --test fuse_transport

step "[A]" "Fuse WireGuard loopback: Client <-> Host handshake, *.fuse DNS, LAN forwarding, key rotation (T5, T6)" \
  cargo test -p aether-engine --test fuse_loopback

step "[A]" "Fuse control-plane facade: peer CRUD, relay selection, endpoint publish, quick rules (T7)" \
  cargo test -p aether-facade --test m416_fuse_facade

step "[A]" "UniFFI + FRB bindings" \
  cargo test -p aether-uniffi-app -p aether-uniffi-tunnel -p aether-frb

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

step "[A]" "feature isolation" \
  ./scripts/check_feature_isolation.sh

if is_macos_with_xcode; then
  step "[A-mac]" "Apple XCFrameworks build" \
    ./scripts/build_apple_xcframework.sh
else
  skip "[A-mac]" "Apple XCFrameworks build" "needs macOS with Xcode"
fi

human "Same Apple ID: enabling Fuse Host on Mac automatically surfaces the Mac card on iPhone (or QR pairing succeeds in < 5s)"
human "5G on iPhone: opening http://<mac>.fuse:<port> loads cleanly; status shows path (P2P direct or proxy relay) and RTT"
human "5G on iPhone: enabling home LAN access / IP-CIDR -> FUSE:<mac> reaches home NAS or router UI"
human "Network switch (Wi-Fi <-> 5G) recovers within 5s; locked screen has no abnormal drain and iOS tunnel stays within memory budgets"
human "Packet capture on relay path confirms only WireGuard encrypted UDP packets (zero plaintext HTTP/SNI)"
finish

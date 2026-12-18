#!/usr/bin/env bash
# Proposed Milestone 4.15 gate (review and copy to scripts/gates/m4_15.sh).
# HTTPS MITM + HTTP rewrite, Surge / QX / Loon compatible script engine,
# module import (docs/plans/M4.15.md, ADR-0022..0025).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_15
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

# --- Batch A: MITM + HTTP rewrite -------------------------------------------
step "[A]" "HTTP rule IR: Surge / Shadowrocket / QX / Loon rewrite + MITM sections, unsupported regex warned (T1)" \
  cargo test -p aether-ir --test http_rules --test fixtures

step "[A]" "runtime.bin schema 5 codec; schema 3 / 4 still read (T2)" \
  cargo test -p aether-runtime

step "[A]" "generation publish with scripts/ and http/ subdirectories (T2)" \
  cargo test -p aether-facade --test m415_publish

step "[A]" "MITM CA: generate, p12 import, mobileconfig, test certificate; key never written to SQLite / shared dir (T3)" \
  cargo test -p aether-facade --test m415_mitm_ca

step "[A]" "MITM loopback: SNI / Fake-IP host match, exclusions, leaf cache + pressure purge, upstream verify, h2-only passthrough, QUIC block, pinning bypass (T4)" \
  cargo test -p aether-engine --test mitm_loopback

step "[A]" "HTTP/1.1 engine: keep-alive, chunked, URL / header / body / map-local actions, gzip, WebSocket passthrough; M4.5 rewrite vectors unchanged (T5)" \
  cargo test -p aether-engine --test http_engine --test m45_inbound_rewrite

step "[A]" "IPC v1.5 codec (T6)" \
  cargo test -p aether-ipc

step "[A]" "HTTP records and MITM status over IPC (T6)" \
  cargo test -p aether-facade --test m415_http_records

step "[A]" "HTTP rule management, tester, migration of M4.5 wildcard rules (T7)" \
  cargo test -p aether-facade --test m415_http_rules

# --- Batch B: scripts ---------------------------------------------------------
step "[A]" "script engine: Surge / QX / Loon API surface, identity by origin, heap limit, timeout, binary bodies (T9)" \
  cargo test -p aether-script

step "[A]" "script entries parsed; control plane downloads, pins SHA-256, publishes (T10)" \
  cargo test -p aether-ir --test script_entries

step "[A]" "facade scripts: list, enable, argument, test run, cron run now, store keys (T10, T13)" \
  cargo test -p aether-facade --test m415_scripts

step "[A]" "data plane scripts: request / response in HTTP engine, encrypted store, cron, notification rate limit (T11)" \
  cargo test -p aether-engine --test script_http --test script_store --test script_cron

# Heap limit literal until the owner adds the budgets.toml key (Q36).
step "[A]" "script memory bench within limit (T12)" \
  cargo run -q --release -p aether-engine --example script_bench -- --max-heap-mib 6

# --- Batch C: modules ---------------------------------------------------------
step "[A]" "module parsing: sgmodule / Shadowrocket / QX snippet / Loon plugin, arguments, %APPEND% (T14)" \
  cargo test -p aether-ir --test module_parse

step "[A]" "module install / update / order; merge order; updates adding MITM hosts or scripts are held (T15)" \
  cargo test -p aether-facade --test m415_modules --test m413_guard

step "[A]" "config import keeps rewrite / script / MITM sections; remote rewrites become modules (T16)" \
  cargo test -p aether-facade --test m415_import --test m414_import

# --- Common -------------------------------------------------------------------
step "[A]" "earlier regressions unchanged" \
  cargo test -p aether-facade --test m48_decision_trace --test m411_subscriptions

step "[A]" "UniFFI + FRB bindings" \
  cargo test -p aether-uniffi-app -p aether-uniffi-tunnel -p aether-frb

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

step "[A]" "feature isolation" \
  ./scripts/check_feature_isolation.sh

if is_macos_with_xcode; then
  step "[A-mac]" "iOS + macOS app and PacketTunnel build" \
    ./scripts/build_apple_xcframework.sh
else
  skip "[A-mac]" "iOS + macOS build" "needs macOS with Xcode"
fi

human "Generate, install and trust the CA: MITM page says trusted; a listed site shows the BombX CA issuer in Safari; unlisted sites keep their real certificate"
human "Install a real Surge ad-blocking module you use: ads gone in the target app, app works; listed hosts and scripts match the module text"
human "Import a real QX config with [rewrite_remote] and a real Loon config with plugins: rewrite / script counts match the original app; report misses nothing"
human "Memory: MITM on (>= 5 hosts) + 3 request / response scripts through the M2a load script: steady <= ios_tunnel_steady_mib_target, peak <= ios_tunnel_peak_mib_target, zero Jetsam"
human "A cron script runs on time with the app closed and its notification arrives; locked for 8 h it stays within its schedule"
human "A certificate-pinned app's host added to the list: after the first failure it is bypassed, the app works, the MITM page lists the bypass"
human "Script store values survive tunnel restart and phone reboot; clearing resets script behaviour"
human "Mac system-proxy mode: a listed site is rewritten in the browser"
finish

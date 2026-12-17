#!/usr/bin/env bash
# Proposed Milestone 4.10 gate (review and copy to scripts/gates/m4_10.sh).
# DNS gaps: hosts, per-domain upstream, DoQ, configurable Fake-IP range,
# upstream-device Fake-IP direct (ADR-0016, runtime.bin schema v2).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_10
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-runtime schema v2 round-trip incl. DNS fields" \
  cargo test -p aether-runtime

step "[A]" "aether-engine DNS: patterns, hosts, fake-ip-filter, policy upstream, Fake-IP range, DoQ loopback" \
  cargo test -p aether-engine --test dns_m410

step "[A]" "aether-engine existing DNS / Fake-IP behaviour unchanged" \
  cargo test -p aether-engine --test dns_fake_ip

step "[A]" "aether-ir DNS sections from Clash / Shadowrocket / sing-box + fixture manifest" \
  cargo test -p aether-ir --test dns_config --test fixtures

step "[A]" "aether-facade: imported DNS + Settings hosts + Fake-IP range reach runtime.bin" \
  cargo test -p aether-facade --test m410_dns

step "[A]" "aether-ipc round-trip incl. IpcRouteKind::UpstreamFakeIp" \
  cargo test -p aether-ipc

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

human "Real device behind the soft-router transparent gateway: with the tunnel on, a direct-routed site loads; a connection to a router-issued 198.18.x address shows '上游设备的 Fake-IP，直连' in its decision chain"
human "Real device: set Fake-IP range to 28.0.0.0/8 in Settings, reconnect; sites still load and Inspector shows 28.x destinations reverse-mapped to their domains"
human "Real device: a quic:// DNS server (e.g. quic://dns.alidns.com) as dns-server with Fake-IP off resolves normally"
finish

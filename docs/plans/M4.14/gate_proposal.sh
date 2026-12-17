#!/usr/bin/env bash
# Proposed Milestone 4.14 gate (review and copy to scripts/gates/m4_14.sh).
# 1.0 features: QX / Loon import, export, Wi-Fi network policies,
# persistent log, Tailscale direct path (docs/plans/M4.14.md, ADR-0019..0021).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_14
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "subscription fixtures incl. QX and Loon corpora (T1, T2)" \
  cargo test -p aether-ir --test fixtures

step "[A]" "QX / Loon detection and remote sections -> subscriptions / rule sets, skipped-section report (T3)" \
  cargo test -p aether-facade --test m414_import

step "[A]" "export round-trip for all six formats; share copy has no secrets; unsupported list (T4)" \
  cargo test -p aether-ir --test export_roundtrip

step "[A]" "facade export incl. groups, DNS, hosts, user rules (T4)" \
  cargo test -p aether-facade --test m414_export

step "[A]" "runtime.bin schema 4 codec (T5)" \
  cargo test -p aether-runtime

step "[A]" "network policies: storage, ordering, compiled into runtime.bin (T5)" \
  cargo test -p aether-facade --test m414_network_policy

step "[A]" "data plane Wi-Fi override: direct / global / rule, selection override, new connections only (T6)" \
  cargo test -p aether-engine --test network_policy

step "[A]" "persistent log: buffering, daily files, size cap, redaction leaves no planted secret (T7)" \
  cargo test -p aether-engine --test logfile

step "[A]" "log settings, listing, filtered read, redacted export (T7)" \
  cargo test -p aether-facade --test m414_logs

step "[A]" "Tailscale path choice: lowest RTT, 20% x2 debounce, missed pings / silence -> DERP, network change, IPv6, candidate cap, status fields (T8; see Q33)" \
  cargo test -p aether-engine --test tailscale_direct

step "[A]" "earlier import / decision-trace regressions unchanged" \
  cargo test -p aether-facade --test m48_decision_trace --test m411_subscriptions

step "[A]" "UniFFI + FRB bindings" \
  cargo test -p aether-uniffi-app -p aether-frb

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

step "[A]" "feature isolation" \
  ./scripts/check_feature_isolation.sh

human "Import one real QX config and one real Loon config: node, group and rule counts match the original app; skipped parts are listed in the report"
human "Export to Clash and Shadowrocket and import each in that app: it works; the share copy shows no passwords"
human "Policy 'home Wi-Fi -> direct': on home Wi-Fi ipinfo shows the home IP; on 5G it goes back to the proxy without opening the app"
human "Connection log on for half a day; after closing and reopening the app the log is still there; the exported file has no node passwords"
human "In beginner mode, every reachable page is understandable and no entry is dead"
human "With Tailscale on, a DNS query to the home router (UDP through the tailnet, T9) gets an answer"
human "On 5G with Tailscale on, the home router is reachable and Settings shows 'direct'; after switching Wi-Fi <-> 5G direct comes back within seconds"
finish

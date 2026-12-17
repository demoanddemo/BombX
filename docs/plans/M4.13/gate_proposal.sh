#!/usr/bin/env bash
# Proposed Milestone 4.13 gate (review and copy to scripts/gates/m4_13.sh).
# Update guardrails: protected services, candidate preview, config versions
# with offline rollback, group audit (docs/plans/M4.13.md, ADR-0018).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_13
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "config snapshot round-trip + version history, cap, offline restore to a new generation (T1, T2)" \
  cargo test -p aether-facade --test m413_versions

step "[A]" "verdicts: 50 ProxyAgentKit vectors (test-fixtures/guard) + independent edge cases on the real rules.arule matcher (T4)" \
  cargo test -p aether-facade --lib guard::tests

step "[A]" "protected services, candidate preview, held / applied / discarded / stale updates through the guarded entry points (T3-T5)" \
  cargo test -p aether-facade --test m413_guard

step "[A]" "group audit: empty group, missing member, group cycle blocks activation (T6)" \
  cargo test -p aether-facade --test m413_audit

step "[A]" "subscription fixtures incl. group-cycle and empty-refresh regressions" \
  cargo test -p aether-ir --test fixtures

step "[A]" "subscription refresh regressions unchanged" \
  cargo test -p aether-facade --test subscription_empty_refresh_guard --test m411_subscriptions

step "[A]" "decision trace unchanged (simulator untouched)" \
  cargo test -p aether-facade --test m48_decision_trace

step "[A]" "UniFFI + FRB bindings" \
  cargo test -p aether-uniffi-app -p aether-frb

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

step "[A]" "feature isolation" \
  ./scripts/check_feature_isolation.sh

human "Add a protected service allowed only through one group; import a config that sends it DIRECT: the update is held and the preview names the rule and the failed constraint"
human "Fix the config and preview again: only allowed changes remain and it applies"
human "With Wi-Fi and cellular off, restore the previous version from config history; after reconnecting, the protected-services check passes"
human "At the largest text size, the preview's verdict and the discard / restore buttons stay fully usable"
finish

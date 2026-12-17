#!/usr/bin/env bash
# Proposed Milestone 4.11 gate (review and copy to scripts/gates/m4_11.sh).
# Subscription gaps: rename, URL dedupe, unique node names, update report,
# automatic updates.
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_11
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-facade subscriptions: report, rename, URL dedupe, unique names, due updates + failure record" \
  cargo test -p aether-facade --test m411_subscriptions

step "[A]" "aether-facade existing subscription behaviour (Userinfo, options, refresh)" \
  cargo test -p aether-facade --test m35_subscription_mode

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

human "Real device: rename a subscription (long-press its card), update it; the name stays; 更新报告 lists added / removed / skipped"
human "Real device: set 自动更新订阅 to 每 1 小时; after an hour, bring the app back; the subscription's update time changed"
finish

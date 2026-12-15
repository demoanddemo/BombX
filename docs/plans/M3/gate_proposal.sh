#!/usr/bin/env bash
# Proposed Milestone 3 gate (review and copy to scripts/gates/m3.sh).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m3
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "Smart Router deterministic failover within failover_switch_ms_max" \
  cargo test -p aether-engine --test smart_router_failover

step "[A]" "aether-storage SQLite persistence + user overrides + LogRedactor" \
  cargo test -p aether-storage

step "[A]" "Inspector create_rule -> compile -> publish -> reload <= inspector_rule_apply_ms_max" \
  cargo test -p aether-facade --test m3_inspector_e2e

if [[ "$(uname -s)" == "Darwin" ]] && have xcodegen && have xcodebuild; then
  step "[A-mac]" "Generate Xcode project and build BombX iOS SwiftUI app" \
    bash -c 'cd apple && xcodegen generate && xcodebuild -project AetherProxy.xcodeproj -scheme AetherProxy-iOS -destination "generic/platform=iOS Simulator" CODE_SIGNING_ALLOWED=NO build'
else
  skip "[A-mac]" "Build BombX iOS SwiftUI app" "requires macOS + XcodeGen + Xcode"
fi

human "On real iOS device: disconnect primary node and verify Smart Router seamless failover without breaking active connections"
human "On real iOS device: use Inspector one-click rule creation and verify rule compiles, publishes, and takes effect immediately"
finish

#!/usr/bin/env bash
# Milestone 0 gate. Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see lib/common.sh).
export GATE_NAME=m0
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "binding crates exist (ADR-0003)" \
  bash -c 'for p in aether-uniffi-app aether-uniffi-tunnel aether-frb; do
             cargo metadata --no-deps --format-version 1 | grep -q "\"name\":\"$p\"" || { echo "missing crate $p"; exit 1; }
           done'
step "[A]" "UniFFI Swift+Kotlin bindings generate for both roles" ./scripts/gen_uniffi_bindings.sh

if have flutter_rust_bridge_codegen; then
  step "[A]" "FRB v2 codegen accepts the facade" ./scripts/build_flutter_bindings.sh --check
else
  skip "[A]" "FRB v2 codegen accepts the facade" "flutter_rust_bridge_codegen not installed"
fi

if is_macos_with_xcode; then
  step "[A-mac]" "XCFrameworks build (App + Tunnel, separate cargo invocations)" ./scripts/build_apple_xcframework.sh
  step "[A-mac]" "Xcode project generated from apple/project.yml" bash -c 'cd apple && xcodegen generate'
  step "[A-mac]" "xcodebuild iOS Simulator"  bash -c 'cd apple && xcodebuild -scheme AetherProxy-iOS -destination "generic/platform=iOS Simulator" CODE_SIGNING_ALLOWED=NO build -quiet'
  step "[A-mac]" "xcodebuild macOS"          bash -c 'cd apple && xcodebuild -scheme AetherProxy-macOS -destination "generic/platform=macOS" CODE_SIGNING_ALLOWED=NO build -quiet'
else
  for d in "XCFrameworks build" "Xcode project generation" "xcodebuild iOS Simulator" "xcodebuild macOS"; do
    skip "[A-mac]" "$d" "requires macOS + Xcode"
  done
fi

human "Signed build on a real device/Mac: App shows hello_facade() text; toggling the VPN starts PacketTunnel, which logs hello_facade() from AetherCoreTunnel"
human "Network Extension entitlement + App Group are provisioned for both targets"
finish

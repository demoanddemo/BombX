#!/usr/bin/env bash
# Proposed Milestone 4.9 gate (review and copy to scripts/gates/m4_9.sh).
# macOS app + PacketTunnel-macOS extension; takeover mode TUN / system proxy.
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_9
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-facade takeover mode: default TUN, system proxy enables the local inbound, takeover.conf published" \
  cargo test -p aether-facade --test m49_takeover_mode

step "[A]" "data-plane clippy" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

step "[A-mac]" "macOS app + PacketTunnel-macOS build (unsigned)" \
  bash -c 'cd apple && xcodegen generate >/dev/null && xcodebuild -project AetherProxy.xcodeproj -scheme AetherProxy-macOS -destination platform=macOS CODE_SIGNING_ALLOWED=NO build -quiet'

human "Mac: signed BombX.app connects in TUN mode (allow the VPN configuration once); sites load and Inspector shows connections"
human "Mac: switch 接管方式 to 系统代理, reconnect; System Settings > Network shows the HTTP/HTTPS proxy 127.0.0.1:<port>; disconnecting removes it"
human "iPhone: 系统代理 mode carries Safari traffic through BombX while other apps stay direct"
finish

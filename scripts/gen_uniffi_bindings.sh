#!/usr/bin/env bash
# Generates UniFFI Swift + Kotlin bindings for both roles (control-plane App
# and data-plane Tunnel), built per-package per ADR-0003.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

cdylib_path() {
  local name="$1"
  local dir="$REPO_ROOT/target/debug"
  case "$(uname -s)" in
    Darwin) echo "$dir/lib${name}.dylib" ;;
    MINGW*|MSYS*|CYGWIN*) echo "$dir/${name}.dll" ;;
    *) echo "$dir/lib${name}.so" ;;
  esac
}

OUT_BASE="$REPO_ROOT/target/bindings"
rm -rf "$OUT_BASE/swift" "$OUT_BASE/kotlin"
mkdir -p "$OUT_BASE/swift/app" "$OUT_BASE/swift/tunnel" \
         "$OUT_BASE/kotlin/app" "$OUT_BASE/kotlin/tunnel"

echo "==> Building aether-uniffi-app (control-plane)"
cargo build -p aether-uniffi-app --lib
APP_LIB="$(cdylib_path aether_uniffi_app)"
test -f "$APP_LIB"

echo "==> Generating Swift + Kotlin bindings for aether-uniffi-app (AetherCoreApp)"
cargo run -p aether-uniffi-app --features bindgen --bin uniffi-bindgen-app -- \
  generate --library "$APP_LIB" \
  --config "$REPO_ROOT/bindings/aether-uniffi-app/uniffi.toml" \
  --language swift --out-dir "$OUT_BASE/swift/app"
cargo run -p aether-uniffi-app --features bindgen --bin uniffi-bindgen-app -- \
  generate --library "$APP_LIB" \
  --config "$REPO_ROOT/bindings/aether-uniffi-app/uniffi.toml" \
  --language kotlin --out-dir "$OUT_BASE/kotlin/app"

echo "==> Building aether-uniffi-tunnel (data-plane)"
cargo build -p aether-uniffi-tunnel --lib
TUNNEL_LIB="$(cdylib_path aether_uniffi_tunnel)"
test -f "$TUNNEL_LIB"

echo "==> Generating Swift + Kotlin bindings for aether-uniffi-tunnel (AetherCoreTunnel)"
cargo run -p aether-uniffi-tunnel --features bindgen --bin uniffi-bindgen-tunnel -- \
  generate --library "$TUNNEL_LIB" \
  --config "$REPO_ROOT/bindings/aether-uniffi-tunnel/uniffi.toml" \
  --language swift --out-dir "$OUT_BASE/swift/tunnel"
cargo run -p aether-uniffi-tunnel --features bindgen --bin uniffi-bindgen-tunnel -- \
  generate --library "$TUNNEL_LIB" \
  --config "$REPO_ROOT/bindings/aether-uniffi-tunnel/uniffi.toml" \
  --language kotlin --out-dir "$OUT_BASE/kotlin/tunnel"

# Verify generated artifacts exist
test -s "$OUT_BASE/swift/app/AetherCoreApp.swift"
test -s "$OUT_BASE/swift/tunnel/AetherCoreTunnel.swift"
find "$OUT_BASE/kotlin/app" -name '*.kt' | grep -q .
find "$OUT_BASE/kotlin/tunnel" -name '*.kt' | grep -q .

echo "OK: UniFFI Swift + Kotlin bindings generated in $OUT_BASE"

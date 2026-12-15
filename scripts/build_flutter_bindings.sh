#!/usr/bin/env bash
# Generates (or with --check, dry-runs into a temp directory) Flutter Rust Bridge v2
# bindings for `bindings/aether-frb`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if ! command -v flutter_rust_bridge_codegen >/dev/null 2>&1; then
  echo "ERROR: flutter_rust_bridge_codegen not found in PATH" >&2
  exit 1
fi

CHECK_ONLY=0
if [ "${1:-}" = "--check" ]; then
  CHECK_ONLY=1
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  TMP_DIR="$(mktemp -d)"
  RUST_GEN="bindings/aether-frb/src/frb_generated.rs"
  trap 'rm -rf "$TMP_DIR" "$RUST_GEN" "${RUST_GEN%.rs}.io.rs" "${RUST_GEN%.rs}.web.rs"' EXIT
  cat > "$TMP_DIR/pubspec.yaml" <<'EOF'
name: aether_frb_check
version: 0.1.0
environment:
  sdk: ">=3.0.0 <4.0.0"
dependencies:
  flutter_rust_bridge: ^2.0.0
EOF
  DART_OUT="$TMP_DIR/lib/src/rust"
  mkdir -p "$DART_OUT"
  flutter_rust_bridge_codegen generate \
    --rust-input "crate::api" \
    --rust-root "bindings/aether-frb" \
    --dart-output "$DART_OUT" \
    --no-deps-check \
    --no-auto-upgrade-dependency \
    --no-add-mod-to-lib \
    --no-dart-format \
    --no-dart-fix \
    --no-build-runner \
    --no-web \
    --stop-on-error
  echo "OK: FRB v2 codegen accepted bindings/aether-frb"
else
  DART_OUT="$REPO_ROOT/target/bindings/dart"
  mkdir -p "$DART_OUT"
  flutter_rust_bridge_codegen generate \
    --rust-input "crate::api" \
    --rust-root "$REPO_ROOT/bindings/aether-frb" \
    --dart-output "$DART_OUT" \
    --rust-output "$REPO_ROOT/bindings/aether-frb/src/frb_generated.rs" \
    --no-build-runner
  echo "OK: FRB v2 bindings generated in $DART_OUT"
fi

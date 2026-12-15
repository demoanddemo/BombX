#!/usr/bin/env bash
# Builds AetherCoreApp.xcframework (control-plane, profile=release) and
# AetherCoreTunnel.xcframework (data-plane, profile=release-extension) in
# separate per-package cargo invocations per ADR-0003.
# Requires macOS + Xcode + rustup Apple targets.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "ERROR: build_apple_xcframework.sh requires macOS" >&2
  exit 1
fi

OUT_DIR="$REPO_ROOT/apple/Frameworks"
GEN_DIR="$REPO_ROOT/apple/Generated"
mkdir -p "$OUT_DIR" "$GEN_DIR/AetherCoreApp" "$GEN_DIR/AetherCoreTunnel"

build_role() {
  local pkg="$1"       # aether-uniffi-app | aether-uniffi-tunnel
  local libname="$2"   # aether_uniffi_app | aether_uniffi_tunnel
  local modname="$3"   # AetherCoreApp | AetherCoreTunnel
  local profile="$4"   # release | release-extension
  local bindgen="$5"   # uniffi-bindgen-app | uniffi-bindgen-tunnel

  local profile_dir="$profile"
  local targets=(aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin x86_64-apple-darwin)

  for t in "${targets[@]}"; do
    echo "==> Building $pkg ($profile) for $t"
    cargo build -p "$pkg" --lib --profile "$profile" --target "$t"
  done

  # Generate Swift sources + C headers + modulemap from macOS host dylib
  local host_arch
  host_arch="$(uname -m)"
  if [ "$host_arch" = "arm64" ]; then
    host_arch="aarch64"
  fi
  local host_target="${host_arch}-apple-darwin"
  local host_dylib="$REPO_ROOT/target/$host_target/$profile_dir/lib${libname}.dylib"
  local swift_out="$GEN_DIR/$modname"
  rm -rf "$swift_out" && mkdir -p "$swift_out"
  cargo run -p "$pkg" --features bindgen --bin "$bindgen" -- \
    generate --library "$host_dylib" \
    --config "$REPO_ROOT/bindings/$pkg/uniffi.toml" \
    --language swift --out-dir "$swift_out"

  # Prepare headers directory for xcframework (nest under $modname/ to prevent
  # Xcode ProcessXCFramework colliding on Release-iphoneos/include/module.modulemap)
  local hdr_dir="$REPO_ROOT/target/xcframework-headers/$modname"
  local hdr_sub="$hdr_dir/$modname"
  rm -rf "$hdr_dir" && mkdir -p "$hdr_sub"
  cp "$swift_out"/*.h "$hdr_sub/"
  if [ -f "$swift_out/${modname}FFI.modulemap" ]; then
    cp "$swift_out/${modname}FFI.modulemap" "$hdr_sub/module.modulemap"
  elif [ -f "$swift_out/${libname}FFI.modulemap" ]; then
    cp "$swift_out/${libname}FFI.modulemap" "$hdr_sub/module.modulemap"
  fi

  # Create macOS universal static library
  local macos_univ_dir="$REPO_ROOT/target/macos-universal/$profile_dir"
  mkdir -p "$macos_univ_dir"
  lipo -create \
    "$REPO_ROOT/target/aarch64-apple-darwin/$profile_dir/lib${libname}.a" \
    "$REPO_ROOT/target/x86_64-apple-darwin/$profile_dir/lib${libname}.a" \
    -output "$macos_univ_dir/lib${libname}.a"

  local xcf="$OUT_DIR/${modname}.xcframework"
  rm -rf "$xcf"
  xcodebuild -create-xcframework \
    -library "$REPO_ROOT/target/aarch64-apple-ios/$profile_dir/lib${libname}.a" -headers "$hdr_dir" \
    -library "$REPO_ROOT/target/aarch64-apple-ios-sim/$profile_dir/lib${libname}.a" -headers "$hdr_dir" \
    -library "$macos_univ_dir/lib${libname}.a" -headers "$hdr_dir" \
    -output "$xcf"

  echo "OK: Built $xcf"
}

build_role aether-uniffi-app    aether_uniffi_app    AetherCoreApp    release           uniffi-bindgen-app
build_role aether-uniffi-tunnel aether_uniffi_tunnel AetherCoreTunnel release-extension uniffi-bindgen-tunnel

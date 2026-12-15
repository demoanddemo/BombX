#!/usr/bin/env bash
# Verifies the control-plane / data-plane dependency split (SPEC §3.2, ADR-0003).
#
# Checks the crates that are actually linked into each process, resolved the
# way a per-package release build resolves them (`cargo tree -p <crate>`), for
# every target platform (`--target all`). Exits non-zero on any violation.
#
# Never build release artifacts with `--workspace`: Cargo unifies features
# across all selected packages, which would silently merge both roles.

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

# Crates/features that MUST NOT appear in a data-plane binary.
DP_BANNED_CRATES='aether-ir|aether-storage|rusqlite|libsqlite3-sys|serde_yaml|serde_yml|serde_norway|yaml-rust|yaml-rust2|unsafe-libyaml|reqwest|tikv-jemallocator|tikv-jemalloc-sys|jemallocator|jemalloc-sys'
DP_BANNED_FEATURES='aether-rules feature "compiler"|aether-ipc feature "client"'
# Crates that MUST NOT appear in a control-plane (UI process) binary.
CP_BANNED_CRATES='aether-engine'

fail=0

check() { # package features-args banned_crates banned_features role
  local pkg="$1" feat="$2" crates="$3" feats="$4" role="$5"
  local tree
  # shellcheck disable=SC2086
  if ! tree="$(cargo tree -p "$pkg" $feat -e normal,features --prefix none --target all 2>&1)"; then
    echo "ERROR: cargo tree failed for $pkg ($role)"; echo "$tree"; fail=1; return
  fi
  local hits
  hits="$(printf '%s\n' "$tree" | sort -u | grep -E "^($crates) v" || true)"
  if [ -n "$feats" ]; then
    local fhits
    fhits="$(printf '%s\n' "$tree" | sort -u | grep -E "^($feats)" || true)"
    hits="$(printf '%s\n%s' "$hits" "$fhits" | sed '/^$/d')"
  fi
  if [ -n "$hits" ]; then
    echo "VIOLATION [$role] $pkg pulls banned dependencies/features:"
    printf '%s\n' "$hits" | sed 's/^/  - /'
    echo "  why: run 'cargo tree -p $pkg $feat -e normal,features -i <crate>' to see the path"
    fail=1
  else
    echo "ok   [$role] $pkg"
  fi
}

pkg_exists() { cargo metadata --no-deps --format-version 1 2>/dev/null | grep -q "\"name\":\"$1\""; }

check aether-facade "--no-default-features --features data-plane" "$DP_BANNED_CRATES" "$DP_BANNED_FEATURES" data-plane
check aether-engine "" "$DP_BANNED_CRATES" "$DP_BANNED_FEATURES" data-plane
check aether-facade "--no-default-features --features control-plane" "$CP_BANNED_CRATES" "" control-plane

# Artifact crates (created in Milestone 0 / 5). Checked as soon as they exist.
if pkg_exists aether-uniffi-tunnel; then
  check aether-uniffi-tunnel "" "$DP_BANNED_CRATES" "$DP_BANNED_FEATURES" data-plane
else
  echo "skip [data-plane] aether-uniffi-tunnel (not created yet)"
fi
if pkg_exists aether-uniffi-app; then
  check aether-uniffi-app "" "$CP_BANNED_CRATES" "" control-plane
else
  echo "skip [control-plane] aether-uniffi-app (not created yet)"
fi
if pkg_exists aether-daemon; then
  check aether-daemon "" "$DP_BANNED_CRATES" "$DP_BANNED_FEATURES" data-plane
else
  echo "skip [data-plane] aether-daemon (not created yet)"
fi

exit "$fail"

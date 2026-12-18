#!/usr/bin/env bash
# Baseline [A] steps shared by every milestone gate. Sourced after lib/common.sh.

_members() { # print manifest paths of all workspace members
  cargo metadata --no-deps --format-version 1 \
    | python3 -c 'import json,sys; [print(p["manifest_path"]) for p in json.load(sys.stdin)["packages"]]'
}

check_lints_opt_in() {
  local bad=0 m members
  # An empty member list (cargo missing or failing) must not pass vacuously.
  members="$(_members)" || { echo "cargo metadata failed; cannot list workspace members"; return 1; }
  [ -n "$members" ] || { echo "no workspace members found"; return 1; }
  while read -r m; do
    if ! python3 - "$m" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
sys.exit(0 if re.search(r'^\[lints\]\s*\n\s*workspace\s*=\s*true', text, re.M) else 1)
PY
    then echo "missing '[lints] workspace = true' in $m"; bad=1; fi
  done <<< "$members"
  return "$bad"
}

check_parser_crates_deny_indexing() {
  local bad=0 f
  for f in crates/aether-ir/src/lib.rs crates/aether-rules/src/lib.rs \
           crates/aether-ipc/src/lib.rs crates/aether-runtime/src/lib.rs; do
    grep -q '^#!\[deny(clippy::indexing_slicing)\]' "$f" || { echo "missing #![deny(clippy::indexing_slicing)] in $f"; bad=1; }
  done
  return "$bad"
}

check_fixture_json() {
  local bad=0 f
  while IFS= read -r -d '' f; do
    python3 -m json.tool "$f" >/dev/null || { echo "invalid JSON: $f"; bad=1; }
  done < <(find test-fixtures -name '*.json' -print0)
  return "$bad"
}

# Fails when cargo is not on PATH (e.g. a shell that did not load ~/.cargo/env).
check_cargo_available() {
  if command -v cargo >/dev/null 2>&1 && cargo --version; then return 0; fi
  echo 'cargo not found on PATH. Run: source "$HOME/.cargo/env"  then re-run the gate.'
  return 1
}

run_baseline_steps() {
  step "[A]" "cargo available on PATH"                   check_cargo_available
  if ! command -v cargo >/dev/null 2>&1; then
    echo '    cargo not found on PATH: run  source "$HOME/.cargo/env"  and re-run.'
    finish
  fi
  step "[A]" "cargo fmt --check"                         cargo fmt --all -- --check
  step "[A]" "clippy workspace (default features)"       cargo clippy --workspace --all-targets -- -D warnings
  step "[A]" "clippy facade data-plane only"             cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings
  step "[A]" "clippy facade no role (cfg hygiene)"       cargo clippy -p aether-facade --no-default-features --all-targets -- -D warnings
  step "[A]" "tests workspace"                           cargo test --workspace
  step "[A]" "tests facade data-plane only"              cargo test -p aether-facade --no-default-features --features data-plane
  step "[A]" "feature isolation (SPEC §3.2)"             ./scripts/check_feature_isolation.sh
  step "[A]" "facade index up to date"                   python3 scripts/gen_facade_index.py --check
  step "[A]" "every crate opts into workspace lints"     check_lints_opt_in
  step "[A]" "parser crates deny indexing_slicing"       check_parser_crates_deny_indexing
  step "[A]" "test-fixtures JSON well-formed"            check_fixture_json
}

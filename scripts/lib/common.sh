#!/usr/bin/env bash
# Shared helpers for gate scripts. Sourced, never executed directly.
#
# Gate exit codes (normative, see docs/MILESTONES.md "Gate semantics"):
#   0 = PASS        every required step ran and passed
#   1 = FAIL        at least one step failed
#   2 = INCOMPLETE  nothing failed, but some steps were SKIPPED because this
#                   machine lacks a tool or OS (e.g. no Xcode on Linux).
#                   INCOMPLETE is NOT a pass; the milestone stays open.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT" || exit 1

GATE_NAME="${GATE_NAME:-gate}"
REPORT_DIR="$REPO_ROOT/target/gates"
mkdir -p "$REPORT_DIR"
REPORT_FILE="$REPORT_DIR/$GATE_NAME.txt"
: > "$REPORT_FILE"

_PASS=0; _FAIL=0; _SKIP=0
_RESULTS=()

_record() { # status label detail
  _RESULTS+=("$(printf '%-5s %-8s %s' "$1" "$2" "$3")")
}

# step "<[A]|[A-mac]>" "description" cmd args...
step() {
  local label="$1" desc="$2"; shift 2
  printf '\n==> %s %s\n' "$label" "$desc" | tee -a "$REPORT_FILE"
  if "$@" >>"$REPORT_FILE" 2>&1; then
    _PASS=$((_PASS+1)); _record PASS "$label" "$desc"
  else
    _FAIL=$((_FAIL+1)); _record FAIL "$label" "$desc"
    echo "    FAILED (see $REPORT_FILE)"
    tail -n 25 "$REPORT_FILE" | sed 's/^/    | /'
  fi
}

# skip "<label>" "description" "reason"
skip() {
  _SKIP=$((_SKIP+1)); _record SKIP "$1" "$2 — $3"
  printf '\n==> %s %s\n    SKIPPED: %s\n' "$1" "$2" "$3" | tee -a "$REPORT_FILE"
}

# human "description" — printed as a checklist item, never counted as pass.
_HUMAN=()
human() { _HUMAN+=("$1"); }

finish() {
  {
    printf '\n================ %s summary ================\n' "$GATE_NAME"
    printf '%s\n' "${_RESULTS[@]}"
    if [ "${#_HUMAN[@]}" -gt 0 ]; then
      printf '\n[H] items — require a human sign-off recorded in STATUS.md:\n'
      printf '  - [ ] %s\n' "${_HUMAN[@]}"
    fi
  } | tee -a "$REPORT_FILE"
  if [ "$_FAIL" -gt 0 ]; then
    echo "RESULT: FAIL ($_FAIL failed, $_SKIP skipped)"; exit 1
  elif [ "$_SKIP" -gt 0 ]; then
    echo "RESULT: INCOMPLETE ($_SKIP skipped) — not a pass"; exit 2
  else
    echo "RESULT: PASS"; exit 0
  fi
}

is_macos_with_xcode() { [ "$(uname -s)" = "Darwin" ] && command -v xcodebuild >/dev/null 2>&1; }
have() { command -v "$1" >/dev/null 2>&1; }

# budget <key> — read a flat `key = value` line from budgets.toml
budget() {
  awk -F'=' -v k="$1" '{gsub(/[ \t]/,"",$1)} $1==k {v=$2; sub(/#.*/,"",v); gsub(/[ \t"]/,"",v); print v; exit}' "$REPO_ROOT/budgets.toml"
}

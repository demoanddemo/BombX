#!/usr/bin/env bash
# Runs the M1 [H] private subscription corpus report against $AETHER_CORPUS_DIR
# and compares the imported node ratio against `corpus_node_success_ratio_min`
# in `budgets.toml` (SPEC §2).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

CORPUS_DIR="${1:-${AETHER_CORPUS_DIR:-}}"
if [ -z "$CORPUS_DIR" ]; then
  echo "Usage: AETHER_CORPUS_DIR=/path/to/private-corpus ./scripts/corpus_report.sh" >&2
  exit 2
fi

MIN_RATIO="$(grep -E '^corpus_node_success_ratio_min\s*=' budgets.toml | head -n1 | sed -E 's/.*=\s*//')"
OUT="$(cargo run --release -p aether-ir --example corpus_check -- "$CORPUS_DIR")"
echo "$OUT"

RATIO_LINE="$(printf '%s\n' "$OUT" | grep -E '^RATIO:' || true)"
if [ -n "$RATIO_LINE" ]; then
  RATIO="$(printf '%s\n' "$RATIO_LINE" | awk '{print $2}')"
  python3 - "$RATIO" "$MIN_RATIO" <<'PY'
import sys
r, m = float(sys.argv[1]), float(sys.argv[2])
print(f"BUDGET CHECK: ratio={r:.4f} (min {m:.4f})")
sys.exit(0 if r >= m else 1)
PY
fi

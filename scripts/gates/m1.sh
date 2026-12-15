#!/usr/bin/env bash
# Milestone 1 gate. Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see lib/common.sh).
export GATE_NAME=m1
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "subscription fixtures conform to manifest.json" \
  cargo test -p aether-ir --all-features --test fixtures
step "[A]" "rule priority vectors (ARULE_FORMAT §4)" \
  cargo test -p aether-rules --all-features --test priority_vectors
step "[A]" "compiled matcher == naive first-match oracle (property test)" \
  cargo test -p aether-rules --all-features --test oracle_equivalence
step "[A]" "corrupt .arule files are rejected, never panic" \
  cargo test -p aether-rules --all-features --test corrupt_files

if have cargo-llvm-cov; then
  step "[A]" "line coverage aether-ir + aether-rules >= $(budget m1_line_coverage_min)%" \
    cargo llvm-cov -p aether-ir -p aether-rules --all-features --fail-under-lines "$(budget m1_line_coverage_min)"
else
  skip "[A]" "line coverage" "cargo-llvm-cov not installed (cargo install cargo-llvm-cov)"
fi

if have cargo-fuzz && rustup toolchain list 2>/dev/null | grep -q nightly; then
  fuzz_all() {
    local secs; secs="$(budget m1_fuzz_seconds_per_target)"
    local dir t
    for dir in crates/aether-ir crates/aether-rules; do
      [ -d "$dir/fuzz" ] || { echo "no fuzz targets in $dir"; return 1; }
      for t in $(cd "$dir" && cargo +nightly fuzz list); do
        (cd "$dir" && cargo +nightly fuzz run "$t" -- -max_total_time="$secs") || return 1
      done
    done
  }
  step "[A]" "fuzz every target $(budget m1_fuzz_seconds_per_target)s, zero crashes" fuzz_all
else
  skip "[A]" "fuzzing" "needs nightly toolchain + cargo-fuzz"
fi

bench_json="$REPORT_DIR/arule_bench.json"
step "[A]" "arule bench runs ($(budget arule_bench_rule_count) rules)" \
  cargo run --release -p aether-rules --all-features --example arule_bench -- \
    --rules "$(budget arule_bench_rule_count)" --json "$bench_json"

bench_within_budget() {
  python3 - "$bench_json" "$(budget arule_lookup_p99_ns_max)" "$(budget arule_dirty_rss_delta_mib_max)" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
p99_max, rss_max = float(sys.argv[2]), float(sys.argv[3]) * 1024 * 1024
print(f"p99_ns={r['p99_ns']} (max {p99_max:.0f}); dirty_rss_delta_bytes={r['dirty_rss_delta_bytes']} (max {rss_max:.0f})")
sys.exit(0 if r["p99_ns"] <= p99_max and r["dirty_rss_delta_bytes"] <= rss_max else 1)
PY
}
if [ "${AETHER_REFERENCE_HW:-0}" = "1" ] && [ -f "$bench_json" ]; then
  step "[A]" "bench within budgets (reference hardware)" bench_within_budget
else
  skip "[A]" "bench within budgets" "only enforced with AETHER_REFERENCE_HW=1 on the reference machine (SPEC §2)"
fi

human "Corpus import ratio >= $(budget corpus_node_success_ratio_min) on the private real-world corpus (SPEC §2) — run scripts/corpus_report.sh locally, paste output into STATUS.md"
finish

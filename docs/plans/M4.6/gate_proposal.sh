#!/usr/bin/env bash
# Proposed Milestone 4.6 gate (review and copy to scripts/gates/m4_6.sh).
# Rule semantics: NeedResolve fix, GEO data, rules.arule v2 COMPLEX section (ADR-0012).
# Exit codes: 0 PASS / 1 FAIL / 2 INCOMPLETE (see scripts/lib/common.sh).
export GATE_NAME=m4_6
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps

step "[A]" "aether-rules: priority_vectors + oracle_equivalence + corrupt_files + complex_rules (v1 & v2)" \
  cargo test -p aether-rules --all-features

step "[A]" "aether-ir: logical / port / regex / UA / ASN rule fixtures (Clash, .conf, sing-box)" \
  cargo test -p aether-ir

step "[A]" "aether-engine: NeedResolve -> decide_after_resolve regression" \
  cargo test -p aether-engine --test need_resolve_route

step "[A]" "aether-engine: COMPLEX rules routed with dst_port / network" \
  cargo test -p aether-engine --test complex_route

step "[A]" "aether-facade: GEOIP / GEOSITE / IP-ASN expansion from local GEO data" \
  cargo test -p aether-facade --test m46_geo_rules

step "[A]" "aether-facade: simulator == compiled matcher on logical-rule profile" \
  cargo test -p aether-facade --test m46_complex_rules_e2e

step "[A]" "data-plane clippy (regex-lite only on the data plane, no forbidden deps)" \
  cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings

if have cargo-fuzz && rustup toolchain list 2>/dev/null | grep -q nightly; then
  fuzz_rules() {
    local secs; secs="$(budget m1_fuzz_seconds_per_target)"
    (cd crates/aether-rules && for t in $(cargo +nightly fuzz list); do
       cargo +nightly fuzz run "$t" -- -max_total_time="$secs" || exit 1
     done)
  }
  step "[A]" "fuzz aether-rules targets incl. v2 COMPLEX seeds, zero crashes" fuzz_rules
else
  skip "[A]" "fuzz aether-rules v2" "needs nightly toolchain + cargo-fuzz"
fi

bench_json="$REPORT_DIR/arule_bench_m4_6.json"
step "[A]" "arule bench runs ($(budget arule_bench_rule_count) rules + 500 COMPLEX rules)" \
  cargo run --release -p aether-rules --all-features --example arule_bench -- \
    --rules "$(budget arule_bench_rule_count)" --complex 500 --json "$bench_json"

bench_within_budget() {
  python3 - "$bench_json" "$(budget arule_lookup_p99_ns_max)" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
p99_max = float(sys.argv[2])
print(f"p99_ns={r['p99_ns']} (max {p99_max:.0f})")
sys.exit(0 if r["p99_ns"] <= p99_max else 1)
PY
}
if [ "${AETHER_REFERENCE_HW:-0}" = "1" ] && [ -f "$bench_json" ]; then
  step "[A]" "bench with COMPLEX section within arule_lookup_p99_ns_max" bench_within_budget
else
  skip "[A]" "bench within budgets" "only enforced with AETHER_REFERENCE_HW=1 (Q3)"
fi

human "Real device: import a real Clash config with GEOIP,CN,DIRECT + IP-CIDR,192.168.0.0/16,DIRECT + AND rules; Rule Debugger and connection list show domestic sites DIRECT, LAN DIRECT, logical rules on the expected node"
human "Real device memory with 100k rules + GEOIP CN expansion + 500 COMPLEX rules (200 regex): steady <= $(budget ios_tunnel_steady_mib_target) MiB, peak <= $(budget ios_tunnel_peak_mib_target) MiB, zero Jetsam"
finish

#!/usr/bin/env bash
# Baseline gate: must be green on every commit (CI runs it). Exit codes: see lib/common.sh.
export GATE_NAME=baseline
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/baseline_steps.sh"
run_baseline_steps
finish

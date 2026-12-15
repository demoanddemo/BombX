# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Milestone**: M0 — all 14 `[A]` steps PASS on Windows; 4 `[A-mac]` steps + 2 `[H]` sign-offs remaining
- **Task**: M0 `[A]` completion (`flutter_rust_bridge_codegen` + Dart SDK verified; GitHub CI green on Linux & macOS)
- **Environment of last session**: Windows (PowerShell 5.1 + Git Bash), Rust `1.100.1` (`stable-x86_64-pc-windows-gnu`), Python `3.12.10`, Git `2.56.0`, `gh 2.106.1`, `flutter_rust_bridge_codegen 2.13.0`, Dart `3.14.1`, `cargo-expand`; no macOS/Xcode

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-15 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally; GitHub Actions `ubuntu-latest` + `macos-latest` run `49528108992` PASS) |
| 2026-12-15 | `scripts/gates/m0.sh` | 2 | `RESULT: INCOMPLETE (4 skipped) — not a pass` (14/14 `[A]` PASS incl. UniFFI + FRB v2 codegen; 4 `[A-mac]` SKIP on Windows) |

## Known failures / blockers
- M0 `[A-mac]` steps require macOS + Xcode (OPEN_QUESTIONS Q6).
- M0 `[H]` prerequisites outstanding: Apple NE entitlement, Bundle ID / App Group ID (OPEN_QUESTIONS Q2).

## Next step
- Owner: decide Q2 (Bundle ID / App Group / Team) and Q6 (Mac / CI runner for `[A-mac]`), complete M0 `[H]` sign-off in `STATUS.md`, or explicitly confirm whether to prepare M1 plan (`docs/plans/M1.md`) in parallel.

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Awaiting owner answers on OPEN_QUESTIONS Q2 (Bundle ID / App Group / Team) and Q6 (macOS build runner) before M0 can reach exit 0 + `[H]` sign-off.

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-15 — Fixed `+x` bits for CI (`ubuntu-latest` + `macos-latest` green), installed `flutter_rust_bridge_codegen 2.13.0` + Dart `3.14.1` + `cargo-expand`, hardened `scripts/build_flutter_bindings.sh --check`; `m0.sh` now 14/14 `[A]` PASS (exit 2, only 4 `[A-mac]` skipped on Windows).
- 2026-12-15 — Installed `gh 2.106.1` and Rust `1.100.1` (`x86_64-pc-windows-gnu`), fixed `python3` shim; created `bindings/aether-uniffi-app`, `bindings/aether-uniffi-tunnel`, `bindings/aether-frb`, `scripts/gen_uniffi_bindings.sh`, `scripts/build_flutter_bindings.sh`, `scripts/build_apple_xcframework.sh`, and `apple/project.yml` + minimal Swift shell; `baseline.sh` PASS (0), `m0.sh` INCOMPLETE (2, 0 failed, 5 skipped).
- 2026-12-15 — Extracted v2.1 pack to `f:\BombX`, initialized local git repo (`main`), inventoried Windows toolchain, ran `baseline.sh` (exit 1) & `m0.sh` (exit 1), drafted `docs/plans/M0.md`, awaiting owner approval and GitHub repo setup confirmation.
- 2026-12-15 — Spec pack v2.1 prepared (see `docs/SPEC_CHANGELOG.md`): gates, lints, hooks, crate skeletons, ARULE v1 layout, IPC v1.1.

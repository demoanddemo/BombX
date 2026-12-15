# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Milestone**: M0 — in progress (T0–T4 code & scripts landed; `m0.sh` exits 2 `INCOMPLETE` on Windows)
- **Task**: Initial push to private GitHub repo `https://github.com/demoanddemo/BombX` complete
- **Environment of last session**: Windows (PowerShell 5.1 + Git Bash), Rust `1.100.1` (`stable-x86_64-pc-windows-gnu` + WinLibs MinGW linker), Python `3.12.10` (`python3.exe` shim added), Git `2.56.0`, `gh 2.106.1`; no `flutter_rust_bridge_codegen`, no macOS/Xcode

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-15 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (all 11 `[A]` steps PASS, including `aether-uniffi-app` & `aether-uniffi-tunnel` isolation) |
| 2026-12-15 | `scripts/gates/m0.sh` | 2 | `RESULT: INCOMPLETE (5 skipped) — not a pass` (13 `[A]` PASS, 0 FAIL; skipped: `flutter_rust_bridge_codegen` + 4 `[A-mac]` Xcode steps) |

## Known failures / blockers
- `flutter_rust_bridge_codegen` not installed yet (causes 1 `[A]` SKIP in `m0.sh`).
- M0 `[A-mac]` steps require macOS + Xcode (OPEN_QUESTIONS Q6).
- M0 `[H]` prerequisites outstanding: Apple NE entitlement, Bundle ID / App Group ID (OPEN_QUESTIONS Q2).

## Next step
- Optionally install `flutter_rust_bridge_codegen` to clear the `[A]` FRB skip; run `m0.sh` on macOS (or CI macOS runner) + owner `[H]` sign-off in `STATUS.md` to close M0 before starting M1.

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Awaiting owner answers on OPEN_QUESTIONS Q2 (Bundle ID / App Group / Team) and Q6 (macOS build runner) before M0 can reach exit 0 + `[H]` sign-off.

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-15 — Installed `gh 2.106.1` and Rust `1.100.1` (`x86_64-pc-windows-gnu`), fixed `python3` shim; created `bindings/aether-uniffi-app`, `bindings/aether-uniffi-tunnel`, `bindings/aether-frb`, `scripts/gen_uniffi_bindings.sh`, `scripts/build_flutter_bindings.sh`, `scripts/build_apple_xcframework.sh`, and `apple/project.yml` + minimal Swift shell; `baseline.sh` PASS (0), `m0.sh` INCOMPLETE (2, 0 failed, 5 skipped).
- 2026-12-15 — Extracted v2.1 pack to `f:\BombX`, initialized local git repo (`main`), inventoried Windows toolchain, ran `baseline.sh` (exit 1) & `m0.sh` (exit 1), drafted `docs/plans/M0.md`, awaiting owner approval and GitHub repo setup confirmation.
- 2026-12-15 — Spec pack v2.1 prepared (see `docs/SPEC_CHANGELOG.md`): gates, lints, hooks, crate skeletons, ARULE v1 layout, IPC v1.1.

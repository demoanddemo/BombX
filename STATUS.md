# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Milestone**: M0 (`[A]` 14/14 PASS; Q2 & Q6 resolved; Apple Portal IDs registered) + M1 plan drafted (`docs/plans/M1.md`, awaiting owner review)
- **Task**: Apple Developer Portal registration + `apple/project.yml` & entitlements + `docs/plans/M1.md` draft
- **Environment of last session**: Windows (PowerShell 5.1 + Git Bash), Rust `1.100.1` (`stable-x86_64-pc-windows-gnu`), Python `3.12.10`, Git `2.56.0`, `gh 2.106.1`, `flutter_rust_bridge_codegen 2.13.0`, Dart `3.14.1`, `cargo-expand`; no macOS/Xcode

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-15 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally; GitHub Actions `ubuntu-latest` + `macos-latest` run `49529933726` PASS) |
| 2026-12-15 | `scripts/gates/m0.sh` | 2 | `RESULT: INCOMPLETE (4 skipped) — not a pass` (14/14 `[A]` PASS incl. UniFFI + FRB v2 codegen; 4 `[A-mac]` SKIP on Windows) |

## Known failures / blockers
- M0 `[A-mac]` steps (XCFramework + XcodeGen + `xcodebuild`) need a macOS runner / Mac execution.
- M0 `[H]` signed device test sign-off pending owner verification on real device/Mac.

## Next step
- Owner: review and approve `docs/plans/M1.md` (and optionally answer Q1/Q3/Q7); after approval, agent begins M1 T1 (`aether-runtime`) while `[A-mac]` is validated on macOS CI / Mac.

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Awaiting owner answers on OPEN_QUESTIONS Q2 (Bundle ID / App Group / Team) and Q6 (macOS build runner) before M0 can reach exit 0 + `[H]` sign-off.

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-15 — Registered BombX App Group (`group.com.X7C6U5RBVY.bombx.shared`) and App/PacketTunnel App IDs (`com.X7C6U5RBVY.bombx`, `com.X7C6U5RBVY.bombx.packet-tunnel` with App Groups + Network Extensions) in Apple Developer Portal (`X7C6U5RBVY`); updated `apple/project.yml`, entitlements, `OPEN_QUESTIONS.md` (Q2/Q6 resolved), and drafted `docs/plans/M1.md`.
- 2026-12-15 — Fixed `+x` bits for CI (`ubuntu-latest` + `macos-latest` green), installed `flutter_rust_bridge_codegen 2.13.0` + Dart `3.14.1` + `cargo-expand`, hardened `scripts/build_flutter_bindings.sh --check`; `m0.sh` now 14/14 `[A]` PASS (exit 2, only 4 `[A-mac]` skipped on Windows).
- 2026-12-15 — Installed `gh 2.106.1` and Rust `1.100.1` (`x86_64-pc-windows-gnu`), fixed `python3` shim; created `bindings/aether-uniffi-app`, `bindings/aether-uniffi-tunnel`, `bindings/aether-frb`, `scripts/gen_uniffi_bindings.sh`, `scripts/build_flutter_bindings.sh`, `scripts/build_apple_xcframework.sh`, and `apple/project.yml` + minimal Swift shell; `baseline.sh` PASS (0), `m0.sh` INCOMPLETE (2, 0 failed, 5 skipped).
- 2026-12-15 — Extracted v2.1 pack to `f:\BombX`, initialized local git repo (`main`), inventoried Windows toolchain, ran `baseline.sh` (exit 1) & `m0.sh` (exit 1), drafted `docs/plans/M0.md`, awaiting owner approval and GitHub repo setup confirmation.
- 2026-12-15 — Spec pack v2.1 prepared (see `docs/SPEC_CHANGELOG.md`): gates, lints, hooks, crate skeletons, ARULE v1 layout, IPC v1.1.

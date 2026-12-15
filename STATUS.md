# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Milestone**: M1 implementation complete (`docs/plans/M1.md` T1–T7 DONE; `m1.sh` 17/17 runnable `[A]` PASS incl. line coverage >= 90% & 100k `arule_bench`; awaiting Linux/macOS fuzzing, reference-HW bench, and `[H]` private corpus sign-off) + M0 (`[A]` 14/14 PASS; `[A-mac]`/`[H]` pending macOS/device)
- **Task**: M1 T7 (`aether-facade` wiring + `cargo-llvm-cov` >= 90% + `scripts/gates/m1.sh`) complete
- **Environment of last session**: Windows (PowerShell 5.1 + Git Bash), Rust `1.100.1` (`stable-x86_64-pc-windows-msvc` on `P:\tools`), Python `3.11.3`, Git `2.43.0`, `gh 2.107.0`, `flutter_rust_bridge_codegen 2.13.0`, Dart `3.14.4`, `cargo-expand 1.0.130`, `cargo-llvm-cov 0.9.4`; no macOS/Xcode

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M1 T7 `aether-facade` wiring) |
| 2026-12-16 | `scripts/gates/m1.sh` | 2 | `RESULT: INCOMPLETE (2 skipped) — not a pass` (17/17 runnable `[A]` PASS incl. `aether-ir + aether-rules` line coverage >= 90% & 100k `arule_bench`; 2 SKIP: `fuzzing` needs nightly+cargo-fuzz, `bench within budgets` needs `AETHER_REFERENCE_HW=1`) |
| 2026-12-16 | `scripts/gates/m0.sh` | 2 | `RESULT: INCOMPLETE (4 skipped) — not a pass` (14/14 `[A]` PASS on `P:\tools` MSVC toolchain; 4 `[A-mac]` SKIP on Windows) |

## Known failures / blockers
- M0 `[A-mac]` steps (XCFramework + XcodeGen + `xcodebuild`) need a macOS runner / Mac execution.
- M0 `[H]` signed device test sign-off pending owner verification on real device/Mac.
- M1 `[A]` fuzzing (`cargo-fuzz` + nightly) needs Linux/macOS runner; `bench within budgets` needs `AETHER_REFERENCE_HW=1` (Q3).
- M1 `[H]` private subscription corpus verification (`AETHER_CORPUS_DIR=... ./scripts/corpus_report.sh`) pending owner execution and sign-off.

## Next step
- Commit & push M1 (T1–T7) to `origin/main` so GitHub Actions CI verifies `ubuntu-latest` + `macos-latest`.
- Owner reviews Proposed ADR-0005 (`docs/adr/0005-clash-yaml-parser.md`), runs M1 `[H]` `scripts/corpus_report.sh` on private corpus, and signs off `[H]` items when ready.
- Next milestone planning (once approved): draft `docs/plans/M2a.md` + pre-M2a ADRs (TUN TCP stack & DoH client per SPEC §8).

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Q2 and Q6 resolved 2026-12-15 (see `docs/OPEN_QUESTIONS.md` "已决"). Remaining M1 optional questions: Q1 (GEO data source, default skip with `GeoDataUnavailable`), Q3 (reference hardware for `arule_bench`), Q7 (Shadowrocket extra sections).

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-16 — Completed M1 T7: wired `aether-ir` + `aether-rules` into `ControlPlaneFacade` (`import_subscription`, `list_nodes`, `list_groups`, `set_detour`, `compile_and_activate` atomic publish per SPEC §5.7), installed `cargo-llvm-cov 0.9.4` on `P:\tools\cargo`, expanded unit test coverage >= 90%; `m1.sh` 17/17 runnable `[A]` PASS (exit 2, only `fuzzing` & `AETHER_REFERENCE_HW=1` skipped).
- 2026-12-16 — Completed M1 T6: implemented `arule_bench.rs` (100k rules: 71 ms compile, 997 KiB blob, `p50=537.5ns`, `p99=1475.0ns` < 2000ns budget), `scripts/corpus_report.sh` + `corpus_check.rs`, and `aether-ir`/`aether-rules` fuzz targets; `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M1 T5 (`priority_vectors`, `oracle_equivalence` proptest against `NaiveMatcher`, `corrupt_files` §7 suite all PASS); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M1 T4 (`aether-rules` v1 compiler with `O(N log N)` sweep-line IP splitting + FST + BLAKE3, and zero-copy allocation-free `mmap-reader` with full §7 validation; all feature combos pass clippy -D warnings); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M1 T3: drafted Proposed ADR-0005 (`yaml-rust2`), implemented Clash YAML, sing-box JSON, Shadowrocket `.conf`, and shared rule-line parser; all `test-fixtures/subscriptions/manifest.json` cases pass (`tests/fixtures.rs`); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M1 T2 (`aether-ir` common IR, warnings, dedup, detour cycle detection, region tag extraction, URI list + SIP008 parsers, 6 fixture/unit tests); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Set up full Windows MSVC toolchain on `P:\tools` (`CARGO_HOME`, `RUSTUP_HOME`, `flutter_rust_bridge_codegen 2.13.0`, `cargo-expand`, `dart 3.14.4`, `gh 2.107.0`, LF-safe `python3` shim); owner approved `docs/plans/M1.md`; completed M1 T1 (`aether-runtime` models, `ARTB`/`ASEL` binary framing + `postcard` codec, 8 roundtrip/error tests); `baseline.sh` PASS (exit 0).
- 2026-12-15 — Registered BombX App Group (`group.com.X7C6U5RBVY.bombx.shared`) and App/PacketTunnel App IDs (`com.X7C6U5RBVY.bombx`, `com.X7C6U5RBVY.bombx.packet-tunnel` with App Groups + Network Extensions) in Apple Developer Portal (`X7C6U5RBVY`); updated `apple/project.yml`, entitlements, `OPEN_QUESTIONS.md` (Q2/Q6 resolved), and drafted `docs/plans/M1.md`.
- 2026-12-15 — Fixed `+x` bits for CI (`ubuntu-latest` + `macos-latest` green), installed `flutter_rust_bridge_codegen 2.13.0` + Dart `3.14.1` + `cargo-expand`, hardened `scripts/build_flutter_bindings.sh --check`; `m0.sh` now 14/14 `[A]` PASS (exit 2, only 4 `[A-mac]` skipped on Windows).
- 2026-12-15 — Installed `gh 2.106.1` and Rust `1.100.1` (`x86_64-pc-windows-gnu`), fixed `python3` shim; created `bindings/aether-uniffi-app`, `bindings/aether-uniffi-tunnel`, `bindings/aether-frb`, `scripts/gen_uniffi_bindings.sh`, `scripts/build_flutter_bindings.sh`, `scripts/build_apple_xcframework.sh`, and `apple/project.yml` + minimal Swift shell; `baseline.sh` PASS (0), `m0.sh` INCOMPLETE (2, 0 failed, 5 skipped).
- 2026-12-15 — Extracted v2.1 pack to `f:\BombX`, initialized local git repo (`main`), inventoried Windows toolchain, ran `baseline.sh` (exit 1) & `m0.sh` (exit 1), drafted `docs/plans/M0.md`, awaiting owner approval and GitHub repo setup confirmation.
- 2026-12-15 — Spec pack v2.1 prepared (see `docs/SPEC_CHANGELOG.md`): gates, lints, hooks, crate skeletons, ARULE v1 layout, IPC v1.1.

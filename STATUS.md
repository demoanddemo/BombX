# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Milestone**: M2a implementation complete (`docs/plans/M2a.md` T1–T7 DONE; `baseline.sh` 11/11 PASS, `aether-ipc` 8/8 PASS, `aether-engine` 14/14 PASS; awaiting Linux netns/fuzzing & real-device `[H]` load script sign-off) + M1 (`6d10512`)
- **Task**: M2a T7 (`aether-facade` dual-role IPC/engine wiring + Apple `PacketTunnel` thin shell) complete
- **Environment of last session**: Windows (PowerShell 5.1 + Git Bash), Rust `1.100.1` (`stable-x86_64-pc-windows-msvc` on `P:\tools`), Python `3.11.3`, Git `2.43.0`, `gh 2.107.0`, `flutter_rust_bridge_codegen 2.13.0`, Dart `3.14.4`, `cargo-expand 1.0.130`, `cargo-llvm-cov 0.9.4`; no macOS/Xcode

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M2a T7 `aether-facade` + `PacketTunnel` thin shell; `aether-ipc` 8/8 PASS; `aether-engine` 14/14 PASS) |
| 2026-12-16 | `scripts/gates/m1.sh` | 2 | `RESULT: INCOMPLETE (2 skipped) — not a pass` (17/17 runnable `[A]` PASS incl. `aether-ir + aether-rules` line coverage >= 90% & 100k `arule_bench`; 2 SKIP: `fuzzing` needs nightly+cargo-fuzz, `bench within budgets` needs `AETHER_REFERENCE_HW=1`) |
| 2026-12-16 | `scripts/gates/m0.sh` | 2 | `RESULT: INCOMPLETE (4 skipped) — not a pass` (14/14 `[A]` PASS on `P:\tools` MSVC toolchain; 4 `[A-mac]` SKIP on Windows) |

## Known failures / blockers
- M0 `[A-mac]` steps (XCFramework + XcodeGen + `xcodebuild`) need a macOS runner / Mac execution.
- M0 `[H]` signed device test sign-off pending owner verification on real device/Mac.
- M1 `[A]` fuzzing (`cargo-fuzz` + nightly) needs Linux/macOS runner; `bench within budgets` needs `AETHER_REFERENCE_HW=1` (Q3).
- M1 `[H]` private subscription corpus verification (`AETHER_CORPUS_DIR=... ./scripts/corpus_report.sh`) pending owner execution and sign-off.
- M2a `[A]` Linux `netns_ss2022` & `ipc_decode` fuzz need Linux root + `ssserver` / nightly; M2a `[H]` real-device 200-node load script (`docs/plans/M2a/load_script.md`) pending owner execution on iOS device.

## Next step
- Commit & push M2a (T1–T7 + ADR-0006/0007 + `docs/plans/M2a*`) to `origin/main` so GitHub Actions CI verifies.
- Owner copies `docs/plans/M2a/gate_proposal.sh` to `scripts/gates/m2a.sh` when ready, and runs M2a `[H]` real-device load script (`docs/plans/M2a/load_script.md`) to establish the memory baseline before M2b.
- Next milestone planning (once approved): draft `docs/plans/M2b.md` (Trojan + VLESS TLS outbounds).

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Q2 and Q6 resolved 2026-12-15 (see `docs/OPEN_QUESTIONS.md` "已决"). Remaining M1 optional questions: Q1 (GEO data source, default skip with `GeoDataUnavailable`), Q3 (reference hardware for `arule_bench`), Q7 (Shadowrocket extra sections).

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-16 — Completed M2a T7: wired `DataPlaneFacade` (constrained runtime, `GenerationStore`, `SelectionStore`, IPC server, network/memory pressure hooks) and `ControlPlaneFacade` (`select_node`, `subscribe_telemetry`/`unsubscribe_telemetry`, IPC `ReloadRuntime`), updated Apple `PacketTunnel` thin shell (`UtunFileDescriptor`, `MemoryWatchdog`, `PacketTunnelProvider`); `baseline.sh` PASS (exit 0), `aether-ipc` 8/8 PASS, `aether-engine` 14/14 PASS.
- 2026-12-16 — Completed M2a T6 (`aether-engine` SIP022 Shadowsocks AEAD-2022 `aes-128-gcm`/`aes-256-gcm`/`chacha20-poly1305` TCP + UDP outbound, cancel-safe `RxState`, loopback TCP/UDP tests + Linux `netns_ss2022` e2e test); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M2a T5 (`aether-engine` `smoltcp` IP-medium `TunTcpStack` with `any_ip`, `PressureLevel::Critical` buffer shrink to `TCP_BUFFER_CONSTRAINED`, fixed-size LRU `UdpNatTable`, IPv4/IPv6 packet helpers, 3 TUN tests); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M2a T4 (`aether-engine` RFC 1035 wire codec, Fake-IP `198.18.0.0/15` + `fc00::/18` bidirectional LRU, RFC1918/Captive Portal/IPv6 leak policies, `tokio-rustls` DoH/DoT/UDP resolver, 5 DNS tests); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M2a T3 (`aether-engine` constrained tokio runtime, atomic `GenerationStore` reload with old-gen retention on corruption, `SelectionStore`, `ConnectionRing`, `Outbound` trait + `DirectOutbound` + recursive `detour` registry, 4 tests); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M2a T2 (`aether-ipc` async server/client over Unix UDS `0600` & Windows Named Pipe, request-id multiplexing, non-blocking `TelemetryQueue` drop-oldest backpressure, 5 transport tests incl. slow consumer & version mismatch); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Owner approved M2a + ADR-0006/0007; completed M2a T1 (`aether-ipc` message types, `[u32 BE len][u8 ver][postcard]` sync/async codec, `ipc_decode` fuzz target, 3 codec tests); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Committed & pushed M1 (`6d10512`); drafted `docs/adr/0006-tun-tcp-stack.md` (Proposed: `smoltcp`), `docs/adr/0007-doh-client.md` (Proposed: lightweight `tokio-rustls` DoH/DoT), `docs/plans/M2a.md`, `docs/plans/M2a/gate_proposal.sh`, and `docs/plans/M2a/load_script.md`; stopped for owner review per AGENTS.md §4.2.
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

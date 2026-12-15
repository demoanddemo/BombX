# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Milestone**: **M2e implementation complete** (T1–T3, all Phase 1 data-plane protocols M2a–M2e complete; uncommitted locally; awaiting commit/push & M3 plan drafting)
- **Task**: Completed M2e T1–T3 (`boringtun 0.7` Noise_IK tunnel with PSK + WARP `reserved`, `WireGuardOutbound` over `smoltcp` TCP/UDP, `OutboundRegistry` wiring, Linux `netns` `wireguard-go` interop test `interop_m2e`, and WireGuard edge/malformed fixtures)
- **Environment of last session**: Windows (PowerShell 5.1 + Git Bash), Rust `1.100.1` (`stable-x86_64-pc-windows-msvc` on `P:\tools`), Python `3.11.3`, Git `2.43.0`, `gh 2.107.0`, `flutter_rust_bridge_codegen 2.13.0`, Dart `3.14.4`, `cargo-expand 1.0.130`, `cargo-llvm-cov 0.9.4`; no macOS/Xcode

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M2e T1–T3; `aether-engine` 29/29 runnable PASS + 5 env-gated `#[ignore]` (`netns_ss2022`, `interop_m2b`, `interop_m2c`, `interop_m2d`, `interop_m2e`); `aether-ir` fixtures PASS incl. `uri/wireguard_edge.txt`) |
| 2026-12-16 | `scripts/gates/m1.sh` | 2 | `RESULT: INCOMPLETE (2 skipped) — not a pass` (17/17 runnable `[A]` PASS incl. `aether-ir + aether-rules` line coverage >= 90% & 100k `arule_bench`; 2 SKIP: `fuzzing` needs nightly+cargo-fuzz, `bench within budgets` needs `AETHER_REFERENCE_HW=1`) |
| 2026-12-16 | `scripts/gates/m0.sh` | 2 | `RESULT: INCOMPLETE (4 skipped) — not a pass` (14/14 `[A]` PASS on `P:\tools` MSVC toolchain; 4 `[A-mac]` SKIP on Windows) |

## Known failures / blockers
- M0 `[A-mac]` steps (XCFramework + XcodeGen + `xcodebuild`) need a macOS runner / Mac execution.
- M0 `[H]` signed device test sign-off pending owner verification on real device/Mac.
- M1 `[A]` fuzzing (`cargo-fuzz` + nightly) needs Linux/macOS runner; `bench within budgets` needs `AETHER_REFERENCE_HW=1` (Q3).
- M1 `[H]` private subscription corpus verification (`AETHER_CORPUS_DIR=... ./scripts/corpus_report.sh`) pending owner execution and sign-off.
- M2a–M2e `[A]` Linux `netns` / Docker interop tests (`netns_ss2022`, `interop_m2b/c/d/e`) require Linux root or Docker daemon; `[H]` real-device 200-node load script (`docs/plans/M2a/load_script.md`) pending owner execution on iOS device.
- M3 prerequisite: confirm `OPEN_QUESTIONS.md` Q4 (Smart Router parameters; SPEC §5.3.4 defaults ready to confirm).

## Next step
- Commit & push M2e to `origin/main` (including `chmod +x` on `docs/plans/M2e/gate_proposal.sh`).
- Confirm `OPEN_QUESTIONS.md` Q4 (Smart Router parameters) and draft **M3 plan** (`docs/plans/M3.md`, `docs/plans/M3/gate_proposal.sh` — Smart Router + `aether-storage` SQLite/LogRedactor + SwiftUI Track 1 & Track 2), then stop for owner review per AGENTS.md §4.2.
- Owner copies `docs/plans/M2{a,b,c,d,e}/gate_proposal.sh` to `scripts/gates/` when ready, and runs real-device `[H]` verification on iOS.

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Q2 and Q6 resolved 2026-12-15 (see `docs/OPEN_QUESTIONS.md` "已决"). Remaining M1 optional questions: Q1 (GEO data source, default skip with `GeoDataUnavailable`), Q3 (reference hardware for `arule_bench`), Q7 (Shadowrocket extra sections).

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-16 — Owner approved M2e; completed M2e T1–T3 (`boringtun 0.7` Noise_IK tunnel with PSK + WARP `reserved`, `WireGuardOutbound` over `smoltcp` TCP/UDP, `OutboundRegistry` wiring, Linux `netns` `wireguard-go` interop test `interop_m2e`, WireGuard edge/malformed fixtures); all Phase 1 data-plane protocols M2a–M2e complete; `aether-engine` 29/29 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2d (`e222c5f`); drafted `docs/plans/M2e.md` and `docs/plans/M2e/gate_proposal.sh` (WireGuard / `boringtun`); stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Owner approved ADR-0009 & M2d; completed M2d T1–T3 (`quinn` + `BrutalController`/BBR + `SalamanderUdpSocket`, Hysteria2 HTTP/3 `/auth` 233 + TCP `0x401` + UDP datagram + `hop_ports` + constrained iOS QUIC buffers, `OutboundRegistry` wiring, Docker `hysteria` interop test `interop_m2d`, Hysteria2 edge/malformed fixtures); `aether-engine` 27/27 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2c (`01eca2e`); drafted `docs/adr/0009-hysteria2-brutal-cc.md` (Proposed: `quinn` + `BrutalController` + `BbrConfig` fallback + `AsyncUdpSocket` Salamander), `docs/plans/M2d.md`, and `docs/plans/M2d/gate_proposal.sh`; stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Owner approved ADR-0008 & M2c; completed M2c T1–T4 (pure-Rust uTLS ClientHello templates, TLS 1.3 + REALITY handshake/record engine across all 3 cipher suites, XTLS-Vision direct-splice stream, `VlessOutbound`/`OutboundRegistry` wiring, Docker `xray` interop test `interop_m2c`, VLESS REALITY edge/malformed fixtures); `aether-engine` 24/24 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2b (`60fa978`); drafted `docs/adr/0008-reality-tls-stack.md` (Proposed: pure-Rust minimal TLS 1.3 + uTLS + REALITY + XTLS-Vision), `docs/plans/M2c.md`, and `docs/plans/M2c/gate_proposal.sh`; stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Completed M2b T1–T4: shared `tokio-rustls` TLS + lightweight RFC 6455 WebSocket transport (`src/transport/`), Trojan TCP/UDP (`src/trojan/`), VLESS v0 TLS/WS TCP/UDP (`src/vless/`), `OutboundRegistry::from_runtime_profile`, and Docker `sing-box` interop test (`tests/interop_m2b.rs`); `aether-engine` 18/18 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2a (`69197f7`); drafted `docs/plans/M2b.md` and `docs/plans/M2b/gate_proposal.sh` (Trojan + VLESS TLS); stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Completed M2a T7: wired `DataPlaneFacade` (constrained runtime, `GenerationStore`, `SelectionStore`, IPC server, network/memory pressure hooks) and `ControlPlaneFacade` (`select_node`, `subscribe_telemetry`/`unsubscribe_telemetry`, IPC `ReloadRuntime`), updated Apple `PacketTunnel` thin shell (`UtunFileDescriptor`, `MemoryWatchdog`, `PacketTunnelProvider`); `baseline.sh` PASS (exit 0), `aether-ipc` 8/8 PASS, `aether-engine` 14/14 PASS.
- 2026-12-16 — Completed M2a T6 (`aether-engine` SIP022 Shadowsocks AEAD-2022 `aes-128-gcm`/`aes-256-gcm`/`chacha20-poly1305` TCP + UDP outbound, cancel-safe `RxState`, loopback TCP/UDP tests + Linux `netns_ss2022` e2e test); `baseline.sh` PASS (exit 0).

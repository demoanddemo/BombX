# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Milestone**: **M2c implementation complete** (T1–T4, uncommitted locally; awaiting commit/push & M2d plan + congestion control ADR drafting)
- **Task**: Completed M2c T1–T4 (`ADR-0008` pure-Rust uTLS ClientHello builder, TLS 1.3 + REALITY handshake/record engine, XTLS-Vision direct-splice stream, `VlessOutbound`/`OutboundRegistry` wiring, Docker `xray` interop test `interop_m2c`, and VLESS REALITY edge/malformed fixtures)
- **Environment of last session**: Windows (PowerShell 5.1 + Git Bash), Rust `1.100.1` (`stable-x86_64-pc-windows-msvc` on `P:\tools`), Python `3.11.3`, Git `2.43.0`, `gh 2.107.0`, `flutter_rust_bridge_codegen 2.13.0`, Dart `3.14.4`, `cargo-expand 1.0.130`, `cargo-llvm-cov 0.9.4`; no macOS/Xcode

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M2c T1–T4; `aether-engine` 24/24 runnable PASS + 3 env-gated `#[ignore]` (`netns_ss2022`, `interop_m2b`, `interop_m2c`); `aether-ir` fixtures PASS incl. `uri/vless_reality_edge.txt`) |
| 2026-12-16 | `scripts/gates/m1.sh` | 2 | `RESULT: INCOMPLETE (2 skipped) — not a pass` (17/17 runnable `[A]` PASS incl. `aether-ir + aether-rules` line coverage >= 90% & 100k `arule_bench`; 2 SKIP: `fuzzing` needs nightly+cargo-fuzz, `bench within budgets` needs `AETHER_REFERENCE_HW=1`) |
| 2026-12-16 | `scripts/gates/m0.sh` | 2 | `RESULT: INCOMPLETE (4 skipped) — not a pass` (14/14 `[A]` PASS on `P:\tools` MSVC toolchain; 4 `[A-mac]` SKIP on Windows) |

## Known failures / blockers
- M0 `[A-mac]` steps (XCFramework + XcodeGen + `xcodebuild`) need a macOS runner / Mac execution.
- M0 `[H]` signed device test sign-off pending owner verification on real device/Mac.
- M1 `[A]` fuzzing (`cargo-fuzz` + nightly) needs Linux/macOS runner; `bench within budgets` needs `AETHER_REFERENCE_HW=1` (Q3).
- M1 `[H]` private subscription corpus verification (`AETHER_CORPUS_DIR=... ./scripts/corpus_report.sh`) pending owner execution and sign-off.
- M2a `[A]` Linux `netns_ss2022` & `ipc_decode` fuzz need Linux root + `ssserver` / nightly; M2a `[H]` real-device 200-node load script (`docs/plans/M2a/load_script.md`) pending owner execution on iOS device.
- M2b `[A]` Docker `interop_m2b` requires Docker daemon; M2b `[H]` real-device Trojan/VLESS load verification pending owner execution on iOS device.
- M2c `[A]` Docker `interop_m2c` requires Docker daemon; M2c `[H]` real-device VLESS REALITY + XTLS-Vision load verification pending owner execution on iOS device.

## Next step
- Commit & push M2c to `origin/main` (including `chmod +x` on `docs/plans/M2c/gate_proposal.sh`).
- Draft **M2d plan** (`docs/plans/M2d.md`, `docs/plans/M2d/gate_proposal.sh`) and pre-M2d **Hysteria2 Brutal congestion control ADR** (`docs/adr/0009-hysteria2-brutal-cc.md`, per SPEC §8), then stop for owner review per AGENTS.md §4.2.
- Owner copies `docs/plans/M2{a,b,c}/gate_proposal.sh` to `scripts/gates/` when ready, and runs real-device `[H]` verification on iOS.

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Q2 and Q6 resolved 2026-12-15 (see `docs/OPEN_QUESTIONS.md` "已决"). Remaining M1 optional questions: Q1 (GEO data source, default skip with `GeoDataUnavailable`), Q3 (reference hardware for `arule_bench`), Q7 (Shadowrocket extra sections).

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-16 — Owner approved ADR-0008 & M2c; completed M2c T1–T4 (pure-Rust uTLS ClientHello templates, TLS 1.3 + REALITY handshake/record engine across all 3 cipher suites, XTLS-Vision direct-splice stream, `VlessOutbound`/`OutboundRegistry` wiring, Docker `xray` interop test `interop_m2c`, VLESS REALITY edge/malformed fixtures); `aether-engine` 24/24 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2b (`60fa978`); drafted `docs/adr/0008-reality-tls-stack.md` (Proposed: pure-Rust minimal TLS 1.3 + uTLS + REALITY + XTLS-Vision), `docs/plans/M2c.md`, and `docs/plans/M2c/gate_proposal.sh`; stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Completed M2b T1–T4: shared `tokio-rustls` TLS + lightweight RFC 6455 WebSocket transport (`src/transport/`), Trojan TCP/UDP (`src/trojan/`), VLESS v0 TLS/WS TCP/UDP (`src/vless/`), `OutboundRegistry::from_runtime_profile`, and Docker `sing-box` interop test (`tests/interop_m2b.rs`); `aether-engine` 18/18 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2a (`69197f7`); drafted `docs/plans/M2b.md` and `docs/plans/M2b/gate_proposal.sh` (Trojan + VLESS TLS); stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Completed M2a T7: wired `DataPlaneFacade` (constrained runtime, `GenerationStore`, `SelectionStore`, IPC server, network/memory pressure hooks) and `ControlPlaneFacade` (`select_node`, `subscribe_telemetry`/`unsubscribe_telemetry`, IPC `ReloadRuntime`), updated Apple `PacketTunnel` thin shell (`UtunFileDescriptor`, `MemoryWatchdog`, `PacketTunnelProvider`); `baseline.sh` PASS (exit 0), `aether-ipc` 8/8 PASS, `aether-engine` 14/14 PASS.
- 2026-12-16 — Completed M2a T6 (`aether-engine` SIP022 Shadowsocks AEAD-2022 `aes-128-gcm`/`aes-256-gcm`/`chacha20-poly1305` TCP + UDP outbound, cancel-safe `RxState`, loopback TCP/UDP tests + Linux `netns_ss2022` e2e test); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M2a T5 (`aether-engine` `smoltcp` IP-medium `TunTcpStack` with `any_ip`, `PressureLevel::Critical` buffer shrink to `TCP_BUFFER_CONSTRAINED`, fixed-size LRU `UdpNatTable`, IPv4/IPv6 packet helpers, 3 TUN tests); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M2a T4 (`aether-engine` RFC 1035 wire codec, Fake-IP `198.18.0.0/15` + `fc00::/18` bidirectional LRU, RFC1918/Captive Portal/IPv6 leak policies, `tokio-rustls` DoH/DoT/UDP resolver, 5 DNS tests); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M2a T3 (`aether-engine` constrained tokio runtime, atomic `GenerationStore` reload with old-gen retention on corruption, `SelectionStore`, `ConnectionRing`, `Outbound` trait + `DirectOutbound` + recursive `detour` registry, 4 tests); `baseline.sh` PASS (exit 0).
- 2026-12-16 — Completed M2a T2 (`aether-ipc` async server/client over Unix UDS `0600` & Windows Named Pipe, request-id multiplexing, non-blocking `TelemetryQueue` drop-oldest backpressure, 5 transport tests incl. slow consumer & version mismatch); `baseline.sh` PASS (exit 0).

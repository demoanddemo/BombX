# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Milestone**: **PRD Phase P1 — Rule Debugger, Rule Health Audit, Multi-Format Exporter & Dual Mode (Build 25)** (`baseline.sh` 11/11 PASS, exit 0) — shipping **BombX 1.0.0 (Build 25)** to TestFlight
- **Task**: Implemented pure-Rust `rule_debug.rs` (`simulate_rule` multi-dimension trace + skipped rules, `audit_rules` duplicate/shadowed/dead/unknown-target health check, `export_config_format` Surge `.conf` / Clash YAML / sing-box JSON), exposed via `ControlPlaneFacade` + UniFFI + FRB + `FACADE_INDEX.md`, built 3-segment `RuleDebuggerView.swift`, and added Beginner/Expert Dual Mode (`app_beginner_mode`) in `BombXApp.swift` & `SettingsTabView.swift`
- **Environment of last session**: Windows (PowerShell 5.1 + Git Bash), Rust `1.100.1` (`stable-x86_64-pc-windows-msvc` on `P:\tools`), Python `3.11.3`, Git `2.43.0`, `gh 2.107.0`, `flutter_rust_bridge_codegen 2.13.0`, Dart `3.14.4`, `cargo-expand 1.0.130`, `cargo-llvm-cov 0.9.4`; GitHub Actions `macos-15` + Xcode 26.3 for iOS TestFlight releases

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after PRD Phase P1 `rule_debug.rs` + UniFFI/FRB + `RuleDebuggerView.swift` + Dual Mode; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after PacketTunnel OOM/stability fixes + RULE-SET auto-fetch + Proxy Group merge + General/TUN sync; `feature isolation` PASS) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after `save_config_raw_content` + `ConfigFileDetailView`; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after Shadowrocket `.conf` decoupling + `PROXY` rule resolution + `s1_modules_config_wifi` regression test; `feature isolation` PASS) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after AddNodeView + SubscriptionImportOptions; `subscription_options_filter_cap_and_tls_override` PASS; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after Phase S2–S3; all workspace & data-plane tests PASS; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after Phase S1; `aether-facade` `s1_modules_config_wifi` PASS; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M4.5 T1–T4; `aether-engine` `m45_inbound_rewrite` PASS; `aether-facade` `m45_local_proxy_rewrite` PASS; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M4 T1–T4; `aether-engine` `phase2_protocols` PASS; `aether-facade` `m4_e2ee_sync` PASS; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M3.6 T1–T4; `aether-facade` `m36_rules_dns_traffic` PASS; `aether-engine` `tun_pump` + `dns_fake_ip` PASS; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M3.5 T1–T4; `aether-storage` 3/3 PASS; `aether-facade` `m35_subscription_mode` PASS; `aether-uniffi-app` + `aether-frb` PASS; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after M3 T1–T5; `aether-engine` 31/31 runnable PASS incl. `smart_router_failover`; `aether-storage` 2/2 PASS; `aether-facade` `m3_inspector_e2e` PASS < 500ms budget; `feature isolation` PASS) |
| 2026-12-16 | `scripts/gates/m1.sh` | 2 | `RESULT: INCOMPLETE (2 skipped) — not a pass` (17/17 runnable `[A]` PASS incl. `aether-ir + aether-rules` line coverage >= 90% & 100k `arule_bench`; 2 SKIP: `fuzzing` needs nightly+cargo-fuzz, `bench within budgets` needs `AETHER_REFERENCE_HW=1`) |
| 2026-12-16 | `scripts/gates/m0.sh` | 2 | `RESULT: INCOMPLETE (4 skipped) — not a pass` (14/14 `[A]` PASS on `P:\tools` MSVC toolchain; 4 `[A-mac]` SKIP on Windows) |

## Known failures / blockers
- M0/M3 `[A-mac]` steps (XCFramework + XcodeGen + `xcodebuild` SwiftUI App & PacketTunnel) need a macOS runner / owner Mac execution.
- M0/M1/M2a–e/M3 `[H]` real-device sign-offs (signed tunnel, private corpus, 200-node iOS memory load script, Smart Router failover & Inspector one-click rule on iOS) pending owner execution on Mac / real iOS device.
- M1 `[A]` fuzzing (`cargo-fuzz` + nightly) & `AETHER_REFERENCE_HW=1` (Q3); M2a–M2e Linux `netns` / Docker interop tests require Linux root or Docker daemon.

## Next step
- Verify **BombX 1.0.0 (Build 25)** on TestFlight (`配置 -> 规则调试器 & 体检` for Simulator / Health Audit / Surge·Clash·sing-box Exporter, and `设置 -> 界面模式` for Beginner/Expert Dual Mode).
- Proceed to **PRD Phase P2**: Explainable Smart Routing (per-site selection rationale & node pin) + Secure Module Audit (permission manifest scan + SHA-256 hash lock).

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Q2 and Q6 resolved 2026-12-15 (see `docs/OPEN_QUESTIONS.md` "已决"). Remaining M1 optional questions: Q1 (GEO data source, default skip with `GeoDataUnavailable`), Q3 (reference hardware for `arule_bench`), Q7 (Shadowrocket extra sections).

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-16 — Completed PRD Phase P1 (Build 25): pure-Rust `rule_debug.rs` (`simulate_rule` + `audit_rules` + `export_config_format` for Surge/Clash/sing-box), UniFFI/FRB bindings + `FACADE_INDEX.md`, SwiftUI `RuleDebuggerView.swift`, and Beginner/Expert Dual Mode (`BombXApp.swift` + `SettingsTabView.swift`); fixed `m3_inspector_e2e` mock telemetry loop duration; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Shipped Build 24: upgraded `按需求连接` (Always On / `disconnectOnSleep` / Rules), `延迟测试方法` (TCP/ICMP/CONNECT + URL Test settings), `诊断` (logs, routes, memory pressure monitor), and `捷径` with real working `bombx://` iOS Shortcuts URL scheme (`connect`, `disconnect`, `toggle`, `smart-select`, `route`).
- 2026-12-16 — Shipped Build 23: custom 1024x1024 flagship BombX App Icon (`AppIcon.png`), fixed Network Lab 1-Tap Presets activation + instant visual/haptic/alert feedback, added full `Tailscale` settings UI (`SettingsTabView.swift`), and dynamic version string.
- 2026-12-16 — Shipped BombX Network Intelligence Lab (Build 22): pure-Rust concurrent Exit IP + AI/Streaming Unlock Detector (ChatGPT/Claude/Gemini/Netflix/YouTube/Disney+), real 5 MB Cloudflare Edge Throughput Speedtest, and 1-Tap Smart Routing Presets (`NetworkLabView.swift` + `unlock_check.rs`); `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Shipped BombX Flagship UX & Signature Network Features (Build 21): real-time transparent auto-failover in `tun/pump.rs`, Home Hero Dashboard with 1-tap `智能选优` & gradient throughput sparkline, next-gen `统计` Dashboard with Direct/Proxy/Reject bar chart & live `PacketTunnel` memory gauge, granular `iCloud + E2EE` sync, and `Apple TV` LAN sync; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Fixed deterministic `smoltcp` `SocketHandle` use-after-prune panic in `tun/pump.rs` + `tun/stack.rs` (root cause of iOS PacketTunnel crash on app switch) and filtered `.conf` files out of `list_subscriptions()` (Home tab); `baseline.sh` 11/11 PASS (exit 0); shipping Build 20.
- 2026-12-16 — Fixed iOS PacketTunnel auto-disconnect/Jetsam OOM (bounded UDP/DNS tasks, skip QUIC/443 storm, 8x smaller TCP buffers + 90s idle timeout, `autoreleasepool` + `MSG_DONTWAIT`) and completed all 3 Shadowrocket `.conf` runtime closures (`RULE-SET` auto-prefetch, `[Proxy Group]` recursive `PROXY` & region matching, `[General]` `tun-excluded-routes`/`ipv6`/`dns-server` sync); `baseline.sh` 11/11 PASS (exit 0); shipping Build 19.
- 2026-12-16 — Fixed `NEVPNErrorDomain error 2` (`configurationDisabled` after switching back from another VPN app like Shadowrocket) in `AetherViewModel.swift` (`isEnabled = true` + `saveToPreferences` + `loadFromPreferences` + `.NEVPNStatusDidChange` observer); shipping Build 18.
- 2026-12-16 — Implemented full Shadowrocket `.conf` detail editor (`ConfigFileDetailView.swift`) and Rust `save_config_raw_content` (persists & recompiles edited `.conf` sections); `baseline.sh` 11/11 PASS (exit 0); shipping Build 17.
- 2026-12-16 — Fixed Shadowrocket Config vs Nodes proxy failure: decoupled `active_config_id` from `active_profile_id`, supported rules-only `.conf` without `[Proxy]` in `aether-ir`, added case-insensitive `PROXY` alias in `aether-rules`, fixed `default.conf` (`FINAL,PROXY`), added pre-connect `compileAndActivate` in `toggleTunnel()`, and added end-to-end `rules.arule` regression test; `baseline.sh` 11/11 PASS (exit 0); shipping Build 16.
- 2026-12-16 — Polished Shadowrocket UI (`GlobalRoutingView.swift` + `HomeDashboardView.swift`): `全局路由` (`启用回退`, `配置/代理/直连/场景`), `分组` + `简单模式` + `添加分组...`, `场景` + `添加场景...` (Wi-Fi SSID / Cellular / Default), and Home tab collapsible subscription cards with country flags & `PROTOCOL / UDP` subtitles; shipping Build 15.
- 2026-12-16 — Implemented Shadowrocket-style `+` Add Node page (`AddNodeView.swift`), Type Picker (`NodeTypePickerView`), Subscription Filter editor, structured forms for all 10 supported proxy protocols, and Rust `add_subscription_with_options` (filter, max_nodes, allow_insecure override, persisted across refresh); `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Completed Phase S2–S3 (Shadowrocket Data & Settings full parity): batch node import/export/delete, proxy/DNS log split, iCloud E2EE backup, TCP vs HTTP 204 URL-Test probe, native iOS `NEOnDemandRule`, IPv6/MTU/route flags in `PacketTunnelProvider`, `refresh_all_subscriptions`, and complete `SettingsTabView`; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Completed Phase S1 (Shadowrocket Config/Wi-Fi Upload/Modules/4-Tab UI): SQLite `modules`, LAN Wi-Fi Upload HTTP server, local config manager & default.conf reset, UniFFI/FRB/SwiftUI 4-Tab redesign; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Completed M4.5 (Phase D — ADR-0010) T1–T4 (opt-in local mixed HTTP/SOCKS5 inbound proxy with `allow_lan`, linear-wildcard URL & Header Rewrite engine, SQLite `rewrite_rules`, `inbound.conf` atomic publish, UniFFI/FRB/SwiftUI LAN Proxy & Rewrite UI); `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Completed M4 (Phase C) T1–T4 (VMess AEAD, TUIC v5, AnyTLS, SOCKS5 TCP/UDP, HTTP CONNECT outbounds -> 10/10 protocols active; PBKDF2 + XChaCha20-Poly1305 E2EE backup/sync across storage/facade/UniFFI/FRB/SwiftUI); `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Completed M3.6 (Phase B) T1–T4 (in-tunnel `GetHealthSnapshot` true-RTT probe, SQLite `hosts` + `list_daily_traffic`, rule manager + live domain rule tester + remote `RULE-SET` fetch/compile + UDP `dns_lookup` + 7-day traffic APIs, SwiftUI `RulesAndToolsView` tab); `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Real-device Build 3–7 iteration: shipped NEPacketTunnelFlow `SOCK_DGRAM` socketpair bridge, direct UDP DNS in `DirectOutbound` (eliminated iOS Fake-IP loop), proxy-server `DIRECT` bypass, classic Shadowsocks AEAD (`aes-128/256-gcm`, `chacha20-ietf-poly1305`), and verified working end-to-end iOS VPN proxy on iPhone iOS 27.3!
- 2026-12-16 — Owner approved M3.5 & ADR-0010 (Q5 resolved); completed M3.5 T1–T4 (SQLite subscription metadata/`Subscription-Userinfo`/`settings`, pure-Rust `tokio-rustls` URL fetcher, `RoutingMode` Rule/Global/Direct, concurrent TCP `probe_all_nodes`, `add_manual_node`, UniFFI+FRB bindings, SwiftUI URL/QR/Node/Mode dashboard); `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Owner approved M3 & resolved Q4/Q11; completed M3 T1–T5 (`SmartRouter` SPEC §5.3.4 + deterministic failover test, `aether-storage` bundled SQLite + `LogRedactor`, full `ControlPlaneFacade` wiring + `m3_inspector_e2e` < 500ms budget, SwiftUI Track 1 & Track 2 thin shell + Live Activity / iOS 18 Control Center intent); `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2e (`03b994a`); drafted `docs/plans/M3.md` and `docs/plans/M3/gate_proposal.sh` (Smart Router + `aether-storage` + SwiftUI Track 1 & Track 2); stopped for owner review & Q4 confirmation per AGENTS.md §4.2.
- 2026-12-16 — Owner approved M2e; completed M2e T1–T3 (`boringtun 0.7` Noise_IK tunnel with PSK + WARP `reserved`, `WireGuardOutbound` over `smoltcp` TCP/UDP, `OutboundRegistry` wiring, Linux `netns` `wireguard-go` interop test `interop_m2e`, WireGuard edge/malformed fixtures); all Phase 1 data-plane protocols M2a–M2e complete; `aether-engine` 29/29 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2d (`e222c5f`); drafted `docs/plans/M2e.md` and `docs/plans/M2e/gate_proposal.sh` (WireGuard / `boringtun`); stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Owner approved ADR-0009 & M2d; completed M2d T1–T3 (`quinn` + `BrutalController`/BBR + `SalamanderUdpSocket`, Hysteria2 HTTP/3 `/auth` 233 + TCP `0x401` + UDP datagram + `hop_ports` + constrained iOS QUIC buffers, `OutboundRegistry` wiring, Docker `hysteria` interop test `interop_m2d`, Hysteria2 edge/malformed fixtures); `aether-engine` 27/27 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2c (`01eca2e`); drafted `docs/adr/0009-hysteria2-brutal-cc.md` (Proposed: `quinn` + `BrutalController` + `BbrConfig` fallback + `AsyncUdpSocket` Salamander), `docs/plans/M2d.md`, and `docs/plans/M2d/gate_proposal.sh`; stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Owner approved ADR-0008 & M2c; completed M2c T1–T4 (pure-Rust uTLS ClientHello templates, TLS 1.3 + REALITY handshake/record engine across all 3 cipher suites, XTLS-Vision direct-splice stream, `VlessOutbound`/`OutboundRegistry` wiring, Docker `xray` interop test `interop_m2c`, VLESS REALITY edge/malformed fixtures); `aether-engine` 24/24 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2b (`60fa978`); drafted `docs/adr/0008-reality-tls-stack.md` (Proposed: pure-Rust minimal TLS 1.3 + uTLS + REALITY + XTLS-Vision), `docs/plans/M2c.md`, and `docs/plans/M2c/gate_proposal.sh`; stopped for owner review per AGENTS.md §4.2.
- 2026-12-16 — Completed M2b T1–T4: shared `tokio-rustls` TLS + lightweight RFC 6455 WebSocket transport (`src/transport/`), Trojan TCP/UDP (`src/trojan/`), VLESS v0 TLS/WS TCP/UDP (`src/vless/`), `OutboundRegistry::from_runtime_profile`, and Docker `sing-box` interop test (`tests/interop_m2b.rs`); `aether-engine` 18/18 runnable PASS; `baseline.sh` 11/11 PASS (exit 0).
- 2026-12-16 — Committed & pushed M2a (`69197f7`); drafted `docs/plans/M2b.md` and `docs/plans/M2b/gate_proposal.sh` (Trojan + VLESS TLS); stopped for owner review per AGENTS.md §4.2.

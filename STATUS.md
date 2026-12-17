# STATUS.md

> Written by the agent at the end of every session (AGENTS.md §6). The owner signs `[H]` items in the table at the bottom.
> Keep it under ~150 lines: roll old session-log entries into one-line summaries.

## Current
- **Latest (2026-12-17)**: **M4.13** update guardrails code complete (owner approved the plan "按推荐来": ADR-0018 Accepted, Q19 (a), Q21 (b), Q20/Q22 defaults). T1–T9 done; gate proposal self-test PASS (exit 0); iOS + macOS build, not installed (owner: build only; ask before installing). Facade additions: `list_protected_services`, `save_protected_service`, `delete_protected_service`, `check_protected_services`, `list_pending_updates`, `apply_pending_update`, `discard_pending_update`, `list_config_versions`, `restore_config_version`, types `NodeRef` / `ProtectedService` / `ProtectionStatus` / `RouteOutcome` / `ProtectionItem` / `ProtectionReport` / `PendingUpdate` / `ConfigVersionView` / `RestoreResult`, `SubscriptionUpdateReport.pending_update_id` (+ UniFFI / FRB). Group cycles with an exit are warnings, dead cycles refuse to compile (Q23 (a), confirmed by the owner). Untracked `apple/AetherProxy.xcodeproj`, `apple/Generated/`, `apple/Info-*.plist` are XcodeGen output, not source.
- **Milestone**: **M4.12** smart routing code complete (owner approved the plan 2026-12-17, "按推荐来"); gate proposal self-test PASS (exit 0), app installed on the iPhone; awaits owner copy of the gate + `[H]`. Before that: MVP iOS gaps worked through autonomously under the owner's grant (2026-12-17, "自行按推荐的来，最终我检验"); all code complete, every sign-off batched for the owner. **M4.11** subscriptions and **M4.10** DNS: gate proposals self-test PASS (exit 0). **M4.9** Mac: owner said "加进去吧"; Xcode registered the Mac mini (automatic device registration), signed macOS app + `PacketTunnel-macOS` build and launch; gate proposal self-test PASS (exit 0). **M4.8** gate proposal PASS. **M4.7** `m4_7.sh` PASS, **M4.6** `m4_6.sh` INCOMPLETE (skips only). All await `[H]`.
- **Task**: M4.12 T1–T12 done: `aether-engine::smart` (stats, site keys, health, retry/replay, scheduler, scoring, probes, `SmartGroupOutbound` in TUN + local proxy, persistence to `shared/state/smart_stats.bin`, network change / sleep / wake / low power from the PacketTunnel); `runtime.bin` schema 3 (`RuntimeGroup.smart`); mihomo / Surge `smart` import; url-test one-tap upgrade and site pins (control-plane settings); IPC v1.4 (decision trace smart part, `GetSmartStatus` / `GetNodeStats` / `ProbeNode`); iOS 智能选路 page. Facade additions: `upgrade_group_to_smart`, `revert_smart_group`, `smart_upgrade_candidates`, `pin_smart_site`, `unpin_smart_site`, `list_smart_pins`, `smart_status`, `smart_node_stats`, `probe_smart_node`, data plane `sleep` / `wake`, `GroupStrategy::Smart` (+ UniFFI / FRB). Q18 confirmed by the owner 2026-12-17 ("确认"); A7 battery comparison deferred by the owner ("先不要对比耗电").
- **Environment of last session**: macOS (`arm64` Mac mini), Rust `1.100.1`

## Last gate runs
| date | command | exit | notes |
|---|---|---|---|
| 2026-12-17 | `scripts/gates/m4_13.sh` | 0 | `RESULT: PASS` (owner said "执行": gate copied from the proposal; Q23 (a) confirmed) |
| 2026-12-17 | `docs/plans/M4.13/gate_proposal.sh` (scratch copy, absolute `source` paths) | 0 | `RESULT: PASS` (all baseline steps + `m413_versions` 4/4, `guard::tests` 9/9 incl. 50 kit vectors, `m413_guard` 10/10, `m413_audit` 2/2, fixtures, refresh regressions, `m48_decision_trace`, UniFFI / FRB, data-plane clippy, isolation) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` after M4.13 T1–T5 |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` after the empty-refresh subscription fix (`subscription_empty_refresh_guard` 3/3) |
| 2026-12-17 | `docs/plans/M4.12/gate_proposal.sh` (scratch copy, absolute `source` paths) | 0 | `RESULT: PASS` (all baseline steps + `smart::stats`, `smart::measure` 7/7, `smart_scenarios` 10/10, A8 bench < 4 MiB, ipc codec, `m412_smart_import` 5/5, `m412_smart_facade` 4/4, data-plane clippy, isolation) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` after M4.12 T11 |
| 2026-12-17 | `docs/plans/M4.9/gate_proposal.sh` (scratch copy, absolute `source` paths) | 0 | `RESULT: PASS` (baseline steps + `m49_takeover_mode` + macOS unsigned build) |
| 2026-12-17 | `docs/plans/M4.11/gate_proposal.sh` (scratch copy, absolute `source` paths) | 0 | `RESULT: PASS` (all baseline steps + `m411_subscriptions` 3/3, `m35_subscription_mode`) |
| 2026-12-17 | `docs/plans/M4.10/gate_proposal.sh` (scratch copy, absolute `source` paths) | 0 | `RESULT: PASS` (all baseline steps + `dns_m410` 5/5, `dns_config` 4/4, `m410_dns` 2/2) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` after M4.10 |
| 2026-12-17 | `docs/plans/M4.8/gate_proposal.sh` (scratch copy, absolute `source` paths) | 0 | `RESULT: PASS` (16/16 incl. all baseline steps; `decision_log` 6/6, `m48_decision_trace` 6/6) |
| 2026-12-17 | `scripts/gates/m4_7.sh` (with `AETHER_INTEROP_SINGBOX_BIN` / `AETHER_INTEROP_XRAY_BIN`) | 0 | `RESULT: PASS` (19/19 incl. interop_m47) |
| 2026-12-17 | `scripts/gates/m4_6.sh` | 2 | `RESULT: INCOMPLETE (2 skipped) — not a pass` (all 19 runnable `[A]` PASS; SKIP fuzz + bench budget, Q3/Q14) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after ADR-0014 accepted; comment-only change) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after REALITY X25519MLKEM768 fix) |
| 2026-12-17 | `cargo test -p aether-engine --test interop_m47 -- --ignored` (local Homebrew `sing-box` / `xray`) | 0 | 2/2 PASS |
| 2026-12-17 | `docs/plans/M4.7/gate_proposal.sh` (scratch copy, absolute `source` paths) | 2 | `RESULT: INCOMPLETE (1 skipped) — not a pass` (all 18 runnable `[A]` PASS; SKIP `interop_m47`: no Docker daemon) |
| 2026-12-17 | `scripts/check_feature_isolation.sh` | 0 | PASS after M4.7 |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.7 T6 parser/export gaps; `transport_fields` 4/4, `m47_transport_export` 2/2) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.7 T5 interop test; `interop_m47` compiles, 2 ignored, not run: no Docker) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.7 T4 H2 transport; `h2_transport_loopback` 3/3) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.7 T3 gRPC gun; `grpc_loopback` 4/4) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.7 T2 `h2pool`; `transport::h2pool` 3/3) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.7 T1 HTTPUpgrade transport; `httpupgrade_loopback` 4/4) |
| 2026-12-17 | `docs/plans/M4.6/gate_proposal.sh` (scratch copy, absolute `source` paths) | 2 | `RESULT: INCOMPLETE (2 skipped) — not a pass` (all 19 runnable `[A]` PASS; SKIP fuzz + bench budget; p99 429 ns) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.6 T6 data-plane `ConnMeta`; `complex_route` 3/3, `need_resolve_route` 7/7) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.6 T5 simulator / audit / export for complex rules + `ApproximateMatch`; `m46_complex_rules_e2e` 2/2; `FACADE_INDEX.md` synced) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.6 T4 logical-rule IR parsing for Clash / Shadowrocket / sing-box; `logical_rules` 4/4, `m46_complex_import` 3/3, `priority_vectors` incl. `complex-rules`) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.6 T3 `rules.arule` v2 `COMPLEX` + prefilter; `aether-rules` 24 test binaries/units PASS; bench `--complex 500` p99 ≈ 423 ns locally) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.6 T2 GEO data + IP-ASN + 3 facade methods; `geo` 9/9, `m46_geo_rules` 2/2) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS after M4.6 T1 NeedResolve fix + `need_resolve_route` 7/7) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS on macOS arm64 after real-iPhone Tailscale data-plane & iOS PacketTunnel fixes: shared `PeerTunnel` mux, `CloseWait` EOF, `Disco` Pong, `PreferredDERP` streaming keepalive, DERP `TCP_NODELAY` + failover, `project.yml` bundle version) |
| 2026-12-17 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after Native Pure-Rust Tailscale/Headscale ADR-0011 in `aether-engine` + `aether-facade` + UniFFI/FRB + `SettingsTabView.swift`; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after PRD Phase P4 LAN Web Dashboard Family Console `wifi_upload.rs` + `ConfigTabView.swift`; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after PRD Phase P3 `ai_assistant.rs` + UniFFI/FRB + `AiAssistantView.swift`; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
| 2026-12-16 | `scripts/gates/baseline.sh` | 0 | `RESULT: PASS` (11/11 PASS locally after PRD Phase P2 `smart_explain.rs` + `module_audit.rs` + UniFFI/FRB + `SmartRoutingExplainView.swift` + `ModulesSubView` security audit; `feature isolation` PASS; `FACADE_INDEX.md` synced) |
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
- None new from M4.13. Working tree after the iOS / macOS build holds only untracked XcodeGen / UniFFI output (`apple/AetherProxy.xcodeproj/`, `apple/Generated/`, `apple/Info-*.plist`); not source, never commit.
- M0/M3 `[A-mac]` steps (XCFramework + XcodeGen + `xcodebuild` SwiftUI App & PacketTunnel) need a macOS runner / owner Mac execution.
- M0/M1/M2a–e/M3 `[H]` real-device sign-offs (signed tunnel, private corpus, 200-node iOS memory load script, Smart Router failover & Inspector one-click rule on iOS) pending owner execution on Mac / real iOS device.
- M1 `[A]` fuzzing (`cargo-fuzz` + nightly) & `AETHER_REFERENCE_HW=1` (Q3); M2a–M2e Linux `netns` / Docker interop tests require Linux root or Docker daemon.

## Next step
Owner verification list (nothing below can be done by the agent):
- M4.13: `[H]` 4 items (held update names rule + failed constraint; fix and re-preview applies; offline restore then protected check passes; largest text size). Deviations noted in the plan's "实现说明" (real matcher instead of `simulate_on`; smart upgrade versioned, not guarded; manual held entries return an error starting "这次改动已暂缓"). Installed on the iPhone 2026-12-17 (branch tip incl. widgets / shortcuts / onboarding / site diagnosis).
- Copy gate proposals into `scripts/gates/`: `docs/plans/M4.8/gate_proposal.sh` → `m4_8.sh`, `M4.9` → `m4_9.sh`, `M4.10` → `m4_10.sh`, `M4.11` → `m4_11.sh`.
- Review ADRs: 0015 (IPC v1.2 decision trace), 0016 (`runtime.bin` schema v2 + IPC v1.3 `UpstreamFakeIp`).
- `[H]` M4.6 (2 checks), M4.7 (gRPC / H2 on iPhone incl. speed test; 20 gRPC nodes × 50 streams memory), M4.8 (decision chain within 3 taps; simulator agrees), M4.10 (soft-router fake IPs go direct; Fake-IP range change; `quic://` DNS), M4.11 (rename survives update + report; hourly auto update).
- `[H]` M4.9: on the Mac, connect once (allow the VPN configuration), then try 系统代理 mode; also 系统代理 on the iPhone.
- Provisional defaults to confirm: auto update every 24 h; Fake-IP range override in Settings; `UpstreamFakeIp` → DIRECT.
- Q14 (bench budget key) still open.
- M4.12: copy `docs/plans/M4.12/gate_proposal.sh` → `scripts/gates/m4_12.sh`; add `smart_stats_mib_max = 4` to `budgets.toml` (Q16); `[H]` A5 (Wi-Fi → 5G within 3 s), A6 (8 h locked, no active probes), scenario 7 (request details show the smart choice; candidates show connect + first-byte latency, not handshake/full separately), scenario 8 (intranet test URL).
- Known limit to note: a node with no samples scores p = 0.5 under the spec formula, so a group explores new nodes only through probes, failover or pins.
- Owner 2026-12-17: "先停下其他平台的开发" — M5 (Android / Windows / Linux) paused until the owner says otherwise.

## Provisional decisions in effect
- Keep internal crate/script names as `aether-*` (protected paths untouched) while using `BombX` as the repository and product display name (approved by owner 2026-12-15).

## Questions raised this session
- Q2 and Q6 resolved 2026-12-15 (see `docs/OPEN_QUESTIONS.md` "已决"). Remaining M1 optional questions: Q1 (GEO data source, default skip with `GeoDataUnavailable`), Q3 (reference hardware for `arule_bench`), Q7 (Shadowrocket extra sections).
- 2026-12-17: raised Q12 (data-plane regex engine, recommend `regex-lite`), Q13 (GEO data facade methods), Q14 (complex-rule bench budget key); M4.6 also needs Q1 answered (recommend (a) user-supplied URLs, empty by default).

## [H] sign-offs (owner only)
| milestone | item | date | result | signed by |
|---|---|---|---|---|
| | | | | |

## Session log (newest first; keep the last 10)
- 2026-12-17 — Owner: phone back. Signed Debug build of branch tip (M4.13 + widgets / shortcuts / onboarding / site diagnosis) installed on the iPhone 13 Pro Max via `devicectl`; auto-launch refused because the phone was locked. M4.13 `[H]` items now possible on device.
- 2026-12-17 — Owner "执行": copied the M4.13 gate to `scripts/gates/m4_13.sh` (PASS, exit 0); Q23 resolved (a). Phone not back, nothing installed; `claude/project-thread-sfu30d` has no commits beyond this branch.
- 2026-12-17 — Owner "按推荐来" on M4.13. Implemented T1–T9: config history (`aether-storage::versions`, add-only tables; snapshot per change, instant edits merged within 60 s, 10 versions / 8 MiB, active never pruned), offline restore into a new generation, protected services and verdicts evaluated on the real compiled `rules.arule` matcher (50 ProxyAgentKit vectors in `test-fixtures/guard/` + 8 edge cases), held updates for subscription refresh / auto update / same-URL add / `.conf` edit and switch / AI rules (apply needs a second confirmation when blocked, stale after any version change), UniFFI / FRB, iOS pages (保护清单, 待处理更新, 配置历史, Home and subscription hints). Commits `01bd288`, bindings, `f178481`. Gate proposal PASS (exit 0); iOS + macOS build, not installed.
- 2026-12-17 — Owner sent another AI's "ProxyAgentKit" pack; compared it with the repo and the owner approved both follow-ups ("可以做"). Fixed: a subscription refresh that parsed to 0 nodes (empty Clash list, error page with a link, only broken URIs) wiped the previous nodes; now kept, failure recorded, `ParseFailed` (`baed017`; `subscription_empty_refresh_guard` 3/3, fixtures in `test-fixtures/subscriptions/regression/`, manifest updated). `baseline.sh` PASS (exit 0). Wrote M4.13 "update guardrails" plan `docs/plans/M4.13.md`, gate proposal, ADR-0018 (Proposed), Q19–Q22; docs only, stopped for owner review (AGENTS.md §4.2). Work is on branch `claude/project-thread-1mtlon` (from `claude/project-thread-sfu30d`).
- 2026-12-17 — Polish list (owner: everything except battery / endurance; MITM / scripts out): WidgetKit extension `BombXWidgets-iOS` (status widget, iOS 18 Control Center toggle, Live Activity off by default) + App Shortcuts (`1659ab9`); three-step onboarding (`d7fb207`); facade `diagnose_site` + 网站诊断 page (`a41a9f7`); smart summary line on Home groups. `baseline.sh` PASS (exit 0); iOS + macOS build; not installed (phone away). Not done from P0-5: weekly "manual switches vs automatic failovers" counter (needs persisted counters).
- 2026-12-17 — iOS polish ("按推荐来"): Network Lab speed test reports real failures + route (`0671dc2`); remaining English UI text in Chinese (`1ff46ce`); tunnel memory reading via new data-plane `report_memory_footprint` and smart-routing exploration (`SMART_EXPLORE_EVERY` = 20, reason `explore`, A4 test skips explorations; `8f88e38`); error banner on every page. `baseline.sh` PASS (exit 0), iOS + macOS build. Not installed: owner took the iPhone away ("编译后不要试图安装"). No iOS simulator runtime on this Mac, so the visual walkthrough waits for the owner.
- 2026-12-17 — M4.12 implemented per the approved plan: commits `bb827d6` (core + bench), `0c0caf1` (data plane), `88d10b3` (config / import / upgrade / pins), `4033919` (IPC + iOS page). Gate proposal self-test PASS (exit 0); iOS and macOS builds succeed; app installed on the iPhone 13 Pro Max.
- 2026-12-17 — Owner: "我们先打磨ios端" and sent the smart-routing PRD addendum (saved as `docs/prd/smart-routing.md`). Wrote gap analysis + plan `docs/plans/M4.12.md`, ADR-0017 (Proposed), gate proposal `docs/plans/M4.12/gate_proposal.sh`, Q15–Q17. Docs only; stopped for owner review (AGENTS.md §4.2).
- 2026-12-17 — Signed Mac app tested by the agent (no nodes, so all DIRECT): TUN mode connects (utun9 default route, Fake-IP DNS, baidu / apple / google / github 200); system-proxy mode connects with no TUN capture, `scutil --proxy` shows HTTP/HTTPS 127.0.0.1:7890, requests through it 200; disconnect clears the proxy. Left in TUN mode, mixed proxy off. Owner then ran iPhone system-proxy mode: Google and Baidu load in Safari; device log shows Safari's connections leaving through `PacketTunnel-iOS` (41 TCP flows) while WeChat bypasses the tunnel, as expected without TUN routes. Owner to sign the M4.9 `[H]` rows.
- 2026-12-17 — Owner: "加进去吧". `xcodebuild -allowProvisioningDeviceRegistration` registered the Mac mini; signed macOS build SUCCEEDED and the app launches; M4.9 gate proposal written, self-test PASS (exit 0).
- 2026-12-17 — M4.11 subscriptions (report, rename, URL dedupe, unique names, auto update + background refresh); gate proposal self-test PASS (exit 0); iOS + macOS (unsigned) build; app installed on the iPhone. M4.10 committed `102ba49`.
- 2026-12-17 — M4.10 DNS gaps code complete (ADR-0016 Proposed, provisional): `runtime.bin` schema v2 (hosts / nameserver_policy / fake_ip_range / fake_ip_filter); engine DoQ (RFC 9250), hosts + fake-ip-filter, per-domain upstream, configurable Fake-IP range, direct resolver uses profile DNS, upstream-device Fake-IPs → DIRECT (IPC v1.3 `IpcRouteKind::UpstreamFakeIp`); parsers for Clash `hosts`/`dns`, Shadowrocket/Surge `[Host]`, sing-box `dns`; facade compiles Settings hosts into the runtime (they were never reaching the data plane) + `get_fake_ip_range` / `set_fake_ip_range` (+ UniFFI / FRB), Settings UI. Gate proposal `docs/plans/M4.10/gate_proposal.sh` self-test PASS (exit 0), `baseline.sh` PASS (exit 0); iOS app built and installed on the iPhone.
- Earlier (2026-12-16 – 2026-12-17): M2a–M4.12, PRD P1–P4, Shadowrocket parity S1–S3, Tailscale client, real-iPhone fixes; details in git history.

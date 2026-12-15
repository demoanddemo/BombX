# M2a 计划 — IPC + 引擎骨架 + Shadowsocks AEAD-2022 + 真机内存基线

- **状态**：Approved（2026-12-16 维护者批准，含 ADR-0006 与 ADR-0007）
- **依据**：`docs/MILESTONES.md` M2a；`docs/SPEC.md` §5.3、§5.5、§5.7、§6.1、§8；`docs/IPC_PROTOCOL.md`；`docs/adr/0006-tun-tcp-stack.md`；`docs/adr/0007-doh-client.md`

## 1. 环境盘点
| 工具 | 版本 / 是否可用 | 影响哪些门禁步骤 |
|---|---|---|
| `rustc` / `cargo` (`stable-x86_64-pc-windows-msvc` on `P:\tools`) | `1.100.1`（可用） | `baseline.sh`、`aether-ipc` 全部测试、`aether-engine` 单元测试与本地回环集成测试 |
| Linux `netns` + `ssserver` (`shadowsocks-rust`) | Windows 本机不可用（需 Linux CI / WSL2） | `m2a.sh` 中 `[A-linux]` netns 端到端 HTTP 穿透测试 |
| `nightly` + `cargo-fuzz` | Windows 受限（需 Linux/macOS） | `m2a.sh` 中 `ipc_decode` fuzz 门禁 |
| macOS + Xcode + iOS 真机 | 维护者本地 Mac / 真机 | `PacketTunnel` 构建与 `[H]` 真机 200 并发内存/切网/零泄漏剧本 |

## 2. 需要维护者先提供的东西
- [ ] **审批前置 ADR**：审阅并批准 `docs/adr/0006-tun-tcp-stack.md`（`smoltcp`）与 `docs/adr/0007-doh-client.md`（精简 `tokio-rustls` DoH/DoT）。
- [ ] **审批本计划与门禁草案**：审阅 `docs/plans/M2a.md`、`docs/plans/M2a/gate_proposal.sh`（审批后复制到 `scripts/gates/m2a.sh`）及 `docs/plans/M2a/load_script.md`。
- [ ] （M2a 末尾 `[H]` 阶段）iOS 真机 + 200 节点测试环境执行 `docs/plans/M2a/load_script.md` 并签字。

## 3. 任务拆解
每个任务可单独验证、单独提交，完成后均需跑 `./scripts/gates/baseline.sh`。

| id | 任务 | 改动的文件 / crate | 验收命令（退出码 0 即完成） | 依赖 |
|---|---|---|---|---|
| T1 | 实现 `aether-ipc` 帧编解码（`[u32 BE len][u8 ver][postcard]`）、全部消息类型、长度/版本严格校验（零 panic、`#![deny(clippy::indexing_slicing)]`）及 fuzz 目标 `ipc_decode` | `crates/aether-ipc/*` | `cargo test -p aether-ipc --all-features && ./scripts/gates/baseline.sh` | — |
| T2 | 实现 `aether-ipc` 异步 `server` / `client` 传输（Unix UDS `0600` + Windows Named Pipe）、请求-应答多路复用、按需遥测推送与有界队列背压（满 `TELEMETRY_QUEUE_FRAMES` 丢最旧），补齐 `IPC_PROTOCOL.md §5` 全部测试（含慢消费者 10s 测试） | `crates/aether-ipc/*` | `cargo test -p aether-ipc --all-features && ./scripts/gates/baseline.sh` | T1 |
| T3 | 实现 `aether-engine` 核心骨架：受限 tokio 运行时构建器（`limits::WORKER_THREADS` / `THREAD_STACK_SIZE`）、代际原子热重载（`shared/current` + `runtime.bin` + `rules.arule` 校验 + `ArcSwap` 回滚保留旧代）、`state/selection.bin` 恢复、连接 `RingBuffer`（`limits::CONNECTION_RING_CAPACITY`）与 `Outbound` trait（含递归 `detour`） | `crates/aether-engine/*` | `cargo test -p aether-engine && ./scripts/gates/baseline.sh` | T2 |
| T4 | 实现 `aether-engine` DNS 与 Fake-IP 引擎：最小 RFC 1035 wire 编解码、DoT / DoH（ADR-0007）、Fake-IP 双向 LRU（`198.18.0.0/15` + `fc00::/18`，`limits::FAKE_IP_CAPACITY`）、按规则国内外分流、RFC1918/Link-Local/Captive Portal 自动放行、关闭 IPv6 时阻断 AAAA 与 IPv6 包 | `crates/aether-engine/*` | `cargo test -p aether-engine && ./scripts/gates/baseline.sh` | T3 |
| T5 | 实现 `aether-engine` TUN + `smoltcp` TCP 栈（ADR-0006）+ 定长 LRU UDP NAT（`limits::UDP_NAT_CAPACITY` / `UDP_NAT_IDLE_SECS`，切网清空）+ 内存压力响应（`Warning`/`Critical` 切换 `TCP_BUFFER_CONSTRAINED`） | `crates/aether-engine/*` | `cargo test -p aether-engine && ./scripts/gates/baseline.sh` | T4 |
| T6 | 实现 `aether-engine` Shadowsocks AEAD-2022（`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305` 及经典 AEAD `aes-256-gcm` / `chacha20-ietf-poly1305`）TCP + UDP 出站，并补齐本地回环与 Linux netns 端到端集成测试 | `crates/aether-engine/*` | `cargo test -p aether-engine && ./scripts/gates/baseline.sh` | T5 |
| T7 | 接线 `aether-facade`（`DataPlaneFacade` 启动/热重载/网络变化/内存压力 + `ControlPlaneFacade` IPC 客户端 `select_node`/`subscribe_telemetry`/`compile_and_activate` 触发 `ReloadRuntime`）与 Apple `PacketTunnel` 薄壳（`utun` fd 获取、`defaultPath` 监听、`MemoryWatchdog`），并跑 `m2a` 门禁 | `crates/aether-facade/*`、`apple/Sources/PacketTunnel/*`、`STATUS.md` | `./scripts/gates/baseline.sh && ./scripts/gates/m2a.sh`（或草案脚本） | T6 |

## 4. 门禁
- 门禁脚本草案：`docs/plans/M2a/gate_proposal.sh`（维护者审阅后复制到 `scripts/gates/m2a.sh`）
- `[H]` 项及其测试步骤（详见 `docs/plans/M2a/load_script.md`）：
  1. 在 iOS 真机运行 200 节点 + 完整分流规则负载剧本（10 分钟、200+ 并发连接、测速 3 次、Wi-Fi/5G 切换 10 次），记录 `phys_footprint`：稳态 ≤ `ios_tunnel_steady_mib_target`（18 MiB），峰值 ≤ `ios_tunnel_peak_mib_target`（26 MiB），零 Jetsam。
  2. 实测切网恢复 ≤ `network_switch_recovery_ms_max`（1000 ms），首包 ≤ `tun_first_packet_ms_target`（300 ms），抓包确认零 DNS 泄漏与零 IPv6 泄漏。

## 5. 风险与需要写的 ADR
| 风险 / 决策 | 应对 | 是否需要 ADR |
|---|---|---|
| TUN 用户态 TCP 栈选型与内存占用 | 选用 `smoltcp` 并严格绑定 `limits::TCP_BUFFER_*` | 是：`docs/adr/0006-tun-tcp-stack.md`（Proposed） |
| 数据面 DoH/DoT 客户端实现（禁用 `reqwest`） | 基于 `tokio-rustls` 精简实现 RFC 8484 / RFC 7858 | 是：`docs/adr/0007-doh-client.md`（Proposed） |
| 角色隔离（数据面绝不可引入 `aether-ir`/`rusqlite`/`yaml`/`reqwest`/`jemalloc`） | 每次任务后运行 `scripts/check_feature_isolation.sh` 机械验证 | 否（ADR-0003 已定义） |
| Windows 本机无法执行 Linux `netns` 与 iOS 真机测试 | 本机用内存虚拟 TUN + 本地回环 SS 服务端测试；Linux `netns` 在 CI/Linux 跑；真机由维护者按 `load_script.md` 验收 | 否 |

## 6. 明确不做
- 不在 M2a 中实现 Trojan / VLESS / Reality / Hysteria2 / WireGuard（分别归 M2b–M2e）。
- 不在 M2a 中实现 Smart Router 评分切换、SQLite 持久化、LogRedactor 或 SwiftUI Track 1/2 完整页面（归 M3）。
- 不修改受保护路径（`budgets.toml`、`scripts/gates/`、`scripts/lib/`、`scripts/check_feature_isolation.sh`、`scripts/gen_facade_index.py`、`docs/generated/`、`.claude/`、`.github/workflows/`）。
- 不实现任何 `SPEC §1.2` 非目标（MITM、JS 脚本、内置节点/订阅）。

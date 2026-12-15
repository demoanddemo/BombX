# M2e 计划 — WireGuard（`boringtun`）出站与互通测试

- **状态**：Approved（2026-12-16 维护者批准）
- **依据**：`docs/MILESTONES.md` M2e；`docs/SPEC.md` §5.3.3；`docs/adr/0006-tun-tcp-stack.md`

## 1. 环境盘点
| 工具 | 版本 / 是否可用 | 影响哪些门禁步骤 |
|---|---|---|
| `rustc` / `cargo` (`stable-x86_64-pc-windows-msvc` on `P:\tools`) | `1.100.1`（可用） | `baseline.sh`、`boringtun` Noise_IK 握手与双向 IP/TCP/UDP 回环测试 |
| Linux `netns` + `wireguard-go` | Windows 无（CI Linux root 环境可选） | `m2e.sh` 中 `netns` 与 `wireguard-go` 的端到端互通测试 |
| macOS + Xcode + iOS 真机 | 维护者本地 Mac / 真机 | 重跑 `docs/plans/M2a/load_script.md` 内存剧本 |

## 2. 需要维护者先提供的东西
- [ ] **审批本计划与门禁草案**：`docs/plans/M2e.md` 与 `docs/plans/M2e/gate_proposal.sh`。
- [ ] （M2e 末尾 `[H]` 阶段）在真机重跑 M2a 内存剧本（`docs/plans/M2a/load_script.md`），切换激活节点为 WireGuard，确认稳态/峰值内存仍在预算内。

## 3. 任务拆解
每个任务可单独验证、单独提交，完成后均需跑 `./scripts/gates/baseline.sh`。

| id | 任务 | 改动的文件 / crate | 验收命令（退出码 0 即完成） | 依赖 |
|---|---|---|---|---|
| T1 | 引入纯 Rust `boringtun`（无 `device` 特性，零 `unsafe` 公开接口），实现 WireGuard 隧道会话层（`WireGuardTunnel`）：Noise_IK 握手、定时 keepalive / rekey、3 字节 Cloudflare WARP `reserved` 头覆盖、IPv4/IPv6 包加解密与 `boringtun` 双端 UDP 回环测试 | `Cargo.toml`、`crates/aether-engine/Cargo.toml`、`crates/aether-engine/src/wireguard/{mod,tunnel}.rs`、`crates/aether-engine/src/lib.rs`、`crates/aether-engine/tests/wireguard_loopback.rs` | `cargo test -p aether-engine --test wireguard_loopback && ./scripts/gates/baseline.sh` | — |
| T2 | 实现 `WireGuardOutbound`（基于 `smoltcp` 虚拟 IP 接口在用户态承载 TCP 流与 UDP 数据包，实现 `Outbound::dial_tcp` / `dial_udp`），接入 `OutboundRegistry::from_runtime_profile`，补充本地 `boringtun` 服务端 TCP/UDP 端到端回环测试 | `crates/aether-engine/src/wireguard/outbound.rs`、`crates/aether-engine/src/outbound.rs`、`crates/aether-engine/tests/wireguard_outbound.rs` | `cargo test -p aether-engine --test wireguard_outbound && ./scripts/gates/baseline.sh` | T1 |
| T3 | 补充 Linux `netns` + `wireguard-go` 互通测试（`#[ignore]`，由门禁脚本在 Linux root 环境执行），补齐 `test-fixtures/` 中 WireGuard 边界/畸形样例（含 `reserved`、PSK、IPv6 local_addresses），跑完整 `baseline.sh` 并更新 `STATUS.md` | `crates/aether-engine/tests/interop_m2e.rs`、`test-fixtures/subscriptions/*`、`STATUS.md` | `cargo test -p aether-engine && ./scripts/gates/baseline.sh` | T2 |

## 4. 门禁
- 门禁脚本草案：`docs/plans/M2e/gate_proposal.sh`（维护者审阅后复制到 `scripts/gates/m2e.sh`）
- `[H]` 项及其测试步骤：
  - 在真机重跑 `docs/plans/M2a/load_script.md`（使用 WireGuard 节点），确认稳态 ≤ `ios_tunnel_steady_mib_target`、峰值 ≤ `ios_tunnel_peak_mib_target`、零 Jetsam，并签字到 `STATUS.md`。

## 5. 风险与需要写的 ADR
| 风险 / 决策 | 应对 | 是否需要 ADR |
|---|---|---|
| `boringtun` 默认开启 `device` / `ffi-bindings` 可能引入平台依赖 | 显式 `default-features = false` 仅用纯 Rust `noise::Tunn` 状态机，保持零 C 依赖与全平台可编译 | 否（MILESTONES.md 已直接指定 `boringtun`） |
| 用户态 WireGuard 承载 `Outbound::dial_tcp` 需要 IP 层 TCP 栈 | 复用 M2a 已通过 ADR-0006 引入的 `smoltcp`，零新增重依赖 | 否 |

## 6. 明确不做
- 不在 M2e 中实现 Smart Router、SQLite 存储或 SwiftUI（归 M3）。
- 不修改受保护路径。

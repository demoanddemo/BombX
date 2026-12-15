# M2d 计划 — Hysteria2（quinn、Brutal / BBR、Salamander 混淆）

- **状态**：Approved（2026-12-16 维护者批准）
- **依据**：`docs/MILESTONES.md` M2d；`docs/SPEC.md` §5.3.3、§8；`docs/adr/0009-hysteria2-brutal-cc.md`（Proposed）

## 1. 环境盘点
| 工具 | 版本 / 是否可用 | 影响哪些门禁步骤 |
|---|---|---|
| `rustc` / `cargo` (`stable-x86_64-pc-windows-msvc` on `P:\tools`) | `1.100.1`（可用） | `baseline.sh`、Brutal 拥塞控制单测、Salamander 混淆单测、Hysteria2 QUIC 回环集成测试 |
| Docker + `tobyxdd/hysteria` 容器 | Windows/CI 可选（无容器时跳过参考服务端步骤） | `m2d.sh` 中与官方 `hysteria` 服务端互通测试 |
| macOS + Xcode + iOS 真机 | 维护者本地 Mac / 真机 | 重跑 `docs/plans/M2a/load_script.md` 内存剧本（重点观察 QUIC 缓冲） |

## 2. 需要维护者先提供的东西
- [ ] **审批前置 ADR**：`docs/adr/0009-hysteria2-brutal-cc.md`（`quinn` + 自定义 `BrutalController` + `BbrConfig` 回退 + `AsyncUdpSocket` Salamander）。
- [ ] **审批本计划与门禁草案**：`docs/plans/M2d.md` 与 `docs/plans/M2d/gate_proposal.sh`。
- [ ] （M2d 末尾 `[H]` 阶段）在真机重跑 M2a 内存剧本（`docs/plans/M2a/load_script.md`），切换激活节点为 Hysteria2，重点记录 QUIC 缓冲下的稳态/峰值 `phys_footprint`。

## 3. 任务拆解
每个任务可单独验证、单独提交，完成后均需跑 `./scripts/gates/baseline.sh`。

| id | 任务 | 改动的文件 / crate | 验收命令（退出码 0 即完成） | 依赖 |
|---|---|---|---|---|
| T1 | 引入 `quinn`（`runtime-tokio` + `rustls-ring`）与纯 Rust `blake2`，实现 `BrutalController`（5 秒滑动窗口 `ack_rate` 补偿、`cwnd` 钳位）+ `BbrConfig` 回退，以及 Salamander UDP 混淆编解码（`BLAKE2b-256(password \|\| salt)` XOR + `quinn::AsyncUdpSocket` 封装），附单元测试 | `Cargo.toml`、`crates/aether-engine/Cargo.toml`、`crates/aether-engine/src/hysteria2/{mod,brutal,salamander}.rs`、`crates/aether-engine/tests/hysteria2_cc_obfs.rs` | `cargo test -p aether-engine --test hysteria2_cc_obfs && ./scripts/gates/baseline.sh` | ADR-0009 |
| T2 | 实现 Hysteria2 协议线格式与 `Hysteria2Outbound`：HTTP/3 `POST /auth`（`Hysteria-Auth` / `Hysteria-CC-RX` / `Hysteria-Padding`，响应 `233` 认证成功）、QUIC 双向流 TCP 代理帧（`0x401` + varint addr + padding）、QUIC Datagram UDP 分片/重组帧（`SessionID + PacketID + FragID + FragCount + addr + payload`）、受控 QUIC 内存窗口配置与端口跳跃解析，附本地 QUIC 回环服务端（含 Salamander）集成测试 | `crates/aether-engine/src/hysteria2/{mod,protocol}.rs`、`crates/aether-engine/src/lib.rs`、`crates/aether-engine/tests/hysteria2_loopback.rs` | `cargo test -p aether-engine --test hysteria2_loopback && ./scripts/gates/baseline.sh` | T1 |
| T3 | 将 `Hysteria2Outbound` 接入 `OutboundRegistry::from_runtime_profile`，补充官方 `tobyxdd/hysteria` Docker 容器互通测试（`#[ignore]`），补齐 `test-fixtures/` 中 Hysteria2 边界/畸形样例（含 `salamander` 混淆与 `hop_ports`），跑完整 `baseline.sh` 并更新 `STATUS.md` | `crates/aether-engine/src/outbound.rs`、`crates/aether-engine/tests/interop_m2d.rs`、`test-fixtures/subscriptions/*`、`STATUS.md` | `cargo test -p aether-engine && ./scripts/gates/baseline.sh` | T2 |

## 4. 门禁
- 门禁脚本草案：`docs/plans/M2d/gate_proposal.sh`（维护者审阅后复制到 `scripts/gates/m2d.sh`）
- `[H]` 项及其测试步骤：
  - 在真机重跑 `docs/plans/M2a/load_script.md`（使用 Hysteria2 节点），重点观察 QUIC 缓冲与高并发下的稳态/峰值 `phys_footprint`（≤ 18 MiB / ≤ 28 MiB，零 Jetsam），并签字到 `STATUS.md`。

## 5. 风险与需要写的 ADR
| 风险 / 决策 | 应对 | 是否需要 ADR |
|---|---|---|
| Hysteria2 Brutal 拥塞控制与 QUIC 内存边界 | 使用 `quinn::congestion::Controller` 实现 `BrutalController` + 收紧 `TransportConfig` 窗口 | 是（`docs/adr/0009-hysteria2-brutal-cc.md`） |
| `quinn` 默认启用 `aws-lc-rs` 在 Windows/iOS 需 CMake/NASM | 显式 `default-features = false, features = ["runtime-tokio", "rustls-ring"]`，复用已有 `ring` 后端 | 否 |
| Hysteria2 HTTP/3 `/auth` 握手精简实现 | 在 QUIC 单向控制流（type `0x00`）发送最小 HTTP/3 `SETTINGS` 帧，并在首个双向流发送 QPACK 静态字面量编码的 `POST /auth` 请求帧（无需引入完整 `h3` crate 依赖树），与官方 `hysteria` 服务端完全互通 | 否 |

## 6. 明确不做
- 不在 M2d 中实现 WireGuard（M2e）或 Smart Router / SQLite / SwiftUI（M3）。
- 不修改受保护路径。

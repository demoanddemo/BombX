# M2b 计划 — Trojan + VLESS（TLS）出站与互通测试

- **状态**：Approved（2026-12-16 维护者批准）
- **依据**：`docs/MILESTONES.md` M2b；`docs/SPEC.md` §5.3.3；`docs/adr/0007-doh-client.md`

## 1. 环境盘点
| 工具 | 版本 / 是否可用 | 影响哪些门禁步骤 |
|---|---|---|
| `rustc` / `cargo` (`stable-x86_64-pc-windows-msvc` on `P:\tools`) | `1.100.1`（可用） | `baseline.sh`、`aether-engine` Trojan/VLESS 回环 TLS 集成测试 |
| Docker + `xray` / `sing-box` 容器 | Windows/CI 可选（无容器时跳过参考服务端步骤） | `m2b.sh` 中与官方 `xray` / `sing-box` 的容器互通测试 |
| macOS + Xcode + iOS 真机 | 维护者本地 Mac / 真机 | 重跑 `docs/plans/M2a/load_script.md` 内存剧本 |

## 2. 需要维护者先提供的东西
- [ ] **审批本计划与门禁草案**：`docs/plans/M2b.md` 与 `docs/plans/M2b/gate_proposal.sh`。
- [ ] （M2b 末尾 `[H]` 阶段）在真机重跑 M2a 内存剧本（`docs/plans/M2a/load_script.md`），确认加入 Trojan + VLESS TLS 后稳态/峰值内存仍在预算内。

## 3. 任务拆解
每个任务可单独验证、单独提交，完成后均需跑 `./scripts/gates/baseline.sh`。

| id | 任务 | 改动的文件 / crate | 验收命令（退出码 0 即完成） | 依赖 |
|---|---|---|---|---|
| T1 | 实现 `aether-engine` 共享 TLS 拨号器（SNI、ALPN、`insecure` 选项，复用 `tokio-rustls` + `webpki-roots`）与轻量 WebSocket 客户端传输层（RFC 6455 客户端升级 + 帧编解码，零重依赖，支持 `early_data`） | `crates/aether-engine/src/transport/*` | `cargo test -p aether-engine --test transport_tls_ws && ./scripts/gates/baseline.sh` | — |
| T2 | 实现 Trojan 出站（`TrojanOutbound`）：SHA-224 十六进制密码头 + `\r\n` + CMD（TCP `0x01` / UDP `0x03`）+ SOCKS5 地址 + `\r\n` + 载荷、UDP 分包编解码（`ATYP + addr + port + len + \r\n + payload`），支持 `via` 递归 `detour` 与 WebSocket 传输，附回环 TLS 服务端测试 | `crates/aether-engine/src/trojan/*`、`crates/aether-engine/tests/trojan_loopback.rs` | `cargo test -p aether-engine --test trojan_loopback && ./scripts/gates/baseline.sh` | T1 |
| T3 | 实现 VLESS（TLS）出站（`VlessOutbound`）：v0 协议头（`version=0x00` + 16B UUID + addons len + CMD TCP/UDP + port BE + VLESS addr + 载荷）与响应头解析（跳过 `version + addons`）、UDP 2 字节长度前缀分包，支持 `via` 递归 `detour` 与 WebSocket 传输，附回环 TLS 服务端测试 | `crates/aether-engine/src/vless/*`、`crates/aether-engine/tests/vless_loopback.rs` | `cargo test -p aether-engine --test vless_loopback && ./scripts/gates/baseline.sh` | T1 |
| T4 | 将 `Ss2022Outbound`、`TrojanOutbound`、`VlessOutbound` 接入 `OutboundRegistry::from_runtime_profile(&RuntimeProfile)` 工厂方法，补充与 `xray` / `sing-box` 容器互通测试（`#[ignore]`，由门禁脚本在有容器环境时执行），跑完整 `baseline.sh` 并更新 `STATUS.md` | `crates/aether-engine/src/outbound.rs`、`crates/aether-engine/tests/interop_m2b.rs`、`STATUS.md` | `cargo test -p aether-engine && ./scripts/gates/baseline.sh` | T2、T3 |

## 4. 门禁
- 门禁脚本草案：`docs/plans/M2b/gate_proposal.sh`（维护者审阅后复制到 `scripts/gates/m2b.sh`）
- `[H]` 项及其测试步骤：
  - 在真机重跑 `docs/plans/M2a/load_script.md`（切换激活节点为 Trojan / VLESS TLS），记录稳态/峰值 `phys_footprint` 对比基线并签字到 `STATUS.md`。

## 5. 风险与需要写的 ADR
| 风险 / 决策 | 应对 | 是否需要 ADR |
|---|---|---|
| Trojan 密码摘要需 SHA-224（`sha2` crate，纯 Rust） | 引入纯 Rust `sha2`（无 `unsafe`、体积小），数据面隔离检查放行 | 否 |
| WebSocket 传输层是否引入重型 `tokio-tungstenite` 还是精简 RFC 6455 客户端 | 精简 RFC 6455 客户端仅 ~180 行安全 Rust，零 `http`/`httparse` 传递依赖，保持 iOS Tunnel 极小体积 | 否 |
| VLESS Reality / XTLS-Vision / uTLS 指纹 | 严格留到 M2c（开工前先写 TLS 栈 ADR，SPEC §8） | 否（M2c 处理） |

## 6. 明确不做
- 不在 M2b 中实现 VLESS Reality、XTLS-Vision 或 uTLS 指纹（归 M2c）。
- 不在 M2b 中实现 Hysteria2（M2d）、WireGuard（M2e）或 Smart Router / SQLite / SwiftUI（M3）。
- 不修改受保护路径。

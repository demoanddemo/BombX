# M2c 计划 — VLESS REALITY + XTLS-Vision + uTLS 指纹

- **状态**：Approved（2026-12-16 维护者批准）
- **依据**：`docs/MILESTONES.md` M2c；`docs/SPEC.md` §5.3.3、§8；`docs/adr/0008-reality-tls-stack.md`（Proposed）

## 1. 环境盘点
| 工具 | 版本 / 是否可用 | 影响哪些门禁步骤 |
|---|---|---|
| `rustc` / `cargo` (`stable-x86_64-pc-windows-msvc` on `P:\tools`) | `1.100.1`（可用） | `baseline.sh`、uTLS 指纹字节验证测试、REALITY 回环测试、XTLS-Vision 状态机测试 |
| Docker + `teddysun/xray` 或 `ghcr.io/xtls/xray-core` 容器 | Windows/CI 可选（无容器时跳过参考服务端步骤） | `m2c.sh` 中与官方 `xray` 服务端互通及 ClientHello 指纹抓包验证 |
| macOS + Xcode + iOS 真机 | 维护者本地 Mac / 真机 | 重跑 `docs/plans/M2a/load_script.md` 内存剧本 |

## 2. 需要维护者先提供的东西
- [ ] **审批前置 ADR**：`docs/adr/0008-reality-tls-stack.md`（纯 Rust 精简 TLS 1.3 + uTLS + REALITY + XTLS-Vision 方案）。
- [ ] **审批本计划与门禁草案**：`docs/plans/M2c.md` 与 `docs/plans/M2c/gate_proposal.sh`。
- [ ] （M2c 末尾 `[H]` 阶段）在真机重跑 M2a 内存剧本（`docs/plans/M2a/load_script.md`），切换激活节点为 VLESS + REALITY + XTLS-Vision，确认稳态/峰值内存仍在预算内。

## 3. 任务拆解
每个任务可单独验证、单独提交，完成后均需跑 `./scripts/gates/baseline.sh`。

| id | 任务 | 改动的文件 / crate | 验收命令（退出码 0 即完成） | 依赖 |
|---|---|---|---|---|
| T1 | 实现 uTLS ClientHello 字节级构造器与指纹模板（`chrome` / `firefox` / `safari` / `ios` / `randomized`）：支持 GREASE、套件排序、扩展顺序、SNI、ALPN、X25519 `key_share`、SessionId 注入钩子与 ClientHello 解析器 + JA3 摘要校验单元测试 | `Cargo.toml`、`crates/aether-engine/Cargo.toml`、`crates/aether-engine/src/transport/utls.rs`、`crates/aether-engine/tests/utls_fingerprint.rs` | `cargo test -p aether-engine --test utls_fingerprint && ./scripts/gates/baseline.sh` | ADR-0008 |
| T2 | 实现纯 Rust TLS 1.3 客户端握手与记录层引擎 + REALITY 客户端握手（X25519 ECDH + HKDF-SHA256 `AuthKey`、SessionId AEAD 载荷、`AES-128-GCM` / `AES-256-GCM` / `ChaCha20-Poly1305` TLS 1.3 记录保护、HMAC-SHA512 服务端 Ed25519 证书认证、`split_raw` 供 Vision 切换），附本地 REALITY 模拟服务端回环测试 | `crates/aether-engine/src/transport/reality.rs`、`crates/aether-engine/src/transport/mod.rs`、`crates/aether-engine/tests/reality_loopback.rs` | `cargo test -p aether-engine --test reality_loopback && ./scripts/gates/baseline.sh` | T1 |
| T3 | 实现 XTLS-Vision（`xtls-rprx-vision`）流状态机：首包 UUID + Vision padding 帧编解码（`0x00 continue` / `0x01 end` / `0x02 direct`）、内层 TLS 1.3 握手识别（ClientHello / ServerHello / ChangeCipherSpec / AppData）与外层 REALITY 脱离直通（direct splice），并接入 `VlessOutbound`（当 `flow == "xtls-rprx-vision"`）与 `OutboundRegistry::from_runtime_profile` | `crates/aether-engine/src/vless/vision.rs`、`crates/aether-engine/src/vless/mod.rs`、`crates/aether-engine/src/outbound.rs`、`crates/aether-engine/tests/vless_vision_loopback.rs` | `cargo test -p aether-engine --test vless_vision_loopback && ./scripts/gates/baseline.sh` | T2 |
| T4 | 补充官方 `xray` 容器互通与 ClientHello 指纹校验测试（`#[ignore]`，供 `m2c.sh` 在有 Docker 环境执行），补齐 `test-fixtures/` 中 VLESS REALITY 边界/畸形样例（SPEC §7.5），跑完整 `baseline.sh` 并更新 `STATUS.md` | `crates/aether-engine/tests/interop_m2c.rs`、`test-fixtures/subscriptions/*`、`STATUS.md` | `cargo test -p aether-engine && ./scripts/gates/baseline.sh` | T3 |

## 4. 门禁
- 门禁脚本草案：`docs/plans/M2c/gate_proposal.sh`（维护者审阅后复制到 `scripts/gates/m2c.sh`）
- `[H]` 项及其测试步骤：
  - 在真机重跑 `docs/plans/M2a/load_script.md`（使用 VLESS + REALITY + XTLS-Vision 节点），确认稳态 ≤ `ios_tunnel_steady_mib_target`、峰值 ≤ `ios_tunnel_peak_mib_target`、零 Jetsam，并签字到 `STATUS.md`。

## 5. 风险与需要写的 ADR
| 风险 / 决策 | 应对 | 是否需要 ADR |
|---|---|---|
| REALITY / XTLS-Vision / uTLS 无法通过 `rustls` 公开 API 实现 | 选用纯 Rust 精简 TLS 1.3 引擎（`x25519-dalek` + `hkdf` + `hmac`），避免 BoringSSL C++ 交叉编译与 Go 内存爆炸 | 是（`docs/adr/0008-reality-tls-stack.md`） |
| TLS 1.3 握手边界（分片握手、多记录粘包、密钥推导） | 按 RFC 8446 编写完整转录哈希与状态机测试，并在 `interop_m2c.rs` 中对接官方 `xray-core` 验证 | 否 |
| XTLS-Vision padding 边界（跨 TLS 记录切分、非 TLS 内层流量回退） | 非 TLS 流量在读取首 5 字节判定后优雅退回普通 Vision 填充透传，不触发误切直通 | 否 |

## 6. 明确不做
- 不在 M2c 中实现 Hysteria2（M2d）、WireGuard（M2e）或 Smart Router / SQLite / SwiftUI（M3）。
- 不为普通 TLS（DoH/DoT、Trojan）替换 `tokio-rustls`（仍保留标准 WebPKI 验证）。
- 不修改受保护路径。

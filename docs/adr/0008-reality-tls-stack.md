# 0008 — REALITY / XTLS-Vision / uTLS 指纹 TLS 栈选型

- **状态**：Accepted（2026-12-16 维护者批准）
- **日期**：2026-12-16
- **关联**：SPEC §5.3.3、§7、§8；`docs/MILESTONES.md` M2c；`budgets.toml`（`ios_tunnel_*`）

## 背景
M2c 需要在 `aether-engine`（数据面）中交付 **VLESS + REALITY + XTLS-Vision + uTLS 指纹**（`chrome` / `firefox` / `safari` / `ios` / `randomized`），并满足：
1. **uTLS 指纹一致**：ClientHello 的加密套件顺序、GREASE 值、扩展列表顺序、`supported_groups`、`signature_algorithms`、ALPN、`supported_versions`、`key_share`、`padding` 等字节级特征需与目标浏览器一致（JA3 / JA4 校验）。
2. **REALITY 握手改写**：在 TLS 1.3 `ClientHello.session_id`（32 B）中写入由 `X25519(client_ephemeral_priv, server_reality_pub)` + `HKDF-SHA256` 派生的 `AuthKey` 加密的 `[version(3B), pad(1B), timestamp(4B), short_id(8B)]` 密文，并用 `HMAC-SHA512(AuthKey, server_ed25519_pub)` 替代标准 WebPKI 校验证书。
3. **XTLS-Vision 裸流切换（`xtls-rprx-vision`）**：在检测到内层 TLS 1.3 握手完成进入 ApplicationData 后，需要脱离外层 TLS 记录加解密，直接透传底层 TCP 字节流，同时对首包及控制块执行 Vision padding 帧封装（`[uuid?][command: 0=continue|1=end|2=direct][content_len u16][padding_len u16][content][pad]`）。
4. **工程红线**：`unsafe_code = "deny"`、零 C/C++ 工具链跨平台依赖（iOS `aarch64-apple-ios` / macOS / Windows MSVC / Android）、iOS `PacketTunnel` 稳态内存 ≤ 18 MiB / 峰值 ≤ 28 MiB。

`rustls` 公开 API 不支持任意 ClientHello 字节级改写、REALITY `SessionId` 注入与证书 HMAC 校验，也不允许在握手后剥离记录层直接 splice 底层 TCP 流（SPEC §8）。

## 选项
1. **纯 Rust 精简 TLS 1.3 客户端握手 + 记录层引擎（专用于 REALITY / uTLS / Vision）+ 现有 `tokio-rustls` 保留用于标准 TLS**
   - 优点：
     - **100% 安全 Rust（`#![forbid(unsafe_code)]`）**：复用 `aether-engine` 已有的 `aes-gcm`、`chacha20poly1305`、`sha2`、`getrandom`，仅新增三个轻量纯 Rust 密码原语 crate：`x25519-dalek`、`hkdf`、`hmac`。
     - **完全掌控 ClientHello 字节布局**：uTLS 模板引擎可直接按目标浏览器（Chrome / Firefox / Safari / iOS）生成完全匹配的 GREASE、套件顺序、扩展顺序与长度填充，JA3/JA4 确定性可测。
     - **天然支持 XTLS-Vision 裸流切换**：记录层与底层 `BoxedStream` 在同一所有权结构内，满足 Vision `command = 2 (Direct)` 时零拷贝切换为直接透传，无额外缓冲或双层加解密开销。
     - **零 C/C++ 构建依赖 & 极低内存占用**：无需 CMake/Ninja/Perl/BoringSSL，二进制增量 < 100 KiB，不增加 iOS `PacketTunnel` 常驻内存压力。
     - **职责清晰**：标准 TLS 场景（DoH/DoT、Trojan、普通 VLESS+TLS）继续使用成熟审计的 `tokio-rustls` + `webpki-roots`，精简 TLS 1.3 引擎仅覆盖 REALITY（严格 TLS 1.3 + X25519 + AES-128/256-GCM / ChaCha20-Poly1305）所需子集，攻击面和代码量可控（~800–1200 行）。
   - 缺点：需严格遵循 RFC 8446 状态机与转录哈希（Transcript Hash）规范，并通过与官方 `xray` 服务端互操作测试及回环测试验证边界情况（如 `HelloRetryRequest`、分片握手消息、密钥更新）。
2. **引入 BoringSSL（`boring` / `boring-sys`）或维护私有 `rustls` fork**
   - 缺点：`boring-sys` 需 CMake/Perl/Clang 跨平台编译，增大 iOS Tunnel 二进制 4–6 MiB，引入大量 `unsafe` FFI，且依然需要打 C 补丁才能支持 REALITY `SessionId` 与 XTLS-Vision 裸流 splice；维护私有 `rustls` fork 长期同步成本极高。
3. **通过 cgo 嵌入 Go `utls` / `xray-core`**
   - 缺点：Go 运行时常驻内存 15–25 MiB 且有 GC 尖峰，直接击穿 iOS `PacketTunnel` 18 MiB / 28 MiB Jetsam 预算，违背 ADR-0001 核心架构。

## 决策
选择选项 1：**保留 `tokio-rustls` 处理标准 TLS；在 `aether-engine` 内实现纯 Rust 精简 TLS 1.3 客户端引擎（`src/transport/utls.rs` + `src/transport/reality.rs`）与 XTLS-Vision 流状态机（`src/vless/vision.rs`）**。

新增数据面依赖仅限纯 Rust、无 `unsafe` 公开接口的密码学原语：`x25519-dalek`、`hkdf`、`hmac`（受 `scripts/check_feature_isolation.sh` 校验）。

## 后果
- 数据面保持纯 Rust 零 C/C++ 构建依赖，Windows / macOS / iOS / Android 构建路径一致。
- ClientHello 指纹可逐字节单元测试（校验 JA3 / 扩展序列 / GREASE），并与官方 `xray` 容器端到端互通。
- XTLS-Vision 在内层 TLS 1.3 建立后可平滑切换至直通模式，避免双层 TLS 加解密带来的 CPU 与内存开销。

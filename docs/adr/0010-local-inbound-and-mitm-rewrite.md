# 0010 — 放开本地 HTTP/SOCKS5 入站与可选 HTTPS MITM / Rewrite / 脚本引擎（修订 SPEC §1.2）

- **状态**：Accepted（2026-12-16 维护者批准）；§2 脚本条款 Superseded by 0023（维护者 2026-12-18）
- **日期**：2026-12-16
- **关联**：SPEC §1.2、§3.2、§5.3；`budgets.toml`（`ios_tunnel_*`）

## 背景
`docs/SPEC.md` §1.2 原先将以下两类能力列为 v1 非目标（除非经过 ADR 批准）：
1. **本地 HTTP / SOCKS5 入站代理**（用于同局域网的电脑、Switch、PS5、Apple TV 共享 iPhone 代理连接，对标 Shadowrocket / Surge / Stash 的「允许局域网连接」）。
2. **可选 HTTPS MITM / URL Rewrite / Header Rewrite / 轻量脚本引擎**（对标 Surge / Shadowrocket 的高级重写与脚本生态）。

维护者已明确要求将上述能力纳入 BombX 的后续阶段（Phase D / M4.5）。为了在提供这些高级能力的同时**不破坏 iOS PacketTunnel 的 18 MiB 稳态 / 28 MiB 峰值内存红线**，需要制定严格的架构与内存隔离方案。

## 决策
批准在 **Phase D（M4.5）** 中按以下约束实现这两类能力：

### 1. 本地 HTTP / SOCKS5 入站代理（`aether-engine/src/inbound/`）
- **默认关闭**：用户需在设置中显式开启（支持仅监听 `127.0.0.1` 或开启 `allow_lan` 监听 `0.0.0.0`），端口可配置（默认 HTTP `7890` / SOCKS5 `7891`）。
- **零额外重依赖**：纯 Rust 基于 `tokio::net::TcpListener` 实现标准 RFC 1928 SOCKS5（`CONNECT` + `UDP ASSOCIATE`）与 HTTP/1.1 `CONNECT` / 普通 HTTP 代理，复用现有 `RuleMatcher` 与 `OutboundRegistry`，内存开销极低（单连接复用水位与 TUN 相同，受 `PressureLevel::Critical` 约束）。

### 2. 可选 HTTPS MITM / URL Rewrite / Header Rewrite / 脚本引擎
- **默认完全关闭（零常驻内存开销）**：仅当用户在设置中主动开启 MITM 并手动安装信任自签名 Root CA（`.cer` 描述文件）后，才对用户显式列入 `mitm_hostnames` 白名单的域名启用 TLS 拦截；其余所有流量保持零拷贝直通。
- **证书生成与缓存**：Root CA 由控制面生成并存入 OS Keychain（符合 SPEC §5.4 隐私红线）；数据面按需签发叶子证书，LRU 缓存上限 **64 张**（内存压力 `Warning`/`Critical` 时立即清空）。
- **URL Rewrite / Header Rewrite**：在控制面编译进规则结构，数据面以零拷贝流式匹配执行 `302` / `307` / `reject` / `header-add` / `header-del` / `header-replace`。
- **轻量沙箱脚本引擎**：禁止引入 V8 / JavaScriptCore 重型运行时（会击穿 iOS 28 MiB Jetsam 上限）；采用极轻量的纯 Rust 沙箱表达式/脚本执行器（限制单次执行时间 ≤ 50 ms、内存 ≤ 512 KiB），支持 Surge/Shadowrocket 兼容的 `$request` / `$response` / `$done(...)` 核心子集。

## 后果
- 正式修订 `SPEC §1.2`，允许 Phase D（M4.5）落地本地 HTTP/SOCKS5 入站与可选 MITM / Rewrite / 轻量脚本。
- 默认关闭状态下，iOS `PacketTunnel` 稳态与峰值内存与 M2a–M3 完全一致，零额外 Jetsam 风险。
- 仍严格保持 `data-plane` 角色隔离（无 SQLite / YAML / `reqwest` / jemalloc）与隐私红线（无内置节点、密钥仅存 Keychain）。

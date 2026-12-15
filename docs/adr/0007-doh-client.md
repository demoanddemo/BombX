# 0007 — 数据面 DoH / DoT DNS 客户端实现选型

- **状态**：Accepted（2026-12-16 维护者批准）
- **日期**：2026-12-16
- **关联**：SPEC §3.2、§5.3.3、§8；`budgets.toml`（`ios_tunnel_*`）；`scripts/check_feature_isolation.sh`

## 背景
`aether-engine`（数据面）需要支持按规则分流解析 DNS（国内外隔离），支持 DoH（DNS-over-HTTPS，RFC 8484）、DoT（DNS-over-TLS，RFC 7858）及后续 DoQ（DNS-over-QUIC，RFC 9250），并与 Fake-IP 双向 LRU 协同工作。

红线限制：
- 数据面**禁止**链接 `reqwest`（`scripts/check_feature_isolation.sh` 机械检查）。
- iOS `PacketTunnel` 以 `opt-level = "z"` 构建，内存预算极紧（稳态 ≤ 18 MiB）。

## 选项
1. **精简自研 RFC 8484 DoH（基于 `tokio-rustls` + 精简 HTTP/1.1 Keep-Alive，必要时支持 `h2`）+ 自研 RFC 7858 DoT + 最小 DNS 报文编解码**
   - 优点：
     - DoH 的 RFC 8484 `POST /dns-query`（`Content-Type: application/dns-message`、`Accept: application/dns-message`、`Content-Length`）请求与响应体均小于 4 KiB，精简 HTTP/1.1 Keep-Alive over `tokio-rustls`（或按 ALPN 复用 TLS 连接）仅需 ~200 行安全 Rust，零 `hyper`/`reqwest` 庞大依赖树，二进制体积增量极小。
     - DoT（2 字节大端长度前缀 + DNS wire bytes over `tokio-rustls`）与 DoH 共用同一套 `rustls::ClientConfig` 和 DNS 线格式编解码器，代码复用率高、内存完全可控。
     - 可直接复用 `aether-engine` 的 `Outbound` trait（支持通过代理出站发起远端 DoH/DoT 查询，防止 DNS 泄漏）。
   - 缺点：若上游 DoH 服务端强制要求 HTTP/2（仅通告 `h2` ALPN），纯 HTTP/1.1 可能无法握手，需预留 `h2` 回退或直接支持 HTTP/1.1 + `h2`。
2. **引入 `hyper` + `hyper-util` + `h2` + `http` 全套 HTTP 栈**
   - 优点：开箱支持 HTTP/1.1 与 HTTP/2。
   - 缺点：引入数十个传递依赖，显著增大 iOS Tunnel 二进制体积和连接池常驻内存。
3. **引入 `hickory-resolver`（原 `trust-dns`）**
   - 优点：功能完整，原生支持 DoH/DoT/DoQ。
   - 缺点：依赖树庞大，且难以直接无缝接入自定义的 `Outbound` 链式代理与 Fake-IP/规则联动逻辑。

## 决策
选择选项 1：**基于 `tokio-rustls` 的精简自研 DoH（RFC 8484）+ DoT（RFC 7858）+ 最小 RFC 1035 DNS wire 编解码器**。

- M2a 先落地标准 DNS wire 编解码（A / AAAA / CNAME / EDNS0 最小子集，严格 `#![deny(clippy::indexing_slicing)]`）、UDP 明文（仅用于明确配置的直连内网/运营商 DNS）、DoT（RFC 7858）和 DoH（RFC 8484 over HTTP/1.1 Keep-Alive + `tokio-rustls`），并支持经 `Outbound::dial_tcp` 走代理隧道查询远端 DoH/DoT。
- 若 M2a 实测主流 DoH 服务端（Cloudflare `1.1.1.1`、Google `dns.google`、AliDNS `dns.alidns.com`）存在仅支持 `h2` 的情况，则在独立小模块中按 ALPN 协商补充 `h2` 帧发送（不引入 `hyper` / `reqwest`）。
- DoQ（RFC 9250）在 M2d 引入 `quinn` 后复用同一 QUIC 依赖补齐，避免在 M2a 提前引入 QUIC 体积。

## 后果
- 数据面完全不依赖 `reqwest` / `hyper` / `hickory-resolver`，保持 `PacketTunnel` 极小体积与低内存占用。
- DoH/DoT 查询天然支持通过 `Outbound` 走代理出站，保障 M2a `[H]` 零 DNS 泄漏要求。

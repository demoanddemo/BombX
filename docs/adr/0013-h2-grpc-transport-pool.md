# 0013 — gRPC / H2 传输的 HTTP/2 连接模型

- **状态**：Accepted（2026-12-17 维护者批准："按推荐来"）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：SPEC §5.3.3；`aether_engine::limits`；`budgets.toml`（`ios_tunnel_*`）；`docs/plans/M4.7.md`

## 背景
VLESS / VMess / Trojan 的 gRPC（gun）与 H2 传输都跑在 HTTP/2 之上。数据面已依赖 `h2 0.4`（Tailscale 控制面在用），不需要新 crate，但必须决定 HTTP/2 连接怎么建、怎么复用，以及窗口参数怎么设，才能守住 iOS 扩展的内存预算。

## 选项
| 选项 | 优点 | 缺点 | 证据 |
|---|---|---|---|
| A. 每节点共享一条（或少量）HTTP/2 连接，每条代理连接是其中一个流 | 只握手一次，新连接延迟低；TLS / 连接级缓冲只有一份，内存省；与 Xray、sing-box 客户端默认行为一致 | 单连接被掐断会同时影响该节点上的所有流；TCP 层队头阻塞 | Xray / sing-box 的 gRPC 客户端默认复用连接 |
| B. 每条代理连接单独建一条 HTTP/2 连接 | 实现最简单；故障隔离好 | 每条连接都要 TCP + TLS 握手，延迟高；每条连接各有一份 TLS 与窗口缓冲，高并发测速时内存线性增长，iOS 上风险大 | — |

## 决策
选择 A，并加以下约束：
1. 连接池键 = 节点 id + TLS 参数；每键最多 `limits::H2_MAX_CONNS_PER_NODE` 条连接，单连接并发流达到 `limits::H2_MAX_CONCURRENT_STREAMS` 时开新连接。
2. 初始流窗口、连接窗口、最大帧大小、空闲关闭时间全部定义在 `aether_engine::limits`，按 iOS 收紧，不使用 `h2` 默认值。
3. 连接断开时：已有流按错误关闭；新流触发重建。符合"切换与故障只影响新连接"的原则（`crates/aether-engine/AGENTS.md`）。
4. 节点配置了 `via`（中转）时不进池，每条流单独建连接，避免池键与中转链耦合。
5. ALPN 为空时强制 `h2`；REALITY 透传 ALPN（`transport/reality.rs`）。

## 后果
- 新增 `transport/h2pool.rs`、`grpc.rs`、`h2.rs`、`httpupgrade.rs`，`dial_transport` 增加对应分支。
- 新增 `limits` 常量；新增回环测试与 Docker 互通测试 `interop_m47`；`[H]` 真机内存剧本加 20 节点 × 50 并发流场景。
- 重新评估时机：真机测出单连接被运营商限速或频繁重置，或池化后内存超出 `ios_tunnel_peak_mib_target` 时，考虑改为每节点多连接轮转或退回选项 B。

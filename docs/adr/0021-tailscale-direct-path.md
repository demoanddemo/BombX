# 0021 — Tailscale 直连：端点上报、IPv6、按往返时间选路、切网重打

- **状态**：Accepted（维护者 2026-12-17 "按推荐来"）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：`docs/plans/M4.14.md`；ADR-0011（纯 Rust Tailscale 客户端）

## 背景
ADR-0011 的实现已有 STUN、Disco `Ping` / `Pong` / `CallMeMaybe` 和"收到 `Pong` 后切 UDP、20 s 无回包退回 DERP"。实际使用中几乎总在走 DERP 中继，原因是：
- 只用 IPv4 候选（蜂窝网多为 CGNAT，IPv4 打洞成功率低；原生 IPv6 常常能直通）。
- 不在 `MapRequest` 里上报本机端点，`CallMeMaybe` 只带 STUN 地址，对端无法主动发起；同一局域网内也不会走局域网地址。
- 不比较延迟，第一条回 `Pong` 的路径就用。
- 网络切换后不重新 STUN，旧路径失效后要等 20 s 超时。
- 经 Tailscale 的 UDP 直接报错。

## 决定
1. 端点：本机局域网地址（v4 + v6）+ STUN 公网地址（v4，v6 直接用接口地址），写进 `MapRequest.Endpoints`，`CallMeMaybe` 带全。
2. 候选：对端所有端点（v4 + v6）都发 `Ping`；按 `Pong` 往返时间选最小的；每 10 s 复测，新路径比当前快 ≥ 20% 且连续两次才切（防抖）。
3. 退回：直连连续 3 次 `Ping` 无回 或 20 s 无入站流量 → DERP；DERP 始终保持连接，切换不丢包。
4. 切网：`notify_network_changed` 触发重新 STUN、刷新端点、立即重打。
5. UDP：`dial_udp` 走同一对端隧道里的 smoltcp UDP socket。
6. 状态：`tailscale_status.json` 每对端追加 `path`、`endpoint`、`rtt_ms`、`last_change_reason`。
7. 内存：每对端多一个候选表（≤ 16 条），不新开常驻任务。

## 后果
- 好处：5G 下直连成功率与延迟明显改善；能看到走的是哪条路。
- 代价：协议细节须对照开源 tailscale 的 `disco` / `magicsock` 与公开文档，只用已发布的线上格式；端口映射（NAT-PMP / UPnP / PCP）不做。

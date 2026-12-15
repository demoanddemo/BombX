# 0009 — Hysteria2 Brutal 拥塞控制与 QUIC 内存边界选型

- **状态**：Accepted（2026-12-16 维护者批准）
- **日期**：2026-12-16
- **关联**：SPEC §5.3.3、§8；`docs/MILESTONES.md` M2d；`budgets.toml`（`ios_tunnel_*`）

## 背景
M2d 需要在 `aether-engine`（数据面）中交付 **Hysteria2** 出站（基于 QUIC / `quinn`，支持 Brutal 与 BBR 拥塞控制、Salamander UDP 混淆、TCP 流代理与 UDP datagram 代理，并支持端口跳跃 `hop_ports`），同时满足：
1. **Brutal 拥塞控制**：按用户配置的上行带宽 `up_mbps`（及服务端返回的 `Hysteria-CC-RX` 协商速率）计算发送速率与拥塞窗口，按近期丢包率动态补偿发送率，在丢包链路下保持稳定吞吐；未配置带宽时回退到 BBR。
2. **iOS PacketTunnel 内存预算**：QUIC 发送/接收窗口、Datagram 队列与重传缓冲是 M2d 真机内存重点观察项（稳态 ≤ 18 MiB，峰值 ≤ 28 MiB）。
3. **零 `unsafe`、零 C 工具链**：保持纯 Rust 跨平台构建，不引入 `quiche`（BoringSSL）或 `msquic`。

## 选项
1. **基于 `quinn` 的自定义 `quinn::congestion::Controller`（`BrutalController`）+ 内置 `BbrConfig` 回退 + `quinn::AsyncUdpSocket` 实现 Salamander 混淆**
   - 优点：
     - `quinn` 原生暴露 `quinn::congestion::Controller` 与 `ControllerFactory` trait，无需 fork `quinn` 或编写任何 `unsafe` 代码即可实现完整的 Hysteria2 Brutal 算法：
       - 维护 5 秒滑动时间桶（按秒统计 `acked_bytes` / `lost_bytes`），计算 `ack_rate = clamp(acked / (acked + lost), 0.2, 1.0)`；
       - 计算有效发送速率 `pacing_bps = target_bps / ack_rate` 与拥塞窗口 `cwnd = clamp(pacing_bps * rtt * 2, min_cwnd, max_cwnd)`；
       - 当 `up_mbps` 未配置或为 0 时直接使用 `quinn::congestion::BbrConfig`。
     - **Salamander UDP 混淆**可通过实现 `quinn::AsyncUdpSocket` 透明包裹 `tokio::net::UdpSocket`，在收发每个 UDP 包时应用 `BLAKE2b-256(password || salt_8B)` XOR 混淆（支持 `hop_ports` 端口跳跃切换目标端口）。
     - **受控 QUIC 内存窗口**：通过 `quinn::TransportConfig` 显式收紧 `stream_receive_window`（默认 256 KiB）、`receive_window`（默认 1 MiB）、`send_window`（默认 1 MiB）、`datagram_receive_buffer_size`（64 KiB）与 `max_idle_timeout`，避免大并发下 QUIC 缓冲触发 iOS Jetsam。
     - 顺带为 M2a 预留的 **DoQ（DNS-over-QUIC，RFC 9250）** 提供共享 `quinn` 依赖基础。
   - 缺点：`quinn` 会增加约 250–350 KiB 的 `release-extension` 二进制体积，需在 M2d `[H]` 真机剧本中重点核对 `phys_footprint`。
2. **仅使用 `quinn` 内置 BBR / Cubic，不实现 Brutal**
   - 缺点：不满足 M2d 规范要求（`docs/MILESTONES.md` 明确要求 Brutal / BBR），且在高丢包弱网下无法发挥 Hysteria2 优势。
3. **引入 C/C++ QUIC 栈（`quiche` / `msquic`）**
   - 缺点：引入 BoringSSL / CMake / `unsafe` FFI 依赖，违背 ADR-0008 纯 Rust 原则并大幅增大 iOS Tunnel 体积。

## 决策
选择选项 1：**引入纯 Rust `quinn`（`runtime-tokio` + `rustls-ring`，零 `aws-lc-rs` C 构建依赖），通过 `quinn::congestion::Controller` 实现 `BrutalController`（未配速时回退 `BbrConfig`），通过 `quinn::AsyncUdpSocket` 实现 Salamander 混淆，并收紧 QUIC 窗口参数保护 iOS 内存预算**。

Salamander 哈希依赖纯 Rust `blake2`（或 `blake2b_simd` 最小实现，零 `unsafe`）。

## 后果
- `aether-engine` 保持 100% 纯安全 Rust、零 C/C++ 工具链。
- Brutal 滑动窗口速率/丢包补偿逻辑可在单元测试中确定性验证（模拟 0%、10%、30%、50% 丢包率下的 `cwnd` 收敛与上限钳位）。
- QUIC 缓冲有硬性上限，配合真机剧本（`docs/plans/M2a/load_script.md`）验证 M2d 内存达标。

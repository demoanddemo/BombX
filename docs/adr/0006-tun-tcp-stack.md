# 0006 — TUN 用户态 TCP 栈选型（`smoltcp`）

- **状态**：Accepted（2026-12-16 维护者批准）
- **日期**：2026-12-16
- **关联**：SPEC §5.3.2、§8；`budgets.toml`（`ios_tunnel_*`）；`crates/aether-engine/src/lib.rs`（`limits::TCP_BUFFER_*`）

## 背景
数据面（`aether-engine`）从平台壳接收原始 IP 层的 TUN 设备（iOS/macOS `utun` fd、Android `VpnService` fd、Windows `wintun`、Linux `tun`），需要把入站 IPv4/IPv6 包重组为 TCP 字节流并把 UDP 数据报交给 NAT 表，再经规则路由和出站协议转发。

iOS `NEPacketTunnelProvider` 的稳态内存目标为 `ios_tunnel_steady_mib_target`（18 MiB）、峰值上限 `ios_tunnel_peak_mib_fail`（34 MiB），且项目红线要求零非必要 `unsafe`、禁用 `jemalloc`、控制单连接缓冲（`limits::TCP_BUFFER_DEFAULT = 32 KiB`、`limits::TCP_BUFFER_CONSTRAINED = 16 KiB`）。

## 选项
1. **`smoltcp`（纯 Rust、可精确控制每连接缓冲）**
   - 优点：纯安全 Rust（无 C/FFI `unsafe` 攻击面），内置完整 RFC 793/SACK/窗口缩放/重传/拥塞控制，每个 `tcp::Socket` 的收发环形缓冲大小在创建时由调用方显式指定（可直接绑定 `limits::TCP_BUFFER_DEFAULT` / `limits::TCP_BUFFER_CONSTRAINED`），零隐式大内存池；社区在 `tun` + 代理引擎（如 `shadowsocks-rust`、`netstack-smoltcp`）中已有成熟实践。
   - 缺点：需要一层轻量 `Device` 适配器把异步 TUN 通道与 `smoltcp::iface::Interface::poll` 衔接。
2. **绑定 C `lwIP`（`lwip` / `netstack-lwip`）**
   - 优点：内存占用低，成熟度高。
   - 缺点：引入 C 工具链交叉编译（iOS arm64 / sim / macOS / Android NDK / Windows MSVC）与大量 `unsafe` FFI 边界，违背项目纯 Rust 与最小 `unsafe` 红线，排查内存越界成本高。
3. **完全自研用户态 TCP 栈**
   - 优点：完全可控。
   - 缺点：弱网/丢包/乱序/半关闭/RST/窗口探测/时间戳等边界极多，研发与调试周期远超 M2a 范围。

## 决策
选择选项 1（**`smoltcp`**，开启 `std`、`medium-ip`、`proto-ipv4`、`proto-ipv6`、`socket-tcp`、`socket-udp`，关闭不用的以太网/DHCP/DNS 特性以减小体积）。

- 单连接 TCP RX/TX 缓冲严格按 `aether_engine::limits::TCP_BUFFER_DEFAULT` 分配；收到 `MemoryPressureLevel::Critical` 时，新建连接切换至 `limits::TCP_BUFFER_CONSTRAINED` 并收紧半开连接队列上限。
- UDP 直接在 IP 层解析并交由定长 LRU `UDP_NAT_CAPACITY` 处理，避免不必要的状态机开销。

## 后果
- `aether-engine` 保持纯 Rust 零 C 依赖，跨 Apple/Android/Windows/Linux 构建一致。
- 需在 M2a 的 `[H]` 真机负载剧本（200+ 并发连接 10 分钟）中实测 `smoltcp` 内存占用，确认满足 `ios_tunnel_steady_mib_target` 与 `ios_tunnel_peak_mib_target`。

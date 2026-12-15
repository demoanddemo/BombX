# M2a 真机负载与内存基线测试剧本

> 对应 `docs/MILESTONES.md` M2a `[H]` 验收项及 `budgets.toml`（`ios_tunnel_*`、`tun_first_packet_ms_target`、`network_switch_recovery_ms_max`）。
> 后续 M2b–M2e 每新增一个协议，均需重跑本剧本并记录内存对比。

## 1. 测试前置准备
1. **测试设备**：iOS 16+ 真机（建议记录机型与系统版本到 `STATUS.md`）。
2. **构建方式**：使用 `release-extension` profile 构建 `AetherCoreTunnel.xcframework`，真机签名安装 App + PacketTunnel。
3. **测试配置**：
   - 导入包含 **200 个节点**（至少 1 个可用 Shadowsocks AEAD-2022 节点作为激活节点）+ 完整分流规则（≥ 50,000 条规则编译为 `rules.arule`）的配置。
   - 开启 Fake-IP 与国内外分流 DNS（DoH/DoT）；默认关闭 IPv6 代理（测试零 IPv6 泄漏）。
4. **观测工具**：Xcode Instruments（Allocations / Activity Monitor，观测 `PacketTunnel` 进程的 `phys_footprint`）+ 路由器/Mac 侧 `tcpdump` 抓包。

## 2. 执行步骤（总时长 ≥ 10 分钟）
1. **冷启动与首包耗时**：
   - 打开 VPN 开关，记录从 `startTunnel` 到首个 HTTPS 请求收到首字节的耗时（要求 ≤ `tun_first_packet_ms_target` = **300 ms**，红线 ≤ 800 ms）。
2. **持续并发负载（10 分钟）**：
   - 保持 **200+ 并发 TCP/UDP 连接**（可通过并发压测脚本访问测试站点 + 多路视频/网页浏览），持续 10 分钟。
   - 期间执行 **3 次大带宽测速**（下载 + 上传）。
3. **切网恢复（10 次）**：
   - 负载期间在 **Wi-Fi 与 5G/蜂窝网络之间切换 10 次**。
   - 每次切换记录网络恢复可用耗时（要求 ≤ `network_switch_recovery_ms_max` = **1000 ms**），确认无僵死连接、无隧道重启。
4. **泄漏抓包验证**：
   - 在局域网出口抓取测试机流量，确认：
     - 零明文 53 端口 DNS 泄漏（所有需代理域名 DNS 均走隧道/加密 DoH/DoT）。
     - 未开启 IPv6 代理时，零 IPv6 流量泄漏且 AAAA 解析被正确阻断。
5. **App 前后台切换**：
   - 将主 App 切至后台，确认遥测 IPC 断开、`PacketTunnel` 内存与 CPU 立即回落；回到前台恢复实时流量推送。

## 3. 验收指标与签字记录
| 指标 | 目标值（`budgets.toml`） | 失败红线 | 实测值 | 结论 |
|---|---:|---:|---|---|
| 稳态 `phys_footprint` | ≤ 18 MiB | > 25 MiB | _待填_ | |
| 峰值 `phys_footprint` | ≤ 26 MiB | > 34 MiB | _待填_ | |
| Jetsam / 隧道崩溃次数 | 0 | ≥ 1 | _待填_ | |
| 冷启动首包耗时 | ≤ 300 ms | > 800 ms | _待填_ | |
| 切网恢复耗时（10 次最大） | ≤ 1000 ms | > 1000 ms | _待填_ | |
| DNS / IPv6 泄漏 | 0 | ≥ 1 | _待填_ | |

实测通过后，由维护者在 `STATUS.md` 的 `[H] sign-offs` 表中记录日期、机型、实测值并签字。

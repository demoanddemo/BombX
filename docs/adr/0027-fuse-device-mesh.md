# 0027 — Fuse（引信）设备互联架构：WireGuard 数据面、零服务器信令与三阶连接阶梯

- **状态**：Accepted（维护者 2026-12-18 批准开工）
- **日期**：2026-12-18
- **提出者**：agent（维护者确认 Q47–Q52 按推荐默认值）
- **关联**：`docs/MILESTONES.md` M4.16、`docs/plans/M4.16.md`；SPEC §3、§5.3、§5.4、§5.7、§5.8；ADR-0011、ADR-0021、ADR-0024、ADR-0026；Q47–Q52

## 背景
用户希望在 BombX 中提供类似 Surge Ponte 的私有设备互联能力（工作名 **Fuse / 引信**），让在外使用 5G / 公共 Wi-Fi 的 iPhone / Mac 无缝访问家里的 Mac 与局域网服务（NAS、路由器、内部 Web 服务等），并能把家里 Mac 作为分流规则出口（如住宅 IP 场景）。

硬性约束：
1. **隐私红线（SPEC §5.4）**：不得内置第三方协调服务器、不得引入云端遥测或中转服务；设备私钥仅存本机 OS Keychain，永不落盘 SQLite、`runtime.bin`、日志或导出文件。
2. **iOS 隧道内存红线（SPEC §5.3，`budgets.toml`）**：开启 Fuse 后 PacketTunnel 稳态与峰值仍须满足 `ios_tunnel_steady_mib_target` / `ios_tunnel_peak_mib_target`；未启用 Fuse 时零常驻内存。
3. **核重壳薄（SPEC §3）**：Apple 侧 Swift 壳仅调用系统 CloudKit / Keychain API 传递原始信令数据；所有密钥派生、WireGuard 握手、STUN / Disco 打洞、路径选路、规则路由与状态机 100% 在 Rust 内核中实现。
4. **角色隔离（SPEC §3.2，ADR-0003）**：数据面不得链接 `aether-ir`、`aether-storage`、SQLite、`reqwest`。

## 选项
| 决策点 | 选项 | 优点 | 缺点 |
|---|---|---|---|
| 名称与规则语法（Q47） | **(a) `Fuse` / 引信、`设备名.fuse`、`FUSE:设备名`（导入 Surge 时兼容 `DEVICE:`）**；(b) 沿用 `.sgponte` / `DEVICE:` | 品牌一致，不与 Surge 私有协议混淆，兼容已有 Surge 规则迁移 | 需在规则解析器与导出器中新增目标类型 |
| 被访问端平台（Q48） | **(a) 第一版仅 macOS 当被访问端，iOS / macOS 当访问端**；(b) iOS 同时当被访问端 | 避开 iOS 锁屏挂起与 50 MiB 内存限制，稳定性高 | iOS 之间直连留待后续版本 |
| 发现与密钥交换（Q49） | **(a) iCloud 钥匙串同步公钥 + CloudKit 私有库同步 Endpoint/在线态（扫码配对备用）**；(b) 纯扫码；(c) 依赖 Tailscale 控制面 | 同 Apple ID 零配置、零自建服务器、端到端私钥不出本机 | 需要开发者后台开通 iCloud（CloudKit + 钥匙串共享） |
| 打洞失败中转（Q50） | **(b) 默认关闭，由用户手动指定支持 UDP 的代理策略组/节点中转**；(a) 默认自动开；(c) 不做中转 | 不偷跑用户代理流量，同时解决对称 NAT（公司/5G）无法打洞问题 | 首次使用对称 NAT 时需用户在界面勾选一个中转线路 |
| 隧道与打洞协议（Q51） | **(a) 复用仓库已有 `boringtun`（WireGuard）+ Tailscale STUN/Disco/smoltcp**；(b) 自研加密协议 | 复用 ~65% 现有经过真机验证的代码，安全性与性能成熟 | 需把 Tailscale 模块中的 STUN/Disco/RTT 工具抽成可复用子模块 |

## 决策
1. **命名与规则**：英文 `Fuse`、中文「引信」；内置设备域名 `<device>.fuse`（仅在 Fuse 启用时由数据面 DNS 解析为保留内网地址段 `100.127.0.0/16`）；规则目标 `FUSE:<device>`，导入 Surge `.conf` 时把 `DEVICE:<device>` 映射为 `FUSE:<device>`（`.sgponte` 不认）。
2. **设备角色**：第一版 macOS 可作为 **Host（被访问端）** 或 **Client（访问端）**；iOS 仅作为 **Client（访问端）**。
3. **密钥与信令**：
   - 每台设备首次开启 Fuse 时在 Rust 层生成 X25519 密钥对，**私钥仅存本机不可同步 Keychain**（`AfterFirstUnlockThisDeviceOnly`）；
   - 设备记录（`device_id`、`display_name`、`public_key`、`role`、`lan_endpoints`、`wan_endpoints`、`allow_lan_access`、`allow_exit_node`、`updated_at_ms`）通过薄 Swift 壳读写用户私有 CloudKit 数据库（`CKDatabase.privateCloudDatabase`），由 Rust 序列化/校验签名；
   - 未登录 iCloud 或跨 Apple ID 时，支持二维码离线交换 `(device_id, public_key, endpoints)`，公钥写入本机 SQLite `fuse_peers` 表。
4. **三阶连接阶梯（Path Ladder）**：
   - **L1 局域网直连（LAN Direct）**：优先试探同一局域网 Endpoint；
   - **L2 公网 P2P 打洞（NAT Traversal）**：通过 STUN 获取公网 IPv4/IPv6 映射，复用 `aether-engine` 的 Disco 双向打洞与 RTT 选路；
   - **L3 代理 UDP 中转（Proxy Relay，可选）**：L1/L2 超时且用户为该设备或全局配置了 `relay_group` 时，将 WireGuard UDP 密文包经指定代理出站（支持 UDP 的 Hysteria2 / TUIC / SS UDP / Trojan / VLESS）中继至对端；中转节点只能看到 WireGuard 密文。
   - **乐观首包与低功耗**：发起连接时先并发直连上次缓存 Endpoint，同时触发信令刷新；空闲超过 60 s 停止 Disco 探测，由 WireGuard 懒惰握手唤醒，锁屏零主动探测。
5. **跨进程与产物格式**：
   - `runtime.bin` schema 5 → **schema 6**：末尾追加 `fuse: Option<FuseRuntimeConfig>`（仅含对端公钥、设备名、允许的 LAN 网段、可选 `relay_group` 与角色标志；**不含本机私钥**，私钥由数据面直接从本机 Keychain 读取）；旧 schema 3 / 4 / 5 仍可读，不开 Fuse 时为 `None`。
   - `shared/state/fuse_endpoints.bin`（控制面通过 `write-temp + rename` 发布实时 CloudKit Endpoint 更新，避免每次 IP 变化重编整份 `runtime.bin`）。
   - **IPC v1.6**（仅追加变体，符合 `IPC_PROTOCOL.md` §2）：新增 `IpcRequest::GetFuseStatus`、`IpcRequest::FusePing { device_id }`；`IpcResponse::FuseStatus { peers }`、`IpcResponse::FusePong { device_id, path_kind, rtt_ms }`。

## 后果
- 规范同步：`docs/SPEC.md` §5.8 补入 Fuse 私钥（Keychain）与 `fuse_endpoints.bin` 状态归属；`docs/IPC_PROTOCOL.md` 升级至 v1.6；`docs/ARULE_FORMAT.md` 补充 `FUSE:<device>` 目标说明。
- 新增测试：模拟 NAT 回环双节点握手、打洞失败自动回退代理 UDP 中转、密钥轮换、`FUSE:` / `DEVICE:` 规则编译与匹配、`runtime.bin` schema 6 编解码兼容、CloudKit 信令载荷校验。
- 重评条件：若未来用户强烈要求 iOS 之间直连或 Apple TV 作为常驻 Host，再基于本架构扩展 Host 角色，不改 WireGuard 与信令协议。

## 追记（2026-12-19，M4.16 T11–T16，Q53–Q55 已决）
- **CloudKit 记录即 CallMeMaybe**：没有 DERP 时，签名的 CloudKit 设备记录承担 Tailscale `CallMeMaybe` 的角色。两端各自通过 STUN（Q53：默认 `stun.cloudflare.com:3478`，失败再试 `stun.l.google.com:19302`，可改可关）和 IPv6 绑定端口得到本机公网候选端点，写入记录的 `wan_endpoints`；对端读到更新后双方同时向对方全部候选端点连发 Disco Ping，先出站的一方让自己这侧的防火墙 / NAT 放行回包。
- **IPC v1.7**（仅追加）：`IpcRequest::GetFuseSelfEndpoints`、`IpcResponse::FuseSelfEndpoints { endpoints }`；`export_fuse_signaling_record` 签名不变，`wan_endpoints` 传空时控制面经 IPC 自动补（Q55）。
- **Host 也打洞**：Host 端读取 `fuse_endpoints.bin` 中的对端候选端点并主动发 Ping；`fuse_endpoints.bin` 格式不变。
- **Mac Host 拉取**（Q54）：Host 开启时 App 每 15 s 拉一次 CloudKit，唤醒 / 切网时立刻拉；CloudKit 推送订阅留作后续。

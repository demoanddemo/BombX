# 架构决策记录（ADR）

- 文件名：`NNNN-短标题.md`，编号递增，**永不复用**。
- 状态：`Proposed`（agent 或维护者提出）→ `Accepted` / `Rejected`（**只有维护者能改**）→ 将来可能变成 `Superseded by NNNN`。
- 一份 ADR 只写一个决策。已经 `Accepted` 的 ADR 不改正文，要改就写一份新的去取代它。
- 规范（SPEC 等）引用 ADR 编号；ADR 记录"为什么"，规范记录"是什么"。

| # | 标题 | 状态 |
|---|---|---|
| 0001 | 规则优先级语义与 `.arule` v1 布局 | Proposed |
| 0002 | 运行产物按代际目录原子发布 | Proposed |
| 0003 | 按角色分包构建绑定产物，按角色选择 panic 策略 | Proposed |
| 0004 | 新增 `aether-runtime` crate 存放 `runtime.bin` schema | Proposed |
| 0014 | REALITY 客户端发送 X25519MLKEM768 混合密钥 | Accepted |
| 0015 | 决策链：数据面决策日志与 IPC 追加请求 | Proposed |
| 0016 | `runtime.bin` schema v2：DNS 扩展字段 | Proposed |
| 0019 | 按 Wi-Fi 名自动切换：`runtime.bin` schema 4 与数据面覆盖层 | Accepted |
| 0020 | 持久日志：位置、格式、写入方式与隐私 | Accepted |
| 0021 | Tailscale 直连：端点上报、IPv6、按往返时间选路、切网重打 | Accepted |
| 0022 | HTTPS MITM 与 HTTP 改写引擎 | Accepted |
| 0023 | 脚本引擎 QuickJS-ng（部分取代 ADR-0010 §2） | Accepted |
| 0024 | `runtime.bin` schema 5、代际脚本文件、加密脚本存储 | Accepted |
| 0025 | 模块：格式、参数、合并顺序、更新确认 | Accepted |
| 0026 | iOS 界面改版「航线」：四个去处、设置收进面板、自己的视觉语言 | Proposed |
| 0027 | Fuse（引信）设备互联架构：WireGuard 数据面、零服务器信令与三阶连接阶梯 | Accepted |

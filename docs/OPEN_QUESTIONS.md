# OPEN_QUESTIONS.md — 未决问题

> agent 遇到规范缺失、歧义或冲突时追加到这里（AGENTS.md §5）。维护者给出决定后，把条目移到页尾的"已决"，并写明结论去了哪里（SPEC 第几节或哪份 ADR）。
>
> 格式：**Qn 标题** — 阻塞什么 / 背景 / 选项 / 推荐默认值 / 状态

---

### Q1 GEOIP / GEOSITE 数据从哪里来
- **阻塞**：M1 中 GEO 类规则的编译。不阻塞其余部分：未配置时按选项 (c) 处理，跳过并给 `GeoDataUnavailable` 告警。
- **背景**：Clash 配置里几乎都有 `GEOIP,CN,DIRECT`。红线禁止数据面加载 geosite.dat，所以只能在控制面编译期展开（ARULE_FORMAT §5）。
- **选项**：(a) 用户在设置里填写 GEO 数据 URL，由控制面下载；(b) 随 App 打包某个公开数据集（需核对许可证，以及它与"不内置第三方内容"红线是否冲突）；(c) v1 不支持，统一跳过并告警。
- **推荐**：(a)；未配置时退回 (c)。
- **状态**：待决

### Q2 Bundle ID、App Group ID、开发团队
- **状态**：已决（见页尾"已决"）

### Q3 基准测试的参考硬件
- **阻塞**：M1 bench 预算的强制执行（`AETHER_REFERENCE_HW=1`）。
- **推荐**：固定使用一台 Apple Silicon Mac，在本条中记录型号、系统版本、Rust 版本。
- **状态**：待决

### Q4 Smart Router 参数（SPEC §5.3.4 中的提议值）
- **状态**：已决（见页尾"已决"）

### Q5 订阅拉取在哪一层做
- **阻塞**：M1 的"从 URL 导入"和 M3 的订阅管理 UI。
- **背景**：v2.0 中 `aether-ir` 负责"订阅拉取"，但 facade 只有 `import_subscription(raw_content, source_url)`，没有"添加 / 刷新订阅"的方法。很多机场按 User-Agent 返回不同格式。
- **选项**：(a) 在 Rust 控制面拉取（rustls 的 HTTP 客户端），新增 `add_subscription(url)` / `refresh_subscription(source_id)`；(b) 由 Swift / Dart 拉取后把内容交给 `import_subscription`。
- **推荐**：(a)，这符合"壳要薄"的原则。默认 UA 需维护者确定。
- **状态**：待决（涉及 facade API，必须由维护者决定）

### Q6 agent 在哪种环境下工作
- **状态**：已决（见页尾"已决"）

### Q7 Shadowrocket `.conf` 中除节点、策略组、规则之外的段
- **背景**：`[General]` 的 `dns-server` / `skip-proxy`、`[Host]`、`[URL Rewrite]`、`[MITM]`、`[Script]`。
- **推荐**：v1 支持 `[General]` 的 DNS 相关项和 `skip-proxy`（转换为 DIRECT 规则）；其余段整体跳过，并给 `UnsupportedOption` 告警（与 SPEC §1.2 非目标一致）。
- **状态**：待决

### Q8 App 在后台期间的流量统计
- **推荐**：数据面每 60 s 把累计计数原子写入 `shared/state/traffic.bin`，控制面回到前台时合并进 SQLite。
- **状态**：待决

### Q9 E2EE 同步的细节（M4 前必须定）
- 主密钥如何在设备之间分发（iCloud Keychain 同步？二维码？恢复码？）、AES-GCM nonce 策略、冲突消解的粒度（整份快照还是按实体）、Lamport 时钟存放在哪里。
- **状态**：待决

### Q10 v2.0 中两个 KPI 的解释
- "单次查询 ≤ 2 μs"在 v2.1 中解释为 p99（`arule_lookup_p99_ns_max`）。
- "导入容错率 ≥ 99%"在 v2.1 中定义为：私有语料中实际导入节点数 / 标注的预期节点数（SPEC §2）。
- **状态**：待维护者确认

### Q11 最低系统版本与 Control Center 控件
- **状态**：已决（见页尾"已决"）

---

## 已决

- **Q2（2026-12-15）**：Apple Developer Team `Zemin Shao`（Team ID：`X7C6U5RBVY`，Individual，有效至 `2027-09-08`，已开通 App Groups 与 Network Extensions）。App Bundle ID：`com.X7C6U5RBVY.bombx`；PacketTunnel Bundle ID：`com.X7C6U5RBVY.bombx.packet-tunnel`；AetherKit Bundle ID：`com.X7C6U5RBVY.bombx.kit`；App Group ID：`group.com.X7C6U5RBVY.bombx.shared`。结论已写入 `apple/project.yml`、`apple/Entitlements/{App,PacketTunnel}.entitlements` 与 `apple/Sources/AetherKit/AetherSharedConstants.swift`。
- **Q6（2026-12-15）**：agent 在 Windows 本机开发并运行 `[A]` 门禁；`[A-mac]` 构建（XCFramework + XcodeGen + `xcodebuild`）通过 GitHub Actions `macos` runner 验证；维护者批准在 M0 `[A-mac]`/`[H]` 待签期间并行起草并推进 M1 纯 Rust 核心计划。
- **Q4（2026-12-16）**：维护者确认直接采用 `SPEC §5.3.4` 提议的 Smart Router 参数默认值（30s 探测周期、无流量 5min/锁屏/低电量暂停主动探测、RTT 100–1000ms、抖动 200ms、样本 < 3 时 `S_succ = 0.5`、未配置场景探测时按比例重分配 `S_target` 权重、1.5s 连接超时、连续 2 周期领先 ≥ 12 分或连续 3 次真实连接失败即时切换）。
- **Q11（2026-12-16）**：维护者确认最低系统版本保留 iOS 16.0，Control Center 控件通过 `@available(iOS 18.0, *)` 在 iOS 18+ 上渐进提供。

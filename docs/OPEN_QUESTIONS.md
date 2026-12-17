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
- **状态**：已决（见页尾"已决"）

### Q2 Bundle ID、App Group ID、开发团队
- **状态**：已决（见页尾"已决"）

### Q3 基准测试的参考硬件
- **阻塞**：M1 bench 预算的强制执行（`AETHER_REFERENCE_HW=1`）。
- **推荐**：固定使用一台 Apple Silicon Mac，在本条中记录型号、系统版本、Rust 版本。
- **状态**：待决

### Q4 Smart Router 参数（SPEC §5.3.4 中的提议值）
- **状态**：已决（见页尾"已决"）

### Q5 订阅拉取在哪一层做
- **状态**：已决（见页尾"已决"）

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

### Q12 数据面正则引擎（M4.6）
- **阻塞**：M4.6 T3（`DOMAIN-REGEX` 及逻辑规则中的正则叶子）。T1、T2、T4 不受影响。
- **背景**：ADR-0012 需要在数据面对域名做正则匹配。红线要求查找路径不分配堆内存、iOS 内存受预算约束；M4.5 的改写引擎为避免 ReDoS 刻意没用正则。
- **选项**：(a) `regex-lite`：线性时间、无回溯、无 Unicode 表、体积小，加载时编译；(b) `regex`：功能全，但体积和编译后内存更大；(c) 不支持正则，继续告警跳过。
- **推荐**：(a)，单条长度与总条数上限放进 `aether_engine::limits`，超限由编译器告警跳过。
- **状态**：已决（见页尾"已决"）

### Q13 GEO 数据的 facade 方法（M4.6）
- **阻塞**：M4.6 T2。
- **背景**：Q1 选 (a) 后，需要让 UI 设置 GEOIP / GEOSITE / ASN 数据 URL、触发更新并查看状态。改 facade API 属于红线，须维护者批准。
- **推荐**：新增 `set_geo_data_sources(GeoDataSources)`、`refresh_geo_data() -> GeoDataStatus`、`get_geo_data_status() -> GeoDataStatus`（控制面，类型在 UniFFI + FRB 子集内）。下载结果缓存在控制面目录，编译时展开，数据面零改动。
- **状态**：已决（见页尾"已决"）

### Q14 复杂规则的基准预算（M4.6）
- **阻塞**：不阻塞；只影响 M4.6 门禁是否有独立阈值。
- **背景**：ADR-0012 引入 `COMPLEX` 段后，`arule_bench` 需要带复杂规则运行。`budgets.toml` 受保护，agent 不能改。
- **推荐**：维护者新增 `arule_bench_complex_rule_count = 500`，并继续用 `arule_lookup_p99_ns_max` 作为延迟上限。未新增前，bench 里把 500 写死在门禁参数中。
- **状态**：待决

### Q15 智能选路测试台：进程内还是 Docker（M4.12）
- **阻塞**：M4.12 T1。
- **背景**：规格 S11 要求 Docker Compose 起 sing-box / Xray，中间放 Toxiproxy 与 tc netem，并用网络命名空间模拟网络切换。这台 Mac 没装 Docker，netem / netns 只有 Linux 才有。
- **选项**：(a) 进程内测试台：可注入故障的假出站 + 确定性时钟，8 个场景写成 `cargo test`，本机和 CI 都能跑；(b) 按规格做 Docker 版，需要先在 Mac 装 Docker Desktop 或准备 Linux 机器；(c) 两者都做。
- **推荐**：先 (a)，Docker 版留到有 Linux 环境时补。
- **状态**：已决（见页尾"已决"）

### Q16 智能选路的内存目标（M4.12）
- **阻塞**：M4.12 T2 的 A8 基准阈值。
- **背景**：规格 A8 写"统计表 < 4 MB，扩展总内存满足 30 MB"；`budgets.toml` 现有 `ios_tunnel_steady_mib_target = 18`、`ios_tunnel_steady_mib_fail = 25`，比规格更严。`budgets.toml` 受保护。
- **推荐**：以 `budgets.toml` 为准；维护者新增 `smart_stats_mib_max = 4`。新增前，A8 基准在门禁参数里写死 4 MiB。
- **状态**：已决（见页尾"已决"）

### Q17 智能选路规格的待定默认值（M4.12）
- **阻塞**：不阻塞；按推荐值先实现，标 provisional。
- **推荐**：倍率不进打分，只用 `weights` 表达；内置站点组先覆盖约 20 个常见服务（Google、YouTube、GitHub、Apple、Microsoft、Netflix、Telegram、OpenAI、Claude 等）；统计不跨设备同步；默认测速 URL 不可达时回退 `http://cp.cloudflare.com/generate_204`；故障转移通知默认关闭。
- **状态**：已决（见页尾"已决"）

---

## 已决

- **Q2（2026-12-15）**：Apple Developer Team `Zemin Shao`（Team ID：`X7C6U5RBVY`，Individual，有效至 `2027-09-08`，已开通 App Groups 与 Network Extensions）。App Bundle ID：`com.X7C6U5RBVY.bombx`；PacketTunnel Bundle ID：`com.X7C6U5RBVY.bombx.packet-tunnel`；AetherKit Bundle ID：`com.X7C6U5RBVY.bombx.kit`；App Group ID：`group.com.X7C6U5RBVY.bombx.shared`。结论已写入 `apple/project.yml`、`apple/Entitlements/{App,PacketTunnel}.entitlements` 与 `apple/Sources/AetherKit/AetherSharedConstants.swift`。
- **Q6（2026-12-15）**：agent 在 Windows 本机开发并运行 `[A]` 门禁；`[A-mac]` 构建（XCFramework + XcodeGen + `xcodebuild`）通过 GitHub Actions `macos` runner 验证；维护者批准在 M0 `[A-mac]`/`[H]` 待签期间并行起草并推进 M1 纯 Rust 核心计划。
- **Q4（2026-12-16）**：维护者确认直接采用 `SPEC §5.3.4` 提议的 Smart Router 参数默认值（30s 探测周期、无流量 5min/锁屏/低电量暂停主动探测、RTT 100–1000ms、抖动 200ms、样本 < 3 时 `S_succ = 0.5`、未配置场景探测时按比例重分配 `S_target` 权重、1.5s 连接超时、连续 2 周期领先 ≥ 12 分或连续 3 次真实连接失败即时切换）。
- **Q11（2026-12-16）**：维护者确认最低系统版本保留 iOS 16.0，Control Center 控件通过 `@available(iOS 18.0, *)` 在 iOS 18+ 上渐进提供。
- **Q5（2026-12-16）**：维护者批准在 Rust 控制面（`aether-facade` `control-plane` 特性，纯 Rust `tokio-rustls` 轻量 HTTP/1.1 GET）拉取订阅 URL，默认 User-Agent 为 `BombX/1.0 ClashMeta/1.18`，解析 `Subscription-Userinfo` 流量/到期头（见 `docs/plans/M3.5.md`）。
- **Q1、Q12、Q13（2026-12-17）**：维护者回复"按推荐来"。Q1 选 (a)：用户在设置里填写 GEOIP / GEOSITE / ASN 数据 URL，由控制面下载，默认留空、不内置任何数据；Q12 选 `regex-lite`，条数与长度上限进 `aether_engine::limits`；Q13 接受新增 `set_geo_data_sources` / `refresh_geo_data` / `get_geo_data_status`。同时接受 ADR-0012（`rules.arule` v2）与 ADR-0013（HTTP/2 共享连接池）。结论见 `docs/plans/M4.6.md`、`docs/plans/M4.7.md`。
- **Q15–Q17（2026-12-17）**：维护者"按推荐来"。Q15 先做进程内故障注入测试台，Docker 版以后补；Q16 以 `budgets.toml` 为准，统计表 4 MiB（`smart_stats_mib_max` 待维护者加进 `budgets.toml`，之前写死在门禁参数）；Q17 采用推荐默认值。结论见 `docs/plans/M4.12.md`、ADR-0017。

### Q18 决策记录的选路字段：追加结构体字段还是新消息（M4.12 T9）
- **阻塞**：不阻塞；已按推荐默认值实现（provisional, Q18）。
- **背景**：ADR-0017 §6 写"`IpcConnectionTrace` 追加选路部分"，又写"只追加变体"。postcard 里给结构体末尾加字段不是追加变体：新旧两端互相解码决策记录会失败。App 与扩展在同一个安装包里同时升级，实际不会混用。
- **选项**：(a) 在 `IpcConnectionTrace` 末尾加 `smart: Option<IpcSmartTrace>`；(b) 不改结构体，追加 `GetSmartTrace{conn_id}` 请求单独取。
- **推荐**：(a)，界面一次请求就能拿到整条记录；`IPC_PROTOCOL.md` 已写明两端必须同版本。
- **状态**：已决（2026-12-17，维护者回复"确认"：按 (a)）

### Q19 更新被拦下时，能否"仍然应用"（M4.13）
- **阻塞**：M4.13 T5、T8。
- **背景**：预演结论为"阻止"或"待验证"时，候选版本存为待处理更新。开发包的约定是"不得用自动更新绕过阻止"，没有说手动能否强制。
- **选项**：(a) 自动更新永不应用；手动可"仍然应用"，需二次确认，并立即记一版以便回退；(b) "阻止"一律不能应用，只能改配置或改保护项；"待验证"可以手动应用。
- **推荐**：(a)。用户是配置的主人，强制应用前看过影响，且随时能回退。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q20 DNS 保护放在第几批（M4.13）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **背景**：保护项可以限制"允许的 DNS 上游"，靠 M4.10 的分域解析规则静态算出。出口与节点的判定是核心，DNS 判定多一层规则求值。
- **选项**：(a) 本里程碑一起做；(b) 字段先留着，判定放到下一批。
- **推荐**：(a)，分域解析规则已在控制面，成本不高；如 T4 超出一次会话，再退到 (b)。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q21 哪些操作记一版配置历史（M4.13）
- **阻塞**：M4.13 T2。
- **背景**：选节点、加单条规则这类即时操作很频繁，全记会把 10 版历史很快挤满。
- **选项**：(a) 只在走护栏的入口记版本（订阅更新、`.conf`、AI、智能组、回退），即时操作不记；(b) 即时操作也记，但 1 分钟内的连续操作合并成一版。
- **推荐**：(b)，回退时不会漏掉用户手动加的规则，合并后也不会挤满。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q22 配置历史保留多少（M4.13）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **推荐**：最近 10 版且总量不超过 8 MiB，活动版本永不淘汰。数字只在代码常量里，维护者若要纳入 `budgets.toml`，另加键。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）
- **Q19–Q22（2026-12-17）**：维护者"按推荐来"。Q19 (a) 手动可"仍然应用"、需二次确认；Q20 (a) DNS 保护本里程碑一起做；Q21 (b) 即时操作也记版本、1 分钟内合并；Q22 10 版 / 8 MiB。结论见 `docs/plans/M4.13.md`、ADR-0018。

### Q23 有出口的策略组循环是否也拒绝生效（M4.13 T6）
- **阻塞**：不阻塞；已按推荐实现。
- **背景**：ADR-0018 §6 写"组循环拒绝生效"。数据面只沿选中的成员走、最多 4 跳，环上还有节点或直连时照常工作；常见配置里 `Proxy` 包含 `Auto`、`Auto` 又包含 `Proxy` 的写法能正常用，一律拒绝会让现有配置升级后失效。
- **选项**：(a) 只拒绝"环上没有任何节点或直连可走"的死循环，有出口的循环在体检里报警告；(b) 所有循环都拒绝。
- **推荐**：(a)。组引用自己（Shadowrocket 的 `PROXY` 别名放在名为 `Proxy` 的组里）数据面会跳过，这里也忽略。
- **状态**：已决（2026-12-17，维护者"执行"：按推荐 (a)）

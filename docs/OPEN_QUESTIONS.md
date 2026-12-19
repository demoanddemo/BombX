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
- **Q35–Q44（2026-12-18）**：维护者"都按推荐来"。Q35 (a) QuickJS-ng；Q36 推荐初值，`budgets.toml` 新键由维护者加；Q37 (a)；Q38 (a)；Q39 (a)；Q40 (a)；Q41、Q44 按推荐；Q42 (a)；Q43 (a)。同时接受 ADR-0022 / 0023 / 0024 / 0025，ADR-0023 取代 ADR-0010 §2 的脚本条款。结论见 `docs/plans/M4.15.md`。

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

### Q24 QX / Loon 里不支持的段怎么处理（M4.14 T1–T3）
- **阻塞**：M4.14 T3。
- **背景**：QX / Loon 配置常带改写、MITM、脚本、插件段，这些功能本项目暂不做。
- **选项**：(a) 跳过，每段一条告警，导入报告列出"没导入"的段和行数；(b) 原文存进 IR 的 `Unsupported`，将来支持或导出回原格式时还能用；(c) 遇到就拒绝整份导入。
- **推荐**：(a)，再加 (b) 中"规则行"一项（不支持的规则类型照 SPEC 已有做法存 `Unsupported`）。整段的改写 / 脚本不存，免得 IR 里留下大段用不到的脚本文本。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q25 导出默认带不带凭据（M4.14 T4）
- **阻塞**：M4.14 T4、T11。
- **选项**：(a) 默认完整版（带密码，用于自己迁移），可选分享版（凭据换占位符）；(b) 默认分享版，完整版要多点一次并提示风险；(c) 只出分享版。
- **推荐**：(b)。导出最常见的用途是发给别人或贴出来求助，默认去掉凭据更安全；迁移到别的 App 时多点一次不算麻烦。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q26 按 Wi-Fi 名能切换什么（M4.14 T5、T6）
- **阻塞**：M4.14 T5。
- **背景**：现有"场景"界面允许按 Wi-Fi 切整份配置文件，但从未生效。切配置要重新编译，只有 App 在前台时能做；Wi-Fi 切换多发生在后台。
- **选项**：(a) 只切出站模式（规则 / 全局 / 直连）和策略组选择，隧道里立即生效；外加系统的"某些 Wi-Fi 下断开 VPN"；(b) 同时支持切配置文件，但只在下次打开 App 时生效；(c) 预先把每个场景的配置都编译好放进共享目录，隧道按 Wi-Fi 换代。
- **推荐**：(a)。(b) 时灵时不灵会让人困惑；(c) 要改代际发布（ADR-0002）且占空间。常见需求（家里直连、公司走某线路）(a) 都能覆盖。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q27 持久日志默认记什么（M4.14 T7）
- **阻塞**：M4.14 T7。
- **选项**：(a) 事件日志默认开，连接日志默认关；(b) 都默认关；(c) 都默认开。
- **推荐**：(a)。事件日志量小、不含浏览记录，出问题时最有用；连接日志等于浏览记录，按隐私红线默认关。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q28 日志保留多少（M4.14 T7）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **推荐**：按设置里已有的"滚动频率"保留 1 / 3 / 7 天（默认 3），总量不超过 20 MiB，超了删最旧的。数字先放代码常量；维护者要纳入 `budgets.toml` 再加键。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q29 新手 / 专家模式的默认值（M4.14 T11）
- **阻塞**：M4.14 T11。
- **选项**：(a) 新装默认新手，引导页里可选；已经在用的设备升级后保持专家；(b) 一律默认专家；(c) 一律默认新手。
- **推荐**：(a)。不打扰现有用户（包括维护者自己的手机），新用户先看到简单界面。
- **状态**：已决（2026-12-17，维护者"按推荐来"：按推荐）

### Q30 QX / Loon 本地规则与远程规则的先后（M4.14 T1、T2）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **背景**：Quantumult X 与 Loon 的公开样例都没写明 `[filter_local]` / `[Rule]` 和 `[filter_remote]` / `[Remote Rule]` 谁先匹配，`final` / `FINAL` 写在本地段末尾。
- **选项**：(a) 本地规则（去掉兜底）→ 远程规则 → 兜底；(b) 远程在前。
- **推荐**：(a)。用户手写的本地规则通常是为了覆盖订阅来的规则；兜底必须最后。维护者用自己的配置对照原 App 时若发现不一致再改。
- **状态**：provisional

### Q31 数据面日志的脱敏代码从哪来（M4.14 T7）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **背景**：ADR-0020 要求隧道写日志前先经 `LogRedactor` 脱敏，但它在 `aether-storage` 里，数据面不能链接这个 crate（SPEC §3.2）。
- **选项**：(a) `aether-engine::logfile` 用 `#[path]` 编译同一份 `aether-storage/src/redactor.rs`，一份源码两处编译；(b) 抽一个只有脱敏的小 crate，两边都依赖（新 crate，要 ADR）；(c) 数据面另写一份。
- **推荐**：(a)。不增加依赖，规则只有一份；`check_feature_isolation.sh` 照样通过。以后若脱敏要用到 storage 里的别的东西，再改成 (b)。
- **状态**：provisional

### Q32 日志文件按本地日期切分要的时区（M4.14 T7）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **背景**：两个进程都没有时区库，隧道里也读不到系统时区。
- **选项**：(a) `LogSettings` 带 `utc_offset_minutes`，App 每次保存设置（以及启动时）填当前时区；(b) 数据面新增 `notify_time_zone`；(c) 按 UTC 切分。
- **推荐**：(a)。不加接口；跨时区旅行时，下次打开 App 就更新。没设置过时按 UTC。
- **状态**：provisional

### Q33 Tailscale 端点只经 CallMeMaybe 告诉对端，没写进 MapRequest（M4.14 T8）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **背景**：ADR-0021 §1 要把本机端点写进 `MapRequest.Endpoints`。但现在每个对端隧道各自绑一个 UDP 端口（v4 + v6），没有全机共用的端口；写进控制面的端点只能是一个端口，对不上任何一条隧道。
- **选项**：(a) 端点（STUN 公网地址 + 局域网 v4 / v6）只放进每条隧道发出的 `CallMeMaybe`，由手机主动发起时对端照样能打洞；(b) 改成全机共用一个 UDP 端口，按 disco 公钥 / WireGuard 接收索引分发给各隧道，再上报控制面（较大的改动，要新 ADR）。
- **推荐**：(a)。手机访问家里设备的主场景由手机发起，已覆盖；对端先找手机、而手机还没开过到它的隧道时，仍走 DERP，直到手机这边有流量。真机上若发现需要，再做 (b)。
- **状态**：provisional

### Q34 网络记录文件 `shared/state/network_history.json`（M4.14 之后，维护者要"Wi-Fi 规则要有记录"）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。这是新的共享目录文件格式。
- **背景**：维护者要求 Wi-Fi 规则页能自动带出当前 Wi-Fi，并能看到记录。App 自己能读当前 Wi-Fi（带 Access Wi-Fi Information），但"连过哪些 Wi-Fi""规则什么时候切换"只有隧道知道。
- **做法**：隧道在网络或生效规则变化时写这个 JSON（temp + rename），最多 32 个 Wi-Fi、100 条记录；结构定义在 `aether_runtime::network_history`，两边共用，字段都有默认值。控制面 `network_history()` 只读。
- **选项**：(a) 单独的状态文件（现做法）；(b) 从持久日志里解析事件文字（日志可能被关、被删，文字也会变）。
- **推荐**：(a)。
- **状态**：provisional

### Q35 脚本用哪个 JS 引擎（M4.15 T9；改 ADR-0010）
- **阻塞**：M4.15 批 B 全部。碰红线（隧道内存）且要改已 Accepted 的 ADR-0010，必须维护者决定。
- **背景**：ADR-0010 规定不用 JS 运行时、只做 ≤ 512 KiB 的表达式子集。真实 Surge / QX / Loon 脚本是完整 JS（ES2017+、Promise、二进制 body），子集跑不了。
- **选项**：(a) QuickJS-ng（`rquickjs`），在 Rust 里，新 crate `aether-script`；(b) JavaScriptCore 放在 Swift 壳里，每个请求回调一次；(c) Boa（纯 Rust）；(d) 维持子集，放弃"兼容"。
- **推荐**：(a)。理由与代价见 ADR-0023（数据面二进制约 +1 MiB，引入 C 代码）。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：(a) QuickJS-ng，经 `rquickjs`，新 crate `aether-script`；ADR-0023 Accepted，取代 ADR-0010 §2 的脚本条款）

### Q36 脚本与 MITM 的内存 / 时间上限（M4.15 T4、T9、T12；`budgets.toml`）
- **阻塞**：M4.15 T9、T12。数字要进 `budgets.toml`（受保护）。
- **推荐初值**：脚本堆上限 `ios_script_heap_mib_max = 6`；脚本超时 `script_timeout_ms_max = 2000`（脚本可调小不可调大）；单条 body 缓冲 `http_body_buffer_kib_max = 2048`；叶子证书缓存 64 张（沿用 ADR-0010，放 `aether_engine::limits`）。同一时刻只跑一个脚本。`Warning` 压力跳过脚本，`Critical` 停止对新连接解密。
- **说明**：现在隧道稳态的真机读数没有最近记录；如果 `[H]` 4 测出来超目标，先调小堆上限与 body 上限，再考虑 ADR-0023 的退路（脚本只在 App 前台时跑）。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：采用推荐初值：`ios_script_heap_mib_max = 6`、`script_timeout_ms_max = 2000`、`http_body_buffer_kib_max = 2048`，叶子证书缓存 64 张进 `aether_engine::limits`。这三个键要由维护者亲手加进 `budgets.toml`（受保护）；加上之前，用到这些数字的任务停下等维护者）

### Q37 隧道怎么拿到 MITM CA 私钥（M4.15 T3、T4）
- **阻塞**：M4.15 T3。碰隐私红线（SPEC §5.4）与 facade。
- **背景**：私钥只能在 Keychain。App 和隧道目前都没有用过 Keychain，工程里也没有 `keychain-access-groups`。
- **选项**：(a) 两个进程都由 Rust 用 `security-framework` 读写同一个共享访问组，Swift 不碰；(b) Swift 壳读 Keychain，经新的数据面方法把私钥传给 Rust；(c) 私钥存共享目录文件（违反红线）。
- **推荐**：(a)。属性 `AfterFirstUnlockThisDeviceOnly`、不进 iCloud 钥匙串；锁屏重启后首次解锁前 MITM 不生效（流量照常直通）。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：(a) 两个进程都由 Rust `security-framework` 读写共享访问组，`AfterFirstUnlockThisDeviceOnly`，不进 iCloud 钥匙串）

### Q38 脚本持久存储放哪、要不要加密（M4.15 T11）
- **阻塞**：M4.15 T11。新的共享目录文件格式，且内容常含 Cookie / Token。
- **选项**：(a) `shared/state/script_store.bin`，AES-256-GCM，密钥在 Keychain；(b) 明文文件，靠 iOS 文件保护；(c) 经 IPC 由 App 写 SQLite（App 不在时写不了）。
- **推荐**：(a)，格式见 ADR-0024。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：(a) `shared/state/script_store.bin`，AES-256-GCM，密钥在 Keychain，格式见 ADR-0024）

### Q39 脚本看到哪个 App 的环境（M4.15 T9）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **背景**：很多脚本用 `Env.js` 一类代码，按 `$task`（QX）、`$loon`、`$environment['surge-version']` 判断自己在哪个 App，走不同分支，`$done` 的形状也不同。
- **选项**：(a) 按脚本来源给对应 App 的全局对象（来自 QX 的只见 QX API，Loon 同理，Surge / Shadowrocket / 未知来源见 Surge API）；(b) 所有 API 同时暴露。
- **推荐**：(a)。(b) 下 `Env.js` 会先认成 QX，Surge 脚本就走了作者没测过的分支。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：(a) 按脚本来源给对应 App 的全局对象）

### Q40 是否做 HTTP/2 MITM（M4.15 T4）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **选项**：(a) 本里程碑只做 HTTP/1.1，对客户端 ALPN 只给 `http/1.1`；客户端只肯 h2 时放行不解密并记录；(b) 同时做 h2。
- **推荐**：(a)。绝大多数 App 会退回 1.1；h2 工作量与内存都大，等真机发现确实需要再单开。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：(a) 只做 HTTP/1.1，h2-only 客户端放行并记录）

### Q41 证书固定的 App 怎么办（M4.15 T4）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **推荐**：同一域名客户端两次拒绝我们的证书 → 该域名放行（不解密）1 小时，MITM 页可见、可手动清除。不内置"永不解密"名单（隐私红线：不内置内容；名单还会过时）。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：按推荐：两次拒绝证书 → 放行 1 小时，可见、可手动清除，不内置名单）

### Q42 隧道里的脚本怎么发通知（M4.15 T11、T13）
- **阻塞**：M4.15 T11。是一个从 Rust 到 Swift 的回调，属于 facade 变化。
- **选项**：(a) 数据面 facade 新增回调接口 `ScriptEventSink`，PacketTunnel 实现为发本地通知；每脚本每分钟 ≤ 3 条，超出丢弃并计数；(b) 壳定时轮询数据面取通知（耗电）；(c) 只写文件，App 打开时显示（等于没有通知）。
- **推荐**：(a)。不是逐包也不是遥测，频率受限，不违反"无逐包回调"红线。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：(a) 数据面 facade 回调接口 `ScriptEventSink`，每脚本每分钟 ≤ 3 条）

### Q43 模块远程更新哪些要确认（M4.15 T15）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **选项**：(a) 新增 MITM 域名、新增或改动脚本 → 进"待处理更新"，确认后生效；只改规则 / 改写的直接生效并记配置历史；(b) 全部直接生效；(c) 全部要确认。
- **推荐**：(a)。见 ADR-0025。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：(a) 新增 MITM 域名、新增或改动脚本进"待处理更新"，其余直接生效并记配置历史）

### Q44 响应压缩怎么处理（M4.15 T5）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **推荐**：只在要处理 body 的 URL 上把请求的 `Accept-Encoding` 改成 `gzip, deflate`，用 `flate2`（`miniz_oxide`，纯 Rust）解压；服务端仍回 `br` 等时跳过 body 处理并记录。不加 brotli 解码器（体积与内存）。
- **状态**：已决（2026-12-18，维护者"都按推荐来"：按推荐：只解 gzip / deflate，`br` 等跳过 body 处理并记录）

### Q45 MITM CA 的实现细节（M4.15 T3）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **背景**：ADR-0022 定了算法、有效期、私钥只进 Keychain，但没定用哪些 crate、Keychain 条目里放什么、没有 Keychain 的平台和测试怎么办。
- **做法**：
  - crate：`rcgen 0.14` 生成 CA 与叶子证书，`p12-keystore 0.2` 解 PKCS#12（同时支持 openssl `-legacy` 的 RC2/3DES + SHA1 MAC 和 PBES2/AES），`x509-parser 0.18` 解析证书，`security-framework 3.7` 读写 Keychain。前三个都是纯 Rust，`rcgen` 与 `p12-keystore` 共用同一份 `x509-parser`。
  - Keychain 条目：一个 generic password（service `BombX MITM CA`），值里同时放证书 DER 和 PKCS#8 私钥，这样隧道读一次就能拿到配对的两样。证书按 SPEC §5.8 另存一份在 SQLite `settings`（`mitm_ca.certificate`、`mitm_ca.source`），供 UI 展示；`mitm_ca.*` 不在 `is_config_setting` 白名单里，不随快照与同步走。
  - 访问组：不显式写组名，用 entitlements 里 `keychain-access-groups` 的第一项（`$(AppIdentifierPrefix)com.X7C6U5RBVY.bombx.shared`），App 与 PacketTunnel 的四份 entitlements 都已加上。
  - 没有 Keychain 的平台（Linux、Windows、Android）：生成与导入返回新的 `ErrorCode::Unsupported`，删除是空操作。
  - 测试：`aether-facade` 新增仅供测试的 `test-memory-keystore` 特性，把私钥放进进程内存，只通过 facade 自己的 dev-dependency 打开，App 构建不启用。
- **推荐**：按上面实现；维护者如果要把证书和私钥拆成两个 Keychain 条目，或要显式写组名，改动只在 `mitm_keystore.rs`。
- **状态**：已决（2026-12-18，维护者对“Q45 暂定”的回复“可以”：按上面的做法定下，实现见 `crates/aether-facade/src/mitm_keystore.rs`、`mitm_ca.rs`）

### Q46 iOS 下载 MITM 描述文件的本机服务放在哪（M4.15 T8）
- **阻塞**：不阻塞；按推荐先实现，标 provisional。
- **背景**：计划 §2.2 写的是"用已有的本机 HTTP 服务（`wifi_upload.rs` 那套，只监听 127.0.0.1、一次性路径）让 Safari 下载"。但 `wifi_upload.rs` 只监听 `0.0.0.0` 并提供控制台和上传，没有发描述文件的接口；T3 / T7 也没有加。T8 的范围只有 `apple/Sources`，加 facade 方法会超出本任务。
- **做法**：Swift 里一个只发一个文件的小服务（`M415HttpViews.swift` 的 `ProfileServer`，`Network.framework` 的 `NWListener`）：只绑 127.0.0.1、`acceptLocalOnly`、每次随机路径、只回 `GET` / `HEAD` 这一个路径（其余 404）、下载一次后 5 秒关、最长 5 分钟；内容是 facade `mitm_ca_profile()` 给的字节，Swift 不改内容。打开 Safari 前申请后台时间，让服务在 App 进后台后还能回答。另给"存到文件或分享"（`ShareLink`），macOS 直接把 `.mobileconfig` 交给系统设置。
- **推荐**：保留 Swift 版（只是把字节交给 Safari，不含业务判断）。如果维护者要求这类服务都走 Rust，加 facade `serve_mitm_ca_profile() -> String`（返回一次性地址）和 `stop_...`，Swift 换成调用它，改动只在这两处。
- **状态**：已决（2026-12-18，维护者"先用"：保留 Swift 版 `ProfileServer`；以后要求走 Rust 时再加 facade `serve_mitm_ca_profile`）

### Q47 设备互联功能叫什么、域名后缀和策略写法（M4.16）
- **阻塞**：M4.16 计划（名字会进 UI、规则语法和导出格式）。
- **背景**：维护者要加一个类似 Surge Ponte 的功能。工作名 Fuse（引信），贴合 BombX 的“炸弹”主题。
- **选项**：(a) 英文 Fuse、中文“引信”，域名 `设备名.fuse`，策略 `FUSE:设备名`；(b) 另起名字；(c) 直接沿用 Ponte 的写法（`.sgponte`、`DEVICE:`），不另起名。
- **推荐**：(a)；导入 Surge 配置时把 `DEVICE:` 当作 `FUSE:` 的同义写法，`.sgponte` 不认（那是 Surge 自己的组网，两边不互通）。
- **状态**：已决（2026-12-18，维护者确认按推荐 (a)：Fuse / 引信、`设备名.fuse`、`FUSE:设备名`，导入 Surge 时兼容 `DEVICE:`）

### Q48 iOS 能否当被访问的一端（M4.16）
- **阻塞**：M4.16 范围。
- **背景**：Surge 只让 Mac 和 Apple TV 当被访问端。iOS 的隧道扩展在锁屏、内存紧张时会被系统挂起或结束，内存上限也只有约 50 MiB；BombX 没有 tvOS 版本。
- **选项**：(a) 第一版只有 macOS 能当被访问端，iOS 只当访问方；(b) iOS 也能当被访问端，但只保证 App 在前台或隧道醒着时可达；(c) 加 tvOS 版本。
- **推荐**：(a)。(b) 可放到以后，(c) 不做。
- **状态**：已决（2026-12-18，维护者确认按推荐 (a)：第一版仅 macOS 当被访问端，iOS 仅当访问方）

### Q49 设备之间怎么互相找到、怎么交换密钥（M4.16；与 Q9 有关）
- **阻塞**：M4.16 ADR。
- **背景**：打洞需要双方几乎实时地交换各自的公网 / 局域网地址；BombX 没有自己的服务器，也不允许内置第三方服务。Q9（E2EE 同步的密钥分发）仍待决。
- **选项**：(a) 每台设备的公钥放进可同步的 iCloud 钥匙串条目，地址和在线状态写进 CloudKit 私有库（只有本人的 Apple ID 能读），作为“信令”；(b) 第一次用扫码配对交换公钥，之后再用 iCloud 同步地址；(c) 借用用户已有的 Tailscale / Headscale 控制服务器。
- **推荐**：(a)，扫码配对 (b) 作为没开 iCloud 时的备用。需要在 entitlements 里加 iCloud（CloudKit + 钥匙串共享），这一步要维护者在开发者后台开通。
- **状态**：已决（2026-12-18，维护者确认按推荐 (a) + 扫码配对 (b) 备用）

### Q50 打不通时经代理节点中转，默认开不开（M4.16）
- **阻塞**：M4.16 计划。
- **背景**：直连和打洞都失败时，可以借一个支持 UDP 的代理节点（Hysteria2、TUIC、Shadowsocks UDP 等）中转，会消耗代理流量；Surge 默认会这样做。
- **选项**：(a) 默认开，自动选一个支持 UDP 的节点，状态页标明“经代理中转”；(b) 默认关，需要用户手动指定中转用的策略组；(c) 不做中转。
- **推荐**：(b)：中转会花用户的代理流量，让用户自己选节点或策略组。
- **状态**：已决（2026-12-18，维护者确认按推荐 (b)：默认关，由用户手动指定支持 UDP 的中转策略组）

### Q51 设备之间用什么加密协议（M4.16）
- **阻塞**：M4.16 ADR。
- **背景**：仓库已有 WireGuard（boringtun，M2e）和 Tailscale 客户端（ADR-0011 / 0021：STUN、Disco 打洞、按往返时间选路、smoltcp 承载 TCP / UDP）。
- **选项**：(a) 设备之间直接用 WireGuard（每台设备一对 X25519 密钥），打洞和选路复用 Tailscale 那套代码；(b) 自己设计一个协议。
- **推荐**：(a)。
- **状态**：已决（2026-12-18，维护者确认按推荐 (a)：WireGuard + 复用 Tailscale STUN/Disco/选路代码）

### Q52 排在什么位置（M4.16）
- **阻塞**：开工时间。
- **背景**：M4.15 还在做（批次 B、C 未完成），M4.14 / M4.15 的 `[H]` 项待签；M4 的 E2EE 同步（Q9）未开工；M5 已暂停。
- **选项**：(a) M4.15 完成后紧接着做 M4.16；(b) 先做 M4 的 E2EE 同步，再做 M4.16（两者都要 iCloud，可一起开通）。
- **推荐**：(a)。Q49 选 (a) 时不依赖 E2EE 同步的整套方案，只需要 iCloud 开通。
- **状态**：已决（2026-12-18，维护者确认按推荐 (a)：M4.15 完成后紧接着做 M4.16）

### Q53 Fuse 用哪个 STUN 服务器拿公网端点（M4.16 追加 T12）
- **阻塞**：T12。
- **背景**：打洞要先知道自己在公网上的 IP 和端口。STUN 服务器只看到请求方 IP，不经手任何流量；SPEC §5.4 禁止内置节点、订阅和遥测，但没有提到 STUN。Tailscale 模块用的是控制服务器下发的 DERP STUN。
- **选项**：(a) 默认 `stun.cloudflare.com:3478`，失败再试 `stun.l.google.com:19302`，设置里可改可关；只在开启 Fuse 且需要公网路径时探测；(b) 默认不填，用户自己填；(c) 不用 STUN，只上报本机 IPv6 全局地址 + 端口（IPv4 公网路径放弃）。
- **推荐**：(a)。不填就等于默认不能用；IPv6 本机地址照样作为候选一起上报。
- **状态**：已决（2026-12-19，维护者确认按推荐 (a)）

### Q54 Mac Host 怎么及时收到手机的新端点（M4.16 追加 T14）
- **阻塞**：T14。
- **背景**：手机切到 5G 后写一条新的 CloudKit 记录，Mac 要尽快读到并开始打洞。读 CloudKit 和写 `fuse_endpoints.bin` 在 App（控制面）里做，Mac 上 App 需要在运行（菜单栏常驻）。
- **选项**：(a) Host 开启时 App 每 15 s 拉一次 CloudKit 私有库，唤醒/切网时立刻拉；(b) CloudKit 订阅静默推送（需要再开 Push 能力和 `aps-environment`），15 s 轮询兜底；(c) 让 macOS 隧道扩展自己读 CloudKit。
- **推荐**：(a) 先做，最多约 15 s 延迟；(b) 留作后续优化。(c) 扩展里用 CloudKit 风险大，也违背核重壳薄的分工。
- **状态**：已决（2026-12-19，维护者确认按推荐 (a)）

### Q55 接口怎么加（M4.16 追加 T11 / T14 / T15）
- **阻塞**：T11。触及 IPC 线格式与 Facade 类型，必须维护者确认。
- **选项**：(a) IPC v1.7 只追加 `IpcRequest::GetFuseSelfEndpoints` 与 `IpcResponse::FuseSelfEndpoints { endpoints: Vec<String> }`；`export_fuse_signaling_record` 签名不变，`wan_endpoints` 传空时由控制面经 IPC 自动补；`FusePeerInfo` 末尾追加 `direct_hint: Option<String>`（Rust 归纳好的中文诊断）；(b) 新增 Facade 方法 `fuse_self_endpoints()` 让 Swift 自己取再传回去。
- **推荐**：(a)：Swift 不碰端点逻辑，Facade 只多一个可选字段。
- **状态**：已决（2026-12-19，维护者确认按推荐 (a)）

# SPEC_CHANGELOG — v2.0 → v2.1

这份文件写给维护者审阅：说明 v2.1 改了什么、为什么改，以及哪些是**代你做的决策，需要你确认**。agent 平时不需要读它。

## 需要你确认的决策（全部为 Proposed）

| 决策 | 位置 | 如果你不同意 |
|---|---|---|
| 规则按"优先级 = 原始顺序"跨分区取最小值；用 `p_r` 加两套 IP 表复现 mihomo 的解析时机 | ADR-0001、ARULE_FORMAT | 改 ADR-0001 并重写 ARULE_FORMAT §4 |
| `.arule` 表头改为 256 字节、7 个段，整数 LE，IP 用网络字节序 | ADR-0001、`aether_rules::format` | 同上 |
| 运行产物按代际目录发布，靠 `current` 指针原子切换 | ADR-0002、SPEC §5.7 | 改 ADR-0002 |
| 绑定拆成 `aether-uniffi-app` / `aether-uniffi-tunnel`；App 用 `panic = "unwind"` | ADR-0003 | 改 ADR-0003 和 `Cargo.toml` |
| Extension 使用 `lto = "fat"`（v2.0 中 SPEC 写 thin，Cargo.toml 写 fat） | ADR-0003 | 改 `Cargo.toml` 和 SPEC §7 |
| 新增 `aether-runtime` crate 存放 `runtime.bin` schema | ADR-0004 | 改 ADR-0004 |
| Smart Router 参数的初始值 | SPEC §5.3.4、Q4 | 回答 Q4 |
| KPI 的解释："单次查询 ≤ 2 μs"按 p99；"导入容错率"按语料标注计算 | SPEC §2、Q10 | 回答 Q10 |
| 用户在 Inspector 里建的规则放在独立的覆盖层，优先级高于订阅规则 | SPEC §5.2、§5.8 | 修改 SPEC |
| 手动选择的节点持久化到 `state/selection.bin` | SPEC §5.8 | 修改 SPEC |
| M2 拆成 M2a–M2e，每加一个协议重测一次内存 | MILESTONES | 修改 MILESTONES |

## 修复的矛盾

| v2.0 中的问题 | v2.1 的处理 |
|---|---|
| SPEC 写 Extension 用 thin LTO，Cargo.toml 写 fat | 统一为 fat（ADR-0003） |
| 类型白名单里没有 `u8`，代码里有 3 处在用 | 白名单加入 `u8`，并规定以两个代码生成器的结果为准 |
| FACADE_API 列了 12 个方法，代码缺 4 个（`select_node`、`set_detour`、`trigger_health_probe`、`export_redacted_diagnostics`），又多出 3 个 getter | 补齐 4 个方法的 stub，删掉 getter；方法表改为由脚本从代码生成 |
| SPEC 提到 GRDB（Swift 库） | 删除，只用 `rusqlite` |
| `.arule` 表头 64 字节放不下它自己的字段（至少需要 82 字节） | 256 字节布局，并用编译期断言保证自洽 |
| IPC `MemoryWarning.level: u8` 与枚举 `MemoryPressureLevel` 不一致；"版本不匹配返回错误帧"但没有错误变体 | 改用 `PressureLevel` 枚举；新增 `ServerFrame::Error` |
| IPC 长度字段是否包含版本字节没说清 | 明确：length = 1 + payload |
| IPC 没有请求 id，应答和推送交错时无法对应 | 新增请求 / 应答 envelope，带 `id` |
| workspace 列出的 9 个成员只有 1 个存在，所有 cargo 命令都报错 | 建好骨架；成员列表只列已存在的 crate |
| `.gitignore` 忽略了 `Cargo.lock` | 改为提交 lockfile |
| 最低 iOS 16 与 Control Center 控件（需要 iOS 18）冲突 | 记入 Q11 |

## 补上的缺失决策
- 规则顺序语义；GEOIP / GEOSITE / RULE-SET 在控制面展开；不支持的规则类型如何告警（ARULE_FORMAT §5）。
- 热重载必须写临时目录再 rename，禁止原地改写已映射的文件（SPEC §5.7）。
- 状态归属表（SPEC §5.8）。
- `runtime.bin` schema 放在哪个 crate（ADR-0004）。
- 告警 index 在每种格式下的定义、去重键、`dialer-proxy` / `detour` 的映射（SPEC §5.1）。
- 获取 utun fd 的方法（SPEC §6.1）。
- 非目标（SPEC §1.2）；需要先写 ADR 才能做的事项（SPEC §8）。
- 每个 KPI 的测量方法（SPEC §2）。

## 从文字规则变成机制

| v2.0 的写法 | v2.1 的机制 |
|---|---|
| "Never unwrap / expect" | `[workspace.lints.clippy]` 设为 deny；门禁检查每个 crate 都启用了 workspace lints |
| "data-plane 不能拉 rusqlite"，靠人看 `cargo tree` | `check_feature_isolation.sh` 检查产物 crate、覆盖所有目标平台、包括 feature 边，命中即退出码 1。已用注入违规的方式验证能拦住 |
| `cargo test --workspace` 会合并 feature | baseline 单独跑只开 data-plane 的 clippy 和测试。v2.1 修订过程中它就抓到了一个只在数据面构建中出现的死代码问题 |
| "改 facade 必须同步文档" | 方法清单由脚本生成；PostToolUse hook 自动重新生成；门禁检查是否过期 |
| "完成后勾选并输出验收报告"（agent 自己评自己） | 门禁脚本以退出码为准；`[A]` / `[A-mac]` / `[H]` 分开；`[H]` 只能由维护者签字；门禁和阈值文件受保护 |
| 阈值散落在 4 个文件里 | 只写在 `budgets.toml` |
| 设计常量写在文字里 | `aether_engine::limits`、`aether_rules::format`、`aether_ipc` 常量 |

## 上下文结构
- `CLAUDE.md` 只引用 `AGENTS.md` 和 `STATUS.md`，规范按需读取；v2.0 每次会话都会把 5 份文档全部加载进来。
- 每个 crate 有自己的 `AGENTS.md`，只在处理该 crate 时加载。
- 新增 `STATUS.md`（跨会话状态）、`OPEN_QUESTIONS.md`（歧义升级通道）、`docs/adr/`、`docs/plans/`（先写计划、审批后再执行）。
- 产品愿景移到 `README.md`，SPEC 只保留规范性内容。
- 新增种子样例：5 类订阅格式的 manifest（含预期告警），以及规则优先级测试向量。

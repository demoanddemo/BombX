# 0012 — `rules.arule` v2：新增 `COMPLEX` 段支持逻辑 / 端口 / 正则规则

- **状态**：Accepted（2026-12-17 维护者批准："按推荐来"）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：`docs/ARULE_FORMAT.md` §2–§8；ADR-0001；OPEN_QUESTIONS Q12、Q14；`docs/plans/M4.6.md`

## 背景
v1 的 `rules.arule` 只有可索引的分区（域名 FST、关键字、IPv4/IPv6 区间），匹配语义是"所有分区里优先级最小的命中"（ARULE_FORMAT §4）。`AND` / `OR` / `NOT`、`DST-PORT`、`NETWORK`、`DOMAIN-REGEX`、`USER-AGENT`、`PROCESS-NAME` 这些规则无法放进按键查找的分区，按 §5 被跳过并告警。真实的 Clash / Surge 配置里常见这类规则，跳过会让流量在不报错的情况下走错节点。

约束：
- 数据面查找路径零堆分配（`crates/aether-rules/AGENTS.md`）；p99 延迟预算 `arule_lookup_p99_ns_max`；脏内存预算 `arule_dirty_rss_delta_mib_*`。
- 结果必须与 mihomo"按顺序首条命中"逐条一致，并由 `oracle_equivalence` 差分测试证明。
- iOS 扩展内存预算 `ios_tunnel_*`。

## 选项
| 选项 | 优点 | 缺点 | 证据 |
|---|---|---|---|
| A. 新增 `COMPLEX` 段：按优先级升序存放的小型布尔表达式（后缀式字节码），匹配时只扫描优先级小于当前最佳命中的条目，遇到第一个为真即停 | 与 v1 分区语义自然组合（仍是"取最小优先级"）；真实配置里这类规则通常只有几十到几百条，线性扫描开销小；数据面不认识 GEO / RULE-SET 的原则不变 | 文件格式升级；读取端需兼容 v1 | 现有 `KEYWORDS` 段已经是"按优先级排序、首个命中即停"的线性扫描，模式相同 |
| B. 把逻辑规则在编译期展开成笛卡尔积写入现有分区 | 不改格式 | `NOT`、端口、网络类型无法用现有分区表达；`AND` 展开会爆炸 | — |
| C. 继续跳过并告警 | 零改动 | PRD P0/P1 无法达成，导入的配置静默走错 | 现状 |

## 决策
选择 A。要点：
1. `format_version = 2`，`section_count = 8`，新增 kind 8 `COMPLEX`。读取端一个版本周期内同时接受 v1（7 段）与 v2（8 段）。
2. 每条复杂规则：`priority: u32`、`action_id: u32`、`program_offset/len`、`flags`（是否含"需解析的 IP 叶子"）。程序为后缀式字节码，操作符 `AND` / `OR` / `NOT`，叶子为：域名精确 / 后缀 / 关键字 / 正则、IP-CIDR（带 `no-resolve` 标志）、目标端口区间集合、网络（TCP/UDP）、进程名、User-Agent 通配。字符串放段内字符串区。表达式深度与长度有上限，求值用固定大小的栈数组，零堆分配。
3. 匹配输入扩展为 `MatchInput { host, dst_ip, dst_port, network, process, user_agent }`；字段未知时叶子为假，`NOT` 取反（与 mihomo 行为一致）。
4. 含"需解析的 IP 叶子"的复杂规则参与 `p_r` 计算；解析后再次扫描 `flags` 标记的条目。
5. 正则叶子在加载时用 `regex-lite` 编译（Q12），条数与长度受 `limits` 约束；任何正则编译失败按 §7 拒绝整个文件（编译器已提前校验，正常不会发生）。
6. `ARULE_FORMAT.md` 同步修订 §2、§3、§4（新增复杂段求值步骤）、§5（规则类型表）、§7（新增校验项）、§8（`oracle_equivalence` 覆盖复杂规则；新增 `complex_rules` 测试与 `arule_load` v2 种子）。

## 后果
- 修改：`crates/aether-rules`（`format` 常量、编译器、读取器、`reference::NaiveMatcher`）、`docs/ARULE_FORMAT.md`、`test-fixtures/rules/priority_vectors.json`、`aether-engine` 调用点。
- 新增依赖：数据面 `regex-lite`（需 `check_feature_isolation.sh` 确认不引入被禁依赖）。
- 新增测试：`complex_rules`、扩展的 `oracle_equivalence` / `corrupt_files`、fuzz 种子、bench `--complex 500`。
- 重新评估时机：真实配置里复杂规则超过约 2000 条、或 bench 超出 `arule_lookup_p99_ns_max` 时，考虑为复杂规则的域名叶子建前置过滤索引。

## 实施说明（2026-12-17，M4.6 T3）
- 决策第 4 点的落地比原文更严格：没有 IP 时，优先级 ≥ `p_r` 的**所有**复杂规则（不只是带 `flags` 的）都推迟到解析之后求值，因为 mihomo 在 `p_r` 处解析后，后面的规则（包括带 `no-resolve` 的 IP 叶子）都能看到解析出的 IP；解析失败时这些规则仍按"IP 未知"求值。`oracle_equivalence` 对此逐条对照。
- 线性扫描在 500 条复杂规则（含 200 条正则）下 p99 约 14 µs，超出 `arule_lookup_p99_ns_max`（2000 ns）。因此读取端在加载时建立预筛索引（字段掩码、域名守卫、正则必需字面量，ARULE_FORMAT §4.5），不改文件格式；同一 bench 下 p99 约 470 ns（无复杂规则时约 410 ns，本机 M 系列 Mac mini，非参考硬件）。"重新评估时机"一节提到的前置过滤因此提前实现。

# 0018 — 更新护栏：保护清单、候选预演与输入快照回退

- **状态**：Accepted（维护者 2026-12-17 "按推荐来"）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：`docs/plans/M4.13.md`；SPEC §5.7；ADR-0002（代际发布）、ADR-0015（决策记录）；Q19–Q22

## 背景
配置变化（订阅刷新与自动更新、`.conf` 编辑与切换、AI 改规则、智能组升级）现在一律直接生效，用户无法事先知道对自己在意的服务有什么影响，也没有通用的回退。运行产物 `shared/gen-N/` 最多留三代，但它只是编译结果：任何一次重新编译都从控制面的输入（SQLite 里的订阅原文、用户规则、选择等）出发，所以回退必须回退**输入**。

约束：
- facade 是红线，新增方法和类型需批准，类型限制在 UniFFI + FRB 子集。
- 不得修改已发布的 `shared/gen-*`。
- 数据面不参与：本 ADR 只改控制面。
- 密钥只在钥匙串；订阅原文（含节点凭据）现在已存在控制面 SQLite，快照沿用同一位置与保护级别。

## 选项

**A. 回退的对象**
| 选项 | 优点 | 缺点 |
|---|---|---|
| A1 保留更多代 `gen-*`，回退时把 `current` 指回旧代 | 实现最少 | 违反"不改已发布代"的精神（`current` 回指后再编译会覆盖代号顺序）；下次任何重新编译都会丢掉回退结果；占用 App Group 空间 |
| A2 保存输入快照，回退 = 写回输入 + 重新编译 + 发布新一代 | 与现有发布流程一致；回退后的状态是"正常状态"，之后的操作不会丢；断网可用 | 要把所有输入纳入快照，漏一项就回退不全（用"快照 → 编译结果逐字节相同"的测试兜住） |

**B. 预演的实现**
| 选项 | 优点 | 缺点 |
|---|---|---|
| B1 另写一个专用于预演的匹配器 | 与开发包协议一一对应 | 与数据面语义分叉的风险，违反"规则语义只有一处"（ARULE_FORMAT §4） |
| B2 复用 `simulate_rule`，改成可以对任意一份状态运行 | 预演、单次模拟、运行三者同一语义 | 需要先把 `simulate_rule` 从"读全局状态"改为"接收状态参数"，保持现有行为 |

## 决策
选 **A2 + B2**。

**1. 存储**（`aether-storage`，只加表，不改旧表）
- `protected_services`：保护项。
- `config_versions`：`id`、`created_at_ms`、`reason`（订阅更新 / 编辑配置 / AI / 智能组 / 回退 / 其他）、`summary`、`payload`（`ConfigSnapshot` 的 JSON，不压缩）。
- `pending_updates`：被拦下的候选：`id`、`base_version_id`、`source_kind`、`source_ref`、候选输入、预演结果。
- 上限（provisional，Q22）：版本 10 版且总量 ≤ 8 MiB，超出时从最旧开始淘汰，活动版本永不淘汰；待处理更新每个来源只留最新一份；保护项最多 50 条。

**2. `ConfigSnapshot`**
在 `SyncSnapshot` 的基础上增加版本号与缺失的输入：配置文件原文与活动配置、模块启用状态与内容哈希、域名固定、智能组升级与站点固定、DNS 与 Fake-IP 设置、hosts、路由模式、接管模式。`SyncSnapshot`（加密备份格式）保持不变。

**3. 候选预演**
- `control_plane_impl::simulate_rule` 拆出 `simulate_on(state, …)`，原函数改为 `simulate_on(当前状态, …)`，行为不变（`m48_decision_trace` 守住）。
- 候选状态 = 当前状态克隆 + 一处变更（新订阅原文、新 `.conf`、AI 规则、智能组升级）。
- 每个保护项在新旧两版各跑一次，产出 `(出口, 规则, 节点, DNS)`。`ApproximateMatch` / 需要 IP / GEO 缺失 / 规则集未下载 → 该项"未知"。
- 判定顺序：已知违规 → 阻止；否则任一侧未知 → 待验证；否则比较出口、节点、DNS → 有变化 / 无变化。合并取最严重。智能组只判定到组；固定节点只认严格固定，用"订阅 profile_id + 节点名"标识。

**4. 入口行为**
- 无保护项：直接生效（与现在相同），记一版。
- 无变化 / 有变化：直接生效，记一版；更新报告附预演结果。
- 阻止 / 待验证：存为待处理更新，不生效。自动更新只记录；手动操作由界面展示预览。`apply_pending_update` 先校验 `base_version_id` 仍是活动版本，否则报"预览已过期，请重新检查"。是否允许对"阻止"强制应用见 Q19。

**5. facade 新增**（`ControlPlaneFacade`，`control-plane` 特性）
- `list_protected_services() -> Vec<ProtectedService>`
- `save_protected_service(service: ProtectedService) -> ProtectedService`（`id` 为空则新建）
- `delete_protected_service(id: String)`
- `check_protected_services() -> ProtectionReport`（当前版本自查）
- `list_pending_updates() -> Vec<PendingUpdate>`
- `apply_pending_update(id: String, override_block: bool) -> CompileSummary`
- `discard_pending_update(id: String)`
- `list_config_versions() -> Vec<ConfigVersionView>`
- `restore_config_version(id: String) -> RestoreResult`

新类型：
- `ProtectedService { id, name, target, ip: Option<String>, port: Option<u16>, udp: bool, allowed_targets: Vec<String>, pinned_node: Option<NodeRef>, allowed_dns: Vec<String> }`
- `NodeRef { profile_id, node_name }`
- `enum ProtectionStatus { Block, Unknown, Changed, Unchanged }`
- `ProtectionItem { service_id, service_name, status, before: RouteOutcome, after: RouteOutcome, reasons: Vec<String>, missing: Vec<String> }`
- `RouteOutcome { target: Option<String>, rule: Option<String>, node: Option<String>, dns: Option<String> }`
- `ProtectionReport { overall: ProtectionStatus, items: Vec<ProtectionItem> }`
- `PendingUpdate { id, source_kind, source_name, created_at_ms, base_version_id, report: ProtectionReport }`
- `ConfigVersionView { id, created_at_ms, reason, summary, is_active }`
- `RestoreResult { summary: CompileSummary, report: ProtectionReport }`

`SubscriptionUpdateReport` 末尾追加 `pending_update_id: Option<String>`（只追加字段；App 与扩展同包升级，见 Q18 的同类讨论）。

**6. 配置体检**
`audit_rules` 增加 `empty_group`、`missing_member`、`group_cycle`；`aether-ir` 编译时发现组循环返回 `CompileFailed`，拒绝生效，信息里列出环上的组名。

## 后果
- 改动：`aether-storage`（3 张表 + 迁移）、`aether-facade`（预演、护栏、版本）、`aether-ir`（组循环）、UniFFI / FRB、iOS 界面。数据面、IPC、`runtime.bin`、`rules.arule` 均不变。
- 新测试：`m413_versions`、`m413_guard`（含开发包 50 条合成用例改写的向量 + 至少 5 条独立边界用例）、`m413_audit`，以及组循环 fixture。
- 性能：预演只跑保护项（≤ 50），每项新旧各一次；目标单次 < 200 ms，超出时在门禁里加基准。
- 隐私：快照与待处理更新只在控制面 SQLite，不进 App Group、日志、诊断导出与 AI 提示词。
- 重新评估：如果以后要跨设备同步版本历史，或保护项要支持主动连网验证，需要新 ADR。

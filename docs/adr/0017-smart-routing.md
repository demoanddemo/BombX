# 0017 — 智能选路：统计、选择与重试的内核设计

- **状态**：Accepted（维护者 2026-12-17 "按推荐来"）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：`docs/prd/smart-routing.md`；SPEC §5.3.4；ADR-0015（决策记录 IPC）、ADR-0016（`runtime.bin` v2）；`docs/plans/M4.12.md`

## 背景
维护者把智能选路提前到 MVP 主打（规格 S1–S11）。现有 `SmartRouter`（M3）只按节点打分、靠周期测速切换，且没接进数据面。新设计要以被动测量为主、按站点记忆、失败当场换节点，并且每次选择都写进决策记录。这会同时改动 `runtime.bin`、IPC、facade 和一个新的持久化文件，所以先写 ADR。

## 决策

**1. 模块位置**
新建 `aether-engine/src/smart/`，取代 `smart_router.rs`：
- `stats`、`site_key`：统计与站点键
- `measure`：被动测量
- `score`：打分与防抖
- `health`：节点健康状态机
- `retry`：失败重试
- `scheduler`：主动测速调度
- `netchange`：网络切换与休眠唤醒

全部是纯逻辑加一个注入的时钟（`trait Clock`），便于确定性测试。数据面只依赖它，不引入新的重量级依赖。

**2. `runtime.bin` schema 2 → 3**
`RuntimeGroup` 增加 `smart: Option<RuntimeSmartConfig>`，字段如下：
- `test_url`
- `site_scope`：`Etld1` / `Host` / `None`
- `site_groups`
- `weights`：节点名正则与权重
- `switch_threshold`
- `min_dwell_s`
- `failure_penalty_ms`
- `max_retries`
- `pins`：站点、节点、`Strict` / `Prefer`
- `notify_failover`

只对 `GroupStrategy::SmartAuto` 生效。

实现说明（M4.12 T10）：测速 URL 沿用组本身的 `test_url`；`switch_threshold` 存成百分比 `switch_threshold_pct: u8`；`weights` 在控制面编译时按节点名正则（不区分大小写，非法正则按纯文本）解析成 `node_weights: Vec<{node_id, weight_milli}>`，数据面不做正则匹配。Surge 的 `policy-priority` 因子乘在分数上（小于 1 优先），导入为权重 `1/因子`；mihomo 的因子大于 1 优先，直接作为权重。导入的 `url-test` / `fallback` 原样导入，`smart` 为 `None`，行为不变；一键升级时才写入默认配置。

**3. 统计持久化**
路径为 `shared/state/smart_stats.bin`：
- 格式：postcard 编码，带版本号和 CRC32。
- 写入：先写临时文件再改名，最多每 5 分钟一次；`sleep` 时再写一次。
- 读取：读失败或版本不符就丢弃，从零开始；读入后按经过的时间衰减。

这个文件只由数据面读写，不跨设备同步。

**4. 站点键**
内置精简的多级公共后缀表，约 200 条（`co.uk`、`com.cn`、`github.io` 等）。表里没有的后缀按最后两段计算。不引入完整 PSL crate，以控制数据面体积。

**5. 首包缓存与重放**
TUN 和本地代理入站在收到远端首字节前，缓存客户端发出的首批数据，每连接上限 16 KB。只在以下情况换节点重放：
- 连接、握手阶段失败
- 首包是 TLS ClientHello
- 首包是明文 HTTP 的 GET / HEAD / OPTIONS

全局缓存上限跟随 `limits` 的内存压力档位收缩。

**6. IPC v1.4（只追加变体，`PROTOCOL_VERSION` 仍为 1）**
- `IpcConnectionTrace` 追加选路部分：站点键、候选列表、原因代码、重试记录。
- 新请求：`GetSmartStatus{group}`、`GetNodeStats{node, site}`、`Probe{target}`、`SetPin` / `ClearPin`。
- 新事件：`NodeHealthChanged`、`Failover`、`ProbeResult`。

**7. facade 新方法**
- 控制面：`smart_status`、`node_stats`、`pin_site`、`unpin_site`、`probe_target`、`upgrade_group_to_smart`
- 数据面：`set_network_path`、`sleep`、`wake`；`notify_power_state` 实装。

类型都在 UniFFI + FRB 子集内。

## 选项
| 选项 | 优点 | 缺点 |
|---|---|---|
| A. 新 `smart/` 模块取代 `SmartRouter`（本决策） | 与规格一一对应；可确定性测试 | 改动面大 |
| B. 在 `SmartRouter` 上加站点维度 | 改动小 | 现有模型以周期测速为核心，与"被动为主"相反，最终还是要重写 |
| C. 统计放控制面 SQLite | 复用存储 | 数据面不能链接 SQLite（红线） |

## 后果
- 升级后旧 `runtime.bin` 被拒绝，App 连接前会重新编译，影响同 ADR-0016。
- 扩展内存增加两块：统计表上限 4 MiB（A8），以及首包缓存（受内存压力档位约束）。
- `smart_router.rs` 与 `smart_router_failover` 测试会被替换；`scripts/gates/` 里没有引用它，但 M3 门禁草案 `docs/plans/M3/gate_proposal.sh` 引用了，所以保留同名测试文件，改为验证新模块的故障转移。

### 探索（维护者 2026-12-17 同意"按推荐来"）

规格公式里没有样本的节点按 p = 0.5 计分，失败惩罚 3000 ms，所以站点一旦有了常用节点，别的节点几乎没有机会被试到。现在每 20 次普通选择（`limits::SMART_EXPLORE_EVERY`）里有一次会把连接先交给一个"在别处成功过（含测速）、健康、但在这个站点样本少于 10 个"（`SMART_EXPLORE_SAMPLES`）的节点，常用节点排在第一个重试位；这次成功不会改变站点的常用节点，只积累样本。没有在任何地方成功过的节点不参与探索，低流量模式和站点固定时也不探索。决策记录里原因为 `explore`。

仍然存在的限制：按公式，一个 80 ms 的新节点要积累约 30 个无失败样本才能超过一个 300 ms、成功率接近 100% 的老节点（还要再过 20% 的切换门槛）。是否调整成功率先验或失败惩罚，需要维护者决定。

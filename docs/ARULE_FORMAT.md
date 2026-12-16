# ARULE_FORMAT.md — `rules.arule` v1 二进制格式与匹配语义（规范性）

> 本文定义 `rules.arule` 的逐字节布局，以及数据面如何用它做出与 Clash/mihomo 一致的"按顺序首条命中"决策。
> 布局常量在 `crates/aether-rules/src/lib.rs` 的 `format` 模块中逐一对应；表头自洽性由该文件里的 `const` 断言在**编译期**检查。
> 背景与取舍见 ADR-0001。

---

## 1. 设计原则

1. **优先级即原始顺序**：顶层源规则列表（用户覆盖层 + 订阅规则）中第 `i` 条的优先级就是 `i`，数值越小越先生效。所有分区中的条目都带上它所属源规则的优先级。
2. **跨分区统一比较**：最终结果是所有命中条目中优先级最小的那条，与条目来自哪个分区无关。
3. **零拷贝、零对齐要求**：所有整数用 little-endian，所有 IP 地址用网络字节序（big-endian）的字节数组。读取时一律用 `from_le_bytes` / 字节切片比较，不需要按地址对齐，也不需要 `unsafe` 类型转换。唯一的 `unsafe` 是 mmap 调用本身。
4. **数据面不认识 GEO / RULE-SET**：这些都在控制面编译期展开（§5）。

---

## 2. 文件头（固定 256 字节）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 4 | `magic` | ASCII `"ARUL"` |
| 4 | 2 | `format_version` | `u16`，等于 `1` |
| 6 | 2 | `header_size` | `u16`，等于 `256` |
| 8 | 8 | `file_size` | `u64`，整个文件的字节数 |
| 16 | 8 | `generation` | `u64`，**必须**等于同代 `runtime.bin` 的 generation |
| 24 | 4 | `rule_count` | `u32`，顶层源规则条数（优先级取值范围 `0..rule_count`） |
| 28 | 4 | `action_count` | `u32`，动作表条目数 |
| 32 | 4 | `final_priority` | `u32`，`MATCH` / `FINAL` 规则的优先级；没有时为 `0xFFFF_FFFF` |
| 36 | 4 | `final_action_id` | `u32`，`MATCH` 的动作；没有 `MATCH` 时为默认动作（`DIRECT` 的 id） |
| 40 | 4 | `first_resolving_ip_priority` | `u32`，记作 `p_r`：**需要解析**（即未带 `no-resolve`）的 IP 类规则中最小的优先级；没有时为 `0xFFFF_FFFF` |
| 44 | 4 | `section_count` | `u32`，v1 固定为 `7` |
| 48 | 16 | 保留 | 全 0 |
| 64 | 32 | `checksum` | 对**整个文件**计算的 BLAKE3，计算时把 64..96 这 32 字节视为全 0 |
| 96 | 128 | `section_table` | 8 个槽位 × 16 B（§2.1），未使用的槽位全 0 |
| 224 | 32 | 保留 | 全 0 |

### 2.1 段表槽位（16 B）

| 偏移 | 长度 | 字段 |
|---:|---:|---|
| 0 | 4 | `kind`：`u32`，取值见 §3 |
| 4 | 4 | `entry_count`：`u32` |
| 8 | 4 | `offset`：`u32`，相对文件开头；**必须** ≥ 256 且是 16 的倍数 |
| 12 | 4 | `length`：`u32`，段的字节长度 |

各段**禁止**重叠，且 `offset + length ≤ file_size`。v1 文件的 7 种 `kind` 必须各出现一次。

---

## 3. 段

| kind | 名称 | 条目大小 | 内容 |
|---:|---|---:|---|
| 1 | `DOMAIN_FST` | — | `fst::Map` 的原始字节 |
| 2 | `KEYWORDS` | 16 B + 字符串区 | 关键字表 |
| 3 | `IPV4_ALL` | 16 B | 全部 IPv4 规则展开后的区间 |
| 4 | `IPV4_POST_RESOLVE` | 16 B | 仅包含优先级 ≥ `p_r` 的 IPv4 规则展开后的区间 |
| 5 | `IPV6_ALL` | 40 B | 同 3，IPv6 |
| 6 | `IPV6_POST_RESOLVE` | 40 B | 同 4，IPv6 |
| 7 | `ACTIONS` | 8 B | 动作表 |

### 3.1 `DOMAIN_FST`
- **键** = 1 字节类型前缀 + 规范化域名按标签反转后的字符串。前缀 `b'E'`（`FST_KEY_EXACT`）表示精确匹配，`b'S'`（`FST_KEY_SUFFIX`）表示后缀匹配。
  - 规范化：转 ASCII 小写，IDNA 转 punycode，去掉末尾的 `.`。
  - 标签反转：`www.example.com` → `com.example.www`。
- **值**（`u64`）= `(priority << 32) | action_id`。同一个键出现多次时只保留优先级最小的那个。
- `entry_count` 为键的数量。

### 3.2 `KEYWORDS`
- 前 `entry_count × 16 B` 为条目：`str_offset: u32`（相对本段开头）、`str_len: u32`、`priority: u32`、`action_id: u32`。
- 条目之后是字符串区（ASCII 小写）。
- 条目**必须按 `priority` 升序排列**，这样匹配器从头扫描时遇到的第一个命中就是优先级最小的，可以立即返回。

### 3.3 `IPV4_*`（每条 16 B）
`start: [u8;4]`（网络序）、`end: [u8;4]`（网络序，**包含**端点）、`priority: u32`、`action_id: u32`。

条目按 `start` 升序排列且互不重叠；相邻且 `(priority, action_id)` 相同的区间必须合并。

### 3.4 `IPV6_*`（每条 40 B）
`start: [u8;16]`、`end: [u8;16]`、`priority: u32`、`action_id: u32`。约束同 §3.3。

### 3.5 `ACTIONS`（每条 8 B）
`kind: u8`（0 = `Direct`，1 = `Reject`，2 = `RejectDrop`，3 = `ProxyGroup`）、3 字节保留（0）、`group_index: u32`（指向同代 `runtime.bin` 中策略组的下标；`kind ≠ 3` 时为 0）。

`DIRECT` **必须**在动作表中出现，因为它是默认动作。

---

## 4. 匹配语义（规范性）

### 4.1 输入

- `host: Option<&str>`：连接对应的域名。来源可以是 Fake-IP 反查、SNI / HTTP 嗅探，或直接按域名发起的请求。
- `dst_ip: Option<IpAddr>`：**在规则匹配开始时**已经知道的真实目标 IP。通过 Fake-IP 到达的连接，这里**必须**是 `None`，因为 fake 地址不是真实目标。

### 4.2 算法

```text
best := (final_priority, final_action_id)              // 没有 MATCH 时为 (u32::MAX, DIRECT)

if host is Some(h):
    best := min(best, domain_hit(h))                   // §4.3

if dst_ip is Some(ip):                                 // 一开始就知道 IP：所有 IP 规则都可能命中
    best := min(best, ip_lookup(IP*_ALL, ip))
    return Decided(best)

// 只有域名，没有 IP
if p_r == NO_PRIORITY or best.priority < p_r:
    return Decided(best)                               // 不存在需要解析的 IP 规则，或者在它之前已经命中：不解析
return NeedResolve(best)                               // 调用方按 DNS 策略解析 host，然后：

decide_after_resolve(best, resolved_ip):
    if resolved_ip is None: return best                // 解析失败：保持原结果
    return min(best, ip_lookup(IP*_POST_RESOLVE, resolved_ip))
```

`min` 按 `priority` 比较。`p_r == NO_PRIORITY` 的判断不能省：否则在没有任何需要解析的 IP 规则、且没有规则命中时，`u32::MAX < u32::MAX` 为假，会白做一次 DNS 解析（结果不变，但多了开销，也和 mihomo 的行为不一致）。这个边界是 oracle 差分测试发现的。不同源规则的优先级互不相同；同一条源规则展开出的多个条目共用同一个优先级和动作，所以不会出现平局。

### 4.3 `domain_hit(h)`

1. 把 `h` 规范化，并在 **≤ 256 B 的栈缓冲**中做标签反转得到 `r`。超过长度的域名视为未命中。**禁止**堆分配。
2. 精确匹配：查键 `E + r`。
3. 后缀匹配：对 `r` 的每个**标签边界前缀**查键 `S + 前缀`。例如 `com.example.www` 依次查 `com`、`com.example`、`com.example.www`。只在 `.` 边界处截取，所以 `S + com.example` 不会命中 `notexample.com`。
4. 关键字：按 §3.2 的顺序扫描，用子串匹配，第一个命中即停止。
5. 返回以上命中中优先级最小的一条。

### 4.4 为什么这样等价于 mihomo 的逐条求值

mihomo 按顺序逐条检查规则。遇到第一条未带 `no-resolve` 的 IP 类规则（优先级 `p_r`）时，如果目标 IP 还未知，它会先解析域名；从那以后，后面所有 IP 规则（包括带 `no-resolve` 的）都能拿解析出的 IP 来匹配。因此：

- 优先级 < `p_r` 的 IP 规则都带 `no-resolve`，只有在**一开始就知道 IP** 时才可能命中，所以它们只出现在 `IP*_ALL` 中；
- 解析之后只有优先级 ≥ `p_r` 的 IP 规则可能命中，这正是 `IP*_POST_RESOLVE` 的内容；
- 如果域名类规则在 `p_r` 之前已经命中，mihomo 根本不会走到解析那一步。

`test-fixtures/rules/priority_vectors.json` 用具体用例覆盖了以上每一种情况，`m1` 门禁会运行它。

---

## 5. 规则类型的处理

| 源规则 | v1 处理 |
|---|---|
| `DOMAIN` | 精确匹配键 `E` |
| `DOMAIN-SUFFIX` | 后缀匹配键 `S`（匹配域名本身及所有子域） |
| `DOMAIN-KEYWORD` | `KEYWORDS` 段 |
| `IP-CIDR` / `IP-CIDR6`（可带 `no-resolve`） | IP 段；未带 `no-resolve` 时参与 `p_r` 的计算 |
| `GEOIP,<cc>` | 控制面用 GEO 数据展开成 CIDR，与 `IP-CIDR` 处理相同（同样遵守 `no-resolve`）。没有 GEO 数据时跳过并给 `GeoDataUnavailable` 告警。数据由用户在设置中填写 URL、控制面下载（Q1 已决 (a)），支持 MaxMind `.mmdb` 与 v2fly `geoip.dat`，不内置任何数据 |
| `IP-ASN,<asn>`（可带 `no-resolve`） | 控制面用用户提供的 ASN 库（MaxMind ASN `.mmdb`）展开成 CIDR，与 `GEOIP` 处理相同（M4.6）。没有数据时跳过并给 `GeoDataUnavailable` 告警 |
| `GEOSITE,<name>` | 控制面展开：`full:` → `DOMAIN`，`domain:` → `DOMAIN-SUFFIX`，`keyword:` → `DOMAIN-KEYWORD`，`regexp:` 跳过并给 `UnsupportedMatcher` 告警 |
| `RULE-SET,<name>` | 控制面拉取 provider 内容后内联展开，展开出的所有条目共用该行的优先级；结果为空时给 `EmptyRuleSet` 告警 |
| `MATCH` / `FINAL` | 写入 `final_priority` / `final_action_id`；排在它后面的规则给 `DeadRuleAfterMatch` 告警并丢弃 |
| `DST-PORT`、`SRC-*`、`NETWORK`、`PROCESS-*`、`AND` / `OR` / `NOT`、`SUB-RULE` 等 | 跳过并给 `UnsupportedRuleType` 告警（IR 中保留原文） |
| 目标策略组不存在 | 跳过并给 `UnknownTarget` 告警 |

**层级顺序**：用户覆盖层的规则排在订阅规则前面，然后从 0 开始统一编号优先级。

---

## 6. 编译器要求

1. **IP 区间切分**必须感知优先级：先把所有 CIDR 转成闭区间，再对端点做扫描线，用以优先级为键的最小堆计算每个基本区间上优先级最小的规则，最后合并相邻的相同区间。复杂度 `O(N log N)`。`IP*_ALL` 和 `IP*_POST_RESOLVE` 分别切分。
2. **确定性**：输入相同、`generation` 相同时，输出必须逐字节相同。
3. 编译器**必须**在 `CompileSummary.warnings` 中返回 §5 中所有跳过或改写的规则。

---

## 7. 加载器校验（MUST，任何一项失败都拒绝整个文件）

1. `file_size` 等于实际文件大小，且 ≥ 256。
2. `magic`、`format_version`、`header_size` 与预期一致。
3. checksum 匹配（把 64..96 视为 0 后计算）。
4. `section_count == 7`；7 种 kind 各出现一次；`offset`、`length` 满足 §2.1；`length` 等于 `entry_count × 条目大小`（`DOMAIN_FST` 和 `KEYWORDS` 除外）。
5. `KEYWORDS` 中每个 `str_offset + str_len` 都不越出本段；条目按优先级升序排列。
6. IP 段按 `start` 升序排列，且 `start ≤ end`、互不重叠。
7. 所有 `action_id < action_count`；`generation` 与同代 `runtime.bin` 一致。

校验失败时，启动阶段返回 `EngineStartFailed`；热重载阶段保留旧代，并在 IPC 中返回 `ValidationFailed`。

---

## 8. 测试义务（M1 门禁）

| 测试 | 位置 | 内容 |
|---|---|---|
| `priority_vectors` | `crates/aether-rules/tests/` | 逐条运行 `test-fixtures/rules/priority_vectors.json` |
| `oracle_equivalence` | 同上 | proptest：随机生成规则和查询，把编译后匹配器的结果与"逐条按 mihomo 语义求值"的朴素实现（`reference::NaiveMatcher`，仅测试用）对比，必须完全一致 |
| `corrupt_files` | 同上 | 对一个合法文件逐项破坏 §7 的每一条，必须返回错误且不 panic |
| fuzz `arule_load` | `crates/aether-rules/fuzz/` | 把任意字节当作 `.arule` 加载，零崩溃 |

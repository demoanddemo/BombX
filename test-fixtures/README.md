# test-fixtures

可执行的规范：这里的期望值就是规范的一部分。期望值与 SPEC 冲突时，记入 `docs/OPEN_QUESTIONS.md`，**不要**为了让测试通过而改期望值。

所有地址都是文档专用地址：RFC 5737 的 IPv4（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）、RFC 3849 的 IPv6（`2001:db8::/32`），以及 `example.*` 域名。凭据都是 `fixture-*` 形式的假值，密钥是固定种子生成的随机字节。

## `subscriptions/manifest.json`

| 字段 | 含义 |
|---|---|
| `file` | 相对 `subscriptions/` 的路径；每个文件都必须登记 |
| `detected_format` | 自动识别的结果：`UriList` / `Clash` / `ShadowrocketConf` / `Sip008` / `SingBox`（Base64 包裹的 URI 列表也是 `UriList`） |
| `expect.result` | `ok`，或 `error`（此时 `error_code` 是 facade 的 `ErrorCode`） |
| `expect.nodes` / `groups` / `rules` | 对应 `ImportReport.imported_*` |
| `expect.warnings` | `(scope, index, code)` 的**无序精确多重集合**：多一条、少一条都算失败。`index` 的定义见 SPEC §5.1 |
| `node_checks` / `group_checks` | 按名称抽查。`detour` 写的是目标节点的名称，`null` 表示没有；`region_tag` 是 ISO 3166-1 alpha-2 代码 |
| `same_nodes_as` | 解析结果必须与另一个样例完全相同 |
| `compile_expect` | 在 `environment` 描述的条件下（例如没有 GEO 数据、rule-provider 不可达）编译的结果；`first_resolving_ip_priority` / `final_priority` 为 `null` 表示 `NO_PRIORITY` |

### 告警代码的含义（`ParseWarningCode`）

| code | 什么时候用 |
|---|---|
| `UnknownScheme` | 任何格式中未知的协议类型（URI scheme、Clash `type`、sing-box `type` 等） |
| `MissingField` | 缺少必填字段（uuid、password 等） |
| `InvalidPort` | 端口为 0、超过 65535，或不是数字 |
| `InvalidAddress` | 主机为空或无法解析，包括 IPv6 地址没有加方括号 |
| `InvalidBase64` / `InvalidJson` | 单个条目内部的编码坏了（例如 vmess 的载荷） |
| `UnsupportedOption` | 条目本身合法，但用到了 v1 不支持的选项：未知 obfs、旧式流加密、`relay` 策略组等。条目会被跳过 |
| `DuplicateNode` | 去重键（SPEC §5.1）与前面某个条目相同 |
| `UnknownDetourTarget` | `dialer-proxy` / `detour` 指向不存在的节点。**节点保留**，detour 字段清空 |
| `UnknownGroupMember` | 策略组引用了不存在的成员。**策略组保留**，丢掉这个成员 |
| `MalformedRule` | 规则行在语法上残缺。不支持的规则**类型**不在这里报，由编译器报 |

内置目标（Clash 的 `DIRECT` / `REJECT` / `REJECT-DROP`，sing-box 的 `direct` / `block` / `dns`）是合法的策略组成员和规则目标，不算节点，也不产生告警。sing-box v1 只导入 `outbounds`。

### 已知的局限，需要维护者补充
- `shadowrocket/*.conf` 按 Surge 兼容语法编写，**请用一份真实的 Shadowrocket 导出文件核对**。`shadowrocket://add/...` URL Scheme 还没有样例，需要真实样本。
- 除 `[Proxy]` / `[Proxy Group]` / `[Rule]` 之外的段怎么处理，取决于 OPEN_QUESTIONS Q7，样例暂时不覆盖。

## `rules/priority_vectors.json`

`docs/ARULE_FORMAT.md` §4 的规范性用例，包含多个规则集（`sets`），每个规则集包括：

- `rules`：Clash 语法的规则，**优先级就是下标**。可以是 `AND` / `OR` / `NOT`、`DST-PORT`、`NETWORK` 这类复杂规则（集合 `complex-rules`）。
- `expected_header`、`expected_sections`：编译后的表头字段和 IP 区间表。区间是闭区间，按起点排序。
- `cases`：可选的 `dst_port`（数字）和 `network`（`tcp` / `udp`）填进 `MatchInput`（M4.6，ADR-0012）。`decision` 为 `Decided` 时直接比较 `priority` / `action`；为 `NeedResolve` 时先比较 `priority_before_resolve`，再用 `after_resolve.resolved_ip` 调用 `decide_after_resolve` 比较最终结果。`resolved_ip: null` 表示解析失败。

这些用例已经用两个互相独立的实现交叉验证过：一个按 mihomo 语义逐条求值的朴素实现，一个按 §4 写的编译后算法。验证还包括 3000 组随机规则的差分测试。M1 的 `oracle_equivalence` 测试应该在 Rust 中做同样的事。

## `http/manifest.json`

M4.15 T1（ADR-0022）的 HTTP 改写 / MITM 合成样例，由 `crates/aether-ir/tests/fixtures.rs` 的 `http_fixtures_conform_to_manifest` 读取，用 `aether_ir::http::parse_http_sections` 解析。样例只用 `example.*` 域名和 `fixture-*` 值，CA 字段不是真的 PKCS#12。

每个用例：

- `file`：相对 `http/` 的路径；`flavor`：`Surge`（Shadowrocket 同语法）、`QuantumultX` 或 `Loon`。
- `expect.rules`：保留下来的规则条数。
- `expect.actions`：按动作种类（`Reject` / `Redirect` / `UrlRewrite` / `Header` / `Body` / `MapLocal`）计数，必须完全一致。
- `expect.mitm`：`hostnames`、`hostnames_disabled`（按出现顺序，小写，排除项保留前导 `-`）、`hostname_merge`（`Replace` / `Append` / `Insert`）、`skip_server_cert_verify`、`has_ca`。
- `expect.warnings`：`(section, index, code)` 的多重集合，顺序无关、必须完全一致。`section` 是小写节名，`index` 是该节内非注释行的 0 起下标。

QX 的 `script-*` 行不在这里处理（M4.15 T10），解析时静默跳过，不产生告警。

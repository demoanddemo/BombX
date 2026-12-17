# 0016 — `runtime.bin` schema v2：DNS 扩展字段

- **状态**：Proposed（维护者 2026-12-17 授权按推荐先行实现，待最终确认）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：ADR-0004（`aether-runtime`）、ADR-0007（DoH 客户端）；SPEC §5.3.3；`docs/plans/M4.10.md`

## 背景
hosts、按域名指定上游、Fake-IP 网段与 fake-ip-filter 都需要传到数据面。`runtime.bin` 是 postcard 编码，不能在不改版本的前提下追加字段。

## 选项
| 选项 | 优点 | 缺点 |
|---|---|---|
| A. `RuntimeDnsConfig` 增加四个字段，`SCHEMA_VERSION` 1 → 2 | 一处定义，数据面一次读取；与现有代际发布流程一致 | 旧代际 `runtime.bin` 被新数据面拒绝（App 连接前会重新编译，影响仅限升级后第一次连接前） |
| B. 另写 `shared/gen-N/dns.bin` | 不动 `runtime.bin` | 多一个文件要原子发布和校验；代际一致性更难保证 |

## 决策
选 A。新字段：`hosts: Vec<RuntimeHostEntry { pattern, ip }>`、`nameserver_policy: Vec<RuntimeDnsPolicy { pattern, servers }>`、`fake_ip_range: Option<String>`（IPv4 CIDR，`None` = 198.18.0.0/15）、`fake_ip_filter: Vec<String>`。域名模式：`example.com` 精确、`+.example.com` 含自身与子域、`*.example.com` 仅子域。

## 后果
- 同一 ADR 下 IPC v1.3：`IpcRouteKind` 末尾追加 `UpstreamFakeIp`（决策链显示"上游设备的 Fake-IP，直连"），`PROTOCOL_VERSION` 不变。
- facade 追加 `get_fake_ip_range` / `set_fake_ip_range`；设置页 hosts 编译进 `runtime.bin`（以前只存 SQLite，数据面看不到）。
- `SCHEMA_VERSION = 2`；`aether-runtime` 往返测试覆盖新字段。
- 重新评估时机：再需要追加字段时，考虑给 `runtime.bin` 改用自描述编码或分节布局。

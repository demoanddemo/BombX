# 0015 — 决策链：数据面决策日志与 IPC 追加请求

- **状态**：Proposed（维护者 2026-12-17 授权按推荐先行实现，待最终确认）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：PRD E7；SPEC §5.8；IPC_PROTOCOL §3/§4；`docs/plans/M4.8.md`

## 背景
规则调试器要在任一连接上展开完整决策链，并且在 UI 不在前台时发生的连接也要能查。现状是数据面只在有遥测订阅时推送摘要，且摘要不含 DNS 解析过程和域名来源。

## 选项
| 选项 | 优点 | 缺点 |
|---|---|---|
| A. 数据面保留定长决策日志；IPC 在枚举末尾追加 `GetConnectionTrace` / `GetRecentConnections` 两个请求，按需拉取 | 不订阅也能查；只在用户点开时传输；不改现有消息编码 | 线格式追加，需要 App 与扩展同版本 |
| B. 给 `IpcConnectionSummary` 加字段，随遥测推送 | 实现最少 | 改变现有消息编码（postcard 无字段兼容）；每条连接都多传数据；UI 不订阅时仍丢失 |
| C. 数据面把决策写到共享目录文件 | 无需 IPC | 每条连接一次文件写，违反"转发路径不阻塞"；iOS 共享容器 I/O 开销大 |

## 决策
选择 A：
1. 新常量 `limits::DECISION_LOG_CAPACITY = 256`；满了丢最旧；每条记录只含元数据（不含报文正文、不含规则字符串），约 400 B。
2. 记录点：路由决策时、拨号完成时（最终链路 / 命中序号 / 解析结果）、连接关闭时（字节数）。不按包更新。
3. IPC 只在 `IpcRequest` / `IpcResponse` 末尾追加变体，`PROTOCOL_VERSION` 保持 1；旧数据面收到新请求会回 `BadRequest`，facade 映射为"数据面版本过旧"。
4. 规则文本留在控制面：facade 在每次编译时保存"代际 → 有序规则表"，按 `generation + rule_priority` 还原规则文本和来源。

## 后果
- 新增 `aether-engine/src/trace.rs`、两个 IPC 变体、`IpcConnectionTrace` 结构，facade 新增 `get_connection_trace` / `list_recent_connections`。
- 模拟器改为与编译共用同一份有序规则，修复两者命中序号可能不一致的问题。
- 重新评估时机：真机内存测出决策日志超过 200 KiB，或需要记录 UDP 时。

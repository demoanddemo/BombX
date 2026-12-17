# 0019 — 按 Wi-Fi 名自动切换：`runtime.bin` schema 4 与数据面覆盖层

- **状态**：Accepted（维护者 2026-12-17 "按推荐来"）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：`docs/plans/M4.14.md`；SPEC §3、§5.7；ADR-0002（代际发布）、ADR-0017（智能选路"只影响新连接"）；Q26

## 背景
用户想要"在家 Wi-Fi 直连、公司 Wi-Fi 走某条线路、出门自动回代理"，而且不用打开 App。现状：
- 路由模式（规则 / 全局 / 直连）是控制面编译时把规则改写掉实现的，切模式 = 重新编译 + 发布新一代，只有 App 在前台时可做。
- iOS 上网络切换常发生在 App 不运行时，只有 PacketTunnel 扩展在跑。
- 现有 Swift "场景"页把规则存在 UserDefaults、从未生效，并且是壳里的业务逻辑（违反 SPEC §3）。

## 选项
| 选项 | 优点 | 缺点 |
|---|---|---|
| A. 规则编进 `runtime.bin`，数据面在路由入口加覆盖层 | 后台立即生效；与代际发布一致；规则只有一处 | `runtime.bin` 要升 schema；数据面多一小段逻辑 |
| B. 规则单独存 `shared/state/network_policy.bin`，数据面读 | 改规则不必重新编译 | 多一个要原子发布、要和代际对齐的文件（策略组名可能在新一代里不存在） |
| C. 交给系统按需连接规则（NEOnDemandRule） | 零内核改动 | 只能连 / 断 VPN，做不到"换模式""换节点" |

## 决定（推荐 A）
1. `RuntimeProfile` 末尾追加 `network_policies: Vec<RuntimeNetworkPolicy>`，`SCHEMA_VERSION` 3 → 4。每条：`matcher`（`Wifi(String)` / `AnyWifi` / `Cellular`）、`mode: Option<Rule | Global(group_id) | Direct>`、`selections: Vec<(group_id, node_id)>`。组和节点在编译时解析成 id，找不到的条目编译告警并丢弃。
2. 数据面新增 `notify_wifi(ssid: Option<String>)`；与现有 `notify_network_changed` 一起决定当前网络，按顺序首条命中。
3. 覆盖层位于路由入口、规则匹配之前：`Direct` 全部 DIRECT（局域网 / 本机地址本来就直连）；`Global` 全部发往指定组；`Rule` 或无命中照常匹配。组选择覆盖叠在手动选择之上，网络变了就撤销。只影响新连接，不断存量连接。
4. 决策记录（ADR-0015）里注明"被 Wi-Fi 规则 X 覆盖"，持久日志记一条切换事件。
5. 系统层"某些 Wi-Fi 下断开 VPN"仍用 NEOnDemandRule，但规则由 facade 给出，Swift 只负责照着装。
6. 旧 schema：数据面读到 3 时视为没有网络规则；控制面启动时重新编译一次。

## 后果
- 好处：后台切换即时、无需 App；红线回到正轨（逻辑在 Rust）。
- 代价：schema 升级；扩展需要 "Access Wi-Fi Information" entitlement，拿不到 Wi-Fi 名时只能区分 Wi-Fi / 蜂窝。
- 不做整份切换配置文件（Q26）。

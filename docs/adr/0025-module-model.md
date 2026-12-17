# 0025 — 模块：支持的格式、参数、合并顺序、更新确认

- **状态**：Accepted（维护者 2026-12-18 "都按推荐来"）
- **日期**：2026-12-18
- **提出者**：agent
- **关联**：`docs/plans/M4.15.md` §2.5；SPEC §5.1、§5.2（用户覆盖层）；ADR-0018（更新确认）、ADR-0022、ADR-0023；Q24、Q43

## 背景
现在模块只存原文，生效的只有 `[Rule]` 段的 5 种规则；`module_audit.rs` 能识别权限但不影响行为。真实模块（Surge `.sgmodule`、Shadowrocket 模块、QX 重写引用、Loon 插件）主要内容是改写、脚本和 MITM 域名。模块来自第三方、会远程更新，一次更新就可能新增解密域名或替换脚本。

## 选项
| 决策点 | 选项 | 取舍 |
|---|---|---|
| IR | (a) 模块与配置文件里的同类段解析成同一套 HTTP IR + 规则 IR；(b) 模块单独一套 | 两套会在合并与导出时分叉；选 (a) |
| 规则优先级 | (a) 维持现状：用户覆盖 → 模块（列表顺序）→ 当前 `.conf` → 订阅；(b) 模块排在配置之后 | 改顺序会改变已安装模块的现有行为；选 (a) |
| 远程更新 | (a) 新增 MITM 域名或新增 / 改动脚本的更新进入"待处理更新"，确认后生效；其余直接生效并记配置历史；(b) 全部直接生效；(c) 全部要确认 | (b) 有被悄悄改成偷数据的风险；(c) 规则列表每天更新会很烦；推荐 (a)（Q43） |

## 决策
1. 支持格式：Surge `.sgmodule` / Shadowrocket 模块（同一语法）、QX 重写引用（`hostname =` + 改写行，含 `.snippet`）、Loon `.plugin`。按扩展名与内容特征识别，失败返回 `ParseFailed`。
2. 元数据：`#!name`、`#!desc`、`#!category`、`#!system`；参数 `#!arguments` / `#!arguments-desc`（Surge）、`[Argument]` / `#!select`（Loon）；用户改的参数值存 SQLite，编译时替换 `{{{name}}}`。
3. 段：`[Rule]`（全部规则类型，交给现有编译器）、改写各段、`[Script]`、`[MITM]`、`[Host]`、`[General]` 中的 `skip-proxy` / `bypass-tun` / `dns-server`；`%APPEND%` / `%INSERT%` 展开。其余段（含 `[Proxy]`、`[Proxy Group]`、`[Panel]`、`#!include`）告警跳过并在详情页列出。
4. 合并：规则顺序按选项 (a)；改写与脚本 用户 → 模块 → 配置；MITM 域名取并集，排除项（`-host`、`hostname-disabled`）最后生效。
5. 依赖文件（`script-path`、Map Local `data=`）由控制面随模块一起下载，各自记 SHA-256；任何一个下载失败，本次更新整体不生效、保留旧版本。
6. 更新确认按选项 (a)，复用 M4.13 的 `PendingUpdate` 流程；锁定的哈希（已有功能）不一致时一律进入待处理。
7. 配置文件里的远程改写（QX `[rewrite_remote]`、Loon `[Remote Rewrite]` / `[Remote Script]` / `[Plugin]`）在导入时转成模块，启用状态照原配置。

## 后果
- 新模块 `aether-ir::module`；`collect_enabled_module_rules` 由新解析器取代，已有模块的规则位置不变（回归测试证明）。
- `modules` 表追加列：格式、参数值、依赖文件哈希、更新间隔、上次更新结果（只加列，旧数据可读）。
- Q24 的"跳过"仅剩计划 §8 列出的段。
- 测试：四种格式的合成样例进 `test-fixtures/modules/` + manifest；参数替换；合并顺序；更新确认的三种情况（只改规则 / 加域名 / 改脚本）。

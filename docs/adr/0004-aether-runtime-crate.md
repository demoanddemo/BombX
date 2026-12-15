# 0004 — 新增 `aether-runtime` crate 存放 `runtime.bin` schema

- **状态**：Proposed
- **日期**：2026-12-15
- **关联**：SPEC §3.2、§5.1、§5.9

## 背景
v2.0 规定 `runtime.bin` 由 `aether-ir` 编译、由 `aether-engine` 加载，但数据面禁止依赖 `aether-ir`，因为它带着 YAML / JSON 解析器。两侧共用的 schema 放在哪里，v2.0 没有说。

## 选项
1. 新建 `aether-runtime` crate，只放类型和编解码。
2. 给 `aether-ir` 加一个 `schema-only` feature：依赖更少，但很容易因为 feature 被合并而把解析器带进数据面，这正是要避免的情况。
3. 把 schema 放进 `aether-rules` 或 `aether-ipc`：职责混乱。

## 决策
选项 1。`aether-ir` 依赖它来写 `runtime.bin`，`aether-engine` 依赖它来读。它**禁止**包含解析器、I/O 或 SQLite。

## 后果
workspace 增加一个成员；隔离检查不需要修改（它本来就不禁止这个 crate）。

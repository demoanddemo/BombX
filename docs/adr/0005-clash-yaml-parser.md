# 0005 — Clash YAML 解析器选型（`yaml-rust2`）

- **状态**：Proposed
- **日期**：2026-12-16
- **关联**：SPEC §3.2、§5.1；`docs/plans/M1.md` §5；`scripts/check_feature_isolation.sh`

## 背景
`aether-ir` 需要在控制面解析 Clash / mihomo YAML 订阅配置，并满足单条容错要求（`proxies` / `proxy-groups` / `rules` 中某一项畸形时仅跳过该项并记录 `ParseWarning`，不得中断整份导入）。原社区常用的 `serde_yaml` 已于 2024 年归档。

## 选项
1. **`yaml-rust2`**（纯 Rust、积极维护、`#![forbid(unsafe_code)]`）：直接解析为 `Yaml` DOM 树，可逐条遍历 `proxies` / `proxy-groups` / `rules` 并做精细单条容错，不引入 C / `libyaml` `unsafe` 绑定。
2. **`serde_yml`**：`serde_yaml` 的社区 fork，仍依赖 `unsafe-libyaml`（C 翻译的 `unsafe` 代码），且强类型 `serde` 反序列化在单条字段类型错误时难以直接保留同级其他条目。
3. **自研 YAML 子集解析器**：难以覆盖真实机场配置中锚点、流式映射（`{name: ...}`）、多行引号与转义细节，维护成本高。

## 决策
选择选项 1（**`yaml-rust2`**），且**严格限定**为 `aether-ir`（仅控制面）的依赖。

## 后果
- `aether-ir` 获得纯安全 Rust 的 YAML 1.2 解析能力，天然契合单条容错语义。
- 数据面二进制（`aether-engine`、`aether-facade --features data-plane`）完全不引入 `yaml-rust2`，由 `scripts/check_feature_isolation.sh` 在每次门禁中机械校验。

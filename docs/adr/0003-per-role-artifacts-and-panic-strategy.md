# 0003 — 按角色分包构建绑定产物，按角色选择 panic 策略

- **状态**：Proposed
- **日期**：2026-12-15
- **关联**：SPEC §3.2、§7；FACADE_API §3、§5

## 背景
- 在同一次 Cargo 构建中，同一个依赖的 feature 会在所有被选中的包之间合并。如果一个 `aether-uniffi` crate 既要服务 App 又要服务 Extension，`cargo build --workspace` 会把两个角色的 feature 一起打进去。v2.0 的隔离检查只查了 facade，查不到这个问题。
- v2.0 让所有产物都使用 `panic = "abort"`。UniFFI / FRB 是靠 unwind 把 panic 转成错误的，abort 之后主 App 遇到任何意外 panic 都会直接崩溃。
- v2.0 中 SPEC 写 Extension 用 `lto = "thin"`，而 `Cargo.toml` 写的是 `"fat"`，两处矛盾。

## 决策
- 绑定拆成两个 crate：`aether-uniffi-app`（control-plane）和 `aether-uniffi-tunnel`（data-plane，同时供 iOS Extension 和 Android `:vpn` 使用），生成的 Swift 模块名分别为 `AetherCoreApp` / `AetherCoreTunnel`。
- 发布产物一律用 `cargo build -p <crate>` 单独构建；隔离检查脚本检查的是这些产物 crate。
- `release`（App）：`lto = "thin"`、`panic = "unwind"`。`release-extension`（隧道）：`opt-level = "z"`、`lto = "fat"`、`panic = "abort"`。

## 后果
- App 的二进制会因为 unwind 表略微变大，可以接受。
- 隧道进程中的 panic 等于进程崩溃（随后由系统重启），所以数据面的零 panic 要求靠 lint、fuzz 和测试来保证。

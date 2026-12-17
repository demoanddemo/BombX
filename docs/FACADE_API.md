# FACADE_API.md — 跨语言接口规则

`crates/aether-facade` 是 Rust 核心对外的**唯一**业务边界。SwiftUI、Kotlin（`:vpn`）和 Flutter 都只通过它交互。

- **契约本身就是代码**：`crates/aether-facade/src/lib.rs`。
- **方法与类型清单**：`docs/generated/FACADE_INDEX.md`，由 `scripts/gen_facade_index.py` 生成。编辑 `lib.rs` 后 PostToolUse hook 会自动重新生成，每个门禁都会用 `--check` 检查它是否过期。
- 本文只写**规则和理由**，不再手工维护方法表（v2.0 的方法表已经和代码对不上了）。

---

## 1. 允许出现在公开签名中的类型

| 允许 | 禁止 |
|---|---|
| `bool`、`u8`、`u16`、`u32`、`u64`、`i32`、`f32`、`f64` | `usize` / `isize`（32 / 64 位平台宽度不同） |
| `String`、`Vec<T>`、`Option<T>` | `&str`、`&[T]` 等带生命周期的引用 |
| 扁平具名 `struct`；`enum` 的变体只能是无字段或**具名字段** | 元组变体、泛型 `Foo<T>`、trait object 嵌套 |
| `Result<T, AetherError>` | `anyhow::Error`、`std::io::Error` |
| 回调：`Box<dyn TelemetrySink>`；事件流：`TelemetryEvent` | 闭包参数；以非 `String` 为键的 `HashMap`（改用 `Vec<KvPair>`） |

**这张表只是提示，真正的判定以两个代码生成器为准**：从 M0 起，`scripts/gen_uniffi_bindings.sh` 和 `scripts/build_flutter_bindings.sh --check` 必须都能接受 `lib.rs` 中的每一个公开项。表与生成器结果冲突时，以生成器为准，然后修正这张表。

---

## 2. 两个角色的 feature 隔离

| feature | 用于 | 依赖 | 导出 |
|---|---|---|---|
| `control-plane`（默认） | SwiftUI / Flutter 主 App | `aether-ir`、`aether-storage`、`aether-rules/compiler`、`aether-ipc/client` | `ControlPlaneFacade` |
| `data-plane` | iOS PacketTunnel、Android `:vpn`、daemon | `aether-engine`（带 `aether-rules/mmap-reader`、`aether-ipc/server`、`aether-runtime`） | `DataPlaneFacade` |

- 门禁：`scripts/check_feature_isolation.sh`，它检查的是**实际被链接的产物 crate**，而不只是 facade 本身。
- `cargo test --workspace` 会合并 feature，因此 baseline 门禁单独跑 `--no-default-features --features data-plane` 的 clippy 和测试。只在数据面构建中才会暴露的问题（例如只被控制面用到的函数变成死代码）靠这一步发现。

---

## 3. 绑定产物（ADR-0003）

| crate | 角色 | 产物 | profile |
|---|---|---|---|
| `bindings/aether-uniffi-app` | control-plane | `AetherCoreApp.xcframework`（Swift） | `release` |
| `bindings/aether-uniffi-tunnel` | data-plane | `AetherCoreTunnel.xcframework`（Swift）+ Android `.so`（Kotlin） | `release-extension` |
| `bindings/aether-frb` | control-plane | Dart 绑定 | `release` |

两个 UniFFI crate 生成的 Swift 模块名必须不同（`AetherCoreApp` / `AetherCoreTunnel`），这样 App 和 Extension 可以各自链接、互不冲突。只有在两个 target 中都会用到的纯 Swift 封装才放进 `AetherKit`，而且它**不得**直接引用任何一个生成模块。

---

## 4. 回调与遥测

- UniFFI 侧：`TelemetrySink` 作为外部实现的回调接口导出。
- FRB 侧：在 `bindings/aether-frb` 中写一个实现了 `TelemetrySink` 的适配器，把回调转成 `StreamSink<TelemetryEvent>`。`TelemetryEvent` 与 `TelemetrySink` 承载完全相同的信息。
- 回调**可能在任意线程**触发，UI 侧必须自己切回主线程。

### 4.1 `ScriptEventSink`（M4.15，Q42 / ADR-0023）
- 数据面 facade 唯一的反向调用（除遥测外）：`DataPlaneFacade::set_script_event_sink(sink: Box<dyn ScriptEventSink>)`，UniFFI 侧作为外部实现的回调接口导出到 `aether-uniffi-tunnel`。
- 用途只有一个：脚本调用 `$notification.post` / `$notify` 时，由 PacketTunnel 壳发本地通知。壳只负责显示，不做任何判断。
- 限频在 Rust 里做：每个脚本每分钟最多 3 条，超出丢弃并计数（计数经 IPC `GetHttpRecords` / 日志可见）。不是逐包、不是逐请求，也不是遥测，不违反 IPC_PROTOCOL §4 与 AGENTS.md 的"无逐包回调"红线。
- 回调可能在任意线程触发；没有设置 sink 时通知直接丢弃。参数类型限定在 §1 的子集（标题、副标题、正文、可选的打开链接，均为 `String`）。

---

## 5. 错误与 panic

- 所有可能失败的入口都返回 `Result<_, AetherError>`；`message` 必须已脱敏；`recoverable` 决定 UI 显示重试按钮还是阻断提示。
- 尚未实现的方法返回 `AetherError::not_yet(...)`（`InternalError`，消息中带里程碑编号），**禁止**使用 `todo!()`（lint 会拒绝）。
- 当前平台做不了的操作返回 `ErrorCode::Unsupported`（例如在没有 Apple Keychain 的平台上生成或导入 MITM CA，M4.15 T3）。它表示“这台设备上永远做不了”，UI 不显示重试按钮。
- 主 App 使用 `panic = "unwind"`，让绑定层能把意外 panic 转成错误；隧道使用 `panic = "abort"`（SPEC §7）。

---

## 6. 修改流程

1. 修改 `lib.rs`（PostToolUse hook 会重新生成 `FACADE_INDEX.md`）。
2. M0 之后：本地两个代码生成器都必须通过。
3. **M0 之后的破坏性改动**（删除或改名方法、改字段类型）必须先写 ADR，并在 `STATUS.md` 中记录。
4. 新增字段或方法不需要 ADR，但必须在当次会话的 `STATUS.md` 中记录。

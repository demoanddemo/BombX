# 0023 — 脚本引擎：QuickJS-ng（新 crate `aether-script`），部分取代 ADR-0010 §2 脚本条款

- **状态**：Accepted（维护者 2026-12-18 "都按推荐来"；ADR-0010 §2 "轻量沙箱脚本引擎"一段由本 ADR 取代，其余不变）
- **日期**：2026-12-18
- **提出者**：agent
- **关联**：`docs/plans/M4.15.md` §2.4；SPEC §3、§5.3.1、§7；ADR-0010；Q35、Q36、Q38、Q39、Q42；`budgets.toml` `ios_tunnel_*`

## 背景
ADR-0010 规定：禁止 V8 / JavaScriptCore，用"纯 Rust 表达式 / 脚本执行器"，单次 ≤ 50 ms、≤ 512 KiB，支持 `$request` / `$response` / `$done` 核心子集。

维护者现在要求"兼容 Surge / QX 的脚本"。真实脚本是完整 JavaScript：压缩过的 ES2017+、Promise / async、`JSON.parse` 几百 KiB 的响应、二进制 protobuf body、`Env.js` 式的环境探测。表达式子集一条都跑不了；512 KiB 连一个 JS 上下文都放不下。所以要么放弃"兼容"，要么改这条约定。

## 选项
| 选项 | 优点 | 缺点 |
|---|---|---|
| (a) QuickJS-ng，经 `rquickjs`，放在 Rust 里 | 完整 ES2023；可设堆上限、GC 阈值、中断回调（超时）；空 runtime 约 200–300 KiB；不需要 JIT；与 Rust 同进程，无 FFI 往返 | 引入 C 代码；数据面二进制约 +0.8–1.2 MiB；解释执行，比 JIT 慢 |
| (b) JavaScriptCore，由 Swift 壳持有，Rust 每个请求回调 Swift | 系统自带，不增加体积 | 每个 HTTP 请求一次 FFI 往返，脚本逻辑分散到壳里（碰 SPEC §3 与"无逐包回调"红线）；扩展里无 JIT，速度不比 QuickJS 好；Android / Windows 将来要另写 |
| (c) Boa（纯 Rust） | 无 C 代码 | 内存与速度都明显差于 QuickJS，兼容性不够跑真实脚本 |
| (d) 维持 ADR-0010 子集 | 不改约定 | 不满足"兼容 Surge / QX"的要求 |

## 决策
选 (a)。

1. 新 crate `crates/aether-script`：封装 QuickJS-ng，提供 Surge / QX / Loon 三套 API（见计划 §2.4）。数据面用它执行脚本；控制面用它做语法检查与样例试运行。不依赖 `aether-engine`；网络、存储、通知都通过 trait 注入。
2. 资源上限（数值待 Q36 定，并进 `budgets.toml`）：
   - 全进程同一时刻只执行一个脚本；排队超时直接放行原报文。
   - 每次执行新建 context，结束即销毁；runtime 空闲 30 s 释放。没有启用的脚本时零常驻。
   - 堆上限（推荐 6 MiB）、执行超时（推荐 2 s，脚本可用 `timeout=` 调小，不能调大）、单条 body 上限（推荐 2 MiB）。
   - 内存压力 `Warning`：跳过全部脚本；`Critical`：同时停止对新连接解密。
3. 沙箱：无文件系统、无 `require`、无动态加载远程代码；网络只经注入的 `$httpClient`（走数据面规则，单次执行 ≤ 8 个请求、并发 ≤ 2）；存储按脚本名分区。
4. 身份按脚本来源提供对应 App 的全局对象（Q39）。

## 后果
- ADR-0010 §2 的"禁止 JS 运行时 / 512 KiB"不再适用于脚本；MITM / 改写部分不受影响。
- 新增 `budgets.toml` 键（维护者加）：`ios_script_heap_mib_max`、`script_timeout_ms_max`、`http_body_buffer_kib_max`。门禁里的 `script_bench` 在键加上之前先用字面值。
- `check_feature_isolation.sh` 不需改：`aether-script` 不链接任何禁用 crate。
- 真机 `[H]`：开脚本跑 M2a 负载剧本，内存仍在 `ios_tunnel_*` 目标内；不满足则本 ADR 重新评估（例如把脚本挪到 App 进程、只在前台运行）。

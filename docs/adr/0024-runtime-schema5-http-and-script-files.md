# 0024 — `runtime.bin` schema 5（HTTP 段）、代际目录里的脚本文件、加密的脚本存储

- **状态**：Accepted（维护者 2026-12-18 "都按推荐来"）
- **日期**：2026-12-18
- **提出者**：agent
- **关联**：`docs/plans/M4.15.md` §2.4、§2.6；SPEC §1.2、§5.4、§5.7、§5.8；ADR-0002、ADR-0004、ADR-0019（schema 4）；Q38

## 背景
数据面要拿到 MITM 列表、改写规则、脚本与 Map Local 数据。约束：
- 数据面不远程拉配置内容（SPEC §1.2），脚本文件必须由控制面下载后交给它。
- `runtime.bin` 整体解码进内存；脚本单个可达几百 KiB，放进去会让每代都常驻全部脚本。
- 已发布的 `gen-*` 文件不可修改（SPEC §5.7）。
- 脚本的持久存储（`$persistentStore` / `$prefs`）由数据面写，而数据面不能用 SQLite；脚本常存 Cookie / Token。

## 选项
| 决策点 | 选项 | 取舍 |
|---|---|---|
| 规则放哪 | (a) `runtime.bin` 新字段；(b) 单独的 `http.bin` | 规则不大，跟随 `runtime.bin` 校验与代际即可；选 (a) |
| 脚本正文放哪 | (a) `gen-N/scripts/<sha256>.js`，`runtime.bin` 只存哈希；(b) 放进 `runtime.bin` | (b) 常驻内存；选 (a) |
| 脚本存储 | (a) `shared/state/script_store.bin`，AES-256-GCM，密钥在 Keychain；(b) 明文文件（靠 iOS 数据保护）；(c) 经 IPC 让控制面写 SQLite | (c) App 不在时写不了；(b) 违反"密钥只在 Keychain"的精神；推荐 (a)（Q38） |

## 决策
1. `aether_runtime::SCHEMA_VERSION` 4 → 5；`MIN_READ_SCHEMA_VERSION` 保持 3。`RuntimeProfile` 追加 `http: Option<HttpEngineConfig>`：
   - `mitm`：开关、域名模式（含排除项）、`skip_server_cert_verify`；
   - `rules`：已展开顺序的 URL / Header / Body / Map Local 规则（正则原文 + 动作）；
   - `scripts`：类型、匹配正则、`sha256`、`requires_body`、`binary_body_mode`、`max_size`、`timeout_ms`、`argument`、来源身份（Surge / QX / Loon）、`cron` 表达式、名字；
   - `map_local`：内联小数据或 `http/<sha256>` 文件引用。
   - 没有任何 HTTP 功能时为 `None`。
2. 代际目录新增可选子目录 `scripts/`、`http/`，与 `runtime.bin` / `rules.arule` 一起在 `gen-N.tmp/` 写好、fsync、整体 rename。数据面加载时校验每个被引用文件存在且 SHA-256 一致，失败按 SPEC §5.7 保留旧代并返回 `ValidationFailed`。
3. `shared/state/script_store.bin`：头部 `magic = "ASST"`、`version = 1`、12 字节 nonce，正文为 AES-256-GCM 加密的 postcard `Map<脚本名, Map<键, 值>>`。密钥 32 字节，首次使用时生成，存 Keychain（同 ADR-0022 的共享访问组）。每次写换新 nonce，temp + rename。上限：总量 1 MiB、单值 256 KiB，超限的写入返回 `false` 给脚本。解密失败或损坏 → 清空并记一条事件，不影响转发。

## 后果
- SPEC §5.7 目录图加 `scripts/`、`http/`、`state/script_store.bin`；§5.8 状态表加"脚本正文：SQLite（控制面）→ 编进 `gen-N/scripts/`"和"脚本存储：数据面文件，控制面经 facade 列键 / 清空（经 IPC 让数据面执行，避免两个进程同时写）"。
- 测试：schema 5 往返、schema 3 / 4 兼容读取、缺失 / 篡改脚本文件时拒绝新一代、存储文件损坏恢复、明文不落盘（埋已知值后扫描文件字节）。

# 0022 — HTTPS MITM 与 HTTP 改写引擎：拦截位置、CA 与 Keychain、HTTP/1.1、正则

- **状态**：Accepted（维护者 2026-12-18 "都按推荐来"）
- **日期**：2026-12-18
- **提出者**：agent
- **关联**：`docs/plans/M4.15.md` §2.1–2.3；SPEC §1.2、§3、§5.3、§5.4；ADR-0010（放开 MITM，Accepted）、ADR-0012 / Q12（`regex-lite`）；Q37、Q40、Q41、Q44

## 背景
ADR-0010 批准了"默认关闭、只对用户列出的域名解密"的 MITM 与 URL / Header 改写，但只给了原则。M4.5 实现的改写只作用于本地代理收到的明文 HTTP，用 `*` 通配，TUN 流量完全不经过。要兼容 Surge / QX / Loon 的真实配置与模块，需要确定：在哪里拦截、域名怎么判定、CA 私钥放哪、支持哪些 HTTP 版本、规则用什么匹配。

约束：iOS 隧道内存（`ios_tunnel_*`）；规则语义不变（ARULE_FORMAT §4）；隐私（SPEC §5.4：密钥只在 Keychain）；数据面不拉配置内容（SPEC §1.2）；没有逐包 FFI。

## 选项
| 决策点 | 选项 | 取舍 |
|---|---|---|
| 拦截位置 | (a) 路由决定之后、出站之前，在 TUN 的 TCP 流和本地代理 `CONNECT` 上；(b) 在规则匹配之前 | (b) 会让 REJECT 的连接也先解密，浪费且改变语义；选 (a) |
| 域名判定 | (a) SNI，缺失时用 Fake-IP 反查；(b) 只用 Fake-IP | 真实 IP 直连的连接没有 Fake-IP；选 (a) |
| CA 私钥给隧道 | (a) Rust `security-framework` 读共享 Keychain 访问组；(b) Swift 壳读出后经 facade 传入；(c) 存进共享目录文件 | (c) 违反 §5.4；(b) 让私钥过一次 FFI 且壳要写逻辑；推荐 (a)（Q37） |
| HTTP 版本 | (a) 只 HTTP/1.1，ALPN 只给 `http/1.1`，h2-only 客户端放行；(b) 同时做 h2 | (b) 工作量与内存都翻倍；先 (a)（Q40） |
| 匹配 | (a) `regex-lite`，不支持的语法告警跳过；(b) `regex`；(c) 继续通配 | 真实规则几乎都是正则；`regex-lite` 已在数据面（Q12）且线性时间；选 (a) |
| 压缩 | (a) 需要 body 时把 `Accept-Encoding` 改为 gzip / deflate，用 `flate2`（`miniz_oxide`）；(b) 再加 brotli | brotli 解码器体积与内存都大；先 (a)（Q44） |

## 决策
1. 拦截点在路由之后；只在"目的 443、域名命中列表（排除项优先）、CA 已加载、未临时放行、无内存压力"时解密，其余走现有直通路径。端口 80 的明文 HTTP 在有 HTTP 规则时进同一引擎。
2. MITM 列表里的域名 UDP 443 拒绝，迫使退回 TCP。
3. CA：控制面生成 ECDSA P-256，私钥存 Keychain（`AfterFirstUnlockThisDeviceOnly`、不同步 iCloud），App 与 PacketTunnel 共享访问组；数据面用 `security-framework` 读取。私钥不进 SQLite、`runtime.bin`、共享目录、导出、同步、日志。导入 p12 需单独确认。
4. 叶子证书：数据面用 `rcgen`（`ring` 后端）签发，ECDSA P-256，SAN + EKU serverAuth，有效期 ≤ 825 天；LRU 64 张，内存压力时清空。
5. 只做 HTTP/1.1；客户端 ALPN 只含 `h2` 时放行不解密并记录。
6. 客户端对同一域名两次拒绝证书 → 放行 1 小时（Q41）。
7. 上游默认用 `webpki-roots` 校验；`skip-server-cert-verify` 仅按配置 / 模块显式开启，并在审计中标高风险。
8. 规则用 `regex-lite`；前瞻、反向引用等不支持的语法在控制面编译时告警跳过。
9. 规则执行顺序：用户规则 → 模块（列表顺序）→ 当前配置。URL 类首条命中；Header / Body 类依次应用。
10. Body 只在需要时缓冲，单条上限见 Q36；压缩按选项 (a)。

### 修订（2026-12-18，维护者真机检查 F2 "这几个问题都修"）
- 端口 80 的明文 HTTP 在**有 HTTP 规则或已打开 MITM** 时进引擎（原为仅有规则时）；两者都没有时仍走直通，严重内存压力时仍放行。
- 经过引擎的每个请求都写入 `GetHttpRecords`，不再只记有规则的会话；应答按编码大小裁剪到 `limits::HTTP_RECORD_RESPONSE_BYTES_MAX`（192 KiB，先丢最旧），保证装进一帧。

## 后果
- 新模块 `aether-engine::mitm`、`aether-engine::http`；`rewrite.rs` 并入 `http`，M4.5 的测试向量保留为回归。
- 数据面新依赖：`rcgen`（从 dev 移到正式）、`security-framework`（仅 Apple 目标）、`flate2`（`miniz_oxide`）。都不在隔离禁用清单内。
- `apple/project.yml`：App 与 PacketTunnel 加 `keychain-access-groups`。
- SPEC §1.2 改写为引用 ADR-0010 / 0022；§5.8 增加"MITM CA：Keychain，控制面写，数据面只读"。
- 重新评估：h2 MITM 需求明确时；`regex-lite` 告警跳过的规则在真实模块中占比高时。

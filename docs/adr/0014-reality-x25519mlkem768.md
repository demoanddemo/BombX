# 0014 — REALITY 客户端发送 X25519MLKEM768 混合密钥

- **状态**：Proposed（代码已按此实现，标记 provisional，等维护者批准）
- **日期**：2026-12-17
- **提出者**：agent
- **关联**：ADR-0008（REALITY TLS 栈）；`aether-engine/src/transport/{utls,reality}.rs`；`docs/plans/M4.7.md` T5

## 背景
M4.7 T5 在本机用 Homebrew 版 xray（`Xray 26.11.9`）跑互通测试时，VLESS REALITY 全部失败：服务端把我们当普通访客，转发到伪装站点，客户端报 `REALITY cert missing Ed25519 public key`。

读 XTLS/REALITY `tls.go` 的 `Server()` 后确认原因：当前服务端在 ClientHello 的 key_share 里先找 `X25519MLKEM768`（0x11ec，1184 字节 ML-KEM-768 封装公钥 + 32 字节 X25519），找不到就直接拒绝认证；单独的 X25519 份额不再够用，而且必须排在混合份额之后。我们的 uTLS 模板（M2c）只发 X25519，所以对任何新版 REALITY 服务端都连不上，与传输层（TCP / gRPC）无关。

## 选项
| 选项 | 优点 | 缺点 |
|---|---|---|
| A. 引入 RustCrypto `ml-kem 0.3`（纯 Rust，Apache-2.0/MIT，`no_std`，不开默认特性），所有指纹都发 `X25519MLKEM768` + X25519，ServerHello 两种组都支持 | 与当前 Chrome / Firefox / Safari 一致，指纹更真实；能连新版服务端 | 多一个密码学依赖；ClientHello 从 517 字节涨到约 1.8 KB；每次握手多一次 ML-KEM 密钥生成和解封装（亚毫秒级，约 3 KB 临时内存） |
| B. 只发 X25519 | 无新依赖 | 新版 REALITY 服务端一律拒绝，等于该协议不可用 |
| C. 自己实现 ML-KEM | 无新依赖 | 自写后量子密码学，风险不可接受 |

## 决策（建议）
选 A：
1. `ClientHelloParams.mlkem768_encap_key`：给定时在 `supported_groups` 里把 `0x11ec` 插到 X25519 前面，key_share 依次为 GREASE（若模板有）、`X25519MLKEM768`（`ek || x25519_pub`）、`X25519`；两处共用同一把 X25519 临时密钥，REALITY 的 AuthKey 由它与服务端公钥求得。
2. REALITY 每次握手用 `getrandom` 生成 64 字节种子，`DecapsulationKey::from_seed` 派生 ML-KEM-768 密钥对。
3. ServerHello 若选 `X25519MLKEM768`，共享密钥 = ML-KEM 共享密钥（32 B）‖ X25519 共享密钥（32 B），按草案 draft-ietf-tls-ecdhe-mlkem 的顺序；若选 X25519 则同以前。

## 后果
- 验证：`interop_m47` 对本机 xray 的 VLESS REALITY + gRPC 通过；`utls_fingerprint` 新增用例检查五种指纹的组顺序与份额布局。
- 普通 TLS 路径（`tokio-rustls`）不受影响。
- 依赖进入数据面二进制，需在 iOS 内存预算内复核（`[H]`）。

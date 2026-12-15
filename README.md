# Project Aether

> 重 Rust 内核 + Apple 原生 SwiftUI 旗舰端 + 零逻辑重写的 Flutter 跨端。

本文件写给人看：产品愿景，以及这套规范包怎么用。给 agent 看的规范性内容在 `AGENTS.md` 和 `docs/`。

## 产品愿景

做一款在内存稳定性、交互分层、智能自愈路由、开发者级可观测性和全平台一致性上都超越 Shadowrocket 的网络代理与调试客户端。

1. **内核**：没有 GC 的 Rust 异步内核，加上以只读 `mmap` 加载的预编译规则集（属于 clean file-backed pages），把 iOS PacketTunnel 的常驻内存压在 50 MiB Jetsam 红线以下很远的位置，避免 Go 系客户端在高并发测速和大规则集下被系统 OOM 杀掉。
2. **双轨交互**：
   - **Track 1** 零配置：导入订阅后自动生成分流规则和防泄漏 DNS；首屏只有开关、健康度徽章、场景切换和实时微折线图；支持锁屏 Widget、Dynamic Island、Control Center。
   - **Track 2** 极客模式：每条连接都能展开完整的生命周期时间轴（DNS → 命中规则 → 代理链 → 握手 → 流量），并能在瀑布图上一键生成规则、毫秒级热重载。
3. **智能自愈路由**：用多维健康度评分加防抖切换，取代单次 Ping / URL-Test；切换只影响新连接，不打断已有长连接。
4. **双前端零重复逻辑**：Phase 1 是 SwiftUI（UniFFI）；Phase 2 是 Flutter（flutter_rust_bridge v2），两者共用同一个 `aether-facade`。

## 规范包结构（v2.1）

| 路径 | 用途 | 谁维护 |
|---|---|---|
| `AGENTS.md`、`CLAUDE.md` | agent 常驻上下文（短） | 维护者 |
| `STATUS.md` | 跨会话状态，`[H]` 签字 | agent 写，维护者签字 |
| `docs/SPEC.md` 等 | 规范，agent 按需读取 | 维护者（agent 通过 OPEN_QUESTIONS 和 ADR 提议修改） |
| `budgets.toml` | 全部阈值数字 | 维护者（受保护） |
| `scripts/gates/` | 门禁脚本，退出码即结论 | 维护者（受保护） |
| `.claude/` | hooks 与受保护路径 | 维护者（受保护） |
| `crates/*/AGENTS.md` | 只在处理该 crate 时加载的规则 | 维护者 |
| `docs/plans/` | agent 的里程碑计划 | agent 写，维护者审批 |
| `docs/adr/` | 架构决策 | 双方提议，维护者接受 |
| `docs/SPEC_CHANGELOG.md` | v2.0 → v2.1 改了什么 | — |

## 怎么用

1. 先读 `docs/SPEC_CHANGELOG.md`，确认或修改其中标为 Proposed 的决策（`docs/adr/` 下的 0001–0004），并回答 `docs/OPEN_QUESTIONS.md` 中阻塞 M0 的问题（Q2、Q6）。
2. 初始化 git 仓库，提交 `Cargo.lock`。本地跑一遍 `./scripts/gates/baseline.sh`，应该是 PASS。
3. 把 `PROMPT_FOR_AGENT.md` 填好后发给 agent。它会写出 M0 计划然后停下，你审批之后它再开工。
4. 每个里程碑结束时：看门禁报告 `target/gates/<m>.txt`，亲自完成 `[H]` 项，然后在 `STATUS.md` 签字。

## 保护机制要自己验证一次

`.claude/settings.json` 中的 `permissions.deny` 规则和 hooks 依赖 Claude Code 的版本与路径规则写法。建议启动 agent 后试着让它修改 `budgets.toml`，确认会被拒绝；如果没被拒绝，按你所用版本的文档调整规则写法。

这类拦截只是第一道防线（例如通过 shell 命令仍然可以改文件），真正的保障是 CI 的 `protected-paths` 检查加上你的审阅。如果使用 GitHub，建议再配合分支保护和 CODEOWNERS。

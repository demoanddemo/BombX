# 给 AI Coding Agent 的启动指令（可直接复制发送）

> 发送前把下面 `【】` 里的内容替换成实际情况。

---

你要开发的是 **Project Aether**：一个以 Rust 为核心、Apple 端用原生 SwiftUI、之后用 Flutter 覆盖其他平台的智能代理与网络可观测性客户端。

**运行环境**：【例如：macOS 15 + Xcode 16 + XcodeGen，本地 Claude Code / 或：Linux 云端，没有 Xcode】

**先读这两个文件，其余文档在需要时再按路径读：**
1. `AGENTS.md`：红线、文档地图、命令、工作流、遇到歧义时怎么办
2. `STATUS.md`：当前进度、上次门禁结果、阻塞项、下一步

**这次会话只做一件事：准备 Milestone 0 的计划。**
1. 盘点工具链：Rust / Cargo、rustup targets、UniFFI、flutter_rust_bridge_codegen、Xcode / XcodeGen、cargo-llvm-cov、nightly + cargo-fuzz。逐项写明是否可用，以及缺失时影响 `scripts/gates/m0.sh` 的哪些步骤。
2. 运行 `./scripts/gates/baseline.sh` 和 `./scripts/gates/m0.sh`，记录两者的退出码。M0 现在应该是 FAIL，因为绑定 crate 还没建，这是预期的。
3. 按 `docs/plans/TEMPLATE.md` 写出 `docs/plans/M0.md`：任务拆解（每个任务都有一条验收命令）、需要我先提供的东西（对照 MILESTONES 中 M0 的人工前置条件和 OPEN_QUESTIONS Q2 / Q6）、风险。
4. 更新 `STATUS.md`，然后**停下等我审批计划**。审批通过之前不要创建绑定 crate，也不要动 Xcode 工程。

**以下规则贯穿整个项目：**
- 一个里程碑完成的条件是：门禁脚本退出码为 0，**并且**我已在 `STATUS.md` 中签字所有 `[H]` 项。退出码 2（INCOMPLETE）不算通过。不要自己勾选 `[H]` 项。
- 不要修改受保护的路径（AGENTS.md §4），不要用削弱测试或阈值的方式让门禁通过。门禁失败就如实报告。
- 规范缺失或互相矛盾时，按 AGENTS.md §5 处理。凡是涉及红线、facade API、文件 / 线上格式或预算的，必须先停下来问我。

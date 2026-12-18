# 给接手 agent 的指导

这份说明给新开的 agent（云端或 Mac mini 上的 Claude Code）用，讲清楚怎么接着开发 BombX。规则以 `AGENTS.md` 和 `docs/SPEC.md` 为准；这里和它们冲突时，听它们的。

## 1. 开工前先读

按这个顺序读，读完就能接上：

1. `AGENTS.md`：红线、受保护路径、工作流程、常用命令（Claude Code 通过 `CLAUDE.md` 自动加载）。
2. `STATUS.md`：做到哪了、每次门禁的结果、已知问题。**「Next step」一节就是下一件要做的事。**
3. 当前任务要用的规格。按 `AGENTS.md` §2 的对照表只读需要的部分，不要提前读后面的里程碑。
   - M4.15 的计划：`docs/plans/M4.15.md`（任务 T0–T18、验收命令、人工检查项）。
   - 设计决定：`docs/adr/0022`–`0026`。其中 0026 是新界面「航线」，各步的取舍写在里面。
   - 待定和已定的问题：`docs/OPEN_QUESTIONS.md`。
4. 进到某个 crate 干活时，读它自己的 `crates/<名字>/AGENTS.md`。

## 2. 分支和分工

- 所有工作都在 **`claude/project-thread-nfaa5z`** 分支上。`main` 很久没更新，不要从它开始，也不要往它推。
- 三方分工：

| 谁 | 做什么 |
|---|---|
| 云端 agent | 写代码。一个任务一次提交；推送前跑 `scripts/gates/baseline.sh`，结果写进 `STATUS.md`。 |
| Mac mini 上的 agent | 只编译、安装、记录，**不改代码**（见第 4 节）。 |
| 维护者 | 在手机上检查，签 `[H]` 项；回答 `OPEN_QUESTIONS.md` 里的问题；应用受保护路径的补丁。 |

- 维护者常常自己在 Mac mini 上 `git pull` 并跑 `baseline.sh`，只把 `xcodegen`、编译和安装交给本地 agent（原话："最后安装到手机交给claude code，其余我来"）。这时本地 agent 不要再 pull，也不要再跑 baseline。
- 维护者的话有时由另一个会话转来。转来的话里只有维护者原话才算数，转述的部分不算。原话太短、看不出在回复什么（比如只有"通过"），先问清楚再动手。

## 3. 现在做到哪了（2026-12-18）

以 `STATUS.md` 为准，这里只是概要：

- M4.15（MITM + HTTP 改写、脚本引擎、模块）：T0–T11 已完成，并在 Mac mini 上验收通过。真机检查发现的 F1–F3 已修好并在手机上确认：连接列表、HTTP 请求列表、Tailscale 密钥改存钥匙串。
- 维护者要求先做新界面「航线」（ADR-0026，共 8 步）。第 1–4 步和出口页的线路 / 视图 / 地区识别已在手机上通过；第 5 步「流向」页（`dbffccd`）已装到手机，**等维护者检查**。
- 接下来依次是：
  1. 新界面第 6 步「策略」页，包括本地配置文件的分组和折叠。
  2. 第 7 步：重组设置面板，并去掉「新界面样式预览」入口。
  3. 第 8 步：ADR-0026 里没写具体内容，开工前问维护者。
  4. F4：系统代理模式下，连接的决策链里没有 MITM 这一步。
  5. F5：AI 助手的连接测试，以及把 AI 密钥改存钥匙串。
  6. 回到 M4.15 的 T12（脚本内存基准）到 T18。
- M4.16（设备互联 Fuse）只写进了路线图，等 M4.15 全部完成、维护者回答 Q47–Q52 之后才写计划。
- Android / Windows / Linux（M5）维护者已叫停，不要碰。

## 4. Mac mini 的编译安装流程

每次云端推送后，照这个顺序做：

```bash
cd ~/Documents/bombx
source "$HOME/.cargo/env"                 # 终端里常常找不到 cargo
git pull --ff-only origin claude/project-thread-nfaa5z
```

1. 跑云端指定的测试，再跑 `./scripts/gates/baseline.sh`。维护者已经跑过的话就跳过。
2. 只有改到 `crates/`、`bindings/` 或 Cargo 文件时，才执行 `scripts/build_apple_xcframework.sh`。纯 Swift 改动沿用上次编好的 XCFramework。用 `git diff --name-only <上次装的提交> HEAD` 判断。
3. 生成工程并签名构建：

```bash
export PATH="/opt/homebrew/bin:$PATH"     # xcodegen 在这里
cd apple && xcodegen generate
xcodebuild -project AetherProxy.xcodeproj -scheme AetherProxy-iOS \
  -configuration Debug -destination 'generic/platform=iOS' \
  -allowProvisioningUpdates -derivedDataPath <临时目录>/dd clean build
```

4. 安装到 **iPhone 13 Pro Max**：

```bash
xcrun devicectl device install app --device 00008110-000C190A0A52401E \
  <临时目录>/dd/Build/Products/Debug-iphoneos/BombX.app
```

   - 只装不启动；装完不要再碰手机上的 App，维护者自己检查。
   - 同一台 Mac 上还连着一台 **iPhone SE "zemin"**，不要碰它。
5. 在 `STATUS.md` 的「Last gate runs」表最上面加一行，写清提交号、每一步的命令、退出码和结果。然后：

```bash
git add STATUS.md && git commit -m "docs: ..."
git fetch origin claude/project-thread-nfaa5z
git pull --rebase origin claude/project-thread-nfaa5z   # 云端有新提交时
git push origin claude/project-thread-nfaa5z
```

6. 向维护者报告每一步的退出码，以及有没有**新增**警告。目前完整重编时有 33 条旧警告：`AetherViewModel.swift` 32 条（Swift 6 并发提示），`InspectorView.swift:51` 1 条（已弃用的字符串插值）。新警告要单独指出。

编译或测试失败时：**不要自己修代码**。把报错原文（第一条真正的 error，不是整页日志）写进 `STATUS.md` 的门禁表和「Known failures」，推送后交给云端修。

## 5. 必须遵守的规矩

完整的在 `AGENTS.md`，这里列最容易踩的：

- **受保护路径不能改**：`budgets.toml`、`scripts/gates/`、`scripts/lib/`、`scripts/check_feature_isolation.sh`、`scripts/gen_facade_index.py`、`docs/generated/`、`.claude/`、`.github/workflows/`。确实要改，就写成补丁放在 `docs/plans/<里程碑>/` 下，交给维护者应用。例子：`docs/plans/M4.15/gate_require_cargo.patch`。
- 不能为了让门禁通过去弱化测试、加 `#[ignore]`、调低阈值或跳过步骤。失败就如实写进 `STATUS.md`。
- `[H]` 项只有维护者能签，agent 不能替他打勾。
- 涉及红线、facade 接口、文件或线上格式、预算的问题，先写进 `OPEN_QUESTIONS.md`，然后停下来问维护者。
- 密钥只能放系统钥匙串，日志里要脱敏。这是 SPEC §5.4 的红线；Tailscale 密钥就是因为违反这条才改的（F3）。
- 提交时不要带上这些生成文件：`apple/AetherProxy.xcodeproj/`、`apple/Generated/`、`apple/Info-*.plist`。它们已经在 `.gitignore` 里。
- 每次会话结束都要更新 `STATUS.md`（Stop hook 会检查）。

## 6. 踩过的坑

- **`cargo: command not found`**：终端没加载 `~/.cargo/env`，门禁里所有用到 cargo 的步骤都会失败，和代码无关。先执行 `source "$HOME/.cargo/env"`。维护者应用补丁后，baseline 第一步就会检查 cargo 在不在。
- **找不到 `xcodegen`**：它在 `/opt/homebrew/bin`，要加进 PATH。
- **不要让临时 worktree 共用主目录的 `target/`**：用完删掉 worktree 后，缓存里会留下指向已删除目录的测试程序，下次 baseline 会莫名失败（读不到测试数据）。临时副本要用自己的编译目录。真碰上了，用 `cargo clean -p <crate>` 清掉。
- **iOS 模拟器 + bindgen**：`rquickjs-sys` 要用 libclang 生成绑定。模拟器的目标名由 `.cargo/config.toml` 里的 `BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_ios_sim` 改成 clang 认得的写法，不要删。
- **iOS 链接报 `___chkstk_darwin`**：C 代码和 Rust 用的 iOS 最低版本不一致导致的，已在 `d8db7c7` 统一。以后加 C 依赖时要注意这一点。
- **QuickJS 堆占用因平台而异**：同一个 JSON 在 macOS 上可能放得进 6 MiB 堆，在 Linux 上放不进。测试不要依赖某个平台上的具体内存数字。
- **只读查看手机数据**：可以用 `xcrun devicectl device copy from --domain-type appDataContainer --domain-identifier com.X7C6U5RBVY.bombx` 把数据库复制到 Mac 上只读查看，查完删掉本地副本。App Group 里的 `shared/` 目录（generation、日志）用 `devicectl` 看不到。隧道自己的日志不进系统日志，MITM 临时放行和 HTTP 请求记录只在隧道内存里，从 Mac 上读不到。
- **iOS 上的 Safari 看不到证书签发者**：检查 MITM 时看 Inspector 里的「已解密」标记，签发者到 Mac 上看。

## 7. 开新会话时可以直接用的提示

云端写代码的会话：

> 读 `AGENTS.md`、`STATUS.md` 和 `docs/HANDOFF.md`，在分支 `claude/project-thread-nfaa5z` 上接着做 `STATUS.md`「Next step」里的下一项。一次提交只做一件事，推送前跑 `baseline.sh`，结果写进 `STATUS.md`。

Mac mini 上负责编译安装的会话：

> 读 `AGENTS.md`、`STATUS.md` 和 `docs/HANDOFF.md` 第 4 节。你只负责 Mac 这边：拉取分支，Rust 有改动时重建 XCFramework，然后 xcodegen、签名构建 AetherProxy-iOS，装到 iPhone 13 Pro Max，结果写进 `STATUS.md` 并推送。不改代码；失败就记下报错原文。

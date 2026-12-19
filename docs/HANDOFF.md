# 给接手 Agent（Claude）的开发交接指导

这份文档面向新开的 Claude（Claude Code 本地 Mac mini 或云端任务），用于快速无缝接手 **BombX（Project Aether）** 的后续开发。规范与红线以 `AGENTS.md` 和 `docs/SPEC.md` 为准；如有冲突，以后两者为准。

---

## 1. 开工前必读顺序

1. `AGENTS.md`：红线、受保护路径、工作流、命令（Claude Code 会经 `CLAUDE.md` 自动加载）。
2. `STATUS.md`：最新提交进度、门禁结果、已知限制与待签 `[H]` 项。
3. 本文件（`docs/HANDOFF.md`）：当前全局状态、真机设备信息、踩坑记录与下一步候选方向。
4. 按需只读当前任务涉及的文档（不要提前通读无关里程碑）：
   - M4.15（MITM / HTTP 改写 / QuickJS 脚本 / 模块）：`docs/plans/M4.15.md`、`docs/adr/0022`–`0025`
   - iOS 「航线」设计：`docs/adr/0026-*`
   - M4.16（Fuse 引信·设备互联）：`docs/plans/M4.16.md`、`docs/adr/0027-fuse-device-mesh.md`
   - 未决/已决问题：`docs/OPEN_QUESTIONS.md`
   - 进入某个 crate 时，同时读 `crates/<name>/AGENTS.md`。

---

## 2. 分支、环境与分工

- **唯一工作分支**：`claude/project-thread-nfaa5z`（不要基于 `main`，也不要向 `main` 推送）。
- **最新基线提交（2026-12-19）**：`6191162`（TestFlight `1.0.0 (2026121901)` 已上传，`baseline.sh` 12/12 PASS）。
- **本地 Mac mini 环境注意点**：
  - 跑 `cargo` / `baseline.sh` / `build_apple_xcframework.sh` 前先执行 `source "$HOME/.cargo/env"`。
  - 跑 `xcodegen` 前先执行 `export PATH="/opt/homebrew/bin:$PATH"`。
  - Apple Developer Team：`X7C6U5RBVY`（Bundle ID：`com.X7C6U5RBVY.bombx`；App Group：`group.com.X7C6U5RBVY.bombx.shared`）。
- **测试设备清单（均已注册到 Team `X7C6U5RBVY`，安装后一律只装不自动启动）**：
  - **iPhone 13 Pro Max (`Shao的iPhone`)**：UDID `00008110-000C190A0A52401E`（主力测试机）
  - **iPhone SE2 (`zemin’s iPhone`)**：UDID `00008030-001E71441E45802E`（第二台测试机，用于多端互联测试）
  - **Mac mini（本机）**：macOS Host，可同时跑 `AetherProxy-macOS`（`BombX.app` + `PacketTunnel-macOS`）

---

## 3. 当前已完成进度（截至 2026-12-19）

所有核心里程碑代码与自动门禁均已完成并通过，**当前工作树干净**：

1. **M4.15（MITM + HTTP 改写 + QuickJS 脚本 + 4 格式模块）**：
   - **T0–T18 全部完成**，`docs/plans/M4.15/gate_proposal.sh` 自测 **34/34 PASS（exit 0）**。
   - 真机问题 **F1–F5 全部修完**（连接列表、HTTP 请求列表、Tailscale 密钥进 Keychain、系统代理模式决策链与 MITM 追踪、AI 助手连通测试与 API Key 进 Keychain）。
2. **iOS 「航线」UI 重构 & 体验打磨**：
   - 重构 **Step 1–8 全部完成**（`apple/Sources/App/Design/`：`BXRootView`、`BXNowView`、`BXExitsView`、`BXPolicyGroups`、`BXFlowView`、`BXRequestDetailView`、`BXStrategyView`、`BXSettingsView`、`BXConfigPresetsSheet`）。
   - 出口地区自动识别（Scheme B：名称提取 + 测速时本地 GeoIP 解析 + `LAN` 标记 + 解锁结果国家回写）。
   - 新增极客温馨微动效 **Seasonal Touches**（`apple/Sources/App/Design/BXSeasonalTouches.swift`：公历/农历自动感应 + 9 套可预览主题，支持减弱动态效果与后台暂停）。
3. **M4.16（Fuse 引信 · 设备互联，类似 Surge Ponte）**：
   - **T0–T10 全部完成**，`docs/plans/M4.16/gate_proposal.sh` 自测 **24/24 PASS（exit 0）**。
   - **真机联调（Mac mini Host + 两台 iPhone Client）已全部打通局域网直连**：
     - 局域网 Safari 访问 `http://<mac>.fuse:8899` 已实测 `HTTP 200 OK`；
     - 已修补：无订阅零配置自编译、`<peer>.fuse` 与 `100.127.x.y/32` 自动规则与内部 DNS 应答、`FUSE:<peer>` 合成 `RuntimeGroup`、`tun/pump.rs` 与 `inbound.rs` 路由接线、中文/Emoji 策略组名 UTF-8 安全切片 `.get(..5)`、双栈 IPv4+IPv6 UDP（Client `0.0.0.0:0`+`[::]:0`，Host `[::]:51821`）、`EngineFuseRelayDialer` 实时 L3 代理中转接线、`ReloadRuntime` 热重载同步与 `FuseHostServer::shutdown()` 端口释放等待、5G 路径梯子晋升与 `notify_network_changed` 切网重探；
     - UI 新增设备详情页 **一键直达服务**（`BXFuseQuickLink`：测试页/Web/NAS/SMB/VNC/SSH + 自定义端口书签）及 Mac Host 端 `已接入 / 待手机接入` 状态标识。
4. **TestFlight 首发包**：
   - `1.0.0 (2026121901)`（`apple/project.yml`）已成功打包并上传至 App Store Connect / TestFlight（含符号表）。
5. **暂停项**：
   - **M5（Android / Windows / Linux）** 维护者已叫停，在维护者明确解禁前不要推进。

---

## 4. 下一步建议开发方向（按优先级与场景）

开始具体新功能前，先确认维护者想先做哪一项；如涉及新里程碑或架构/红线/接口变更，按 `AGENTS.md` §4.2 / §5 先出计划或写 `OPEN_QUESTIONS.md` 停下审批。

### 方向 A：Fuse 5G 无感 NAT 穿透（不改路由器也能外网回家）
- **现状与卡点**：目前 5G 直连依赖家庭路由器放行 Mac 的公网 IPv6 入站 `UDP 51821`（或 IPv4 端口转发），因为国产家用路由器/光猫默认开 IPv6 SPI 防火墙，且未启用实时信令时 Mac 不知道手机 5G 的公网端点，无法发起双向同时打洞。
- **待做事项**：
  1. **iCloud CloudKit 实时信令启用**：等维护者在 Apple Developer Portal 为 App ID 勾选 CloudKit 容器 `iCloud.com.X7C6U5RBVY.bombx` 后，更新 `apple/Entitlements/App.entitlements` 并把 `apple/project.yml` 中 `BombXCloudKitEnabled` 改为 `true`，实测自动发现与端点同步。
  2. **STUN 公网端点上报 + 双向打洞（`CallMeMaybe`）**：在 `FuseClientTunnel` / `FuseHostServer` 中周期性/切网时做 IPv4/IPv6 STUN 探测并写入信令记录；收到对端更新时双方同时互发 Disco Ping 完成 Cone NAT 打洞。
  3. **L3 代理中转体验增强**：当直连失败且未选代理中转组时，在 `BXFuseView` 给出明确诊断提示（区分「路由器防火墙拦截入站」与「未选 UDP 代理中转组」），引导一键选择支持 UDP 的代理组（Hysteria2 / TUIC / SS2022 / VLESS / Trojan）。
  4. **单节点/多端测试回归**：在 `crates/aether-engine/tests/fuse_transport.rs` 增加双端 NAT 同时打洞与 IPv6 双栈回归测试。

### 方向 B：TestFlight 反馈修复 & 稳定性收尾
- 跟进维护者在 TestFlight `1.0.0 (2026121901)` 真机体验中发现的问题（UI、连接稳定性、Jetsam 内存、5G 切网恢复）。
- 清理历史编译警告（零行为变更，逐文件提交）：
  - `apple/Sources/App/AetherViewModel.swift`（约 32 条 Swift 6 并发警告）
  - `apple/Sources/App/InspectorView.swift:51`（1 条字符串插值弃用警告）
  - `Cargo.toml`（3 条未使用 workspace dependency 警告：`rand_core`、`tracing`、`uuid` — 确认全 workspace 确实无引用再清理）
- 精简 `STATUS.md`（当前近 290 行，规范建议保持在 ~150 行以内，可将旧的 `Current` 条目折叠归档进 `Session log` 一行摘要，**不要动 `[H]` 签字表与待办项**）。

### 方向 C：macOS 界面同步升级（「航线」设计语言）
- 维护者此前要求先完成 iOS，macOS 延后；目前 iOS 已全部上线 TestFlight，可以把 macOS 的主窗口与菜单栏面板（`HomeDashboardView`、`ConfigTabView`、`DataTabView`、`SettingsTabView`）逐步对齐 `Design/` 体系，尤其是 macOS 作为 **Fuse Host** 时的常驻状态、接入设备实时流量与一键分享配对体验。

### 方向 D：协助维护者完成 M4.14 / M4.15 / M4.16 里程碑收口
- 提醒（不要越权修改受保护路径）：以下动作需维护者本人操作：
  1. 复制门禁脚本：`docs/plans/M4.{8..16}/gate_proposal.sh` → `scripts/gates/m4_*.sh`
  2. 在 `budgets.toml` 补齐 Q16（`smart_stats_mib_max = 4`）与 Q36（M4.15 脚本内存键）
  3. 在 `STATUS.md` 签字勾选 `[H]` 真机验收项

---

## 5. 编译、真机安装与 TestFlight 发布命令

### 5.1 Rust 检查与 XCFramework 构建
```bash
cd ~/Documents/bombx
source "$HOME/.cargo/env"
./scripts/gates/baseline.sh          # 每次改代码后必跑（需 12/12 PASS）
./scripts/build_apple_xcframework.sh # 仅当改动 crates/、bindings/ 或 Cargo.toml 时执行
```

### 5.2 XcodeGen + iOS / macOS 签名构建 + 真机安装
```bash
export PATH="/opt/homebrew/bin:$PATH"
(cd apple && xcodegen generate)

# macOS
xcodebuild -project apple/AetherProxy.xcodeproj -scheme AetherProxy-macOS \
  -configuration Debug -allowProvisioningUpdates build

# iOS
xcodebuild -project apple/AetherProxy.xcodeproj -scheme AetherProxy-iOS \
  -configuration Debug -destination 'generic/platform=iOS' \
  -allowProvisioningUpdates build

# 安装到真机（只装不启动）
IOS_APP=$(find ~/Library/Developer/Xcode/DerivedData/AetherProxy-*/Build/Products/Debug-iphoneos -maxdepth 1 -name "BombX.app" -print -quit)
xcrun devicectl device install app --device 00008110-000C190A0A52401E "$IOS_APP"  # 13 Pro Max
xcrun devicectl device install app --device 00008030-001E71441E45802E "$IOS_APP"  # SE2
```

### 5.3 上传 TestFlight（每次递增 `CURRENT_PROJECT_VERSION`）
1. 在 `apple/project.yml` 递增 `CURRENT_PROJECT_VERSION`（当前为 `2026121901`），执行 `(cd apple && xcodegen generate)`。
2. 归档并上传：
```bash
xcodebuild -project apple/AetherProxy.xcodeproj -scheme AetherProxy-iOS \
  -configuration Release -destination 'generic/platform=iOS' \
  -archivePath /tmp/BombX-iOS.xcarchive -allowProvisioningUpdates archive

# ExportOptions 需设 method=app-store-connect, destination=upload, teamID=X7C6U5RBVY, signingStyle=automatic
xcodebuild -exportArchive -archivePath /tmp/BombX-iOS.xcarchive \
  -exportPath /tmp/BombX-iOS-export -exportOptionsPlist <ExportOptions.plist> \
  -allowProvisioningUpdates
```

---

## 6. 必须遵守的红线与踩坑备忘

- **红线（完整版见 `AGENTS.md` §1 & §4）**：
  - 核心重、壳层薄：业务逻辑全部留在 Rust，Swift 只做展示与系统胶水。
  - 角色隔离：data-plane 绝不链接 `aether-ir`、`aether-storage`、SQLite、YAML、`reqwest`、jemalloc；UI 绝不链接 `aether-engine`。
  - **受保护路径禁止修改**：`budgets.toml`、`scripts/gates/`、`scripts/lib/`、`scripts/check_feature_isolation.sh`、`scripts/gen_facade_index.py`、`docs/generated/`（由脚本生成）、`.claude/`、`.github/workflows/`。
  - 绝不弱化测试、不加 `#[ignore]`、不替维护者勾选 `[H]` 项。
  - 密钥仅存系统 Keychain（`secret_store`），日志脱敏；不内置任何节点/订阅/遥测。
  - 不提交生成物：`apple/AetherProxy.xcodeproj/`、`apple/Generated/`、`apple/Info-*.plist`。
  - 非测试 Rust 代码禁止 `unwrap` / `expect` / `panic!`；字符串前缀判断一律使用 `.get(..N)` 等 UTF-8 安全 API（防止中文/Emoji 策略组名在 `PacketTunnel` 内 panic 导致 VPN 自动断联）。
- **高频坑点**：
  - `cargo: command not found` → `source "$HOME/.cargo/env"`；`xcodegen` 找不到 → `export PATH="/opt/homebrew/bin:$PATH"`。
  - 排查 iOS `PacketTunnel` 自动断联：先用 `xcrun devicectl device info files --device <UDID> --domain-type systemCrashLogs` 拉取最新的 `PacketTunnel-iOS-*.ips` 解码堆栈。
  - Mac `en1` 网卡 `getifaddrs` 会把 IPv6 排在 IPv4 前面，`FuseCloudSync` 必须保持 IPv4 局域网地址在前；`FuseUdpTransport` 已支持双栈，新增端点过滤时保留双栈支持。
  - 修改 `crates/aether-facade/src/lib.rs` 公开接口后务必同步 UniFFI/FRB 绑定并运行 `python3 scripts/gen_facade_index.py`。
  - 每次会话结束必须更新 `STATUS.md`（Stop hook 会校验）。

---

## 7. 开新 Claude 会话可直接粘贴的启动提示

### 通用续开发提示（推荐）
> 请先阅读 `AGENTS.md`、`STATUS.md` 和 `docs/HANDOFF.md`。当前唯一分支是 `claude/project-thread-nfaa5z`（最新提交 `6191162`，TestFlight `1.0.0 (2026121901)` 已上传，M4.15 与 M4.16 已实现并完成真机局域网联调）。
> 请严格遵守 `AGENTS.md` 的红线、受保护路径和工作流：一次只做一件事，每次改动后跑 `./scripts/gates/baseline.sh` 确保 12/12 PASS，结束时更新 `STATUS.md`。
> 先简短汇报你读到的当前状态，然后和我确认下一步优先做 `docs/HANDOFF.md` §4 中的哪一个方向（A. Fuse 5G 无感穿透 / B. TestFlight 反馈与清理警告 / C. macOS 「航线」界面升级 / D. 其他我指定的需求）。

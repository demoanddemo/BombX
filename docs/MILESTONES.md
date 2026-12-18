# MILESTONES.md — 里程碑与门禁

## 门禁规则（先读）

**门禁标签**

| 标签 | 谁来跑 | 在哪跑 |
|---|---|---|
| `[A]` | agent | 任何装有 Rust 工具链的机器 |
| `[A-mac]` | agent | 装有 Xcode 的 macOS |
| `[H]` | 维护者本人 | 真机、真实网络、账号或私有数据 |

**门禁脚本的退出码**（`scripts/gates/<m>.sh`）

| 退出码 | 含义 |
|---|---|
| `0` PASS | 所有 `[A]` / `[A-mac]` 步骤都运行并通过 |
| `1` FAIL | 至少一步失败 |
| `2` INCOMPLETE | 没有失败，但有步骤因环境缺失被跳过。**INCOMPLETE 不是通过** |

**一个里程碑完成的条件**：门禁脚本退出码为 0，**并且**所有 `[H]` 项都由维护者在 `STATUS.md` 中签字（写明日期和结果）。

**agent 的权限边界**
- 可以：运行门禁、在 `STATUS.md` 中记录结果、勾选 `[A]` / `[A-mac]` 交付项。
- **不可以**：勾选 `[H]` 项；修改 `scripts/gates/`、`budgets.toml`、`.claude/`。
- 新里程碑的门禁脚本由 agent 在计划阶段写成 `docs/plans/M<n>/gate_proposal.sh`，维护者审阅后再复制到 `scripts/gates/`。
- 前一个里程碑未完成时，**禁止**开始下一个。

**每个里程碑的流程**：agent 写计划 `docs/plans/M<n>.md`（模板见 `docs/plans/TEMPLATE.md`）→ 停下等维护者审批 → 逐个任务执行，每个任务完成后跑 baseline → 跑里程碑门禁 → 维护者完成 `[H]` 项并签字。

---

## Milestone 0：脚手架与双绑定验证

**人工前置条件 [H]**
- Apple 开发者账号已开通 Network Extension 能力；Bundle ID 与 App Group ID 已确定（OPEN_QUESTIONS Q2）。
- 如需 agent 运行 `[A-mac]` 步骤：一台装有 Xcode 和 XcodeGen 的 Mac。

**交付项**
- [x] `crates/` 下 7 个 crate（原 6 个 + 新增 `aether-runtime`）的骨架、facade 双 feature 接线、workspace lints、隔离检查脚本（v2.1 包中已完成）
- [ ] `bindings/aether-uniffi-app`、`bindings/aether-uniffi-tunnel`、`bindings/aether-frb`，并加入 workspace `members`
- [ ] `scripts/gen_uniffi_bindings.sh`：为两个角色生成 Swift 和 Kotlin 绑定（可在 Linux 上运行）
- [ ] `scripts/build_apple_xcframework.sh`：按包分别构建 `AetherCoreApp.xcframework` 和 `AetherCoreTunnel.xcframework`，目标为 iOS arm64、iOS Simulator arm64、macOS universal
- [ ] `apple/project.yml`（XcodeGen）：包含 App、PacketTunnel、AetherKit 三个 target，各自链接对应的 xcframework
- [ ] `scripts/build_flutter_bindings.sh --check`

**门禁**：`scripts/gates/m0.sh`

| 标签 | 检查 |
|---|---|
| [A] | baseline 全部步骤 |
| [A] | 三个绑定 crate 存在；UniFFI 能为两个角色生成绑定；FRB codegen 能接受 facade |
| [A-mac] | 两个 XCFramework 构建成功；XcodeGen 生成工程；`xcodebuild` iOS Simulator 和 macOS 零报错 |
| [H] | 签名构建：App 显示 `hello_facade()` 的结果；打开 VPN 开关后 PacketTunnel 启动并在日志中打印 `hello_facade()` |
| [H] | NE entitlement 与 App Group 在两个 target 上都已配置 |

---

## Milestone 1：`aether-runtime` + `aether-ir` + `aether-rules`

**人工前置条件 [H]**：确定参考硬件（Q3）；确定 GEO 数据来源（Q1）；准备私有语料目录 `AETHER_CORPUS_DIR`。

**交付项**
- [ ] `aether-runtime`：`RuntimeProfile` 类型及编解码
- [ ] `aether-ir`：5 类格式解析，满足 SPEC §5.1 的全部要求（容错、告警 index、去重、detour、策略组、规则保序、地区标签）
- [ ] `aether-rules`：编译器与 mmap 读取器，满足 `docs/ARULE_FORMAT.md` 的全部要求
- [ ] 测试：`aether-ir/tests/fixtures.rs`（按 `test-fixtures/subscriptions/manifest.json` 校验）、`aether-rules/tests/{priority_vectors,oracle_equivalence,corrupt_files}.rs`
- [ ] fuzz 目标：每个解析入口一个，外加 `arule_load`
- [ ] `aether-rules/examples/arule_bench.rs`：输出 JSON，包含 `p50_ns`、`p99_ns`、`dirty_rss_delta_bytes`
- [ ] `scripts/corpus_report.sh`：对私有语料计算 SPEC §2 定义的导入比值

**门禁**：`scripts/gates/m1.sh`

| 标签 | 检查 |
|---|---|
| [A] | baseline；fixtures；priority vectors；oracle 等价性；损坏文件 |
| [A] | `aether-ir` 与 `aether-rules` 行覆盖率 ≥ `m1_line_coverage_min`（cargo-llvm-cov） |
| [A] | 每个 fuzz 目标运行 `m1_fuzz_seconds_per_target` 秒，零崩溃 |
| [A] | bench 指标在预算内（只在参考硬件上强制，`AETHER_REFERENCE_HW=1`） |
| [H] | 私有语料导入比值 ≥ `corpus_node_success_ratio_min` |

---

## Milestone 2a：IPC + 引擎骨架 + 一个协议 + 真机内存基线

> v2.0 的 M2 把整个数据面和 5 个协议放进一个里程碑，内存门禁要到最后才测。v2.1 把它拆成 2a–2e，**每加一个协议都重测一次内存**。

**开工前**：TUN TCP 栈 ADR、DoH 客户端 ADR（SPEC §8）。

**交付项**
- [ ] `aether-ipc`：满足 IPC_PROTOCOL 的全部要求
- [ ] `aether-engine`：受限 tokio 运行时、TUN 栈、UDP NAT、DNS（DoH / DoT / DoQ）+ Fake-IP、代际热重载（SPEC §5.7）、`selection.bin`
- [ ] 出站：Shadowsocks AEAD-2022
- [ ] Apple 侧：PacketTunnel 薄壳（按 SPEC §6.1 获取 fd）、`defaultPath` 监听、`MemoryWatchdog`
- [ ] 真机负载剧本 `docs/plans/M2a/load_script.md`：200 节点样例 + 完整分流规则，10 分钟内保持 200+ 并发连接，测速 3 次，Wi-Fi / 5G 切换 10 次

**门禁**：`scripts/gates/m2a.sh`（agent 在计划阶段提交草案）

| 标签 | 检查 |
|---|---|
| [A] | baseline；IPC_PROTOCOL §5 的全部测试；引擎单元测试 |
| [A] | Linux netns 集成测试：引擎经 SS-2022 连接本地 `ssserver`，完成 HTTP 请求 |
| [H] | 真机负载剧本：稳态 ≤ `ios_tunnel_steady_mib_target`，峰值 ≤ `ios_tunnel_peak_mib_target`，零 Jetsam |
| [H] | 切网恢复 ≤ `network_switch_recovery_ms_max`；首包 ≤ `tun_first_packet_ms_target`；抓包确认零 DNS / IPv6 泄漏 |

## Milestone 2b：Trojan + VLESS（TLS）
- [A] 与参考服务端（xray / sing-box，在容器中运行）的互通测试；[H] 重跑 M2a 的内存剧本。

## Milestone 2c：VLESS Reality + XTLS-Vision + uTLS 指纹
- **开工前**：TLS 栈 ADR（SPEC §8）。
- [A] 与 xray 服务端互通，并确认 ClientHello 指纹与目标浏览器一致；[H] 重跑内存剧本。

## Milestone 2d：Hysteria2（quinn、Brutal / BBR、salamander 混淆）
- **开工前**：拥塞控制 ADR。
- [A] 与官方 hysteria 服务端互通；[H] 重跑内存剧本（QUIC 缓冲是重点观察项）。

## Milestone 2e：WireGuard（boringtun）
- [A] 在 netns 中与 wireguard-go 互通；[H] 重跑内存剧本。

---

## Milestone 3：Smart Router + SwiftUI 双轨体验

**开工前**：OPEN_QUESTIONS Q4（Smart Router 参数）已确认。

**交付项**
- [ ] Smart Router 按 SPEC §5.3.4 实现，含省电策略
- [ ] `aether-storage`：SQLite 持久化（含用户覆盖层）、`LogRedactor` 及其测试
- [ ] SwiftUI Track 1：首屏、健康度徽章、场景切换、实时微折线图、锁屏 Widget / Dynamic Island / Control Center
- [ ] SwiftUI Track 2：连接瀑布图 Inspector、链路耗时拆解、一键建规则 → 重新编译 → 热重载、链式代理编排

**门禁**：`scripts/gates/m3.sh`（agent 提交草案）

| 标签 | 检查 |
|---|---|
| [A] | 用模拟出站做的确定性测试：主节点失败后，新连接在 `failover_switch_ms_max` 内切到次优节点，存量连接不中断 |
| [A] | 编译 + 发布 + 重载的端到端耗时 ≤ `inspector_rule_apply_ms_max`（集成测试） |
| [H] | 真机上断开主节点，体验符合预期；Inspector 一键规则在真机上生效 |

---

## Milestone 4：E2EE 同步 + macOS 增强（v1.1）

**开工前**：补全 SPEC §5.4 的 E2EE 规范（OPEN_QUESTIONS Q9），并写 ADR。

- [ ] AES-256-GCM 加密快照与冲突消解（CloudKit Private DB / WebDAV）
- [ ] macOS：按进程名 / Bundle ID 分流、菜单栏常驻面板
- [ ] Phase 2 协议：VMess、TUIC v5、AnyTLS、SOCKS5 / HTTP
- 门禁：[A] 加密往返与冲突合并的单元测试；[H] 两台设备离线冲突合并，抓包确认云端没有明文凭据

---

## Milestone 4.16：Fuse 设备互联（工作名，类似 Surge Ponte；未开工）

**来源**：维护者 2026-12-18 "可以把这个也加进来"。排在 M4.15 之后；M4.15 完成（门禁 + `[H]` 签字）前不开工。开工前先写 `docs/plans/M4.16.md` 和 ADR，停下等审批；名字、iOS 能否当被访问端等见 OPEN_QUESTIONS Q47–Q52。

- [ ] 同一 Apple ID 下的 BombX 设备互相发现并组网，设备信息与公钥经 iCloud 同步（Q49）
- [ ] 访问另一台设备上的服务：`设备名.fuse:端口`（后缀待定，Q47）
- [ ] 把一台 Mac 当跳板进它所在的内网：规则写 `IP-CIDR,192.168.30.0/24,FUSE:MyMacMini`（导入 Surge 配置时 `DEVICE:` 按同义处理，Q47）
- [ ] 通道按优先级自动选：同一局域网直连 → NAT 打洞直连（含 IPv6）→ 经支持 UDP 的代理节点中转（耗代理流量，Q50）；状态页显示当前走哪条
- [ ] 端到端加密，复用已有的 WireGuard（boringtun）与 Tailscale 直连代码（ADR-0011 / 0021 的 STUN、Disco、按往返时间选路）（Q51）
- [ ] 被访问端：macOS（Q48 定 iOS 是否也做）；访问端：iOS、macOS
- 门禁（草案，写计划时细化）：[A] 两个进程内节点在模拟 NAT 下握手、打洞失败退到中转、密钥轮换、`FUSE:` 策略编译与匹配；[A-mac] iOS / macOS 构建；[H] iPhone 在 5G 下打开家里 Mac 上的网页、经 Mac 访问家里 NAS、Mac 换网后自动重连、抓包确认中转节点看不到明文
- 可能新增预算键（隧道内存），由维护者写进 `budgets.toml`

---

## Milestone 5：Flutter 跨端（Android / Windows / Linux）

- [ ] `flutter_app/` 经 `aether-frb` 接入 `ControlPlaneFacade`，零业务逻辑重写
- [ ] Android `:vpn`：Kotlin `VpnService` + `aether-uniffi-tunnel`
- [ ] `daemons/aether-daemon`：Windows wintun + Named Pipe；Linux tun + UDS
- 门禁：[A] 三个平台的构建，以及 daemon 的 netns 集成测试；[H] 三个平台导入同一份订阅和同步配置，分流、选路、Inspector 行为与 Apple 端一致

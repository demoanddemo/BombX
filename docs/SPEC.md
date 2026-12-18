# Project Aether — 架构与工程规范（v2.1）

> 本文是**规范性**文档：只写"必须做成什么样"，产品愿景见 `README.md`。
> 关键词按 RFC 2119 理解：**必须 / MUST**、**禁止 / MUST NOT**、**应当 / SHOULD**、**可以 / MAY**。
>
> **权威来源优先级**（高 → 低）：
> 1. 代码里的契约：`crates/aether-facade/src/lib.rs`、`aether_rules::format`、`aether_engine::limits`、`aether_ipc` 常量
> 2. `budgets.toml`（所有 KPI / 门禁阈值）
> 3. 本文及 `docs/` 下其他规范
>
> 发现两处说法冲突时，**禁止自行挑一边**：记入 `docs/OPEN_QUESTIONS.md`，按 `AGENTS.md` §5 的升级规则处理。

---

## 0. 文档地图

| 想知道 | 去看 |
|---|---|
| 红线速查、命令、工作流 | `AGENTS.md` |
| 当前进度、上次门禁结果、下一步 | `STATUS.md` |
| 本文：范围、KPI 测量、架构、各 crate 规则、状态归属 | `docs/SPEC.md` |
| `rules.arule` 逐字节布局与匹配语义 | `docs/ARULE_FORMAT.md` |
| 跨进程协议 | `docs/IPC_PROTOCOL.md` |
| 跨语言接口规则（方法清单在 `docs/generated/FACADE_INDEX.md`） | `docs/FACADE_API.md` |
| 里程碑、门禁、人工前置条件 | `docs/MILESTONES.md` |
| 已做的架构决策 | `docs/adr/` |
| 未决问题 | `docs/OPEN_QUESTIONS.md` |
| 阈值数字 | `budgets.toml` |

---

## 1. 范围

### 1.1 v1 目标能力

1. iOS 16+ / macOS 13+ 原生 SwiftUI 客户端，数据面运行在 `NEPacketTunnelProvider`，内存满足 §2。
2. 导入 5 类订阅格式（§5.1），单条坏数据不影响整份导入。
3. 预编译只读规则集 `rules.arule`，以 `mmap` 加载，匹配语义与 Clash/mihomo 的"按顺序首条命中"一致（`docs/ARULE_FORMAT.md` §4）。
4. 多维健康度评分 + 防抖切换（§5.3.4），切换只影响新建连接。
5. 连接级可观测性（Inspector），可从连接一键生成规则并热重载。
6. Phase 2：Android / Windows / Linux 通过 Flutter 复用同一 `aether-facade`，零业务逻辑重写。

### 1.2 v1 非目标

以下内容**禁止**在未经 ADR 批准的情况下实现。导入时遇到相关配置，按"跳过 + 告警"处理。

- ~~HTTPS MITM / 证书注入 / 报文解密；HTTP Header / URL 重写；脚本引擎~~：已由 ADR-0010 放开，做法以 ADR-0022（MITM 与 HTTP 引擎）、ADR-0023（QuickJS-ng 脚本引擎，取代 ADR-0010 §2 的脚本条款）、ADR-0024（`runtime.bin` schema 5 与脚本文件）、ADR-0025（模块）为准（M4.15）。仍不做：HTTP/2 / HTTP/3 MITM、`rule` / `dns` 类脚本（会改变匹配语义）。
- ~~本地 HTTP / SOCKS5 入站代理~~：已由 ADR-0010 放开（M4.5）。
- 数据面远程拉取任何内容（订阅、rule-provider、GEO 数据都由控制面获取并编译）。
- 内置节点、订阅链接、推广内容、第三方遥测 SDK。
- iOS 上按进程分流（系统不提供；`ProcessName` 规则仅 macOS，M4）。

---

## 2. KPI 与测量方法

阈值数字只在 `budgets.toml` 中出现；下表只写**键名**和**怎么测**。没有测量方法的指标不算门禁。

| 指标 | `budgets.toml` 键 | 测量方法 | 类型 |
|---|---|---|---|
| iOS PacketTunnel 稳态 `phys_footprint` | `ios_tunnel_steady_mib_*` | 真机，`MemoryWatchdog` 每 3 s 记录 `task_vm_info.phys_footprint`；按 M2a 负载剧本运行，取开始 2 分钟后的**中位数** | [H] |
| iOS PacketTunnel 峰值 `phys_footprint` | `ios_tunnel_peak_mib_*` | 同上，取全程最大值 | [H] |
| 10 万条规则加载后的 Dirty 内存增量 | `arule_dirty_rss_delta_mib_*` | `aether-rules` 的 `arule_bench` example：加载并执行完全部查询后，Linux 用 `/proc/self/smaps_rollup` 的 `Private_Dirty` 前后差，macOS 用 `phys_footprint` 前后差 | [A] |
| 单次规则查询 | `arule_lookup_p99_ns_max` | `arule_bench`：预热后执行 10⁶ 次查询，负载为 50% 域名（命中与未命中各半）、25% IPv4、25% IPv6，取 p99。**只在参考硬件上强制**（`AETHER_REFERENCE_HW=1`），参考机见 OPEN_QUESTIONS Q3 | [A] |
| `runtime.bin` 加载耗时 | `runtime_bin_load_ms_max` | 200 节点样例在参考硬件上解码的耗时 | [A] |
| TUN 启动到首包连通 | `tun_first_packet_ms_*` | 真机：从 `startTunnel` completion 回调到第一条经隧道的 TCP 握手完成，以 Watchdog 日志时间戳计算 | [H] |
| Wi-Fi / 5G 切换恢复 | `network_switch_recovery_ms_max` | 真机：从 `defaultPath` 变更回调到第一条新连接成功 | [H] |
| DNS / IPv6 泄漏 | — （必须为 0） | 真机：用 `rvictl` 在物理网卡抓包。需代理的域名零明文 DNS；未开 IPv6 代理时零 IPv6 包 | [H] |
| 订阅导入容错 | `corpus_node_success_ratio_min` | 私有真实语料（不入库，路径由 `AETHER_CORPUS_DIR` 给出），每个文件旁放 `<file>.expected.json` 标注预期节点数（维护者标注，或用 mihomo 等参考客户端导出）。比值 = 实际导入节点数 / 预期节点数之和。另外：任何文件都**禁止** panic，**禁止**因单条坏节点导致整份导入失败 | [H] |

---

## 3. 平台分层与进程隔离

### 3.1 各平台模型

| 平台 | 控制面 UI 进程 | 数据面后台进程 | IPC | 绑定 |
|---|---|---|---|---|
| iOS / macOS | SwiftUI App | `NEPacketTunnelProvider` | App Group UDS | `aether-uniffi-app`（App）/ `aether-uniffi-tunnel`（Extension） |
| Android | Flutter App | 独立进程 `:vpn`（`VpnService`） | 私有目录 UDS | `aether-frb`（UI）/ `aether-uniffi-tunnel` Kotlin（`:vpn`） |
| Windows | Flutter Desktop | `aether-daemon`（wintun） | Named Pipe | `aether-frb`（UI）/ 原生 Rust（daemon） |
| Linux | Flutter Desktop | `aether-daemon`（tun） | UDS | `aether-frb`（UI）/ 原生 Rust（daemon） |

### 3.2 依赖隔离（门禁：`scripts/check_feature_isolation.sh`）

```text
Control Plane（UI 进程） = aether-facade[control-plane]
  aether-ir（解析器，含 YAML/JSON） ─┐
  aether-rules[compiler]             ├─ 产出 shared/gen-N/{runtime.bin, rules.arule}
  aether-storage（SQLite, E2EE）     │
  aether-ipc[client]                 │
  aether-runtime（schema）  ←────────┘
                │  原子发布（§5.7） + IPC（docs/IPC_PROTOCOL.md）
                ▼
Data Plane（隧道 / daemon 进程） = aether-facade[data-plane]
  aether-engine（tokio + TUN + 出站 + DNS + Smart Router + MITM / HTTP 引擎）
  aether-script（QuickJS-ng 脚本沙箱，ADR-0023；控制面也用它做语法检查与试运行）
  aether-rules[mmap-reader]
  aether-ipc[server]
  aether-runtime（schema）
```

- 数据面二进制**禁止**出现：`aether-ir`、`aether-storage`、`rusqlite`、任何 YAML crate、`reqwest`、jemalloc 系列；以及 `aether-rules` 的 `compiler` feature、`aether-ipc` 的 `client` feature。完整禁用清单以脚本为准。
- 控制面二进制**禁止**链接 `aether-engine`。
- 发布产物**必须**按包单独构建（`cargo build -p <artifact-crate>`），**禁止**用 `--workspace` 构建发布产物：Cargo 会合并同一次构建中所有包的 feature，两个角色会被悄悄混在一起（ADR-0003）。

---

## 4. 仓库结构

```text
aether-proxy/
├── AGENTS.md / CLAUDE.md          # agent 入口（常驻上下文）
├── STATUS.md                      # 跨会话状态（agent 每次会话结束更新）
├── README.md                      # 产品愿景（人读）
├── PROMPT_FOR_AGENT.md            # 启动提示词
├── budgets.toml                   # 全部阈值（受保护）
├── Cargo.toml                     # workspace、lints、profiles
├── .claude/                       # hooks 与受保护路径
├── .github/workflows/gates.yml    # CI：baseline 门禁
├── docs/
│   ├── SPEC.md  ARULE_FORMAT.md  IPC_PROTOCOL.md  FACADE_API.md  MILESTONES.md
│   ├── OPEN_QUESTIONS.md  SPEC_CHANGELOG.md
│   ├── adr/                       # 架构决策记录
│   ├── plans/                     # 每个里程碑的任务拆解（人审后执行）
│   └── generated/FACADE_INDEX.md  # 由脚本生成，禁止手改
├── crates/
│   ├── aether-runtime/            # runtime.bin schema（两侧共用，仅类型）
│   ├── aether-ir/                 # 解析器 + runtime.bin 写入（控制面）
│   ├── aether-rules/              # .arule 编译器 / mmap 匹配器
│   ├── aether-engine/             # 数据面
│   ├── aether-script/             # 脚本沙箱（QuickJS-ng，ADR-0023；两个角色都可链接）
│   ├── aether-storage/            # SQLite / 脱敏 / E2EE（控制面）
│   ├── aether-ipc/                # 帧协议
│   └── aether-facade/             # 唯一对外门面
├── bindings/                      # M0 创建：aether-uniffi-app / aether-uniffi-tunnel / aether-frb
├── apple/                         # M0 创建：project.yml（XcodeGen）+ App / PacketTunnel / AetherKit / Widgets
├── flutter_app/  daemons/         # M5
├── scripts/
│   ├── gates/                     # 门禁脚本（受保护）
│   ├── lib/common.sh
│   ├── check_feature_isolation.sh
│   └── gen_facade_index.py
└── test-fixtures/
    ├── subscriptions/             # 5 类格式的合法 / 边界 / 畸形样例 + manifest.json
    └── rules/                     # 规则优先级语义测试向量
```

每个 crate 目录下有自己的 `AGENTS.md`（规则）和 `CLAUDE.md`（引用前者），只在处理该 crate 时加载。

---

## 5. Crate 细则

### 5.1 `aether-ir`：Canonical IR 与订阅解析（仅控制面）

**支持的输入格式**

1. Base64 或明文的 URI 列表：`vless://` `vmess://` `trojan://` `ss://` `hysteria2://` `hy2://` `tuic://` `wireguard://` `socks5://` `http://` `anytls://`。Base64 **必须**同时接受标准 / URL-safe 字母表，以及有无 padding。
2. Clash / mihomo YAML：`proxies`、`proxy-groups`、`rules`、`rule-providers`。
3. Shadowrocket `.conf`（INI）及 `shadowrocket://add/...` URL Scheme。
4. SIP008 JSON。
5. sing-box JSON（`outbounds`）。

**格式识别顺序**：JSON（区分 SIP008 与 sing-box）→ YAML 且含 `proxies:` → Quantumult X（含 `[server_local]` / `[server_remote]` / `[policy]` / `[filter_local]` / `[filter_remote]` 段，M4.14）→ Loon（含 `[Remote Proxy]` / `[Remote Filter]` / `[Remote Rule]` / `[Plugin]` 段，或 `[Proxy]` 行带引号的按位置凭据，M4.14）→ INI 且含 `[Proxy]` → 整体 Base64 解码后再递归识别 → 明文 URI 列表。全部失败时返回 `ParseFailed`。

**单条容错（MUST）**：遇到未知协议、缺字段、非法端口或地址、坏的 Base64/JSON 时，**禁止** panic 或中断导入。必须跳过该条，并追加一条 `ParseWarning`（`code` 取自 `ParseWarningCode`）。只有整份文档无法识别或无法解析（例如 YAML 语法错误）时才返回 `ParseFailed`。

**告警 index 的定义**（0 起）：

| 格式 | index 指向 |
|---|---|
| URI 列表 | 解码后非空、非 `#` 注释行中的序号 |
| Clash | `proxies` / `proxy-groups` / `rules` 各自数组中的下标（看 `scope`） |
| Shadowrocket | `[Proxy]` / `[Proxy Group]` / `[Rule]` 段内非空、非注释行的序号 |
| SIP008 | `servers` 数组下标 |
| sing-box | `outbounds` 数组下标 |
| Quantumult X | 节点：`[server_local]` 行序号；组：`[policy]` 行序号；规则：`[filter_local]` 行序号，之后接着数 `[filter_remote]` |
| Loon | 节点：`[Proxy]` 行序号；组：`[Proxy Group]` 行序号；规则：`[Rule]` 行序号，之后接着数 `[Remote Rule]` |

**去重**：去重键为（协议、server 小写、port、凭据），重复项保留首次出现的那个，后续每个重复项各给一条 `DuplicateNode` 告警。

**链式代理**：Clash 用 `dialer-proxy`，sing-box 用 `detour`，映射到 `detour_node_id`。目标不存在时清空该字段并给 `UnknownDetourTarget` 告警。编译前**必须**做有向图环检测；有环时返回 `CircularDetour`，`message` 写出完整环路（`A → B → A`）。

**策略组**：Clash 的 `select` → `Manual`，`url-test` → `SmartAuto`，`fallback` → `Fallback`，`load-balance` → `LoadBalance`；`relay` 给 `UnsupportedOption` 告警并跳过。sing-box 的 `selector` → `Manual`，`urltest` → `SmartAuto`。成员不存在时保留策略组、丢掉该成员，并给 `UnknownGroupMember` 告警。

**内置目标**：Clash 的 `DIRECT` / `REJECT` / `REJECT-DROP`，sing-box 的 `direct` / `block` / `dns` 都是合法的成员和规则目标。它们不算节点，也不产生告警。sing-box 在 v1 中只导入 `outbounds`。

**规则**：按原顺序保存，顺序即优先级。不支持的规则类型照样以 `Unsupported { raw }` 形式存入 IR（便于将来导出或支持），由编译器给出告警（`docs/ARULE_FORMAT.md` §5）。语法上残缺的规则行给 `MalformedRule` 告警。

**地区标签**：先看节点名里的区域旗帜 emoji，再查代码内关键字表（`region.rs`，例如 `HK|香港|🇭🇰`），都没有则为 `None`。

**`runtime.bin`**：schema 定义在 `aether-runtime`（ADR-0004），用 postcard 编码，包含 `MAGIC = "ARTB"`、`SCHEMA_VERSION`、`generation`，加载耗时见 §2。

### 5.2 `aether-rules`：`rules.arule`

逐字节布局、匹配语义、校验要求、测试义务全部见 **`docs/ARULE_FORMAT.md`**（规范性）。本节只列要点：

- 语义是按优先级（原始顺序）取首条命中，跨域名 / 关键字 / IP 分区统一比较优先级，包括 IP 规则触发 DNS 解析的时机。
- 数据面以只读 `mmap` 加载；查询路径零堆分配，域名反转使用 ≤ 256 B 的栈缓冲。
- 加载时**必须**先校验 magic、版本、大小、checksum、各段边界，再信任任何偏移量。
- GEOIP / GEOSITE / RULE-SET 在**控制面编译期**展开进 `.arule`；数据面不认识这些概念。
- 用户在 Inspector 里建的规则存在独立的**用户覆盖层**，编译时排在订阅规则之前，所以优先级更高；刷新订阅不会覆盖用户规则。

### 5.3 `aether-engine`：数据面（仅数据面）

设计常量以 `aether_engine::limits` 为准，下文提到的数值只是方便阅读。

#### 5.3.1 运行时
- 移动端受限模式：`worker_threads = limits::WORKER_THREADS`，`thread_stack_size = limits::THREAD_STACK_SIZE`。
- 使用系统默认分配器，**禁止** jemalloc。

#### 5.3.2 TUN 与传输
- 从系统壳接收 `tun_fd`（iOS / Android / Linux）或 wintun 句柄（Windows）。
- TCP 重组用 smoltcp 还是自研，**必须**在 M2a 开工前写 ADR 决定。半开连接队列与单连接缓冲按 `limits::TCP_BUFFER_*` 控制；收到 `Critical` 内存压力时切换到受限值。
- UDP NAT 为定长 LRU（`limits::UDP_NAT_CAPACITY`），空闲超过 `limits::UDP_NAT_IDLE_SECS` 回收；切网时清空。

#### 5.3.3 出站与 DNS
- `#[async_trait] pub trait Outbound: Send + Sync`，提供 `dial_tcp`、`dial_udp`，支持递归 `detour`。
- Phase 1 协议按 M2a–M2e 逐个交付（见 MILESTONES）；Phase 2 协议：VMess、TUIC v5、AnyTLS、SOCKS5 / HTTP。
- DNS：DoH / DoT / DoQ 并发；按规则分流解析（国内外隔离）。Fake-IP 池为 `198.18.0.0/15` 和 `fc00::/18`，双向 LRU（`limits::FAKE_IP_CAPACITY`）。
- 自动放行 RFC1918、Link-Local 和 Captive Portal 探测域名（`captive.apple.com`、`connectivitycheck.gstatic.com` 等）。
- 未开启 IPv6 代理时，**必须**阻断 AAAA 解析与 IPv6 包。
- 连接通过 Fake-IP 到达时，匹配规则使用反查得到的域名，`dst_ip` 视为"未知"（`docs/ARULE_FORMAT.md` §4.1）。

#### 5.3.4 Smart Router（参数为**提议的初始值**，待 OPEN_QUESTIONS Q4 确认）

| 参数 | 定义 / 初始值 |
|---|---|
| 探测周期 `T` | 前台或屏幕点亮时 30 s；无流量超过 5 分钟、锁屏或低电量模式时暂停主动探测 |
| `S_rtt` | `clamp((1000ms − rtt) / (1000ms − 100ms), 0, 1)`，`rtt` 取最近 5 次成功握手（TCP + TLS 首包）的中位数 |
| `S_succ` | 最近 10 次真实连接加探测的成功率；样本少于 3 个时取 0.5；超时和异常 RST 记为失败 |
| `S_jitter` | `clamp(1 − stddev(最近 5 次 rtt) / 200ms, 0, 1)` |
| `S_target` | 配置了场景探测（例如检查 AI 服务端点是否返回 403 或风控页）时有效；**未配置时把它的 0.10 权重按比例分给其余三项** |
| 总分 | `Score = 100 × (0.35·S_rtt + 0.40·S_succ + 0.15·S_jitter + 0.10·S_target)` |
| 切换条件 | 候选节点连续 2 个周期领先当前节点 ≥ 12 分；或当前节点**连续 3 次真实连接失败**（立即切换，不必等下一个周期；连接超时 1.5 s） |
| 切换方式 | 只影响新建连接，**禁止** reset 存量连接 |

### 5.4 `aether-storage`（仅控制面）
- `rusqlite`（bundled），存储订阅源、节点、策略组、订阅规则、**用户覆盖规则（独立表）**、手动选择、按天聚合的流量。
- `LogRedactor` **必须**替换 `password`、`uuid`、`private_key`、`public_key`、`pre_shared_key`、`token`、`auth`、`obfs-password`，以及 URL 用户信息和 query 中的凭据。测试**必须**用埋了已知密钥的样例证明替换后不残留。
- E2EE 同步（M4）：**进入 M4 前必须补全规范**，至少包括主密钥在设备间如何分发、AES-GCM nonce 策略、冲突消解粒度（OPEN_QUESTIONS Q9）。

### 5.5 `aether-ipc`
见 `docs/IPC_PROTOCOL.md`。

### 5.6 `aether-facade`
见 `docs/FACADE_API.md`。接口以 `lib.rs` 为准。

### 5.7 运行产物的发布与热重载（ADR-0002）

`shared_dir` 布局：

```text
shared/
├── current               # 一行文本，例如 "gen-000042"
├── gen-000041/           # 上一代（保留，便于回滚和延迟释放）
├── gen-000042/
│   ├── runtime.bin
│   ├── rules.arule
│   ├── scripts/          # 可选（ADR-0024）：<sha256>.js，runtime.bin 只存哈希引用
│   └── http/             # 可选（ADR-0024）：Map Local 数据 <sha256>
└── state/
    ├── selection.bin     # 手动选择的节点（postcard，带 generation）
    ├── script_store.bin  # 脚本持久存储（ADR-0024）：数据面写，AES-256-GCM，密钥在 Keychain
    └── fuse_endpoints.bin # Fuse 对端实时端点（ADR-0027）：控制面 temp+rename 写入，数据面监听刷新
```

`scripts/`、`http/` 与两个主文件一起在 `gen-<N>.tmp/` 里写好并 fsync，随目录整体 rename。数据面加载时校验 `runtime.bin` 引用的每个文件存在且 SHA-256 一致，否则按下文保留旧代并返回 `ValidationFailed`。

**控制面发布流程（MUST，按顺序）**
1. 在 `gen-<N>.tmp/` 里写出两个文件并 fsync。两个文件头部的 `generation` 都等于 N。
2. 把目录 rename 为 `gen-<N>/`。
3. 写 `current.tmp` 并 fsync，再 rename 为 `current`。
4. 发 IPC `ReloadRuntime { generation: N }`，等待 `ReloadDone { generation: N }`。
5. 只有收到 N 的 `ReloadDone` 之后，才可以删除比 N−1 更旧的目录。

**禁止**修改或截断已发布 `gen-*` 目录中的任何文件：数据面正在 mmap 它们，原地改写会导致 SIGBUS 或读到不一致的数据。

**数据面加载流程**：读取 `current`，打开两个文件，按 `docs/ARULE_FORMAT.md` §7 校验并确认两者 `generation` 一致，构建新的运行时状态后通过原子指针替换（例如 `ArcSwap`）。旧映射在最后一个引用释放后自动解除。任一步失败都**必须**保留旧代继续工作，并在 IPC 中返回 `ValidationFailed`。

### 5.8 状态归属

| 状态 | 权威存储 | 写入方 | 数据面如何获得 |
|---|---|---|---|
| 订阅、节点、策略组、订阅规则 | SQLite | 控制面 | 编译进 `gen-N/` |
| 用户覆盖规则 | SQLite 独立表 | 控制面 | 编译时排在订阅规则前面 |
| 链式代理 `detour` | SQLite | 控制面 | 需要重新编译（要过环检测） |
| 手动选择 `select_node` | SQLite + `state/selection.bin` | 控制面 | IPC `SelectNode` 立即生效；数据面重启时从 `selection.bin` 恢复（节点 id 在当前代不存在时忽略） |
| 健康分、RTT | 数据面内存 | 数据面 | 控制面用 `GetHealthSnapshot` 拉取，不持久化 |
| 连接记录 | 数据面 RingBuffer（`limits::CONNECTION_RING_CAPACITY`） | 数据面 | 易失 |
| 按天流量统计 | SQLite | 控制面 | App 在前台时由 `TrafficTick` 聚合；后台期间的统计方式待定（OPEN_QUESTIONS Q8） |
| MITM CA 证书与私钥（ADR-0022） | 证书：SQLite；私钥：Keychain 共享访问组（`AfterFirstUnlockThisDeviceOnly`，不进 iCloud） | 控制面 | 数据面用 `security-framework` 只读私钥；私钥**禁止**进 SQLite、`runtime.bin`、共享目录、导出、同步、日志 |
| HTTP 改写规则、MITM 域名、脚本条目（ADR-0024） | SQLite（含模块原文与参数） | 控制面 | 编进 `runtime.bin` 的 `http` 段 |
| 脚本正文、Map Local 数据 | SQLite（控制面下载，记 SHA-256） | 控制面 | 发布进 `gen-N/scripts/`、`gen-N/http/` |
| 脚本持久存储（`$persistentStore` / `$prefs`） | `state/script_store.bin`（加密，密钥在 Keychain） | 数据面 | 控制面列键 / 清空经 IPC 交给数据面执行，避免两个进程同时写 |
| MITM 临时放行列表、HTTP 请求记录 | 数据面内存 | 数据面 | IPC `GetMitmStatus` / `GetHttpRecords` 拉取，易失 |
| Tailscale 设置（启用、控制服务器、出口节点等） | `state/tailscale.conf` | 控制面 | 数据面每 5 秒读一次 |
| Tailscale 认证密钥（维护者真机检查 F3） | Keychain 共享访问组（服务 `BombX Secrets`，`AfterFirstUnlockThisDeviceOnly`，不进 iCloud） | 控制面 | 数据面只读；**禁止**进 `UserDefaults`、SQLite、`tailscale.conf`（没有 Keychain 的平台例外，仍写在 `tailscale.conf`）、导出、同步、日志；UI 只知道"已保存"，读不回密钥 |
| Fuse 设备列表与本机配置（ADR-0027） | SQLite `fuse_peers` + `state/fuse_endpoints.bin` | 控制面 | 对端公钥与权限编进 `runtime.bin` schema 6 的 `fuse` 段；实时 LAN/WAN Endpoint 经 `fuse_endpoints.bin` 热刷新 |
| Fuse 本机 X25519 私钥（ADR-0027） | Keychain 共享访问组（`AfterFirstUnlockThisDeviceOnly`，不进 iCloud） | 控制面 | 数据面只读；**禁止**进 SQLite、`runtime.bin`、CloudKit、导出、日志；仅公钥进 iCloud / 二维码 |

### 5.9 `aether-runtime`
只放 `runtime.bin` 的类型定义与编解码（ADR-0004）。**禁止**加入解析器、I/O 或 SQLite。

---

## 6. 平台壳

### 6.1 Apple（Phase 1，Swift 6 + SwiftUI）
- Xcode 工程由 `apple/project.yml`（XcodeGen）生成，**禁止**手写或提交 `.pbxproj` 的手工修改。
- App 链接 `AetherCoreApp.xcframework`（control-plane，profile `release`）；PacketTunnel 链接 `AetherCoreTunnel.xcframework`（data-plane，profile `release-extension`）。
- PacketTunnel 只做薄壳：
  - 网络设置：IPv4 `172.19.0.1/30`；MTU 蜂窝 1280–1400、Wi-Fi 1500。
  - 获取 utun fd 的方式参照 WireGuardKit：先用 `CTLIOCGINFO` 取得 `com.apple.net.utun_control` 的 control id，再遍历 fd，用 `getpeername` 匹配。**禁止**通过 KVC 访问 `packetFlow` 的私有属性。
  - 监听 `defaultPath` 变化，调用 `notify_network_changed`。
  - `MemoryWatchdog`：每 3 s 读取 `task_vm_info.phys_footprint`，达到 `watchdog_warning_mib` 时通知 `Warning`，达到 `watchdog_critical_mib` 时通知 `Critical`（阈值见 `budgets.toml`）。
- App Store 合规：首次安装为空状态；元数据聚焦私有网络隧道、DNS 诊断与可观测性。

### 6.2 Flutter（Phase 2）
UI 信息架构与 SwiftUI 端一致；UI 只调用 `aether-frb` 暴露的 `ControlPlaneFacade`；Android `:vpn` 使用 `aether-uniffi-tunnel` 的 Kotlin 绑定；Windows / Linux 使用 `aether-daemon`。

---

## 7. 安全与工程红线

1. **禁止跨 FFI panic**：FFI 入口一律返回 `Result<_, AetherError>`。`unwrap` / `expect` / `panic!` / `todo!` 已由 workspace lints 设为 deny，只有测试模块可以局部 allow。
2. **Release profile**（以 `Cargo.toml` 为准）：
   - `release`（App）：`lto = "thin"`、`panic = "unwind"`，让 UniFFI / FRB 能把意外 panic 转成错误。
   - `release-extension`（隧道 / daemon）：`opt-level = "z"`、`lto = "fat"`、`panic = "abort"`、`codegen-units = 1`、`strip = true`。
3. **unsafe**：workspace 层 `unsafe_code = "deny"`，只允许在单个条目上 `#[allow(unsafe_code)]`，且必须附 `// SAFETY:` 说明（clippy `undocumented_unsafe_blocks` 会检查）。预期只有 mmap 调用点和 tun fd 处理两处。
4. **解析类 crate**（`aether-ir`、`aether-rules`、`aether-ipc`、`aether-runtime`）**必须**加 `#![deny(clippy::indexing_slicing)]`，门禁会检查。
5. **测试先行**：每新增一种格式或协议，**必须**同时在 `test-fixtures/` 提供合法、边界（IPv6 / Emoji / 特殊字符）和畸形样例，并登记进对应 manifest。

---

## 8. 需要先写 ADR 才能实现的事项

| 事项 | 截止 |
|---|---|
| TUN TCP 栈：smoltcp 还是自研 | M2a 开工前 |
| DoH 客户端实现（hyper / h2 还是精简自研） | M2a 开工前 |
| Reality / XTLS-Vision / uTLS 指纹所用的 TLS 栈（rustls 公开 API 不支持这类握手改写） | M2c 开工前 |
| 关键字匹配器：当关键字数量超过 1024 时是否改用 Aho-Corasick | M1 基准结果出来后 |
| Hysteria2 Brutal 拥塞控制的实现方式 | M2d 开工前 |

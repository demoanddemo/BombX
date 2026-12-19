# IPC_PROTOCOL.md — 本地跨进程通信协议（v1.7）

控制面（UI 进程）与数据面（Extension / Android `:vpn` / daemon）之间使用本地二进制流协议。常量以 `crates/aether-ipc/src/lib.rs` 为准。

**禁止**在 Apple 平台用 `NEProvider.sendProviderMessage` 传输高频遥测或批量连接日志。

---

## 1. 传输通道

| 平台 | 端点 | 权限 |
|---|---|---|
| iOS / macOS | `<AppGroupContainer>/ipc.sock`（UDS） | `0600` |
| Android | `<filesDir>/ipc.sock`（UDS，主进程与 `:vpn` 同一 UID） | `0600` |
| Linux | `$XDG_RUNTIME_DIR/aether/ipc.sock`，以服务运行时用 `/run/aether/ipc.sock` | `0600` |
| Windows | `\\.\pipe\aether-ipc` | ACL 仅允许当前用户与服务账户 |

---

## 2. 帧格式

```text
+--------------------------+-------------+------------------------------+
| length: u32 big-endian   | version: u8 | postcard payload             |
+--------------------------+-------------+------------------------------+
  length = 1 + payload 字节数（即 length 字段之后的全部字节）
```

- `PROTOCOL_VERSION = 1`；帧头长度 `FRAME_HEADER_LEN = 5`。
- `length` **必须**满足 `1 ≤ length ≤ MAX_FRAME_LEN`（256 KiB）。不满足时**直接关闭连接**，不回错误帧，也不读取 payload（防止 OOM）。
- 服务端**自己要发**的帧超过 `MAX_FRAME_LEN` 时不关闭连接：`Response` 换成同一 id 的 `ServerFrame::Error { code: Internal, message: "response too large for one IPC frame" }`，`Event` 直接丢弃（与遥测丢帧相同）。连接继续可用（M4.15 真机检查后补充）。
- **版本检查**：接收方**必须**先检查 version 字节，确认一致后才能解码 payload。
  - 服务端收到不同版本的帧时：用**自己的**版本号回一个 `ServerFrame::Error { id: None, code: VersionMismatch, .. }`，然后关闭连接。
  - 客户端看到回帧的 version 字节与自己不同时：不解码 payload，直接向上层报告 `ErrorCode::IpcProtocolMismatch`。

---

## 3. 消息

同一条连接上，请求应答和服务端推送的事件交错到达，所以每个请求都带 `id`，应答原样带回。`aether-ipc` **不能**依赖 `aether-facade`（依赖方向相反），因此协议有自己的类型，由 facade 负责转换。

```rust
// client -> server
pub enum ClientFrame {
    Request { id: u32, body: IpcRequest },
}

pub enum IpcRequest {
    Ping { seq: u64 },
    ReloadRuntime { generation: u64 },          // 读取 shared/current，必须等于该 generation（SPEC §5.7）
    SelectNode { group_id: String, node_id: String },
    TriggerProbe { group_id: Option<String> },
    SubscribeTelemetry { include_connections: bool, snapshot_limit: u16 }, // ≤ SNAPSHOT_LIMIT_MAX
    UnsubscribeTelemetry,
    GetHealthSnapshot,
    GetConnectionTrace { conn_id: u64 },        // v1.2 追加（ADR-0015）
    GetRecentConnections { limit: u16 },        // v1.2 追加；≤ SNAPSHOT_LIMIT_MAX，旧→新；编码后超过 192 KiB 时从最旧的开始省略，保证一帧装得下
    GetSmartStatus { group_id: Option<String> },           // v1.4（ADR-0017）；None = 所有智能组
    GetNodeStats { node_id: String, site: Option<String> }, // v1.4；site None = 节点整体
    ProbeNode { node_id: String, test_url: Option<String> },// v1.4；手动测速，不受调度器限制
    GetHttpRecords { limit: u16 },              // v1.5（ADR-0022）；≤ limits::HTTP_RECORD_CAPACITY，旧→新；经过引擎的每个请求都记，编码超 192 KiB 时先丢最旧
    GetMitmStatus,                              // v1.5
    ClearMitmBypass { host: Option<String> },   // v1.5；None = 清空全部临时放行
    RunScriptNow { script_name: String },       // v1.5（ADR-0023）；手动跑定时脚本，结果由应答带回
    ListScriptStoreKeys { script_name: Option<String> }, // v1.5（ADR-0024）；None = 所有脚本
    ClearScriptStore { script_name: Option<String> },    // v1.5；None = 清空整个存储
    GetFuseStatus,                              // v1.6（ADR-0027）；所有 Fuse 对端的连接路径与 RTT
    FusePing { device_id: String },             // v1.6（ADR-0027）；主动探活一个 Fuse 对端
    GetFuseSelfEndpoints,                       // v1.7（ADR-0027 追记）；本机 Fuse 公网候选端点（STUN 映射 + IPv6 绑定端口）
}

// server -> client
pub enum ServerFrame {
    Response { id: u32, body: IpcResponse },
    Event { event: IpcEvent },
    Error { id: Option<u32>, code: IpcErrorCode, message: String }, // message 已脱敏
}

pub enum IpcResponse {
    Pong { seq: u64 },
    Ack,
    ReloadDone { generation: u64 },
    HealthSnapshot { nodes: Vec<NodeHealthSnapshot> },
    ConnectionTrace { trace: Option<Box<IpcConnectionTrace>> },   // v1.2；None = 已被决策日志淘汰
    RecentConnections { traces: Vec<IpcConnectionTrace> },   // v1.2
    SmartStatus { groups: Vec<IpcSmartGroupStatus> },         // v1.4；每组站点选择最多 SMART_STATUS_CHOICES_MAX 条
    NodeStats { stats: Option<IpcSmartNodeStats> },           // v1.4；None = 数据面不认识这个节点
    ProbeResult { node_id: String, handshake_ms: Option<u32>, full_ms: Option<u32> }, // v1.4
    HttpRecords { records: Vec<IpcHttpRecord> },              // v1.5
    MitmStatus { status: IpcMitmStatus },                     // v1.5
    ScriptRun { result: IpcScriptRunResult },                 // v1.5；应答 RunScriptNow
    ScriptStoreKeys { entries: Vec<IpcScriptStoreKey> },      // v1.5；只有键名与字节数，不含值
    FuseStatus { peers: Vec<IpcFusePeerStatus> },             // v1.6（ADR-0027）
    FusePong { device_id: String, path_kind: String, rtt_ms: Option<u32> }, // v1.6；path_kind = lan / p2p / relay / offline
    FuseSelfEndpoints { endpoints: Vec<String> },             // v1.7；去重，最多 FUSE_SELF_ENDPOINTS_MAX 个；Fuse 关闭或尚未探测成功时为空
}

pub enum IpcEvent {
    TrafficTick {
        timestamp_ms: u64,
        upload_bps: u64,
        download_bps: u64,
        total_upload_bytes: u64,
        total_download_bytes: u64,
        active_connections: u32,
        memory_footprint_bytes: u64,
        active_group_score: u8,
    },
    ConnectionBatch { generation: u64, events: Vec<IpcConnectionSummary> },
    MemoryWarning { level: PressureLevel, footprint_bytes: u64 },
}

pub enum PressureLevel { Normal, Warning, Critical }   // facade 映射为 MemoryPressureLevel

pub enum IpcErrorCode {
    BadRequest,
    VersionMismatch,
    GenerationNotFound,   // ReloadRuntime 的 generation 与 shared/current 不符
    ValidationFailed,     // 新一代产物校验失败，数据面保留旧代
    Busy,
    Internal,
}

pub struct NodeHealthSnapshot {
    pub node_id: String,
    pub score: u8,
    pub rtt_ms: Option<u32>,
    pub success_ratio_permille: u16,
}

/// 与 facade 的 ConnectionSummary 相同，区别在于：不带规则文本，
/// 只带 rule_priority。控制面用同一 generation 的 profile 把它解析成显示文本，
/// 这样数据面不必常驻规则字符串。
pub struct IpcConnectionSummary {
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub host: String,
    pub dst_ip: Option<String>,
    pub dst_port: u16,
    pub is_udp: bool,
    pub dns_ms: u32,
    pub handshake_ms: u32,
    pub rule_priority: Option<u32>,      // None = 走了默认动作
    pub outbound_chain: Vec<String>,     // 节点 id
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub is_active: bool,
    pub error_reason: Option<String>,
}
```

```rust
/// v1.2（ADR-0015）：数据面决策日志的一条记录，容量 limits::DECISION_LOG_CAPACITY，满了丢最旧。
/// 不论是否有遥测订阅都记录；只含元数据，不含报文正文和规则字符串。
pub struct IpcConnectionTrace {
    pub generation: u64,
    pub summary: IpcConnectionSummary,
    pub host_source: IpcHostSource,      // FakeIpReverse / IpLiteral / ProxyRequest
    pub route_kind: IpcRouteKind,        // Rules / Tailscale / ProxyServerBypass / NoProfile
    pub resolve: Option<IpcResolveTrace>,// 仅当拨号时为 IP 规则做了解析
    pub fallback_used: bool,
    pub smart: Option<IpcSmartTrace>,    // v1.4（ADR-0017）：智能组怎么选的节点
    pub mitm: Option<IpcMitmTrace>,      // v1.5（ADR-0022）：只在目的 443 / 80 且有 HTTP 配置时出现
}
/// v1.5：这条连接有没有被解密，没解密的原因。
pub struct IpcMitmTrace {
    pub decrypted: bool,
    pub reason: IpcMitmReason,           // Decrypted / NotListed / Excluded / NoCa / Bypassed / H2Only
                                         // / MemoryPressure / UpstreamCertInvalid / PlainHttp
    pub host: String,                    // SNI 或 Fake-IP 反查得到的域名
}
/// v1.4：决策记录的选路部分（规格 S8）。
pub struct IpcSmartTrace {
    pub group_id: String,
    pub site_key: String,                // eTLD+1、服务组（如 @google）或 "*"
    pub reason: IpcSmartReason,          // Best / Pinned / Failover / OnlyAvailable / AllDeadFallback
    pub candidates: Vec<IpcSmartCandidate>, // 排序后的前 limits::SMART_TRACE_CANDIDATES 个
    pub chosen_node: Option<String>,
    pub retries: Vec<IpcSmartRetry>,     // 失败的尝试：节点 + IpcFailPhase
}
pub struct IpcSmartCandidate {
    pub node_id: String,
    pub cost: u32,                       // ms；u32::MAX = 不可选
    pub latency_ms: u32,                 // u32::MAX = 未知
    pub success_permille: u16,
    pub samples: u32,
    pub health: String,                  // healthy / suspect / dead / probing
}
pub struct IpcResolveTrace {
    pub candidate_priority: Option<u32>, // 解析前已知的最佳命中
    pub resolved_ip: Option<String>,
    pub resolve_ms: u32,
    pub error: Option<String>,           // 已脱敏
}
```

```rust
/// v1.5（ADR-0022）：经过 HTTP 引擎的一次请求。数据面环形缓冲 limits::HTTP_RECORD_CAPACITY 条，
/// 满了丢最旧；只有元数据，**不含**报文正文、Cookie、Authorization。
pub struct IpcHttpRecord {
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub method: String,
    pub url: String,                     // 已脱敏（query 中的凭据替换），截断到 limits::HTTP_RECORD_URL_MAX
    pub status: Option<u16>,             // None = 被改写拒绝或上游失败
    pub rewrites: Vec<String>,           // 命中的规则标签（来源 + 序号），按执行顺序
    pub scripts: Vec<IpcScriptExec>,
    pub decrypted: bool,                 // false = 明文 HTTP
}
pub struct IpcScriptExec {
    pub script_name: String,
    pub phase: String,                   // request / response
    pub elapsed_ms: u32,
    pub outcome: String,                 // ok / timeout / error / skipped-pressure / skipped-busy
    pub error: Option<String>,           // 已脱敏、截断 1 KiB
}
pub struct IpcMitmStatus {
    pub ca_loaded: bool,
    pub active_hosts: u32,               // 当前代 MITM 列表条数
    pub bypass: Vec<IpcMitmBypass>,      // 证书固定自动放行（Q41）
    pub leaf_cache_len: u32,
}
pub struct IpcMitmBypass { pub host: String, pub until_ms: u64, pub reason: String }
pub struct IpcScriptRunResult {
    pub script_name: String,
    pub elapsed_ms: u32,
    pub outcome: String,
    pub logs: Vec<String>,               // console.log，已脱敏，每条截断 1 KiB，最多 50 条
}
pub struct IpcScriptStoreKey { pub script_name: String, pub key: String, pub bytes: u32 }
```

v1.2 的变体只追加在枚举末尾，已有消息的编码不变，`PROTOCOL_VERSION` 仍为 1。v1.3（ADR-0016）在 `IpcRouteKind` 末尾追加 `UpstreamFakeIp`：目标落在 Fake-IP 网段但不是本隧道分配的地址（上游设备如软路由的 Fake-IP），直连。旧数据面收到新请求时解码失败，回 `Error { code: BadRequest }`。v1.4（ADR-0017）在 `IpcConnectionTrace` 末尾追加 `smart` 字段：这是结构体字段而不是枚举变体，新旧两端互相解码决策记录会失败，所以 App 与扩展必须同版本发布（同一个安装包里，本来就是）。`GetSmartStatus` / `GetNodeStats` / `ProbeNode` 与对应应答只追加在枚举末尾。`IpcSmartReason` 末尾追加 `Explore`（探索，ADR-0017）。ADR-0017 列出的 `SetPin` / `ClearPin` 没有做成 IPC：站点固定由控制面写进设置并编译进 `runtime.bin`，重新加载即生效；`NodeHealthChanged` / `Failover` / `ProbeResult` 事件也暂不推送，界面按需拉取 `GetSmartStatus`。v1.5（ADR-0022 / 0023 / 0024）：请求与应答各追加 6 / 4 个变体；`IpcConnectionTrace` 末尾追加 `mitm` 字段（同 v1.4，App 与扩展同版本发布）。脚本的通知不走 IPC，走数据面 facade 的 `ScriptEventSink` 回调（Q42，FACADE_API §4）；HTTP 请求记录只能拉取，不推送（§4 第 1 条）。

**每条连接最多一个遥测订阅**。facade 的 `subscribe_telemetry` 返回的 token 对应一条 IPC 连接；`unsubscribe_telemetry(token)` 发送 `UnsubscribeTelemetry` 并关闭这条连接。

---

## 4. 背压、省电与内存上限

1. **RingBuffer**：数据面只保留 `limits::CONNECTION_RING_CAPACITY` 条 `IpcConnectionSummary`。**禁止**缓存任何 HTTP / TLS 报文正文；单条估算 ≤ 280 B。v1.5 的 `IpcHttpRecord` 另有自己的环形缓冲（`limits::HTTP_RECORD_CAPACITY`），同样只存元数据；没有任何 HTTP 配置时不分配。
2. **按需推送**：没有订阅者时，数据面不做任何序列化，也不启动定时推送。有订阅者时，每 1 s 推送一次 `TrafficTick`；`ConnectionBatch` 每 250 ms 或攒满 32 条推送一次。
3. **非阻塞写**：每个订阅者有一个容量为 `TELEMETRY_QUEUE_FRAMES` 的有界队列，满了就丢最旧的遥测帧。**禁止**阻塞转发路径。应答帧（`Response` / `Error`）不受这条丢弃规则影响。
4. **App 进入后台**（`scenePhase == .background` / `AppLifecycleState.paused`）时，**必须**立即 `unsubscribe_telemetry()` 并关闭 socket。服务端读到 EOF 后立即清理订阅状态。

---

## 5. 测试义务（M2a 门禁）

- 每种消息都做编码 → 解码往返测试。
- `length = 0`、`length > MAX_FRAME_LEN`、帧被截断的情况：连接被关闭，且不 panic、不分配超大缓冲。
- 版本不一致：服务端回 `VersionMismatch` 并关闭；客户端报 `IpcProtocolMismatch`。
- 慢消费者：客户端停止读取 10 s，转发吞吐不下降，队列长度始终 ≤ `TELEMETRY_QUEUE_FRAMES`。
- fuzz `ipc_decode`：把任意字节当作帧流解码，零崩溃。

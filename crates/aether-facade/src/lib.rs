//! Unified cross-language facade for Project Aether.
//!
//! **This file is the authoritative API contract.** `docs/FACADE_API.md` only
//! explains the rules and rationale; the method index in
//! `docs/generated/FACADE_INDEX.md` is generated from this file by
//! `scripts/gen_facade_index.py` and checked by every gate.
//!
//! All public types MUST stay within the common subset supported by both
//! `uniffi` (Swift / Kotlin) and `flutter_rust_bridge` v2 (Dart):
//! - Scalars: `bool`, `u8`, `u16`, `u32`, `u64`, `i32`, `f32`, `f64` (never `usize` / `isize`)
//! - Owned `String`, `Vec<T>`, `Option<T>`, `Result<T, AetherError>`
//! - Flat structs and enums whose variants are unit or have *named* fields
//!   (no tuple variants, no generics, no lifetimes)
//!
//! Milestone 0 proves this mechanically: both binding generators must accept
//! every public item here (`scripts/build_flutter_bindings.sh --check` and the
//! UniFFI build in `scripts/build_apple_xcframework.sh`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(feature = "control-plane")]
mod ai_assistant;
#[cfg(feature = "control-plane")]
mod dns_tool;
#[doc(hidden)]
#[cfg(feature = "control-plane")]
pub mod fuse_store;
#[cfg(feature = "control-plane")]
mod gen_files;
#[cfg(feature = "control-plane")]
mod geo_data;
#[cfg(feature = "control-plane")]
mod guard;
#[cfg(feature = "control-plane")]
mod http_rules;
#[cfg(feature = "control-plane")]
mod logs;
#[cfg(feature = "control-plane")]
mod mitm_ca;
mod mitm_keystore;
#[cfg(feature = "control-plane")]
mod module_audit;
#[cfg(feature = "control-plane")]
mod modules;
#[cfg(feature = "control-plane")]
mod network_policy;
#[cfg(feature = "control-plane")]
mod rule_debug;
#[cfg(feature = "data-plane")]
mod script_keystore;
#[cfg(feature = "control-plane")]
mod scripts;
mod secret_store;
#[cfg(feature = "control-plane")]
mod site_diagnosis;
#[cfg(feature = "control-plane")]
mod smart_config;
#[cfg(feature = "control-plane")]
mod smart_explain;
#[cfg(feature = "control-plane")]
mod sub_fetch;
#[cfg(feature = "control-plane")]
mod tailscale_conf;
#[cfg(feature = "control-plane")]
mod unlock_check;
#[cfg(feature = "control-plane")]
mod wifi_upload;

// ---------------------------------------------------------------------------
// Shared Error Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    InvalidArgument,
    StorageError,
    ParseFailed,
    CircularDetour,
    CompileFailed,
    IpcDisconnected,
    IpcTimeout,
    /// Peer speaks a different IPC protocol version (docs/IPC_PROTOCOL.md §2).
    IpcProtocolMismatch,
    EngineStartFailed,
    MemoryLimitExceeded,
    SyncCryptoFailed,
    InternalError,
    /// The feature cannot work on this platform (e.g. the MITM CA needs the
    /// Apple Keychain, M4.15 T3). UI hides or disables the feature.
    Unsupported,
}

#[derive(Debug, Clone, Error, Serialize, Deserialize)]
#[error("[{code:?}] {message}")]
pub struct AetherError {
    pub code: ErrorCode,
    /// Already redacted; safe to show and to log.
    pub message: String,
    /// UI shows a retry affordance when true, a blocking notice when false.
    pub recoverable: bool,
}

impl AetherError {
    pub fn new(code: ErrorCode, message: impl Into<String>, recoverable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            recoverable,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared View & Telemetry Types (UniFFI + FRB Safe)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyProtocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    WireGuard,
    Socks5,
    Http,
    AnyTls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupStrategy {
    Manual,
    SmartAuto,
    Fallback,
    LoadBalance,
    /// Smart routing group (M4.12, ADR-0017): per-site memory, failover on
    /// failure. `SmartAuto` stays the classic URL-test group.
    Smart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleMatchKind {
    DomainExact,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    ProcessName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    ProxyGroup { group_id: String },
    Direct,
    Reject,
    RejectDrop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryPressureLevel {
    Normal,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportKind {
    Tcp,
    Udp,
}

/// Global traffic routing mode (Shadowrocket / Surge / Stash style).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RoutingMode {
    /// Evaluate user override rules + subscription rules (`rules.arule`).
    #[default]
    Rule,
    /// Route all traffic through the active proxy group (`MATCH,<group>`).
    Global,
    /// Route all traffic directly without proxy (`MATCH,DIRECT`).
    Direct,
}

/// Summary of a persisted subscription profile including optional `Subscription-Userinfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionView {
    pub profile_id: String,
    pub name: String,
    pub source_url: Option<String>,
    pub node_count: u32,
    pub updated_at_ms: u64,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_unix: Option<u64>,
}

/// Outcome of the latest fetch of one subscription (M4.11): what changed and
/// what was skipped. Kept per subscription until the next fetch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionUpdateReport {
    pub profile_id: String,
    pub name: String,
    pub updated_at_ms: u64,
    /// `None` = fetched and parsed; otherwise why the update failed (the
    /// previous nodes stay in use).
    pub error: Option<String>,
    pub node_count: u32,
    /// Node names new since the previous fetch (at most 50).
    pub added_nodes: Vec<String>,
    /// Node names gone since the previous fetch (at most 50).
    pub removed_nodes: Vec<String>,
    pub added_total: u32,
    pub removed_total: u32,
    /// Identical nodes (same server, port and credentials) skipped.
    pub duplicates_skipped: u32,
    /// Nodes dropped by the subscription's filter or node cap.
    pub filtered_out: u32,
    /// Nodes renamed because another node already had their name.
    pub renamed_duplicates: u32,
    pub warnings: Vec<ParseWarning>,
    /// Set when the update was held back by protected services (M4.13);
    /// see `list_pending_updates`.
    #[serde(default)]
    pub pending_update_id: Option<String>,
}

/// Read-only view of a routing rule (user override or subscription rule).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleView {
    pub id: String,
    pub match_kind: String,
    pub pattern: String,
    pub target: String,
    pub is_user_override: bool,
}

/// Result of evaluating a domain against the active rule set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestResult {
    pub domain: String,
    pub matched_rule: String,
    pub action: String,
    pub rule_priority: Option<u32>,
}

/// Custom `[Host]` domain -> IP mapping entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostMappingView {
    pub domain: String,
    pub ip: String,
}

/// Daily aggregated upload/download traffic bucket (`YYYY-MM-DD`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyTrafficView {
    pub day_key: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Result of a DNS diagnostic lookup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLookupResult {
    pub domain: String,
    pub ips: Vec<String>,
    pub elapsed_ms: u32,
    pub server: String,
}

/// User-supplied GEO database URLs (Q1 (a), M4.6). Empty string = not configured.
/// Nothing is bundled: rules referencing GEO data compile with a
/// `GeoDataUnavailable` warning until the user configures and downloads a source.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GeoDataSources {
    /// MaxMind DB (`Country.mmdb` / GeoLite2-Country) or v2fly `geoip.dat`, for `GEOIP`.
    pub geoip_url: String,
    /// v2fly `geosite.dat`, for `GEOSITE`.
    pub geosite_url: String,
    /// MaxMind ASN DB (GeoLite2-ASN), for `IP-ASN`.
    pub asn_url: String,
}

/// State of one downloaded GEO database.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GeoFileStatus {
    /// `"geoip"`, `"geosite"` or `"asn"`.
    pub kind: String,
    pub url: String,
    pub present: bool,
    /// `"mmdb"`, `"geoip.dat"`, `"geosite.dat"`, or empty when absent.
    pub format: String,
    pub size_bytes: u64,
    /// Unix epoch milliseconds of the last successful download (0 = never).
    pub updated_at_ms: u64,
    /// Redacted error from the last download attempt, if it failed.
    pub last_error: Option<String>,
}

/// State of all three GEO databases.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GeoDataStatus {
    pub geoip: GeoFileStatus,
    pub geosite: GeoFileStatus,
    pub asn: GeoFileStatus,
}

/// Local mixed HTTP + SOCKS5 inbound proxy configuration (ADR-0010, default OFF).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProxyConfig {
    pub enabled: bool,
    pub port: u16,
    pub allow_lan: bool,
}

/// View of a persisted opt-in URL / Header rewrite rule (ADR-0010).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteRuleView {
    pub id: String,
    pub pattern: String,
    pub action: String,
    pub replacement: Option<String>,
    pub enabled: bool,
}

/// Result of testing a URL against configured rewrite rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteTestResult {
    pub matched: bool,
    pub rule_id: Option<String>,
    pub action: String,
    pub output: String,
}

/// MITM settings the user edits (M4.15, ADR-0022). Hosts from modules and
/// the configuration file are added on top at compile time (batch C).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MitmSettings {
    /// Master switch. Nothing is decrypted while it is off.
    pub enabled: bool,
    /// Host patterns: `example.com`, `*.example.com`, `api?.example.com`,
    /// `example.com:8443`; a leading `-` excludes a host.
    pub hostnames: Vec<String>,
    /// Accept any certificate from the real server (Surge
    /// `skip-server-cert-verify`). Off by default.
    pub skip_server_cert_verify: bool,
}

/// What an HTTP rule does (M4.15 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HttpRuleKind {
    /// Answer locally with a reject response.
    #[default]
    Reject,
    /// 302 / 307 to `value` (`$1` groups allowed).
    Redirect,
    /// Send the request to `value` instead, without a redirect.
    UrlRewrite,
    /// Edit a request or response header.
    Header,
    /// Regex replacement in the request or response body.
    Body,
    /// Answer locally with `value` as the body.
    MapLocal,
}

/// Request or response side of a Header / Body rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HttpRulePhase {
    #[default]
    Request,
    Response,
}

/// Reject response of a [`HttpRuleKind::Reject`] rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HttpRejectVariant {
    /// 404, empty body.
    #[default]
    Reject,
    /// 200, empty body.
    Reject200,
    /// 200, 1×1 transparent GIF.
    RejectImg,
    /// 200, `{}`.
    RejectDict,
    /// 200, `[]`.
    RejectArray,
    /// 200, empty `video/mp4`.
    RejectVideo,
    /// Close the connection without an answer.
    RejectDrop,
}

/// Header edit of a [`HttpRuleKind::Header`] rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HttpHeaderOpKind {
    /// Append `header_name: value`.
    #[default]
    Add,
    /// Remove every `header_name`.
    Delete,
    /// Change `header_name` to `value`, only when it is present.
    Replace,
    /// Regex `regex` → `value` inside each `header_name` value.
    ReplaceRegex,
    /// Change or add `header_name` (the M4.5 `header-replace`).
    Set,
}

/// One user-written HTTP rule as the UI edits it. Fields a kind does not
/// use are ignored. `pattern` is a regex over the whole URL.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpRuleView {
    /// Empty when saving a new rule.
    pub id: String,
    pub kind: HttpRuleKind,
    pub pattern: String,
    pub enabled: bool,
    pub reject: HttpRejectVariant,
    /// 302 or 307 for Redirect; the status code for Map Local (default 200).
    pub status: u16,
    pub phase: HttpRulePhase,
    pub header_op: HttpHeaderOpKind,
    pub header_name: String,
    /// Header ReplaceRegex and Body: the regex to replace.
    pub regex: String,
    /// Redirect target, new URL, header value, replacement, or the Map Local
    /// body text.
    pub value: String,
    /// Map Local `Content-Type` (empty: none).
    pub content_type: String,
    pub note: String,
    /// Read-only: `用户规则`, or `旧改写规则` for a migrated M4.5 rule.
    pub origin: String,
}

/// A header name and value.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpHeaderField {
    pub name: String,
    pub value: String,
}

/// A sample request (and optionally a sample response) for the rule tester.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpTestInput {
    pub url: String,
    /// Empty means `GET`.
    pub method: String,
    pub headers: Vec<HttpHeaderField>,
    pub body: Option<String>,
    /// Sample response headers; response rules run on them when given.
    pub response_headers: Vec<HttpHeaderField>,
    pub response_body: Option<String>,
}

/// One rule that took effect in a test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTestStep {
    pub rule_id: String,
    /// `用户规则` / `旧改写规则` (modules and the configuration file later).
    pub origin: String,
    pub kind: HttpRuleKind,
    pub phase: HttpRulePhase,
    /// What it did, in words for the UI.
    pub effect: String,
}

/// A response the rules answered with locally (no server contact).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTestLocalResponse {
    pub status: u16,
    pub headers: Vec<HttpHeaderField>,
    /// UTF-8 text, or a note such as `(1×1 GIF)` for binary bodies.
    pub body: String,
    /// `reject-drop`: the connection is closed with no answer at all.
    pub closed: bool,
}

/// Result of [`ControlPlaneFacade::test_http_rules`]. Mirrors what the
/// tunnel does with the same rules, without any network traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTestResult {
    /// Every rule that took effect, in order.
    pub steps: Vec<HttpTestStep>,
    pub local_response: Option<HttpTestLocalResponse>,
    /// URL after a URL rewrite (same as the input otherwise).
    pub final_url: String,
    pub request_headers: Vec<HttpHeaderField>,
    pub request_body: Option<String>,
    pub response_headers: Vec<HttpHeaderField>,
    pub response_body: Option<String>,
    /// Enabled rules that could not run (bad regex and the like), with why.
    pub skipped: Vec<String>,
}

/// Where the MITM CA came from (ADR-0022).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MitmCaSource {
    Generated,
    /// From a `.p12` (pasted, or `ca-p12` in an imported configuration).
    Imported,
}

/// The MITM CA certificate as the UI shows it. Never carries the private key,
/// which lives only in the Keychain (ADR-0022 §3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmCaInfo {
    pub common_name: String,
    /// SHA-256 of the certificate, `AB:CD:…` like iOS Settings shows it.
    pub fingerprint_sha256: String,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub source: MitmCaSource,
    /// e.g. `ECDSA P-256`, `RSA 2048`.
    pub key_algorithm: String,
    /// The Keychain holds the private key for this certificate; without it
    /// the tunnel cannot decrypt (generate or import again).
    pub private_key_available: bool,
    /// Public certificate (DER).
    pub certificate_der: Vec<u8>,
}

/// Certificate signed by the MITM CA for the trust check: the App evaluates
/// `leaf_der` (+ `ca_der`) with `SecTrustEvaluateWithError` and an SSL policy
/// for `hostname`; success means the user turned on full trust for the CA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmTrustTest {
    pub hostname: String,
    pub leaf_der: Vec<u8>,
    pub ca_der: Vec<u8>,
}

/// A host the tunnel passes through undecrypted for a while because its
/// client refused the MITM certificate (certificate pinning, M4.15 §2.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmBypassEntry {
    pub host: String,
    /// Wall-clock time the bypass ends (ms since the Unix epoch).
    pub until_ms: u64,
    pub reason: String,
}

/// Live MITM state read from the tunnel (`mitm_status`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmStatus {
    /// The tunnel has the CA and its private key loaded.
    pub ca_loaded: bool,
    /// Hosts in the active MITM list (user list plus modules).
    pub active_hosts: u32,
    pub bypass: Vec<MitmBypassEntry>,
    /// Leaf certificates currently cached.
    pub leaf_cache_len: u32,
}

/// One script run recorded with an HTTP request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpScriptRunView {
    pub script_name: String,
    /// `request` / `response`.
    pub phase: String,
    pub elapsed_ms: u32,
    /// `ok` / `timeout` / `error` / `skipped-pressure` / `skipped-busy`.
    pub outcome: String,
    pub error: Option<String>,
}

/// One request that went through the HTTP engine (`http_records`).
/// The URL is already redacted by the tunnel (credentials and token-like
/// query values replaced).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRecordView {
    /// Matches `ConnectionSummary::conn_id` for connections in the decision log.
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    /// Sources of the rewrite rules that applied.
    pub rewrites: Vec<String>,
    pub scripts: Vec<HttpScriptRunView>,
    /// The request came through a decrypted HTTPS connection.
    pub decrypted: bool,
}

/// Shadowrocket/Surge-compatible configuration module (`#!name=`, `#!desc=`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source_url: Option<String>,
    pub enabled: bool,
    pub updated_at_ms: u64,
}

/// Input widget kind for a module argument (M4.15 T15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModuleArgumentKind {
    Input,
    Select,
    Switch,
}

/// One configurable argument of an installed module (M4.15 T15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleArgument {
    pub name: String,
    pub kind: ModuleArgumentKind,
    pub default_value: String,
    pub current_value: String,
    pub options: Vec<String>,
    pub description: Option<String>,
}

/// Key/value pair passed to `set_module_arguments` (M4.15 T15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleArgumentValue {
    pub name: String,
    pub value: String,
}

/// Section counts and skipped sections of a parsed module (M4.15 T15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSectionSummary {
    pub rule_count: u32,
    pub http_rule_count: u32,
    pub script_count: u32,
    pub mitm_host_count: u32,
    pub host_count: u32,
    pub skipped_sections: Vec<String>,
    pub warning_count: u32,
}

/// Detailed inspection view of an installed module (M4.15 T15).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDetail {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: Option<String>,
    pub format: String,
    pub source_url: Option<String>,
    pub enabled: bool,
    pub updated_at_ms: u64,
    pub last_update_status: Option<String>,
    pub arguments: Vec<ModuleArgument>,
    pub mitm_hostnames: Vec<String>,
    pub script_names: Vec<String>,
    pub summary: ModuleSectionSummary,
    pub audit: ModuleAuditReport,
    pub warnings: Vec<String>,
}

/// Result of updating one remote module (M4.15 T15, ADR-0025 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleUpdateOutcome {
    pub module_id: String,
    pub name: String,
    /// `"updated"` / `"unchanged"` / `"pending"` / `"failed"`.
    pub status: String,
    pub pending_update_id: Option<String>,
    pub detail: String,
}

/// Local configuration file summary shown in the Shadowrocket-style Config tab.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigFileView {
    pub profile_id: String,
    pub name: String,
    pub size_bytes: u64,
    pub updated_at_ms: u64,
    pub is_active: bool,
    pub is_default: bool,
}

/// Optional parameters when adding a remote subscription URL (Shadowrocket Add Node parity).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionImportOptions {
    pub url: String,
    pub name: Option<String>,
    pub user_agent: Option<String>,
    pub max_nodes: Option<u32>,
    pub filter_pattern: Option<String>,
    pub allow_insecure: Option<bool>,
    pub udp_relay: Option<bool>,
    pub tcp_fast_open: Option<bool>,
}

/// Single AI / Streaming service unlock test result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockServiceResult {
    pub service: String,
    /// `"unlocked"`, `"limited"`, `"blocked"`, or `"error"`.
    pub status: String,
    pub region: String,
    pub detail: String,
    pub latency_ms: u32,
}

/// Aggregated Exit IP & AI/Streaming unlock intelligence report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockCheckReport {
    pub exit_ip: String,
    pub country_code: String,
    pub colo: String,
    pub exit_latency_ms: u32,
    pub services: Vec<UnlockServiceResult>,
}

// ---------------------------------------------------------------------------
// Fuse (引信) Device Mesh View Types (M4.16 T7, ADR-0027)
// ---------------------------------------------------------------------------

/// Role of the local device or a remote peer in Fuse (Q48: v1 macOS Host, iOS Client).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FuseDeviceRole {
    Client,
    Host,
}

/// Local Fuse settings and public identity (private key lives only in OS Keychain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseSettingsInfo {
    pub enabled: bool,
    pub device_id: String,
    pub display_name: String,
    pub role: FuseDeviceRole,
    pub listen_port: u16,
    pub virtual_ip: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub allow_lan_access: bool,
    pub allow_exit_node: bool,
    pub lan_cidrs: Vec<String>,
    pub default_relay_group: Option<String>,
}

/// Authorized remote Fuse peer metadata merged with live data-plane status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FusePeerInfo {
    pub device_id: String,
    pub display_name: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub role: FuseDeviceRole,
    pub virtual_ip: String,
    pub allow_lan_access: bool,
    pub allow_exit_node: bool,
    pub lan_cidrs: Vec<String>,
    pub relay_group: Option<String>,
    pub static_endpoints: Vec<String>,
    pub lan_endpoints: Vec<String>,
    pub wan_endpoints: Vec<String>,
    /// `"qr"`, `"cloudkit"`, or `"manual"`.
    pub source: String,
    pub updated_at_ms: u64,
    /// Live path tier: `"lan"`, `"p2p"`, `"relay"`, or `"offline"`.
    pub path_kind: String,
    pub active_endpoint: Option<String>,
    pub rtt_ms: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake_ms: u64,
    /// Why there is no direct path, in plain Chinese, with what to do next
    /// (M4.16 T15, Q55). `None` on a direct path or while the tunnel is off.
    pub direct_hint: Option<String>,
}

/// Result of an on-demand Disco ping to a Fuse peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FusePingResult {
    pub device_id: String,
    /// `"lan"`, `"p2p"`, `"relay"`, or `"offline"`.
    pub path_kind: String,
    pub rtt_ms: Option<u32>,
}

/// Real edge HTTPS download throughput speedtest result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedtestResult {
    pub download_mbps: f64,
    pub bytes_transferred: u64,
    pub ttfb_ms: u32,
    pub elapsed_ms: u32,
    pub server_name: String,
    /// Where the test traffic goes when the tunnel is on (rule → policy /
    /// node), from the rule simulator; empty when it cannot be worked out.
    pub route: String,
}

/// One-page answer to "why is this site slow or not opening" (P1-7):
/// the rule, the node and why, DNS, a real connection test through the
/// tunnel, and a one-line verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteDiagnosis {
    pub host: String,
    pub port: u16,
    pub tunnel_connected: bool,
    pub matched_rule: String,
    pub action: String,
    /// Node (or `直连`) the connection takes.
    pub node: String,
    pub route_reason: String,
    pub resolved_ips: Vec<String>,
    /// The answer came from the tunnel's Fake-IP range.
    pub fake_ip: bool,
    pub dns_ms: Option<u32>,
    pub connect_ms: Option<u32>,
    pub tls_ms: Option<u32>,
    pub ttfb_ms: Option<u32>,
    pub http_status: Option<u16>,
    /// `dns`, `connect`, `tls`, `request` or `response`; None = success.
    pub failed_at: Option<String>,
    pub error: Option<String>,
    pub ok: bool,
    pub verdict: String,
    /// Plain-text summary to copy and share.
    pub report_text: String,
}

/// Complete rule simulation trace for the PRD Rule Debugger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSimulationReport {
    pub host: String,
    pub port: u16,
    pub matched_rule: String,
    pub matched_source: String,
    pub final_action: String,
    pub resolved_node: String,
    pub evaluated_count: u32,
    pub matched_index: Option<u32>,
    pub skipped_sample: Vec<String>,
}

/// Single rule health audit issue (duplicate, shadowed, dead_after_final, unknown_target).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleAuditIssue {
    pub rule_index: u32,
    pub severity: String,
    pub kind: String,
    pub rule_text: String,
    pub reason: String,
}

/// Aggregated rule health audit report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleAuditReport {
    pub total_rules: u32,
    pub issue_count: u32,
    pub issues: Vec<RuleAuditIssue>,
}

/// Which list inside the source document a warning refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WarningScope {
    Node,
    Group,
    Rule,
}

/// Machine-readable reason for skipping a single entry during import.
/// Tests and `test-fixtures/subscriptions/manifest.json` assert on these codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParseWarningCode {
    UnknownScheme,
    MissingField,
    InvalidPort,
    InvalidAddress,
    InvalidBase64,
    InvalidJson,
    UnsupportedOption,
    DuplicateNode,
    UnknownDetourTarget,
    /// A proxy group lists a member that does not exist; the member is dropped.
    UnknownGroupMember,
    MalformedRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseWarning {
    pub scope: WarningScope,
    /// 0-based index of the entry in its source list (definition per format:
    /// docs/SPEC.md §5.1 "Warning index").
    pub index: u32,
    pub raw_name: Option<String>,
    pub code: ParseWarningCode,
    /// Human-readable detail; MUST be redacted (no credentials).
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportReport {
    pub profile_id: String,
    pub imported_nodes: u32,
    pub imported_groups: u32,
    pub imported_rules: u32,
    pub warnings: Vec<ParseWarning>,
    /// Sections not imported on purpose (only truly unsupported sections remain
    /// in M4.15 T16).
    pub skipped_sections: Vec<SkippedSectionView>,
    /// Remote node lists the document refers to, and how many of them could
    /// be fetched (M4.14).
    pub remote_lists_total: u32,
    pub remote_lists_fetched: u32,
    /// Per-network policies the document carried (Quantumult X `ssid`
    /// policies) that were added to the Wi-Fi rules (M4.14, ADR-0019).
    pub network_policies_added: u32,
    /// M4.15 T16: HTTP rewrite rules parsed from the config itself.
    #[serde(default)]
    pub imported_http_rules: u32,
    /// M4.15 T16: script entries parsed from the config itself.
    #[serde(default)]
    pub imported_scripts: u32,
    /// M4.15 T16: positive MITM hostnames parsed from the config itself.
    #[serde(default)]
    pub imported_mitm_hosts: u32,
    /// M4.15 T16: remote rewrite / script / plugin URLs referenced in the config.
    #[serde(default)]
    pub remote_modules_total: u32,
    /// M4.15 T16: how many of those remote modules were fetched and installed.
    #[serde(default)]
    pub remote_modules_imported: u32,
    /// M4.15 T16: true when the config carried a `ca-p12` / `p12` CA private key
    /// (never auto-imported; requires explicit confirmation via
    /// `import_config_embedded_ca`).
    #[serde(default)]
    pub has_embedded_ca: bool,
}

/// A section skipped during import and its number of lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedSectionView {
    pub name: String,
    pub lines: u32,
}

/// Which network a [`NetworkPolicy`] applies to (M4.14, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMatch {
    /// Wi-Fi with exactly this name.
    Wifi { ssid: String },
    /// Any Wi-Fi.
    AnyWifi,
    /// Cellular data.
    Cellular,
}

/// Routing mode a [`NetworkPolicy`] switches to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkRouteMode {
    Rule,
    /// Every new connection goes to this policy group (by name).
    Global {
        group: String,
    },
    Direct,
}

/// "On this network, group `group` uses `target`" (a node, a group or DIRECT).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSelection {
    pub group: String,
    pub target: String,
}

/// A per-network rule: on a matching network, switch mode and group
/// selections for new connections; first match wins (M4.14, ADR-0019, Q26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Empty when saving a new policy; assigned by the core.
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: NetworkMatch,
    /// `None` = keep the current mode.
    pub mode: Option<NetworkRouteMode>,
    pub selections: Vec<NetworkSelection>,
    /// Wi-Fi only: the system turns the VPN off on this network (on-demand rules).
    pub disconnect_vpn: bool,
    /// Filled by `list_network_policies`: groups / targets missing from the
    /// current configuration (those parts are ignored). Ignored on save.
    pub issues: Vec<String>,
}

/// A Wi-Fi network the tunnel has been on (M4.14 follow-up, Q34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenWifiView {
    pub ssid: String,
    pub last_seen_ms: u64,
    /// How many times the tunnel joined it.
    pub times: u32,
}

/// One network change or per-network policy switch recorded by the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEventView {
    pub t_ms: u64,
    /// `true`: the policy in effect changed; `false`: joined a network.
    pub is_policy_change: bool,
    /// Display name of the network, such as `Wi-Fi「Home」` or `蜂窝网络`.
    pub network: String,
    pub ssid: Option<String>,
    /// Policy in effect after the event (`None` = the configuration's own settings).
    pub policy: Option<String>,
}

/// Networks the tunnel has seen and policy switches, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkHistoryView {
    /// Display name of the current network; `None` before the tunnel ran.
    pub current_network: Option<String>,
    pub current_wifi: Option<String>,
    pub active_policy: Option<String>,
    pub since_ms: u64,
    pub recent_wifi: Vec<SeenWifiView>,
    pub events: Vec<NetworkEventView>,
}

/// What the tunnel records in the persistent log (M4.14, ADR-0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSettings {
    /// Start / stop, network and Wi-Fi rule switches, config updates, errors. Default on.
    pub events_enabled: bool,
    /// One line per finished connection (a browsing history; only on this
    /// device). Default off (Q27).
    pub connections_enabled: bool,
    /// 1, 3 or 7; default 3 (Q28).
    pub retention_days: u32,
    /// Local time minus UTC in minutes; the shell fills it in on every save
    /// so day files follow the local date.
    pub utc_offset_minutes: i32,
}

/// Kind of a persistent log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogKind {
    Event,
    Connection,
}

/// One day file of the persistent log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogDay {
    /// `YYYY-MM-DD` (local date).
    pub day: String,
    pub bytes: u64,
}

/// One persistent log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub t_ms: u64,
    pub kind: LogKind,
    /// `info`, `warn` or `error`.
    pub level: String,
    pub message: String,
    /// Connection lines: policy chain, e.g. `["Proxy", "HK 01"]`.
    pub chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub duration_ms: u64,
    pub error: Option<String>,
}

/// A page of [`LogEntry`], newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogPage {
    pub entries: Vec<LogEntry>,
    /// Lines matching the filter in the whole day.
    pub total: u32,
}

/// Target format of [`ControlPlaneFacade::export_profile`] (M4.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportFormat {
    Clash,
    SingBox,
    Surge,
    Shadowrocket,
    QuantumultX,
    Loon,
}

/// An exported configuration (M4.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportResult {
    pub text: String,
    /// Suggested file name, such as `BombX.yaml`.
    pub file_name: String,
    /// One line per item the format cannot express (not exported).
    pub unsupported: Vec<String>,
    /// `false` = share copy: passwords, UUIDs and keys replaced by a placeholder.
    pub includes_secrets: bool,
}

/// Machine-readable reason a rule was skipped or altered at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompileWarningCode {
    /// e.g. DST-PORT, AND/OR/NOT, PROCESS-NAME on iOS (docs/ARULE_FORMAT.md §5).
    UnsupportedRuleType,
    /// e.g. geosite `regexp:` entries.
    UnsupportedMatcher,
    /// Rule appears after MATCH/FINAL and can never fire.
    DeadRuleAfterMatch,
    /// Target policy group does not exist.
    UnknownTarget,
    /// GEOIP / GEOSITE data not available; rule skipped.
    GeoDataUnavailable,
    /// RULE-SET resolved to zero entries.
    EmptyRuleSet,
    /// Compiled, but a PROCESS-NAME / USER-AGENT condition is unknown for most
    /// connections (iOS TUN, HTTPS) and then does not match (M4.6).
    ApproximateMatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileWarning {
    /// Priority (0-based position) of the top-level source rule.
    pub rule_index: u32,
    pub code: CompileWarningCode,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileSummary {
    /// Generation number of the published `shared/gen-*` directory (SPEC §5.7).
    pub generation: u64,
    pub runtime_bytes: u64,
    pub rule_blob_bytes: u64,
    pub rule_count: u32,
    pub compile_ms: u32,
    pub warnings: Vec<CompileWarning>,
}

/// A node named by the subscription it comes from, so two subscriptions'
/// nodes with the same name are never confused (M4.13, ADR-0018).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRef {
    pub profile_id: String,
    pub node_name: String,
}

/// A service the user cares about and the exits it may use (M4.13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedService {
    /// Empty when creating; assigned by `save_protected_service`.
    pub id: String,
    pub name: String,
    /// Domain or URL, as typed into the rule simulator.
    pub target: String,
    /// Known address, for IP rules; `None` = not known.
    pub ip: Option<String>,
    /// `None` = 80 for `http://`, else 443.
    pub port: Option<u16>,
    pub udp: bool,
    /// Policy group names, `DIRECT` or `REJECT`; empty = any exit.
    pub allowed_targets: Vec<String>,
    /// When set, this exact node must stay in use (strict pin).
    pub pinned_node: Option<NodeRef>,
    /// Allowed DNS upstreams (as the DNS policy names them); empty = any.
    pub allowed_dns: Vec<String>,
}

/// Verdict of comparing two config versions for protected services,
/// most severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProtectionStatus {
    /// A protected service would use an exit, node or DNS it may not use.
    Block,
    /// No known violation, but the outcome depends on missing information.
    Unknown,
    /// The exit, node or DNS changes, within what is allowed.
    Changed,
    /// Nothing that matters changes.
    Unchanged,
}

/// Where one service goes under one config version; `None` = not known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteOutcome {
    pub target: Option<String>,
    pub rule: Option<String>,
    pub node: Option<String>,
    pub dns: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionItem {
    pub service_id: String,
    pub service_name: String,
    pub status: ProtectionStatus,
    pub before: RouteOutcome,
    pub after: RouteOutcome,
    /// Why, in plain words (failed constraints, what changed).
    pub reasons: Vec<String>,
    /// Information that was missing (only for `Unknown`).
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionReport {
    /// Most severe item status; `Unchanged` when there are no services.
    pub overall: ProtectionStatus,
    pub items: Vec<ProtectionItem>,
}

/// A change that was held back because of its protection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub id: String,
    /// `subscription`, `config`, `ai` or `smart`.
    pub source_kind: String,
    pub source_name: String,
    pub created_at_ms: u64,
    /// The version this was previewed against; applying after the active
    /// version changed is refused.
    pub base_version_id: String,
    pub report: ProtectionReport,
}

/// One entry of the config history (newest first in lists).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigVersionView {
    pub id: String,
    pub created_at_ms: u64,
    /// `subscription`, `config`, `ai`, `smart`, `rules`, `selection`,
    /// `restore` or `other`.
    pub reason: String,
    pub summary: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreResult {
    pub summary: CompileSummary,
    /// Protected services checked against the restored version.
    pub report: ProtectionReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeView {
    pub id: String,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub server: String,
    pub port: u16,
    pub region_tag: Option<String>,
    pub detour_node_id: Option<String>,
    pub health_score: u8,
    pub rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupView {
    pub id: String,
    pub name: String,
    pub strategy: GroupStrategy,
    pub active_node_id: Option<String>,
    pub member_ids: Vec<String>,
    pub health_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficTick {
    pub timestamp_ms: u64,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub total_upload_bytes: u64,
    pub total_download_bytes: u64,
    pub active_connections: u32,
    pub memory_footprint_bytes: u64,
    pub active_group_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSummary {
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub host: String,
    pub dst_ip: Option<String>,
    pub dst_port: u16,
    pub network: TransportKind,
    pub dns_ms: u32,
    pub handshake_ms: u32,
    /// Display text of the matched rule. The data plane only reports the rule
    /// priority over IPC; the control plane resolves it to text using the
    /// profile of the same generation (docs/IPC_PROTOCOL.md §3).
    pub matched_rule: String,
    pub outbound_chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub is_active: bool,
    pub error_reason: Option<String>,
}

/// Stage of a connection's decision chain (rule debugger, M4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TraceStage {
    /// Where the host used for matching came from (Fake-IP reverse, IP, proxy request).
    HostSource,
    /// DNS: none needed, or a dial-time resolve for an IP rule.
    Dns,
    /// A path that decides before the rule list (Tailscale, proxy-server loop guard).
    RouteOverride,
    /// The rule list: which rule matched.
    Rule,
    /// Policy group(s) the matched rule pointed to.
    PolicyGroup,
    /// The node (or DIRECT / REJECT) that carried the connection.
    Node,
    /// How the connection ended.
    Outcome,
    /// HTTPS decryption (MITM) verdict for this connection (M4.15).
    Mitm,
}

/// One step of a decision chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceStep {
    pub stage: TraceStage,
    pub title: String,
    pub detail: String,
    /// Time spent in this step, when measured.
    pub elapsed_ms: Option<u32>,
}

/// Full decision chain of one connection (`get_connection_trace`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionTrace {
    pub connection: ConnectionSummary,
    /// Rule generation the data plane used for this connection.
    pub generation: u64,
    pub steps: Vec<TraceStep>,
    /// Matched rule text, or a note that the default action applied.
    pub matched_rule: String,
    /// Where the matched rule came from (用户规则 / 模块 / 配置文件 / 订阅规则 / ...).
    pub matched_source: String,
    /// 0-based position in the rule list; `None` = default action or no rule list involved.
    pub matched_index: Option<u32>,
    /// Rules evaluated and skipped before the hit, as `#n [source] text` (at most 50).
    pub skipped_rules: Vec<String>,
    /// How many rules were skipped before the hit.
    pub skipped_total: u32,
    /// Policy groups along the chain, outermost first.
    pub policy_groups: Vec<String>,
    /// Node name, `DIRECT` or `REJECT`.
    pub final_node: String,
    /// `Some(true)` when the simulator, given the same input, picks the same
    /// rule; `None` when it cannot be compared (rules recompiled since, or
    /// the route did not go through the rule list).
    pub simulator_agrees: Option<bool>,
    pub simulator_note: String,
}

/// Single event type for bindings that prefer a stream over a callback
/// interface (e.g. an FRB `StreamSink<TelemetryEvent>` adapter in
/// `bindings/aether-frb`). Carries exactly what [`TelemetrySink`] receives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TelemetryEvent {
    Tick {
        tick: TrafficTick,
    },
    Connections {
        events: Vec<ConnectionSummary>,
    },
    MemoryWarning {
        level: MemoryPressureLevel,
        footprint_bytes: u64,
    },
    Disconnected {
        reason: String,
    },
}

/// Callback sink implemented by the UI layer to receive foreground telemetry.
/// UniFFI exposes it as a foreign-implemented interface; FRB adapts it to a
/// stream of [`TelemetryEvent`] inside `bindings/aether-frb`.
pub trait TelemetrySink: Send + Sync {
    fn on_traffic_tick(&self, tick: TrafficTick);
    fn on_connections(&self, events: Vec<ConnectionSummary>);
    fn on_memory_warning(&self, level: MemoryPressureLevel, footprint_bytes: u64);
    fn on_disconnected(&self, reason: String);
}

/// A notification a script posted in the tunnel (M4.15 T11, plan §2.4). The
/// PacketTunnel shell shows it as a local notification; at most three per
/// script per minute reach the sink, the rest are dropped and counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptNotice {
    pub script_name: String,
    pub title: String,
    pub subtitle: String,
    pub body: String,
    pub open_url: Option<String>,
    pub media_url: Option<String>,
}

/// Callback implemented by the PacketTunnel shell to receive script
/// notifications (`DataPlaneFacade::set_script_event_sink`). Called on the
/// script worker thread; must return quickly.
pub trait ScriptEventSink: Send + Sync {
    fn on_script_notification(&self, notice: ScriptNotice);
}

/// Statistics of one node in a smart group (M4.12, spec `node_stats`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartNodeStats {
    pub node_id: String,
    pub node_name: String,
    /// `healthy` / `suspect` / `dead` / `probing`.
    pub health: String,
    /// Expected cost in ms (`None` = not selectable).
    pub cost_ms: Option<u32>,
    pub connect_ms: Option<u32>,
    pub ttfb_ms: Option<u32>,
    /// Laplace-smoothed success rate, 0.0–1.0.
    pub success_rate: f64,
    pub samples: u32,
    /// Unix ms of the last sample (0 = never).
    pub last_sample_ms: u64,
}

/// The node a smart group uses for a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSiteChoice {
    /// eTLD+1, service group (`@youtube`) or `*`.
    pub site: String,
    pub node_id: String,
    pub node_name: String,
}

/// State of one smart group (M4.12, spec `smart_status`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartGroupStatus {
    pub group_id: String,
    pub group_name: String,
    pub choices: Vec<SmartSiteChoice>,
    pub nodes: Vec<SmartNodeStats>,
}

/// Result of a manual probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartProbeResult {
    pub node_id: String,
    /// TCP handshake to the proxy server (`None` = unreachable).
    pub handshake_ms: Option<u32>,
    /// Test URL through the proxy (`None` = failed).
    pub full_ms: Option<u32>,
}

/// A site pinned to a node inside a smart group (M4.12, spec S5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSitePin {
    pub group: String,
    /// Bare host / registrable domain, or a service key such as `@youtube`.
    pub site: String,
    pub node_name: String,
    /// `true` = never another node for this site; `false` = preferred while healthy.
    pub strict: bool,
}

/// Per-domain pinned node preference (PRD Phase P2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainPinEntry {
    pub domain: String,
    pub node_name: String,
    pub updated_at_ms: u64,
}

/// Candidate node scored by Explainable Smart Routing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRouteCandidate {
    pub node_id: String,
    pub node_name: String,
    pub latency_ms: Option<u32>,
    pub score: u8,
    pub status: String,
    pub summary: String,
}

/// Explainable smart routing decision report for a domain (PRD Phase P2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRouteExplanation {
    pub domain: String,
    pub recommended_node: String,
    pub pinned_node: Option<String>,
    pub reason: String,
    pub matched_rule_summary: String,
    pub latency_ms: Option<u32>,
    pub candidates: Vec<NodeRouteCandidate>,
}

/// Single capability / permission detected inside a `.sgmodule` (PRD Phase P2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModulePermissionItem {
    /// `"mitm_decrypt"`, `"http_script"`, `"body_rewrite"`, `"url_rewrite"`,
    /// `"header_rewrite"`, `"map_local"`, `"dns_override"`, `"rule_inject"`, `"host_mapping"`.
    pub kind: String,
    /// `"high"`, `"medium"`, or `"low"`.
    pub risk_level: String,
    pub summary: String,
    pub targets: Vec<String>,
}

/// Security audit & SHA-256 hash-lock report for a module (PRD Phase P2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleAuditReport {
    pub module_id: Option<String>,
    pub name: String,
    pub sha256_hex: String,
    pub pinned_sha256: Option<String>,
    pub hash_locked: bool,
    pub hash_mismatch: bool,
    /// `"high"`, `"medium"`, or `"low"`.
    pub overall_risk: String,
    pub summary: String,
    pub permissions: Vec<ModulePermissionItem>,
}

/// BYOK AI Assistant configuration (API key is always masked, PRD Phase P3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfigView {
    pub base_url: String,
    pub model: String,
    pub api_key_set: bool,
    pub api_key_masked: String,
    pub redact_credentials: bool,
}

/// Result of a live AI model connectivity test (F5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConnectionTestResult {
    pub ok: bool,
    pub latency_ms: u32,
    pub message: String,
}

/// One script entry in the active configuration (M4.15 T13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptView {
    pub name: String,
    /// `"http-request"`, `"http-response"`, or `"cron"`.
    pub kind: String,
    /// `"Surge"`, `"Shadowrocket"`, `"Quantumult X"`, or `"Loon"`.
    pub origin: String,
    pub pattern: Option<String>,
    pub cron: Option<String>,
    pub script_url: String,
    pub enabled: bool,
    pub argument: Option<String>,
    pub requires_body: bool,
    pub timeout_s: u32,
    pub max_size: u32,
    pub downloaded: bool,
    pub sha256: Option<String>,
    pub last_error: Option<String>,
    pub fetched_at_ms: i64,
}

/// Input for an offline dry-run test of a script (M4.15 T13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptTestInput {
    pub script_name: String,
    pub url: String,
    pub method: String,
    pub headers: Vec<HttpHeaderField>,
    pub body: Option<String>,
    pub status: u16,
    pub argument: Option<String>,
}

/// Output of `test_script` or `run_script_now` (M4.15 T13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptRunResult {
    pub script_name: String,
    pub elapsed_ms: u32,
    pub outcome: String,
    pub logs: Vec<String>,
    pub output_summary: Option<String>,
}

/// One key in the tunnel's encrypted script store (no value, M4.15 T13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptStoreKeyView {
    pub script_name: String,
    pub key: String,
    pub bytes: u32,
}

/// Natural-language rule edit proposal with structured diff preview (PRD Phase P3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiRuleProposal {
    pub used_llm: bool,
    pub explanation: String,
    pub added_rules: Vec<String>,
    pub diff_preview: String,
    pub redacted_prompt_preview: String,
}

/// Result of applying an AI rule proposal (with 1-tap rollback support).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiApplyResult {
    pub applied_count: u32,
    pub generation: u64,
    pub can_rollback: bool,
}

/// AI / local root-cause diagnosis report for failed connections or routing issues.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiDiagnosisReport {
    pub used_llm: bool,
    pub summary: String,
    pub root_cause: String,
    pub suggested_steps: Vec<String>,
    pub suggested_rule: Option<String>,
    pub redacted_context_preview: String,
}

/// Tailscale peer summary returned by [`ControlPlaneFacade::get_tailscale_status`] (ADR-0011).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscalePeerView {
    pub name: String,
    pub tailscale_ip: String,
    pub subnets: Vec<String>,
    pub is_exit_node: bool,
    pub home_derp: u16,
    /// `"direct"`, `"derp"`, or empty when no tunnel to the peer is open (ADR-0021).
    #[serde(default)]
    pub path: String,
    /// Direct endpoint in use, such as `203.0.113.5:41641`.
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub rtt_ms: Option<u32>,
    /// `start`, `pong`, `inbound`, `faster`, `missed-pings`, `idle` or `network-change`.
    #[serde(default)]
    pub last_change_reason: String,
}

/// Live Tailscale status snapshot read from `shared/state/tailscale_status.json` (ADR-0011).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleStatusView {
    pub connected: bool,
    pub state: String,
    pub self_ip: String,
    pub self_name: String,
    pub derp_region: u16,
    pub peers: Vec<TailscalePeerView>,
    pub advertised_subnets: Vec<String>,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
}

/// Smoke-test helper for Milestone 0 cross-language binding verification.
pub fn hello_facade() -> String {
    format!("aether-facade v{}", env!("CARGO_PKG_VERSION"))
}

/// How the tunnel takes over traffic (M4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TakeoverMode {
    /// Packet tunnel with the default route (all IP traffic enters the TUN).
    Tun,
    /// No default route; the tunnel publishes a system HTTP / HTTPS proxy
    /// pointing at the local mixed inbound on 127.0.0.1 (removed by the OS
    /// when the tunnel stops).
    SystemProxy,
}

/// What the tunnel needs before it applies its network settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverConfig {
    pub mode: TakeoverMode,
    /// Port of the local mixed inbound (meaningful in `SystemProxy` mode).
    pub proxy_port: u16,
}

/// File in `shared/state/` holding the takeover mode for the tunnel.
pub const TAKEOVER_CONF_FILE: &str = "takeover.conf";

/// Reads `shared/state/takeover.conf`; a missing or unreadable file means
/// `Tun` (the behaviour before M4.9). Safe to call from the tunnel before the
/// data plane starts.
pub fn read_takeover_config(shared_dir: String) -> TakeoverConfig {
    let raw = std::fs::read_to_string(
        std::path::Path::new(&shared_dir)
            .join("state")
            .join(TAKEOVER_CONF_FILE),
    )
    .unwrap_or_default();
    parse_takeover_conf(&raw)
}

fn parse_takeover_conf(raw: &str) -> TakeoverConfig {
    let mut cfg = TakeoverConfig {
        mode: TakeoverMode::Tun,
        proxy_port: 7890,
    };
    for line in raw.lines() {
        match line.trim().split_once('=') {
            Some(("mode", "system_proxy")) => cfg.mode = TakeoverMode::SystemProxy,
            Some(("mode", _)) => cfg.mode = TakeoverMode::Tun,
            Some(("proxy_port", v)) => {
                if let Ok(p) = v.trim().parse::<u16>()
                    && p >= 1024
                {
                    cfg.proxy_port = p;
                }
            }
            _ => {}
        }
    }
    cfg
}

// ---------------------------------------------------------------------------
// Control Plane Facade (Main App: SwiftUI / Flutter)
// ---------------------------------------------------------------------------

#[cfg(feature = "control-plane")]
#[allow(dead_code)] // fields are wired in Milestones 1–3
pub struct ControlPlaneFacade {
    data_dir: String,
    shared_dir: String,
    ipc_endpoint: String,
    state: std::sync::Arc<std::sync::Mutex<control_plane_impl::ControlPlaneState>>,
    /// MITM CA private key store (Keychain on Apple, ADR-0022 §3).
    mitm_keys: std::sync::Arc<dyn mitm_keystore::CaKeyStore>,
}

#[cfg(feature = "control-plane")]
mod control_plane_impl {
    use std::collections::HashMap;

    use crate::{
        NetworkPolicy, SmartGroupStatus, SmartNodeStats, SmartProbeResult, SmartSiteChoice,
    };
    use std::fs::File;
    use std::io::Write;
    use std::path::Path;
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use aether_ir::{
        IrError, IrRule, ParseWarningCode as IrWarnCode, ProfileIR, RuleTarget,
        WarningScope as IrWarnScope, check_detour_cycles, parse_subscription,
    };
    use aether_rules::{
        CompileOptions, CompileWarningCode as RulesWarnCode, SourceRule, compile_rules,
    };
    use aether_runtime::{
        BuiltInTarget, GroupMember, GroupStrategy as RtGroupStrategy, ProtocolKind,
    };
    use aether_storage::{
        LogRedactor, Storage, StorageError, StoredModule, StoredRewriteRule, StoredSubscription,
        UserOverrideRule,
    };

    use super::{
        AetherError, CompileSummary, CompileWarning, CompileWarningCode, ConfigFileView,
        ConnectionSummary, DailyTrafficView, ErrorCode, ExportFormat, ExportResult, GroupStrategy,
        GroupView, HostMappingView, HttpRuleView, HttpTestInput, HttpTestResult, ImportReport,
        LocalProxyConfig, MitmSettings, ModuleView, NodeView, ParseWarning, ParseWarningCode,
        ProxyProtocol, RewriteRuleView, RewriteTestResult, RoutingMode, RuleAction, RuleMatchKind,
        RuleTestResult, RuleView, SkippedSectionView, SubscriptionImportOptions,
        SubscriptionUpdateReport, SubscriptionView, WarningScope,
    };

    #[derive(Default)]
    pub struct ControlPlaneState {
        pub storage: Option<Storage>,
        pub profiles: HashMap<String, ProfileIR>,
        pub subscription_views: HashMap<String, SubscriptionView>,
        pub active_profile_id: Option<String>,
        /// Active Shadowrocket `.conf` rules file ID (decoupled from node subscriptions).
        pub active_config_id: Option<String>,
        pub routing_mode: RoutingMode,
        pub node_rtts: HashMap<String, u32>,
        /// Cached detected region codes (`US`, `JP`, `LAN`, …) for nodes whose
        /// display names carry no region tag (GeoIP on probe + unlock check).
        pub node_regions: HashMap<String, String>,
        pub rule_sets: HashMap<String, Vec<SourceRule>>,
        /// Fetched bodies of QX `[server_remote]` / Loon `[Remote Proxy]`
        /// lists by URL (M4.14 T3); persisted as `remote_proxy:<url>` settings.
        pub remote_proxy_bodies: HashMap<String, String>,
        pub wifi_upload: Option<crate::wifi_upload::WifiUploadServer>,
        pub next_profile_seq: u64,
        pub next_generation: u64,
        pub next_rule_seq: u64,
        pub selections: HashMap<String, String>,
        pub next_sub_token: u64,
        pub subscriptions: HashMap<u64, tokio::sync::oneshot::Sender<()>>,
        pub recent_connections: Arc<StdMutex<HashMap<u64, ConnectionSummary>>>,
        /// Control-plane-private directory for downloaded GEO databases (`<data_dir>/geo`).
        pub geo_dir: Option<std::path::PathBuf>,
        /// Per-code GEO expansions, cleared whenever the databases change.
        pub geo_cache: crate::geo_data::GeoCache,
        /// Ordered rule lists of the last compiled generations, newest last
        /// (decision chain: `generation + rule_priority` -> rule text, ADR-0015).
        pub rule_tables: Arc<StdMutex<std::collections::VecDeque<RuleTable>>>,
        /// Why the next successful compile happens; recorded in the config
        /// history (M4.13, ADR-0018). `None` = other.
        pub version_reason: Option<crate::guard::VersionReason>,
        /// Set while a held update is being applied: entries skip the guard.
        pub guard_bypass: bool,
        /// Summary of the most recent successful compile.
        pub last_compile: Option<CompileSummary>,
    }

    /// Generations whose rule table stays resolvable after a recompile.
    pub const RULE_TABLE_HISTORY: usize = 4;

    /// The exact ordered rules compiled into one generation's `rules.arule`.
    #[derive(Debug, Clone)]
    pub struct RuleTable {
        pub generation: u64,
        pub rules: Arc<Vec<crate::rule_debug::TaggedRule>>,
    }

    /// Node display name in the active profile (falls back to the id).
    fn node_display_name(state: &ControlPlaneState, id: &str) -> String {
        state
            .active_profile_id
            .as_deref()
            .and_then(|p| state.profiles.get(p))
            .and_then(|p| p.nodes.iter().find(|n| n.id == id))
            .map_or_else(|| id.to_string(), |n| n.name.clone())
    }

    /// Readable smart-routing part of a decision record (spec S8): reason,
    /// statistics key, the ranked candidates and failed attempts.
    pub fn smart_trace_detail(state: &ControlPlaneState, t: &aether_ipc::IpcSmartTrace) -> String {
        use aether_ipc::{IpcFailPhase, IpcSmartReason};
        let reason = match t.reason {
            IpcSmartReason::Best => "综合延迟和成功率最好",
            IpcSmartReason::Pinned => "按站点固定的节点",
            IpcSmartReason::Failover => "原节点不可用，已换到下一个",
            IpcSmartReason::OnlyAvailable => "只有这一个可用节点",
            IpcSmartReason::AllDeadFallback => "所有节点都不健康，选了最近一次可用的",
            IpcSmartReason::Explore => {
                "试用这个站点还没用过的节点（每 20 次连接一次），失败会立刻换回常用节点"
            }
        };
        let site = if t.site_key == "*" {
            "所有站点"
        } else {
            t.site_key.as_str()
        };
        let mut out = format!("原因：{reason}；统计按 {site}");
        let cands: Vec<String> = t
            .candidates
            .iter()
            .take(3)
            .map(|c| {
                let lat = if c.latency_ms == u32::MAX {
                    "延迟未知".to_string()
                } else {
                    format!("{} ms", c.latency_ms)
                };
                format!(
                    "{}（{lat}，成功率 {:.1}%，{} 次样本，{}）",
                    node_display_name(state, &c.node_id),
                    f64::from(c.success_permille) / 10.0,
                    c.samples,
                    match c.health.as_str() {
                        "healthy" => "健康",
                        "suspect" => "可疑",
                        "dead" => "不可用",
                        "probing" => "探测中",
                        other => other,
                    }
                )
            })
            .collect();
        if !cands.is_empty() {
            out.push_str("；候选：");
            out.push_str(&cands.join("、"));
        }
        if !t.retries.is_empty() {
            let r: Vec<String> = t
                .retries
                .iter()
                .map(|r| {
                    let phase = match r.phase {
                        IpcFailPhase::Connect => "连接超时",
                        IpcFailPhase::Handshake => "握手失败",
                        IpcFailPhase::BeforeFirstByte => "首字节前断开",
                        IpcFailPhase::AfterFirstByte => "传输中断开",
                        IpcFailPhase::UdpNoReply => "UDP 无响应",
                    };
                    format!("{} {phase}", node_display_name(state, &r.node_id))
                })
                .collect();
            out.push_str("；已重试：");
            out.push_str(&r.join("、"));
        }
        out
    }

    pub fn latest_rule_table(state: &ControlPlaneState) -> Option<RuleTable> {
        state.rule_tables.lock().ok()?.back().cloned()
    }

    fn rule_table_for(
        tables: &StdMutex<std::collections::VecDeque<RuleTable>>,
        generation: u64,
    ) -> Option<RuleTable> {
        tables
            .lock()
            .ok()?
            .iter()
            .rev()
            .find(|t| t.generation == generation)
            .cloned()
    }

    /// Display text for a data-plane `rule_priority` of `generation`.
    pub fn rule_label(
        tables: &StdMutex<std::collections::VecDeque<RuleTable>>,
        generation: u64,
        priority: Option<u32>,
    ) -> String {
        let Some(p) = priority.filter(|p| *p != aether_rules::format::NO_PRIORITY) else {
            return "DEFAULT".to_string();
        };
        rule_table_for(tables, generation)
            .and_then(|t| t.rules.get(p as usize).cloned())
            .map_or_else(
                || format!("#{p}"),
                |r| crate::rule_debug::format_source_rule(&r.rule),
            )
    }

    pub fn parse_routing_mode(raw: &str) -> RoutingMode {
        match raw.trim().to_ascii_lowercase().as_str() {
            "global" => RoutingMode::Global,
            "direct" => RoutingMode::Direct,
            _ => RoutingMode::Rule,
        }
    }

    pub fn routing_mode_to_str(mode: RoutingMode) -> &'static str {
        match mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        }
    }

    fn rtt_to_health_score(rtt_ms: Option<u32>) -> u8 {
        match rtt_ms {
            None => 0,
            Some(ms) if ms < 100 => 100,
            Some(ms) if ms < 250 => 85,
            Some(ms) if ms < 500 => 65,
            Some(ms) if ms < 1000 => 40,
            Some(_) => 20,
        }
    }

    pub fn scan_max_generation(shared_dir: &str) -> u64 {
        let base = Path::new(shared_dir);
        let mut max_gen: u64 = 0;

        if let Ok(current) = std::fs::read_to_string(base.join("current"))
            && let Some(n) = current
                .trim()
                .strip_prefix("gen-")
                .and_then(|s| s.parse::<u64>().ok())
        {
            max_gen = max_gen.max(n);
        }

        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && let Some(rest) = name.strip_prefix("gen-")
                    && !rest.ends_with(".tmp")
                    && let Ok(n) = rest.parse::<u64>()
                {
                    max_gen = max_gen.max(n);
                }
            }
        }
        max_gen
    }

    fn match_region_nodes_for_group(
        group_name: &str,
        nodes: &[aether_ir::IrNode],
    ) -> Vec<GroupMember> {
        let region_patterns: &[(&[&str], &[&str])] = &[
            (&["香港", "HK"], &["香港", "HONG KONG", "HK", "HKG"]),
            (
                &["台湾", "台灣", "TW"],
                &["台湾", "台灣", "TAIWAN", "TW", "TPE"],
            ),
            (&["日本", "JP"], &["日本", "JAPAN", "TOKYO", "OSAKA", "JP"]),
            (
                &["新加坡", "狮城", "SG"],
                &["新加坡", "SINGAPORE", "SG", "SIN"],
            ),
            (
                &["韩国", "韓國", "KR"],
                &["韩国", "韓國", "KOREA", "SEOUL", "KR"],
            ),
            (
                &["美国", "美國", "US"],
                &["美国", "美國", "UNITED STATES", "USA", "US"],
            ),
        ];
        let g_upper = group_name.to_ascii_uppercase();
        for (g_keys, n_keys) in region_patterns {
            if g_keys.iter().any(|k| g_upper.contains(k)) {
                let matched: Vec<GroupMember> = nodes
                    .iter()
                    .filter(|n| {
                        let nu = n.name.to_ascii_uppercase();
                        n_keys.iter().any(|nk| nu.contains(nk))
                    })
                    .map(|n| GroupMember::Node(n.id.clone()))
                    .collect();
                if !matched.is_empty() {
                    return matched;
                }
            }
        }
        vec![GroupMember::Group("Proxy".to_string())]
    }

    pub fn collect_missing_ruleset_urls(
        state: &ControlPlaneState,
        profile_id: &str,
    ) -> Vec<String> {
        let mut urls = Vec::new();
        let Some(profile) = state.profiles.get(profile_id) else {
            return urls;
        };
        for r in &profile.rules {
            if let IrRule::RuleSet { name, .. } = r
                && (name.starts_with("http://") || name.starts_with("https://"))
                && !state.rule_sets.contains_key(name)
            {
                let in_db = state
                    .storage
                    .as_ref()
                    .and_then(|s| s.get_setting(&format!("ruleset:{name}")).ok().flatten())
                    .is_some();
                if !in_db && !urls.contains(name) {
                    urls.push(name.clone());
                }
            }
        }
        urls
    }

    pub fn prefetch_ruleset_urls(urls: Vec<String>) -> Vec<(String, String)> {
        if urls.is_empty() {
            return Vec::new();
        }
        let mut results = Vec::new();
        for url in urls.into_iter().take(40) {
            if let Ok(fetched) = crate::sub_fetch::fetch_subscription_url(&url, None) {
                results.push((url, fetched.body));
            }
        }
        results
    }

    pub fn collect_tagged_rules(
        state: &ControlPlaneState,
    ) -> Result<Vec<crate::rule_debug::TaggedRule>, AetherError> {
        // The last compiled generation is what the data plane matches.
        if let Some(rules) = latest_rule_table(state).map(|t| t.rules) {
            return Ok(rules.as_ref().clone());
        }
        let mut out = Vec::new();
        if let Some(store) = &state.storage {
            for ov in store.list_user_override_rules().map_err(map_storage_err)? {
                if let Some(sr) = user_override_to_source_rule(&ov) {
                    out.push(crate::rule_debug::TaggedRule {
                        source: "用户规则",
                        rule: sr,
                    });
                }
            }
            for sr in collect_enabled_module_rules(store)? {
                out.push(crate::rule_debug::TaggedRule {
                    source: "模块",
                    rule: sr,
                });
            }
        }
        if let Some(cfg_id) = state.active_config_id.as_deref()
            && Some(cfg_id) != state.active_profile_id.as_deref()
            && let Some(cfg_profile) = state.profiles.get(cfg_id)
        {
            for r in &cfg_profile.rules {
                out.push(crate::rule_debug::TaggedRule {
                    source: "配置文件",
                    rule: ir_rule_to_source(r),
                });
            }
        }
        if let Some(pid) = state.active_profile_id.as_deref()
            && let Some(profile) = state.profiles.get(pid)
        {
            for r in &profile.rules {
                out.push(crate::rule_debug::TaggedRule {
                    source: "订阅规则",
                    rule: ir_rule_to_source(r),
                });
            }
        }
        Ok(out)
    }

    /// Maps a data-plane summary; the rule priority becomes rule text via the
    /// rule table of the same generation.
    pub fn map_ipc_summary(
        tables: &StdMutex<std::collections::VecDeque<RuleTable>>,
        generation: u64,
        c: aether_ipc::IpcConnectionSummary,
    ) -> ConnectionSummary {
        ConnectionSummary {
            conn_id: c.conn_id,
            started_at_ms: c.started_at_ms,
            matched_rule: rule_label(tables, generation, c.rule_priority),
            host: c.host,
            dst_ip: c.dst_ip,
            dst_port: c.dst_port,
            network: if c.is_udp {
                crate::TransportKind::Udp
            } else {
                crate::TransportKind::Tcp
            },
            dns_ms: c.dns_ms,
            handshake_ms: c.handshake_ms,
            outbound_chain: c.outbound_chain,
            upload_bytes: c.upload_bytes,
            download_bytes: c.download_bytes,
            is_active: c.is_active,
            error_reason: c.error_reason,
        }
    }

    fn ipc_err_for_trace(e: AetherError) -> AetherError {
        if e.code == ErrorCode::IpcDisconnected {
            AetherError::new(
                ErrorCode::IpcDisconnected,
                "the tunnel is not running, so there is no decision log to read",
                true,
            )
        } else {
            e
        }
    }

    /// Recent connections from the data-plane decision log (also those that
    /// happened while the UI was not subscribed), oldest first.
    pub fn list_recent_connections(
        state: &ControlPlaneState,
        ipc_endpoint: &str,
        limit: u16,
    ) -> Result<Vec<ConnectionSummary>, AetherError> {
        let resp = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::GetRecentConnections {
                limit: limit.min(aether_ipc::SNAPSHOT_LIMIT_MAX),
            },
        )
        .map_err(ipc_err_for_trace)?;
        let aether_ipc::IpcResponse::RecentConnections { traces } = resp else {
            return Err(AetherError::new(
                ErrorCode::IpcProtocolMismatch,
                "unexpected response to GetRecentConnections",
                false,
            ));
        };
        let out: Vec<ConnectionSummary> = traces
            .into_iter()
            .map(|t| map_ipc_summary(&state.rule_tables, t.generation, t.summary))
            .collect();
        if let Ok(mut cache) = state.recent_connections.lock() {
            for c in &out {
                cache.insert(c.conn_id, c.clone());
            }
        }
        Ok(out)
    }

    /// Full decision chain of one connection (rule debugger, M4.8 / ADR-0015).
    pub fn get_connection_trace(
        state: &ControlPlaneState,
        ipc_endpoint: &str,
        conn_id: u64,
    ) -> Result<crate::ConnectionTrace, AetherError> {
        let resp = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::GetConnectionTrace { conn_id },
        )
        .map_err(ipc_err_for_trace)?;
        let trace = match resp {
            aether_ipc::IpcResponse::ConnectionTrace { trace: Some(t) } => *t,
            aether_ipc::IpcResponse::ConnectionTrace { trace: None } => {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "connection {conn_id} is no longer in the decision log (it keeps the last {} connections)",
                        aether_engine_decision_log_capacity()
                    ),
                    false,
                ));
            }
            _ => {
                return Err(AetherError::new(
                    ErrorCode::IpcProtocolMismatch,
                    "unexpected response to GetConnectionTrace",
                    false,
                ));
            }
        };
        Ok(build_connection_trace(state, trace))
    }

    /// Title and detail of the decision-chain MITM step (M4.15 §2.7).
    pub(crate) fn mitm_trace_text(m: &aether_ipc::IpcMitmTrace) -> (String, String) {
        use aether_ipc::IpcMitmReason as R;
        let host = &m.host;
        match m.reason {
            R::Decrypted => (
                "HTTPS 解密：已解密".to_string(),
                format!("{host} 在解密列表里，请求和响应可以被改写与记录"),
            ),
            R::NotListed => (
                "HTTPS 解密：不在列表".to_string(),
                format!("{host} 不在 MITM 主机列表里，原样转发"),
            ),
            R::Excluded => (
                "HTTPS 解密：排除项".to_string(),
                format!("{host} 命中了排除项（-host），原样转发"),
            ),
            R::NoCa => (
                "HTTPS 解密：没有 CA".to_string(),
                "还没有可用的 MITM 证书，或钥匙串里没有私钥，原样转发".to_string(),
            ),
            R::Bypassed => (
                "HTTPS 解密：证书固定暂时放行".to_string(),
                format!("{host} 拒绝了解密证书（可能做了证书固定），1 小时内原样转发"),
            ),
            R::H2Only => (
                "HTTPS 解密：只支持 HTTP/2".to_string(),
                format!("{host} 只接受 HTTP/2，这一版只解密 HTTP/1.1，原样转发"),
            ),
            R::MemoryPressure => (
                "HTTPS 解密：内存紧张".to_string(),
                "隧道内存接近上限，暂停解密，原样转发".to_string(),
            ),
            R::UpstreamCertInvalid => (
                "HTTPS 解密：服务器证书没通过校验".to_string(),
                format!("{host} 的证书没通过校验，连接已关闭"),
            ),
            R::PlainHttp => (
                "明文 HTTP 经过改写".to_string(),
                format!("{host} 的明文 HTTP 请求经过了 HTTP 规则"),
            ),
        }
    }

    fn ipc_err_for_http(e: AetherError) -> AetherError {
        if e.code == ErrorCode::IpcDisconnected {
            AetherError::new(
                ErrorCode::IpcDisconnected,
                "the tunnel is not running, so there are no HTTP records or MITM state to read",
                true,
            )
        } else {
            e
        }
    }

    fn unexpected_http(what: &str) -> AetherError {
        AetherError::new(
            ErrorCode::IpcProtocolMismatch,
            format!("unexpected response to {what}"),
            false,
        )
    }

    /// Recent requests that went through the HTTP engine, oldest first (M4.15).
    pub fn http_records(
        ipc_endpoint: &str,
        limit: u16,
    ) -> Result<Vec<crate::HttpRecordView>, AetherError> {
        let resp = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::GetHttpRecords {
                limit: limit.min(aether_ipc::SNAPSHOT_LIMIT_MAX),
            },
        )
        .map_err(ipc_err_for_http)?;
        let aether_ipc::IpcResponse::HttpRecords { records } = resp else {
            return Err(unexpected_http("GetHttpRecords"));
        };
        Ok(records
            .into_iter()
            .map(|r| crate::HttpRecordView {
                conn_id: r.conn_id,
                started_at_ms: r.started_at_ms,
                method: r.method,
                url: r.url,
                status: r.status,
                rewrites: r.rewrites,
                scripts: r
                    .scripts
                    .into_iter()
                    .map(|x| crate::HttpScriptRunView {
                        script_name: x.script_name,
                        phase: x.phase,
                        elapsed_ms: x.elapsed_ms,
                        outcome: x.outcome,
                        error: x.error,
                    })
                    .collect(),
                decrypted: r.decrypted,
            })
            .collect())
    }

    /// Live MITM state from the tunnel (M4.15).
    pub fn mitm_status(ipc_endpoint: &str) -> Result<crate::MitmStatus, AetherError> {
        let resp = send_ipc_oneshot(ipc_endpoint, aether_ipc::IpcRequest::GetMitmStatus)
            .map_err(ipc_err_for_http)?;
        let aether_ipc::IpcResponse::MitmStatus { status } = resp else {
            return Err(unexpected_http("GetMitmStatus"));
        };
        Ok(crate::MitmStatus {
            ca_loaded: status.ca_loaded,
            active_hosts: status.active_hosts,
            bypass: status
                .bypass
                .into_iter()
                .map(|b| crate::MitmBypassEntry {
                    host: b.host,
                    until_ms: b.until_ms,
                    reason: b.reason,
                })
                .collect(),
            leaf_cache_len: status.leaf_cache_len,
        })
    }

    /// Ends the temporary pass-through for `host`, or for every host (`None`).
    pub fn clear_mitm_bypass(ipc_endpoint: &str, host: Option<String>) -> Result<(), AetherError> {
        let host = host.map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase());
        if host.as_deref() == Some("") {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "host must not be empty (pass none to clear every host)",
                false,
            ));
        }
        let resp = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::ClearMitmBypass { host },
        )
        .map_err(ipc_err_for_http)?;
        match resp {
            aether_ipc::IpcResponse::Ack => Ok(()),
            _ => Err(unexpected_http("ClearMitmBypass")),
        }
    }

    /// Mirrors `aether_engine::limits::DECISION_LOG_CAPACITY` for messages
    /// (the control plane does not link the engine).
    const fn aether_engine_decision_log_capacity() -> usize {
        256
    }

    pub fn build_connection_trace(
        state: &ControlPlaneState,
        trace: aether_ipc::IpcConnectionTrace,
    ) -> crate::ConnectionTrace {
        use crate::{TraceStage, TraceStep};
        use aether_ipc::{IpcHostSource, IpcRouteKind};

        let generation = trace.generation;
        let summary = trace.summary.clone();
        let connection = map_ipc_summary(&state.rule_tables, generation, trace.summary);
        let table = rule_table_for(&state.rule_tables, generation);
        let priority = summary
            .rule_priority
            .filter(|p| *p != aether_rules::format::NO_PRIORITY);
        let dst_ip = summary.dst_ip.clone().unwrap_or_default();
        // The data plane matches a Fake-IP destination with `dst_ip = None`
        // (ARULE_FORMAT §4.1); only a literal IP destination is a real IP.
        let dst_is_fake = trace.host_source != IpcHostSource::IpLiteral;
        let mut steps: Vec<TraceStep> = Vec::new();

        // 1. Host source.
        let (host_title, host_detail) = match trace.host_source {
            IpcHostSource::FakeIpReverse => (
                format!("域名：{}", summary.host),
                format!(
                    "应用连接的是 Fake-IP {dst_ip}，反查得到域名 {}",
                    summary.host
                ),
            ),
            IpcHostSource::IpLiteral => (
                format!("IP：{dst_ip}"),
                "应用直接连接 IP 地址，没有域名可用，只有 IP 类规则能命中".to_string(),
            ),
            IpcHostSource::ProxyRequest => (
                format!("域名：{}", summary.host),
                "本地 HTTP / SOCKS5 代理请求里给出的目标".to_string(),
            ),
        };
        steps.push(TraceStep {
            stage: TraceStage::HostSource,
            title: host_title,
            detail: format!("{host_detail}；端口 {}", summary.dst_port),
            elapsed_ms: None,
        });

        // 2. Paths that decide before the rule list.
        let override_note = match trace.route_kind {
            IpcRouteKind::Rules => None,
            IpcRouteKind::Tailscale => Some((
                "Tailscale 路由优先",
                "目标属于 Tailscale 网段、子网路由或 *.ts.net，跳过规则列表",
            )),
            IpcRouteKind::ProxyServerBypass => Some((
                "代理服务器本身，强制直连",
                "目标是某个节点的服务器地址，为防止回环直接连接，跳过规则列表",
            )),
            IpcRouteKind::NoProfile => Some((
                "尚未加载配置，直连",
                "数据面还没有可用的规则代际，所有连接直连",
            )),
            IpcRouteKind::UpstreamFakeIp => Some((
                "上游设备的 Fake-IP，直连",
                "目标落在 Fake-IP 网段，但不是本隧道分配的地址（通常来自软路由透明网关），只有该设备能处理，直接连接",
            )),
        };
        if let Some((title, detail)) = override_note {
            steps.push(TraceStep {
                stage: TraceStage::RouteOverride,
                title: title.to_string(),
                detail: detail.to_string(),
                elapsed_ms: None,
            });
        }

        // 3. DNS.
        if trace.route_kind == IpcRouteKind::Rules {
            match &trace.resolve {
                Some(r) => {
                    let candidate =
                        rule_label(&state.rule_tables, generation, r.candidate_priority);
                    let (title, detail) = match (&r.resolved_ip, &r.error) {
                        (Some(ip), _) => (
                            format!("为 IP 规则解析：{ip}"),
                            format!(
                                "域名规则都没命中、后面还有需要解析的 IP 规则，拨号时解析 {}；解析前的候选是 {candidate}",
                                summary.host
                            ),
                        ),
                        (None, err) => (
                            "为 IP 规则解析失败".to_string(),
                            format!(
                                "{}；沿用解析前的候选 {candidate}",
                                err.clone().unwrap_or_else(|| "没有得到地址".to_string())
                            ),
                        ),
                    };
                    steps.push(TraceStep {
                        stage: TraceStage::Dns,
                        title,
                        detail,
                        elapsed_ms: Some(r.resolve_ms),
                    });
                }
                None => {
                    let detail = match trace.host_source {
                        IpcHostSource::FakeIpReverse => {
                            "按域名匹配即可决定，不需要真实解析（Fake-IP 模式）"
                        }
                        IpcHostSource::IpLiteral => "目标已经是 IP，不需要解析",
                        IpcHostSource::ProxyRequest => "按域名匹配即可决定，不需要解析",
                    };
                    steps.push(TraceStep {
                        stage: TraceStage::Dns,
                        title: "未解析".to_string(),
                        detail: detail.to_string(),
                        elapsed_ms: None,
                    });
                }
            }
        }

        // 4. Rule.
        let mut matched_rule = String::new();
        let mut matched_source = String::new();
        let mut skipped_rules = Vec::new();
        let mut skipped_total = 0u32;
        if trace.route_kind == IpcRouteKind::Rules {
            match (priority, &table) {
                (Some(p), Some(t)) => {
                    if let Some(hit) = t.rules.get(p as usize) {
                        matched_rule = crate::rule_debug::format_source_rule(&hit.rule);
                        matched_source = hit.source.to_string();
                    } else {
                        matched_rule = format!("#{p}");
                    }
                    skipped_total = p;
                    skipped_rules = t
                        .rules
                        .iter()
                        .take(p as usize)
                        .enumerate()
                        .take(50)
                        .map(|(i, r)| {
                            format!(
                                "#{} [{}] {}",
                                i + 1,
                                r.source,
                                crate::rule_debug::format_source_rule(&r.rule)
                            )
                        })
                        .collect();
                }
                (Some(p), None) => {
                    matched_rule = format!("#{p}");
                    matched_source = "规则表已过期（之后重新编译过）".to_string();
                    skipped_total = p;
                }
                (None, t) => {
                    matched_rule = "没有规则命中，走默认动作".to_string();
                    matched_source = "引擎默认".to_string();
                    if let Some(t) = t {
                        skipped_total = u32::try_from(t.rules.len()).unwrap_or(u32::MAX);
                    }
                }
            }
            let title = match priority {
                Some(p) => format!("命中第 {} 条：{matched_rule}", p + 1),
                None => matched_rule.clone(),
            };
            steps.push(TraceStep {
                stage: TraceStage::Rule,
                title,
                detail: format!("来源：{matched_source}；之前跳过 {skipped_total} 条"),
                elapsed_ms: None,
            });
        }

        // 5. Policy groups and node.
        let chain = summary.outbound_chain.clone();
        let final_node = chain
            .last()
            .cloned()
            .unwrap_or_else(|| "DIRECT".to_string());
        let policy_groups: Vec<String> = chain
            .iter()
            .take(chain.len().saturating_sub(1))
            .filter(|c| !c.starts_with("fallback:"))
            .cloned()
            .collect();
        if let Some(smart) = &trace.smart {
            steps.push(TraceStep {
                stage: TraceStage::PolicyGroup,
                title: format!("智能选路：{}", policy_groups.join(" → ")),
                detail: smart_trace_detail(state, smart),
                elapsed_ms: None,
            });
        } else if !policy_groups.is_empty() {
            steps.push(TraceStep {
                stage: TraceStage::PolicyGroup,
                title: format!("策略组：{}", policy_groups.join(" → ")),
                detail: "按策略组当前的选择（手动 / 测速 / 故障转移）选出节点".to_string(),
                elapsed_ms: None,
            });
        }
        let node_detail = if trace.fallback_used {
            "首选节点连接失败，已自动切换到备用节点".to_string()
        } else if final_node == "REJECT" {
            "规则要求拦截，连接被关闭".to_string()
        } else {
            "建立到目标的连接（含代理握手）".to_string()
        };
        steps.push(TraceStep {
            stage: TraceStage::Node,
            title: format!("出口：{}", final_node.trim_start_matches("fallback:")),
            detail: node_detail,
            elapsed_ms: (final_node != "REJECT").then_some(summary.handshake_ms),
        });

        // 5b. HTTPS decryption (MITM), when the connection was considered for it.
        if let Some(m) = &trace.mitm {
            let (title, detail) = mitm_trace_text(m);
            steps.push(TraceStep {
                stage: TraceStage::Mitm,
                title,
                detail,
                elapsed_ms: None,
            });
        }

        // 6. Outcome.
        let outcome = match (&summary.error_reason, summary.is_active) {
            (Some(e), _) => format!("失败：{e}"),
            (None, true) => "进行中".to_string(),
            (None, false) => "已结束".to_string(),
        };
        steps.push(TraceStep {
            stage: TraceStage::Outcome,
            title: outcome,
            detail: format!(
                "上传 {} B，下载 {} B",
                summary.upload_bytes, summary.download_bytes
            ),
            elapsed_ms: None,
        });

        // 7. Same input through the simulator.
        let latest_gen = latest_rule_table(state).map(|t| t.generation);
        let (simulator_agrees, simulator_note) = if trace.route_kind != IpcRouteKind::Rules {
            (None, "这条连接没有经过规则列表，无需对比".to_string())
        } else if latest_gen != Some(generation) {
            (
                None,
                "规则在这条连接之后重新编译过，模拟器用的是新规则，无法对比".to_string(),
            )
        } else {
            let sim_ip = trace
                .resolve
                .as_ref()
                .and_then(|r| r.resolved_ip.clone())
                .or_else(|| (!dst_is_fake).then(|| dst_ip.clone()))
                .filter(|ip| !ip.is_empty());
            let sim_host = match trace.host_source {
                IpcHostSource::IpLiteral => String::new(),
                _ => summary.host.clone(),
            };
            let input = if sim_host.is_empty() {
                sim_ip.clone().unwrap_or_default()
            } else {
                sim_host
            };
            match simulate_rule(state, &input, sim_ip.as_deref(), Some(summary.dst_port)) {
                Ok(rep) => {
                    let agrees = rep.matched_index == priority;
                    let note = if agrees {
                        "模拟器用同样的输入得到同一条规则".to_string()
                    } else {
                        format!(
                            "模拟器命中 {}（{}），与真实连接不同",
                            rep.matched_rule, rep.matched_source
                        )
                    };
                    (Some(agrees), note)
                }
                Err(e) => (None, format!("模拟器无法运行：{}", e.message)),
            }
        };

        crate::ConnectionTrace {
            connection,
            generation,
            steps,
            matched_rule,
            matched_source,
            matched_index: priority,
            skipped_rules,
            skipped_total,
            policy_groups,
            final_node,
            simulator_agrees,
            simulator_note,
        }
    }

    pub fn simulate_rule(
        state: &ControlPlaneState,
        url_or_domain: &str,
        ip: Option<&str>,
        port: Option<u16>,
    ) -> Result<crate::RuleSimulationReport, AetherError> {
        let tagged = collect_tagged_rules(state)?;
        let active_profile = state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id));
        let default_group = active_profile
            .and_then(|p| p.groups.first())
            .map(|g| g.name.clone())
            .unwrap_or_else(|| "DIRECT".to_string());
        let active_node_name = active_profile.and_then(|p| {
            let sel = state
                .selections
                .get(&default_group)
                .or_else(|| state.selections.get("Proxy"));
            sel.and_then(|sid| {
                p.nodes
                    .iter()
                    .find(|n| n.id == *sid || n.name == *sid)
                    .map(|n| n.name.as_str())
            })
            .or_else(|| p.nodes.first().map(|n| n.name.as_str()))
        });
        crate::rule_debug::simulate_rule(
            url_or_domain,
            ip,
            port,
            state.routing_mode,
            &tagged,
            &state.rule_sets,
            &default_group,
            active_node_name,
        )
    }

    pub fn audit_rules(state: &ControlPlaneState) -> Result<crate::RuleAuditReport, AetherError> {
        let tagged = collect_tagged_rules(state)?;
        let mut group_names = Vec::new();
        if let Some(pid) = state.active_profile_id.as_deref()
            && let Some(p) = state.profiles.get(pid)
        {
            group_names.extend(p.groups.iter().map(|g| g.name.clone()));
        }
        if let Some(cfg_id) = state.active_config_id.as_deref()
            && let Some(p) = state.profiles.get(cfg_id)
        {
            group_names.extend(p.groups.iter().map(|g| g.name.clone()));
        }
        let mut report = crate::rule_debug::audit_rules(&tagged, &group_names);
        // M4.13 T6: group graph of the profile as it is compiled.
        let target = state
            .active_profile_id
            .as_deref()
            .or(state.active_config_id.as_deref());
        if let Some(pid) = target
            && let Ok((profile, _, _)) = build_effective_profile(state, pid)
        {
            report.issues.extend(crate::rule_debug::audit_groups(
                &profile.groups,
                &profile.nodes,
            ));
            report.issue_count = report.issues.len() as u32;
        }
        Ok(report)
    }

    pub fn explain_smart_route(
        state: &ControlPlaneState,
        domain: &str,
    ) -> Result<crate::DomainRouteExplanation, AetherError> {
        let active_profile = state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id));
        let default_group = active_profile
            .and_then(|p| p.groups.first())
            .map(|g| g.name.clone())
            .unwrap_or_else(|| "Proxy".to_string());
        let active_node_id = state
            .selections
            .get(&default_group)
            .or_else(|| state.selections.get("Proxy"))
            .map(String::as_str);
        let pins = state
            .storage
            .as_ref()
            .map(crate::smart_explain::load_domain_pins)
            .unwrap_or_default();
        let sim = simulate_rule(state, domain, None, None).ok();
        Ok(crate::smart_explain::explain_route(
            domain,
            active_profile,
            &state.node_rtts,
            active_node_id,
            &pins,
            sim.as_ref(),
        ))
    }

    pub fn pin_domain_node(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        domain: &str,
        node_name: &str,
    ) -> Result<CompileSummary, AetherError> {
        let store = state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage not initialized", true)
        })?;
        crate::smart_explain::upsert_domain_pin(store, domain, node_name)?;
        if let Some(pid) = state.active_profile_id.clone() {
            state.version_reason = Some(crate::guard::VersionReason::Rules);
            compile_and_activate(state, shared_dir, ipc_endpoint, &pid)
        } else {
            Ok(CompileSummary {
                generation: state.next_generation,
                runtime_bytes: 0,
                rule_blob_bytes: 0,
                rule_count: 0,
                compile_ms: 0,
                warnings: Vec::new(),
            })
        }
    }

    pub fn unpin_domain_node(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        domain: &str,
    ) -> Result<CompileSummary, AetherError> {
        let store = state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage not initialized", true)
        })?;
        crate::smart_explain::remove_domain_pin(store, domain)?;
        if let Some(pid) = state.active_profile_id.clone() {
            state.version_reason = Some(crate::guard::VersionReason::Rules);
            compile_and_activate(state, shared_dir, ipc_endpoint, &pid)
        } else {
            Ok(CompileSummary {
                generation: state.next_generation,
                runtime_bytes: 0,
                rule_blob_bytes: 0,
                rule_count: 0,
                compile_ms: 0,
                warnings: Vec::new(),
            })
        }
    }

    pub fn list_domain_pins(
        state: &ControlPlaneState,
    ) -> Result<Vec<crate::DomainPinEntry>, AetherError> {
        Ok(state
            .storage
            .as_ref()
            .map(crate::smart_explain::load_domain_pins)
            .unwrap_or_default())
    }

    pub fn audit_module_content(
        state: &ControlPlaneState,
        name: &str,
        raw_content: &str,
        module_id: Option<&str>,
    ) -> Result<crate::ModuleAuditReport, AetherError> {
        let pinned = module_id.and_then(|mid| {
            state
                .storage
                .as_ref()
                .and_then(|s| crate::module_audit::get_locked_hash(s, mid))
        });
        Ok(crate::module_audit::audit_module(
            module_id,
            name,
            raw_content,
            pinned,
        ))
    }

    pub fn lock_module_hash(
        state: &ControlPlaneState,
        module_id: &str,
    ) -> Result<String, AetherError> {
        let store = state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage not initialized", true)
        })?;
        let modules = store.list_modules().map_err(map_storage_err)?;
        let Some(m) = modules.into_iter().find(|m| m.id == module_id) else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("module '{module_id}' not found"),
                false,
            ));
        };
        let digest = crate::module_audit::sha256_hex(&m.raw_content);
        crate::module_audit::set_locked_hash(store, module_id, &digest)?;
        Ok(digest)
    }

    pub fn verify_all_modules_integrity(
        state: &ControlPlaneState,
    ) -> Result<Vec<crate::ModuleAuditReport>, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(Vec::new());
        };
        let modules = store.list_modules().map_err(map_storage_err)?;
        Ok(modules
            .into_iter()
            .map(|m| {
                let pinned = crate::module_audit::get_locked_hash(store, &m.id);
                crate::module_audit::audit_module(Some(&m.id), &m.name, &m.raw_content, pinned)
            })
            .collect())
    }

    pub fn get_ai_config(state: &ControlPlaneState) -> crate::AiConfigView {
        crate::ai_assistant::load_ai_config(state.storage.as_ref())
    }

    pub fn save_ai_config(
        state: &ControlPlaneState,
        base_url: &str,
        model: &str,
        api_key: Option<&str>,
        redact_credentials: bool,
    ) -> Result<crate::AiConfigView, AetherError> {
        let store = state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage not initialized", true)
        })?;
        crate::ai_assistant::save_ai_config(store, base_url, model, api_key, redact_credentials)
    }

    fn collect_redacted_ai_context(
        state: &ControlPlaneState,
        redact: bool,
        target_host: Option<&str>,
    ) -> (Vec<String>, String) {
        let mut group_names = Vec::new();
        let mut extra_secrets = Vec::new();
        if let Some(pid) = state.active_profile_id.as_deref()
            && let Some(p) = state.profiles.get(pid)
        {
            group_names.extend(p.groups.iter().map(|g| g.name.clone()));
            for n in &p.nodes {
                match &n.protocol {
                    aether_runtime::ProtocolConfig::Trojan { password }
                    | aether_runtime::ProtocolConfig::Hysteria2 { password, .. }
                    | aether_runtime::ProtocolConfig::AnyTls { password, .. }
                    | aether_runtime::ProtocolConfig::Shadowsocks { password, .. } => {
                        extra_secrets.push(password.clone());
                    }
                    aether_runtime::ProtocolConfig::Vless { uuid, .. }
                    | aether_runtime::ProtocolConfig::Vmess { uuid, .. } => {
                        extra_secrets.push(uuid.clone());
                    }
                    aether_runtime::ProtocolConfig::Tuic { uuid, password, .. } => {
                        extra_secrets.push(uuid.clone());
                        extra_secrets.push(password.clone());
                    }
                    aether_runtime::ProtocolConfig::WireGuard { private_key, .. } => {
                        extra_secrets.push(private_key.clone());
                    }
                    aether_runtime::ProtocolConfig::Socks5 { password, .. }
                    | aether_runtime::ProtocolConfig::Http { password, .. } => {
                        if let Some(pw) = password {
                            extra_secrets.push(pw.clone());
                        }
                    }
                }
            }
        }
        let node_count = state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id))
            .map_or(0, |p| p.nodes.len());
        let fastest_rtt = state.node_rtts.values().copied().min();
        let sim_line = target_host
            .and_then(|h| simulate_rule(state, h, None, None).ok())
            .map(|s| {
                format!(
                    "rule_match({}) = {} -> {}",
                    s.host, s.matched_rule, s.final_action
                )
            })
            .unwrap_or_default();
        let audit_summary = audit_rules(state)
            .map(|a| {
                format!(
                    "total_rules={}, issue_count={}",
                    a.total_rules, a.issue_count
                )
            })
            .unwrap_or_default();

        let raw = format!(
            "routing_mode={:?}\nnode_count={}\nfastest_rtt_ms={:?}\ngroups=[{}]\naudit=({})\n{}",
            state.routing_mode,
            node_count,
            fastest_rtt,
            group_names.join(", "),
            audit_summary,
            sim_line
        );
        let redacted = crate::ai_assistant::redact_context(&raw, redact, &extra_secrets);
        (group_names, redacted)
    }

    pub fn ai_propose_rule_edit(
        state: &ControlPlaneState,
        instruction: &str,
    ) -> Result<crate::AiRuleProposal, AetherError> {
        let cfg = crate::ai_assistant::load_ai_config(state.storage.as_ref());
        let raw_key = crate::ai_assistant::load_raw_api_key(state.storage.as_ref());
        let (groups, redacted_ctx) =
            collect_redacted_ai_context(state, cfg.redact_credentials, None);
        crate::ai_assistant::propose_rule_edit(
            &cfg,
            raw_key.as_deref(),
            instruction,
            &groups,
            &redacted_ctx,
        )
    }

    pub fn apply_ai_rule_proposal(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        added_rules: &[String],
    ) -> Result<crate::AiApplyResult, AetherError> {
        // M4.13: preview the AI rules (placed after the stored user rules,
        // where they will be inserted) against the protected services.
        if !state.guard_bypass {
            let preview_rules: Vec<SourceRule> = added_rules
                .iter()
                .filter_map(|line| {
                    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
                    let kind = match parts.first()?.to_ascii_uppercase().as_str() {
                        "DOMAIN" => "DomainExact",
                        "DOMAIN-SUFFIX" => "DomainSuffix",
                        "DOMAIN-KEYWORD" => "DomainKeyword",
                        "IP-CIDR" | "IP-CIDR6" => "IpCidr",
                        _ => return None,
                    };
                    let pattern = parts.get(1)?;
                    let target = parts.get(2).filter(|t| !t.is_empty())?;
                    user_override_to_source_rule(&UserOverrideRule {
                        id: String::new(),
                        match_kind: kind.to_string(),
                        pattern: (*pattern).to_string(),
                        action_json: (*target).to_string(),
                        created_at_ms: 0,
                    })
                })
                .collect();
            if !preview_rules.is_empty() {
                let report = crate::guard::preview(state, &preview_rules, |_| {})?;
                if let Some(report) = report.filter(crate::guard::is_held) {
                    let pending = crate::guard::hold(
                        state,
                        "ai",
                        "ai",
                        "AI 规则修改",
                        report,
                        crate::guard::PendingChange::AiRules {
                            rules: added_rules.to_vec(),
                        },
                    )?;
                    return Err(crate::guard::held_error(&pending));
                }
            }
        }
        state.version_reason = Some(crate::guard::VersionReason::Ai);
        let store = state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage not initialized", true)
        })?;
        let mut added_ids: Vec<String> = Vec::new();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        for line in added_rules {
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            if parts.len() < 3 {
                continue;
            }
            let kind = match parts[0].to_ascii_uppercase().as_str() {
                "DOMAIN" => "DomainExact",
                "DOMAIN-SUFFIX" => "DomainSuffix",
                "DOMAIN-KEYWORD" => "DomainKeyword",
                "IP-CIDR" | "IP-CIDR6" => "IpCidr",
                _ => continue,
            };
            let target_policy = parts[2].trim();
            if target_policy.is_empty() {
                continue;
            }
            state.next_rule_seq = state.next_rule_seq.saturating_add(1);
            let rule_id = format!("ai-{}-{}", now_ms, state.next_rule_seq);
            store
                .insert_user_override_rule(&UserOverrideRule {
                    id: rule_id.clone(),
                    match_kind: kind.to_string(),
                    pattern: parts[1].to_string(),
                    action_json: target_policy.to_string(),
                    created_at_ms: now_ms,
                })
                .map_err(map_storage_err)?;
            added_ids.push(rule_id);
        }

        if !added_ids.is_empty() {
            store
                .set_setting(
                    crate::ai_assistant::AI_ROLLBACK_RULE_IDS_KEY,
                    &added_ids.join("\n"),
                )
                .map_err(map_storage_err)?;
        }

        let generation = if let Some(pid) = state.active_profile_id.clone() {
            compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?.generation
        } else {
            state.next_generation
        };

        Ok(crate::AiApplyResult {
            applied_count: added_ids.len() as u32,
            generation,
            can_rollback: !added_ids.is_empty(),
        })
    }

    pub fn rollback_last_ai_edit(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
    ) -> Result<CompileSummary, AetherError> {
        let store = state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage not initialized", true)
        })?;
        let raw_ids = store
            .get_setting(crate::ai_assistant::AI_ROLLBACK_RULE_IDS_KEY)
            .map_err(map_storage_err)?
            .unwrap_or_default();
        let ids: Vec<&str> = raw_ids
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if ids.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "no AI rule edit available to rollback",
                false,
            ));
        }
        for id in ids {
            let _ = store.delete_user_override_rule(id);
        }
        store
            .set_setting(crate::ai_assistant::AI_ROLLBACK_RULE_IDS_KEY, "")
            .map_err(map_storage_err)?;

        if let Some(pid) = state.active_profile_id.clone() {
            state.version_reason = Some(crate::guard::VersionReason::Ai);
            compile_and_activate(state, shared_dir, ipc_endpoint, &pid)
        } else {
            Ok(CompileSummary {
                generation: state.next_generation,
                runtime_bytes: 0,
                rule_blob_bytes: 0,
                rule_count: 0,
                compile_ms: 0,
                warnings: Vec::new(),
            })
        }
    }

    pub fn ai_diagnose_issue(
        state: &ControlPlaneState,
        symptom: &str,
        target_host: Option<&str>,
    ) -> Result<crate::AiDiagnosisReport, AetherError> {
        let cfg = crate::ai_assistant::load_ai_config(state.storage.as_ref());
        let raw_key = crate::ai_assistant::load_raw_api_key(state.storage.as_ref());
        let (_, redacted_ctx) =
            collect_redacted_ai_context(state, cfg.redact_credentials, target_host);

        let node_count = state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id))
            .map_or(0, |p| p.nodes.len());
        let sim = target_host.and_then(|h| simulate_rule(state, h, None, None).ok());

        let (local_root, mut local_steps, suggested_rule) = if node_count == 0 {
            (
                "当前未激活任何有效代理节点（节点数为 0），所有代理规则均会回退直连或超时。"
                    .to_string(),
                vec![
                    "1. 前往「首页」点击右上角「+」导入机场订阅或手动添加节点。".to_string(),
                    "2. 点击「测速」确认至少有 1 个节点延迟正常。".to_string(),
                ],
                None,
            )
        } else if state.routing_mode == RoutingMode::Direct {
            (
                "当前全局路由处于「直连（Direct）」模式，所有流量均绕过代理节点。".to_string(),
                vec![
                    "1. 前往「首页 -> 全局路由」切换回「配置（规则分流）」或「代理」。".to_string(),
                    "2. 重新开启连接开关即可恢复代理访问。".to_string(),
                ],
                None,
            )
        } else if let Some(ref s) = sim {
            let act_upper = s.final_action.to_ascii_uppercase();
            if act_upper == "DIRECT" {
                (
                    format!(
                        "目标站点「{}」当前命中了直连规则（{}），流量未经过代理节点。",
                        s.host, s.matched_rule
                    ),
                    vec![
                        format!("1. 为 {} 添加高优先级代理规则覆盖直连。", s.host),
                        "2. 或前往「配置 -> 智能路由解释 & 固定」为其绑定专属高速节点。"
                            .to_string(),
                    ],
                    Some(format!("DOMAIN-SUFFIX,{},PROXY", s.host)),
                )
            } else if act_upper == "REJECT" {
                (
                    format!(
                        "目标站点「{}」当前被拦截规则命中（{}），请求已被主动拒绝。",
                        s.host, s.matched_rule
                    ),
                    vec![
                        format!("1. 为 {} 添加高优先级放行规则（PROXY 或 DIRECT）。", s.host),
                        "2. 检查是否在「配置 -> 模块」启用了过于激进的去广告模块。".to_string(),
                    ],
                    Some(format!("DOMAIN-SUFFIX,{},PROXY", s.host)),
                )
            } else {
                (
                    format!(
                        "目标站点「{}」已正确命中代理规则（{} -> {}），若仍无法打开，通常是当前出口节点 IP 被风控或延迟过高。",
                        s.host, s.matched_rule, s.final_action
                    ),
                    vec![
                        "1. 点击首页「智能选优」自动切换至最低延迟健康节点。".to_string(),
                        "2. 前往「数据 -> 网络实验室」检测当前节点对目标服务的解锁状态。"
                            .to_string(),
                        format!(
                            "3. 如需固定地区出口，在「智能路由解释」中将 {} 固定至对应地区节点。",
                            s.host
                        ),
                    ],
                    None,
                )
            }
        } else {
            (
                "未检测到明显配置中断；建议指定具体打不开的域名（如 claude.ai / x.com）进行规则与节点联合定位。".to_string(),
                vec![
                    "1. 填入具体无法访问的域名再次点击「AI 诊断」。".to_string(),
                    "2. 运行「配置 -> 规则调试器 & 体检」检查是否存在冲突或无效策略组。".to_string(),
                ],
                None,
            )
        };

        if let Ok(audit) = audit_rules(state)
            && audit.issue_count > 0
        {
            local_steps.push(format!(
                "附加提醒：规则体检发现 {} 个潜在问题（重复/覆盖/无效策略组），建议前往「规则调试器 & 体检」查看。",
                audit.issue_count
            ));
        }

        crate::ai_assistant::diagnose_issue(
            &cfg,
            raw_key.as_deref(),
            symptom,
            target_host,
            &redacted_ctx,
            &local_root,
            local_steps,
            suggested_rule,
        )
    }

    pub fn export_config_format(
        state: &ControlPlaneState,
        format: &str,
    ) -> Result<String, AetherError> {
        let profile = state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id));
        let extra_rules: Vec<IrRule> = state
            .active_config_id
            .as_deref()
            .filter(|id| Some(*id) != state.active_profile_id.as_deref())
            .and_then(|id| state.profiles.get(id))
            .map(|p| p.rules.clone())
            .unwrap_or_default();
        crate::rule_debug::export_config_format(format, profile, &extra_rules)
    }

    fn recompile_active(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
    ) -> Result<(), AetherError> {
        if let Some(pid) = state
            .active_profile_id
            .clone()
            .or_else(|| state.active_config_id.clone())
        {
            state.version_reason = Some(crate::guard::VersionReason::Other);
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        }
        Ok(())
    }

    fn policy_store(state: &ControlPlaneState) -> Result<&aether_storage::Storage, AetherError> {
        state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::InternalError, "storage not available", false)
        })
    }

    pub fn list_network_policies(
        state: &ControlPlaneState,
    ) -> Result<Vec<NetworkPolicy>, AetherError> {
        let mut all = crate::network_policy::load(policy_store(state)?);
        let profile = state
            .active_profile_id
            .as_deref()
            .or(state.active_config_id.as_deref())
            .and_then(|pid| build_effective_profile(state, pid).ok())
            .map(|(p, _, _)| p);
        crate::network_policy::annotate(profile.as_ref(), &mut all);
        Ok(all)
    }

    pub fn save_network_policy(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        policy: NetworkPolicy,
    ) -> Result<NetworkPolicy, AetherError> {
        let mut policy = crate::network_policy::normalize(policy)?;
        let store = policy_store(state)?;
        let mut all = crate::network_policy::load(store);
        if let Some(slot) = all
            .iter_mut()
            .find(|p| !policy.id.is_empty() && p.id == policy.id)
        {
            *slot = policy.clone();
        } else {
            if all.len() >= crate::network_policy::MAX_POLICIES {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    "Wi-Fi 规则太多了，先删掉几条",
                    false,
                ));
            }
            policy.id = crate::network_policy::new_id(&all);
            all.push(policy.clone());
        }
        crate::network_policy::store_all(store, &all)?;
        recompile_active(state, shared_dir, ipc_endpoint)?;
        Ok(list_network_policies(state)?
            .into_iter()
            .find(|p| p.id == policy.id)
            .unwrap_or(policy))
    }

    pub fn delete_network_policy(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        id: &str,
    ) -> Result<(), AetherError> {
        let store = policy_store(state)?;
        let mut all = crate::network_policy::load(store);
        let before = all.len();
        all.retain(|p| p.id != id);
        if all.len() == before {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("network policy '{id}' not found"),
                false,
            ));
        }
        crate::network_policy::store_all(store, &all)?;
        recompile_active(state, shared_dir, ipc_endpoint)
    }

    pub fn move_network_policy(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        id: &str,
        to_index: u32,
    ) -> Result<(), AetherError> {
        let store = policy_store(state)?;
        let mut all = crate::network_policy::load(store);
        let Some(from) = all.iter().position(|p| p.id == id) else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("network policy '{id}' not found"),
                false,
            ));
        };
        let p = all.remove(from);
        let to = (to_index as usize).min(all.len());
        all.insert(to, p);
        crate::network_policy::store_all(store, &all)?;
        recompile_active(state, shared_dir, ipc_endpoint)
    }

    pub fn vpn_off_wifi_names(state: &ControlPlaneState) -> Result<Vec<String>, AetherError> {
        Ok(crate::network_policy::vpn_off_ssids(
            &crate::network_policy::load(policy_store(state)?),
        ))
    }

    /// Exports the effective profile (what `compile_and_activate` builds)
    /// with its rule-mode rules: user rules, enabled modules, the active
    /// `.conf`, the subscription. Site pins and pending previews are left out
    /// (M4.14 T4, Q25).
    pub fn export_profile(
        state: &ControlPlaneState,
        format: ExportFormat,
        include_secrets: bool,
    ) -> Result<ExportResult, AetherError> {
        let Some(pid) = state
            .active_profile_id
            .as_deref()
            .or(state.active_config_id.as_deref())
        else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "还没有可导出的配置",
                false,
            ));
        };
        let (mut profile, _pins, _) = build_effective_profile(state, pid)?;
        profile.groups.retain(|g| !g.name.starts_with("__pin_"));

        let mut unsupported = Vec::new();
        let mut rules: Vec<IrRule> = Vec::new();
        let mut extra: Vec<SourceRule> = Vec::new();
        if let Some(store) = &state.storage {
            for ov in store.list_user_override_rules().map_err(map_storage_err)? {
                if let Some(sr) = user_override_to_source_rule(&ov) {
                    extra.push(sr);
                }
            }
            extra.extend(collect_enabled_module_rules(store)?);
        }
        let mut unparsed = 0u32;
        for sr in &extra {
            match aether_ir::rule_parse::parse_rule_line(&crate::rule_debug::format_source_rule(sr))
            {
                Ok(r) => rules.push(r),
                Err(_) => unparsed += 1,
            }
        }
        if unparsed > 0 {
            unsupported.push(format!("{unparsed} 条用户规则或模块规则无法转换，未导出"));
        }
        if let Some(cfg_id) = state.active_config_id.as_deref()
            && cfg_id != pid
            && let Some(cfg) = state.profiles.get(cfg_id)
        {
            rules.extend(cfg.rules.iter().cloned());
        }
        rules.extend(profile.rules.iter().cloned());
        // Only the first FINAL counts; later ones are unreachable.
        if let Some(first) = rules.iter().position(|r| matches!(r, IrRule::Final { .. })) {
            let mut i = 0usize;
            rules.retain(|r| {
                let keep = i <= first || !matches!(r, IrRule::Final { .. });
                i += 1;
                keep
            });
        } else if let Some(g) = profile.groups.first() {
            rules.push(IrRule::Final {
                target: RuleTarget::GroupOrNode(g.name.clone()),
            });
        }
        profile.rules = rules;

        let fmt = match format {
            ExportFormat::Clash => aether_ir::export::ExportFormat::Clash,
            ExportFormat::SingBox => aether_ir::export::ExportFormat::SingBox,
            ExportFormat::Surge => aether_ir::export::ExportFormat::Surge,
            ExportFormat::Shadowrocket => aether_ir::export::ExportFormat::Shadowrocket,
            ExportFormat::QuantumultX => aether_ir::export::ExportFormat::QuantumultX,
            ExportFormat::Loon => aether_ir::export::ExportFormat::Loon,
        };
        let out = aether_ir::export::export_profile(&profile, fmt, include_secrets);
        unsupported.extend(out.unsupported);
        Ok(ExportResult {
            text: out.text,
            file_name: fmt.file_name().to_string(),
            unsupported,
            includes_secrets: include_secrets,
        })
    }

    fn ensure_default_group(profile: &mut ProfileIR) {
        if profile.groups.is_empty() && !profile.nodes.is_empty() {
            let members = profile
                .nodes
                .iter()
                .map(|n| GroupMember::Node(n.id.clone()))
                .collect();
            profile.groups.push(aether_ir::IrGroup {
                id: "Proxy".to_string(),
                name: "Proxy".to_string(),
                strategy: RtGroupStrategy::Manual,
                members,
                test_url: None,
                interval_secs: None,
                smart: None,
            });
        }
    }

    pub fn hydrate_from_storage(
        state: &mut ControlPlaneState,
        shared_dir: &str,
    ) -> Result<(), AetherError> {
        state.next_generation = state.next_generation.max(scan_max_generation(shared_dir));
        let Some(store) = &state.storage else {
            return Ok(());
        };
        if let Some(mode_str) = store.get_setting("routing_mode").map_err(map_storage_err)? {
            state.routing_mode = parse_routing_mode(&mode_str);
        }
        let saved_active = store
            .get_setting("active_profile_id")
            .map_err(map_storage_err)?;
        let saved_active_config = store
            .get_setting("active_config_id")
            .map_err(map_storage_err)?;
        let subs = store.list_subscriptions().map_err(map_storage_err)?;
        for sub in subs {
            if let Some(num) = sub
                .profile_id
                .strip_prefix("profile-")
                .and_then(|s| s.parse::<u64>().ok())
            {
                state.next_profile_seq = state.next_profile_seq.max(num);
            }
            let mut node_count = 0u32;
            if !sub.raw_content.trim().is_empty()
                && let Ok(mut outcome) = parse_source(state, &sub.raw_content)
            {
                outcome.profile.profile_id = sub.profile_id.clone();
                ensure_default_group(&mut outcome.profile);
                node_count = outcome.profile.nodes.len() as u32;
                state
                    .profiles
                    .insert(sub.profile_id.clone(), outcome.profile);
            }
            let view = SubscriptionView {
                profile_id: sub.profile_id.clone(),
                name: if sub.name.is_empty() {
                    sub.profile_id.clone()
                } else {
                    sub.name
                },
                source_url: sub.source_url,
                node_count,
                updated_at_ms: sub.updated_at_ms.max(0) as u64,
                upload_bytes: sub.upload_bytes,
                download_bytes: sub.download_bytes,
                total_bytes: sub.total_bytes,
                expire_unix: sub.expire_unix.map(|v| v.max(0) as u64),
            };
            state
                .subscription_views
                .insert(sub.profile_id.clone(), view);
        }
        if let Some(cfg_id) = saved_active_config
            && state.profiles.contains_key(&cfg_id)
        {
            state.active_config_id = Some(cfg_id);
        }
        // Self-heal: prefer a profile that actually contains proxy nodes for `active_profile_id`.
        let first_node_profile = state
            .profiles
            .iter()
            .find(|(_, p)| !p.nodes.is_empty())
            .map(|(id, _)| id.clone());
        if let Some(active) = saved_active
            && state.profiles.contains_key(&active)
        {
            let active_has_nodes = state
                .profiles
                .get(&active)
                .is_some_and(|p| !p.nodes.is_empty());
            if active_has_nodes || first_node_profile.is_none() {
                state.active_profile_id = Some(active);
            } else {
                // Previously saved active profile was a rules-only `.conf`; preserve it as
                // `active_config_id` and restore the node subscription as `active_profile_id`.
                if state.active_config_id.is_none() {
                    state.active_config_id = Some(active);
                }
                state.active_profile_id = first_node_profile;
            }
        } else {
            state.active_profile_id =
                first_node_profile.or_else(|| state.profiles.keys().next().cloned());
        }
        Ok(())
    }

    // -- MITM CA (M4.15 T3) --------------------------------------------------

    /// SQLite keys for the CA certificate (public) and its source. Not config
    /// settings: they never travel with snapshots (guard::is_config_setting).
    const MITM_CA_CERT_KEY: &str = "mitm_ca.certificate";
    const MITM_CA_SOURCE_KEY: &str = "mitm_ca.source";

    fn mitm_store(state: &ControlPlaneState) -> Result<&Storage, AetherError> {
        state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage not initialized", true)
        })
    }

    /// Stored certificate (DER) and source, if any.
    pub fn stored_mitm_ca_cert(
        state: &ControlPlaneState,
    ) -> Result<Option<(Vec<u8>, crate::MitmCaSource)>, AetherError> {
        use base64::Engine as _;
        let store = mitm_store(state)?;
        let Some(b64) = store
            .get_setting(MITM_CA_CERT_KEY)
            .map_err(map_storage_err)?
        else {
            return Ok(None);
        };
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| {
                AetherError::new(ErrorCode::StorageError, "stored MITM CA is corrupt", false)
            })?;
        let source = match store
            .get_setting(MITM_CA_SOURCE_KEY)
            .map_err(map_storage_err)?
            .as_deref()
        {
            Some("imported") => crate::MitmCaSource::Imported,
            _ => crate::MitmCaSource::Generated,
        };
        Ok(Some((der, source)))
    }

    /// Key first (Keychain), then the certificate (SQLite); if SQLite fails
    /// the Keychain item is removed again so the two never disagree.
    pub fn save_mitm_ca(
        state: &ControlPlaneState,
        keys: &dyn crate::mitm_keystore::CaKeyStore,
        material: &crate::mitm_keystore::CaMaterial,
        source: crate::MitmCaSource,
    ) -> Result<crate::MitmCaInfo, AetherError> {
        use base64::Engine as _;
        let store = mitm_store(state)?;
        keys.store(material)?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&material.cert_der);
        let src = match source {
            crate::MitmCaSource::Generated => "generated",
            crate::MitmCaSource::Imported => "imported",
        };
        let written = store
            .set_setting(MITM_CA_CERT_KEY, &b64)
            .and_then(|()| store.set_setting(MITM_CA_SOURCE_KEY, src));
        if let Err(e) = written {
            let _ = keys.delete();
            return Err(map_storage_err(e));
        }
        crate::mitm_ca::info(&material.cert_der, source, true)
    }

    pub fn mitm_ca_info(
        state: &ControlPlaneState,
        keys: &dyn crate::mitm_keystore::CaKeyStore,
    ) -> Result<Option<crate::MitmCaInfo>, AetherError> {
        let Some((cert, source)) = stored_mitm_ca_cert(state)? else {
            return Ok(None);
        };
        // A Keychain that cannot be read right now (locked since boot, or no
        // Keychain on this platform) shows as "key not available".
        let key_ok = matches!(
            keys.load(),
            Ok(Some(m)) if crate::mitm_ca::material_matches(&m, &cert)
        );
        crate::mitm_ca::info(&cert, source, key_ok).map(Some)
    }

    /// The stored CA with its key; errors when either half is missing or
    /// they do not belong together.
    pub fn load_mitm_ca(
        state: &ControlPlaneState,
        keys: &dyn crate::mitm_keystore::CaKeyStore,
    ) -> Result<crate::mitm_keystore::CaMaterial, AetherError> {
        let (cert, _) = stored_mitm_ca_cert(state)?
            .ok_or_else(|| AetherError::new(ErrorCode::InvalidArgument, "no MITM CA yet", false))?;
        let material = keys.load()?.ok_or_else(|| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                "the MITM CA private key is missing from the Keychain; generate or import the CA again",
                false,
            )
        })?;
        if !crate::mitm_ca::material_matches(&material, &cert) {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "the Keychain holds a different MITM CA; generate or import the CA again",
                false,
            ));
        }
        Ok(material)
    }

    pub fn delete_mitm_ca(
        state: &ControlPlaneState,
        keys: &dyn crate::mitm_keystore::CaKeyStore,
    ) -> Result<(), AetherError> {
        let store = mitm_store(state)?;
        keys.delete()?;
        store
            .delete_setting(MITM_CA_CERT_KEY)
            .and_then(|()| store.delete_setting(MITM_CA_SOURCE_KEY))
            .map_err(map_storage_err)
    }

    pub fn map_storage_err(e: StorageError) -> AetherError {
        match e {
            StorageError::Crypto(msg) => AetherError::new(ErrorCode::SyncCryptoFailed, msg, false),
            other => AetherError::new(ErrorCode::StorageError, other.to_string(), true),
        }
    }

    pub fn now_ms_pub() -> i64 {
        now_ms()
    }

    fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    /// Remembers fetched remote node lists (M4.14 T3).
    pub fn store_remote_bodies(state: &mut ControlPlaneState, bodies: Vec<(String, String)>) {
        for (url, body) in bodies {
            if let Some(store) = &state.storage {
                let _ = store.set_setting(&format!("remote_proxy:{url}"), &body);
            }
            state.remote_proxy_bodies.insert(url, body);
        }
    }

    /// Parses a stored or new document with the remote node lists it refers
    /// to, from memory or storage (M4.14 T3). Lists never fetched are left
    /// out; the document still imports.
    pub fn parse_source(
        state: &ControlPlaneState,
        raw: &str,
    ) -> Result<aether_ir::ParseOutcome, aether_ir::IrError> {
        let urls = aether_ir::remote_proxy_urls(raw);
        if urls.is_empty() {
            return parse_subscription(raw);
        }
        let mut bodies = HashMap::new();
        for r in urls {
            let body = state.remote_proxy_bodies.get(&r.url).cloned().or_else(|| {
                state.storage.as_ref().and_then(|s| {
                    s.get_setting(&format!("remote_proxy:{}", r.url))
                        .ok()
                        .flatten()
                })
            });
            if let Some(b) = body {
                bodies.insert(r.url, b);
            }
        }
        aether_ir::parse_subscription_with_remote(raw, &bodies)
    }

    /// Counts for the import report: (total, fetched) remote lists.
    fn remote_counts(state: &ControlPlaneState, raw: &str) -> (u32, u32) {
        let urls = aether_ir::remote_proxy_urls(raw);
        let fetched = urls
            .iter()
            .filter(|r| {
                state.remote_proxy_bodies.contains_key(&r.url)
                    || state.storage.as_ref().is_some_and(|s| {
                        s.get_setting(&format!("remote_proxy:{}", r.url))
                            .ok()
                            .flatten()
                            .is_some()
                    })
            })
            .count();
        (urls.len() as u32, fetched as u32)
    }

    pub fn import_subscription(
        state: &mut ControlPlaneState,
        raw_content: &str,
        source_url: Option<&str>,
    ) -> Result<ImportReport, AetherError> {
        let mut outcome = parse_source(state, raw_content).map_err(map_ir_err)?;
        let (remote_lists_total, remote_lists_fetched) = remote_counts(state, raw_content);
        let skipped_sections: Vec<SkippedSectionView> = outcome
            .extras
            .skipped_sections
            .iter()
            .map(|s| SkippedSectionView {
                name: s.name.clone(),
                lines: s.lines,
            })
            .collect();
        state.next_profile_seq = state.next_profile_seq.saturating_add(1);
        let profile_id = format!("profile-{}", state.next_profile_seq);
        outcome.profile.profile_id = profile_id.clone();
        let _ = make_node_names_unique(&mut outcome.profile);
        ensure_default_group(&mut outcome.profile);

        let updated_at_ms = now_ms();
        let name = source_url
            .and_then(|u| u.split('/').rfind(|s| !s.is_empty()))
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| profile_id.clone());
        if let Some(store) = &state.storage {
            let meta_json = format!(
                r#"{{"profile_id":"{}","nodes":{},"groups":{},"rules":{}}}"#,
                profile_id,
                outcome.profile.nodes.len(),
                outcome.profile.groups.len(),
                outcome.profile.rules.len()
            );
            let stored = StoredSubscription {
                profile_id: profile_id.clone(),
                name: name.clone(),
                source_url: source_url.map(ToOwned::to_owned),
                user_agent: None,
                updated_at_ms,
                ir_json: meta_json,
                raw_content: raw_content.to_owned(),
                upload_bytes: None,
                download_bytes: None,
                total_bytes: None,
                expire_unix: None,
            };
            store
                .save_subscription_full(&stored)
                .map_err(map_storage_err)?;
            store
                .set_setting("active_profile_id", &profile_id)
                .map_err(map_storage_err)?;
        }

        let network_policies_added = match &state.storage {
            Some(store) => crate::network_policy::merge_imported(store, &outcome.extras)?,
            None => 0,
        };
        let imported_nodes = outcome.profile.nodes.len() as u32;
        let imported_groups = outcome.profile.groups.len() as u32;
        let imported_rules = outcome.profile.rules.len() as u32;
        let warnings = outcome
            .warnings
            .into_iter()
            .map(|w| ParseWarning {
                scope: match w.scope {
                    IrWarnScope::Node => WarningScope::Node,
                    IrWarnScope::Group => WarningScope::Group,
                    IrWarnScope::Rule => WarningScope::Rule,
                },
                index: w.index,
                raw_name: w.raw_name,
                code: map_parse_warn_code(w.code),
                detail: w.detail,
            })
            .collect();

        let is_rules_only_conf =
            outcome.profile.nodes.is_empty() && !outcome.profile.rules.is_empty();
        let has_existing_node_profile = state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id))
            .is_some_and(|p| !p.nodes.is_empty());

        state.profiles.insert(profile_id.clone(), outcome.profile);
        state.subscription_views.insert(
            profile_id.clone(),
            SubscriptionView {
                profile_id: profile_id.clone(),
                name,
                source_url: source_url.map(ToOwned::to_owned),
                node_count: imported_nodes,
                updated_at_ms: updated_at_ms.max(0) as u64,
                upload_bytes: None,
                download_bytes: None,
                total_bytes: None,
                expire_unix: None,
            },
        );
        if is_rules_only_conf {
            state.active_config_id = Some(profile_id.clone());
            if let Some(store) = &state.storage {
                let _ = store.set_setting("active_config_id", &profile_id);
            }
            if !has_existing_node_profile {
                state.active_profile_id = Some(profile_id.clone());
            }
        } else {
            state.active_profile_id = Some(profile_id.clone());
        }

        let imported_http_rules =
            u32::try_from(outcome.extras.http.rules.len()).unwrap_or(u32::MAX);
        let imported_scripts = u32::try_from(outcome.extras.http.scripts.len()).unwrap_or(u32::MAX);
        let imported_mitm_hosts = u32::try_from(
            outcome
                .extras
                .http
                .mitm
                .hostnames
                .iter()
                .filter(|h| !h.starts_with('-'))
                .count(),
        )
        .unwrap_or(u32::MAX);
        let remote_modules_total =
            u32::try_from(outcome.extras.remote_modules.len()).unwrap_or(u32::MAX);
        let has_embedded_ca = outcome.extras.http.mitm.ca.is_some();

        Ok(ImportReport {
            profile_id,
            imported_nodes,
            imported_groups,
            imported_rules,
            warnings,
            skipped_sections,
            remote_lists_total,
            remote_lists_fetched,
            network_policies_added,
            imported_http_rules,
            imported_scripts,
            imported_mitm_hosts,
            remote_modules_total,
            remote_modules_imported: 0,
            has_embedded_ca,
        })
    }

    pub fn list_nodes(state: &ControlPlaneState, group_id: Option<&str>) -> Vec<NodeView> {
        let Some(profile_id) = state.active_profile_id.as_deref() else {
            return Vec::new();
        };
        let Some(profile) = state.profiles.get(profile_id) else {
            return Vec::new();
        };

        let allowed_ids: Option<std::collections::HashSet<&str>> = group_id.map(|gid| {
            profile
                .groups
                .iter()
                .find(|g| g.id == gid || g.name == gid)
                .map(|g| {
                    g.members
                        .iter()
                        .filter_map(|m| match m {
                            GroupMember::Node(id) => Some(id.as_str()),
                            GroupMember::Group(_) | GroupMember::BuiltIn(_) => None,
                        })
                        .collect()
                })
                .unwrap_or_default()
        });

        profile
            .nodes
            .iter()
            .filter(|n| {
                allowed_ids
                    .as_ref()
                    .is_none_or(|set| set.contains(n.id.as_str()))
            })
            .map(|n| {
                let rtt_ms = state.node_rtts.get(&n.id).copied();
                NodeView {
                    id: n.id.clone(),
                    name: n.name.clone(),
                    protocol: map_protocol(n.protocol_kind()),
                    server: n.server.clone(),
                    port: n.port,
                    // Profiles saved before a parser read the region, and
                    // exits added by hand, have no tag: read it from the
                    // name, then cached GeoIP/unlock/LAN detection, then
                    // literal private IP check.
                    region_tag: n
                        .region_tag
                        .clone()
                        .or_else(|| aether_ir::extract_region_tag(&n.name))
                        .or_else(|| state.node_regions.get(&n.id).cloned())
                        .or_else(|| {
                            n.server
                                .parse::<std::net::IpAddr>()
                                .ok()
                                .filter(|ip| is_private_or_local_ip(*ip))
                                .map(|_| "LAN".to_string())
                        }),
                    detour_node_id: n.detour.clone(),
                    health_score: rtt_to_health_score(rtt_ms),
                    rtt_ms,
                }
            })
            .collect()
    }

    pub fn list_groups(state: &ControlPlaneState) -> Vec<GroupView> {
        let Some(profile_id) = state.active_profile_id.as_deref() else {
            return Vec::new();
        };
        let Some(profile) = state.profiles.get(profile_id) else {
            return Vec::new();
        };
        let upgraded = state
            .storage
            .as_ref()
            .map(crate::smart_config::upgraded_groups)
            .unwrap_or_default();

        profile
            .groups
            .iter()
            .map(|g| {
                let member_ids: Vec<String> = g
                    .members
                    .iter()
                    .map(|m| match m {
                        GroupMember::Node(id) | GroupMember::Group(id) => id.clone(),
                        GroupMember::BuiltIn(b) => builtin_name(*b).to_string(),
                    })
                    .collect();
                let active_node_id = state
                    .selections
                    .get(&g.id)
                    .or_else(|| state.selections.get(&g.name))
                    .filter(|sel| member_ids.iter().any(|m| m == *sel))
                    .cloned()
                    .or_else(|| member_ids.first().cloned());
                let is_smart = g.smart.is_some()
                    || (upgraded.contains(&g.name)
                        && crate::smart_config::can_upgrade(g.strategy, false));
                GroupView {
                    id: g.id.clone(),
                    name: g.name.clone(),
                    strategy: if is_smart {
                        GroupStrategy::Smart
                    } else {
                        map_strategy(g.strategy)
                    },
                    active_node_id,
                    member_ids,
                    health_score: 0,
                }
            })
            .collect()
    }

    pub fn set_detour(
        state: &mut ControlPlaneState,
        node_id: &str,
        detour_node_id: Option<String>,
    ) -> Result<(), AetherError> {
        let Some(profile_id) = state.active_profile_id.clone() else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "no active profile",
                false,
            ));
        };
        let Some(profile) = state.profiles.get_mut(&profile_id) else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "active profile not found",
                false,
            ));
        };

        if let Some(ref target) = detour_node_id
            && !profile
                .nodes
                .iter()
                .any(|n| n.id == *target || n.name == *target)
        {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("detour target '{target}' does not exist"),
                false,
            ));
        }

        let mut candidate = profile.nodes.clone();
        let Some(node) = candidate
            .iter_mut()
            .find(|n| n.id == node_id || n.name == node_id)
        else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("node '{node_id}' does not exist"),
                false,
            ));
        };
        node.detour = detour_node_id.clone();

        check_detour_cycles(&candidate).map_err(map_ir_err)?;
        profile.nodes = candidate;
        if let Some(store) = &state.storage {
            store
                .set_detour(node_id, detour_node_id.as_deref())
                .map_err(map_storage_err)?;
        }
        Ok(())
    }

    /// The profile exactly as `compile_and_activate` compiles it: the target
    /// profile with donor nodes, the active `.conf`'s groups and DNS, regional
    /// group fill-in, smart upgrades, domain pins and the user's hosts.
    /// Returns the profile, the pin rules to prepend, and whether the target
    /// profile had nodes of its own.
    pub fn build_effective_profile(
        state: &ControlPlaneState,
        profile_id: &str,
    ) -> Result<(ProfileIR, Vec<SourceRule>, bool), AetherError> {
        let Some(mut profile) = state.profiles.get(profile_id).cloned() else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("profile '{profile_id}' not found"),
                false,
            ));
        };

        let orig_has_nodes = !profile.nodes.is_empty();
        // Shadowrocket architecture: if the target profile is a rules-only `.conf` (0 nodes),
        // merge nodes & proxy groups from the user's active node subscription so proxying
        // never silently drops to DIRECT.
        if profile.nodes.is_empty() {
            let donor = state
                .active_profile_id
                .as_deref()
                .and_then(|id| state.profiles.get(id))
                .filter(|p| !p.nodes.is_empty())
                .or_else(|| state.profiles.values().find(|p| !p.nodes.is_empty()));
            if let Some(donor) = donor {
                profile.nodes = donor.nodes.clone();
                if profile.groups.is_empty() {
                    profile.groups = donor.groups.clone();
                }
            }
        }
        ensure_default_group(&mut profile);

        // Merge `[Proxy Group]` definitions and `[General]` DNS from active `.conf` (if distinct).
        if let Some(cfg_id) = state.active_config_id.as_deref()
            && cfg_id != profile_id
            && let Some(cfg_profile) = state.profiles.get(cfg_id)
        {
            let cfg_dns = &cfg_profile.dns;
            if !cfg_dns.direct_servers.is_empty() {
                profile.dns.direct_servers = cfg_dns.direct_servers.clone();
            }
            // M4.10: the active config's DNS section wins over the node
            // subscription's (config entries first, first match wins).
            if !cfg_dns.proxy_servers.is_empty() {
                profile.dns.proxy_servers = cfg_dns.proxy_servers.clone();
            }
            if cfg_dns.fake_ip_range.is_some() {
                profile.dns.fake_ip_range = cfg_dns.fake_ip_range.clone();
            }
            prepend_dns(&mut profile.dns.hosts, &cfg_dns.hosts);
            prepend_dns(
                &mut profile.dns.nameserver_policy,
                &cfg_dns.nameserver_policy,
            );
            prepend_dns(&mut profile.dns.fake_ip_filter, &cfg_dns.fake_ip_filter);
            for cfg_grp in &cfg_profile.groups {
                if !profile
                    .groups
                    .iter()
                    .any(|g| g.name.eq_ignore_ascii_case(&cfg_grp.name))
                {
                    let mut merged_grp = cfg_grp.clone();
                    if merged_grp.members.is_empty() {
                        merged_grp.members =
                            match_region_nodes_for_group(&merged_grp.name, &profile.nodes);
                    }
                    profile.groups.push(merged_grp);
                }
            }
        }
        // Populate any empty regional groups on the profile itself (e.g. `香港节点 = url-test`).
        let nodes_snapshot = profile.nodes.clone();
        for grp in &mut profile.groups {
            if grp.members.is_empty() && !nodes_snapshot.is_empty() {
                grp.members = match_region_nodes_for_group(&grp.name, &nodes_snapshot);
            }
        }

        // Smart group upgrades and site pins (M4.12, ADR-0017).
        if let Some(store) = &state.storage {
            crate::smart_config::apply(store, &mut profile);
        }

        // Synthesize dedicated 1-node groups for per-domain pinned nodes (PRD Phase P2).
        let mut pin_rules: Vec<SourceRule> = Vec::new();
        if let Some(store) = &state.storage {
            for pin in crate::smart_explain::load_domain_pins(store) {
                if let Some(node) = profile
                    .nodes
                    .iter()
                    .find(|n| n.name.eq_ignore_ascii_case(&pin.node_name) || n.id == pin.node_name)
                {
                    let grp_name = format!("__pin_{}", node.id);
                    if !profile.groups.iter().any(|g| g.name == grp_name) {
                        profile.groups.push(aether_ir::IrGroup {
                            id: grp_name.clone(),
                            name: grp_name.clone(),
                            strategy: RtGroupStrategy::Manual,
                            members: vec![GroupMember::Node(node.id.clone())],
                            test_url: None,
                            interval_secs: None,
                            smart: None,
                        });
                    }
                    pin_rules.push(SourceRule::DomainSuffix {
                        suffix: pin.domain,
                        target: grp_name,
                    });
                }
            }
        }

        // M4.10: the user's own hosts (Settings) come first; a Fake-IP range
        // set in Settings beats the profile's (ADR-0016).
        if let Some(store) = &state.storage {
            let mut user_hosts: Vec<aether_runtime::RuntimeHostEntry> = store
                .list_host_mappings()
                .map_err(map_storage_err)?
                .into_iter()
                .map(|(pattern, ip)| aether_runtime::RuntimeHostEntry { pattern, ip })
                .collect();
            user_hosts.append(&mut profile.dns.hosts);
            profile.dns.hosts = user_hosts;
            if let Some(range) = store
                .get_setting(FAKE_IP_RANGE_SETTING)
                .map_err(map_storage_err)?
                .filter(|r| !r.trim().is_empty())
            {
                profile.dns.fake_ip_range = Some(range);
            }
        }

        Ok((profile, pin_rules, orig_has_nodes))
    }

    /// The ordered, source-tagged rule list for `profile` (the effective
    /// profile of `profile_id`), as compiled into `rules.arule`.
    /// `extra_rules` are previewed user rules placed after the stored ones
    /// (M4.13 preview of an AI change).
    pub fn build_tagged_rules(
        state: &ControlPlaneState,
        profile: &ProfileIR,
        profile_id: &str,
        pin_rules: Vec<SourceRule>,
        groups: &[String],
        extra_rules: &[SourceRule],
    ) -> Result<Vec<crate::rule_debug::TaggedRule>, AetherError> {
        // One ordered, source-tagged list: compiled into `rules.arule` here and
        // kept as this generation's rule table, so the simulator, the audit and
        // the decision chain all see exactly what the data plane matches
        // (M4.8, ADR-0015). Priority in the data plane = index in this list.
        let tag =
            |source: &'static str, rule: SourceRule| crate::rule_debug::TaggedRule { source, rule };
        let tagged_rules: Vec<crate::rule_debug::TaggedRule> = match state.routing_mode {
            RoutingMode::Direct => vec![tag(
                "直连模式",
                SourceRule::Final {
                    target: "DIRECT".to_string(),
                },
            )],
            RoutingMode::Global => {
                let global_target = groups
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "DIRECT".to_string());
                vec![tag(
                    "全局模式",
                    SourceRule::Final {
                        target: global_target,
                    },
                )]
            }
            RoutingMode::Rule => {
                // Prepend per-domain pinned node rules, user override rules & enabled modules
                // ahead of active `.conf` rules and subscription rules (SPEC §5.2 & §5.8).
                let mut rules: Vec<crate::rule_debug::TaggedRule> =
                    pin_rules.into_iter().map(|r| tag("固定节点", r)).collect();
                if let Some(store) = &state.storage {
                    let overrides = store.list_user_override_rules().map_err(map_storage_err)?;
                    for ov in overrides {
                        if let Some(sr) = user_override_to_source_rule(&ov) {
                            rules.push(tag("用户规则", sr));
                        }
                    }
                    rules.extend(extra_rules.iter().cloned().map(|r| tag("待应用的修改", r)));
                    rules.extend(
                        collect_enabled_module_rules(store)?
                            .into_iter()
                            .map(|r| tag("模块", r)),
                    );
                }
                if let Some(cfg_id) = state.active_config_id.as_deref()
                    && cfg_id != profile_id
                    && let Some(cfg_profile) = state.profiles.get(cfg_id)
                {
                    rules.extend(
                        cfg_profile
                            .rules
                            .iter()
                            .map(|r| tag("配置文件", ir_rule_to_source(r))),
                    );
                }
                rules.extend(
                    profile
                        .rules
                        .iter()
                        .map(|r| tag("订阅规则", ir_rule_to_source(r))),
                );
                let has_final = rules
                    .iter()
                    .any(|r| matches!(r.rule, SourceRule::Final { .. }));
                if !has_final && let Some(default_group) = groups.first() {
                    rules.push(tag(
                        "自动补全",
                        SourceRule::Final {
                            target: default_group.clone(),
                        },
                    ));
                }
                rules
            }
        };
        Ok(tagged_rules)
    }

    /// Compiles a tagged rule list the way the data plane receives it
    /// (cached RULE-SETs hydrated, GEO expanded).
    pub fn compile_tagged_rules(
        state: &mut ControlPlaneState,
        tagged_rules: &[crate::rule_debug::TaggedRule],
        groups: Vec<String>,
        generation: u64,
    ) -> Result<(aether_rules::CompileOutput, u32), AetherError> {
        let source_rules: Vec<SourceRule> = tagged_rules.iter().map(|t| t.rule.clone()).collect();

        // Hydrate any cached `RULE-SET` entries from SQLite for URLs/names referenced by rules.
        if let Some(store) = &state.storage {
            for r in &source_rules {
                if let SourceRule::RuleSet { name, .. } = r
                    && !state.rule_sets.contains_key(name)
                    && let Ok(Some(body)) = store.get_setting(&format!("ruleset:{name}"))
                {
                    let parsed = parse_ruleset_text(&body);
                    if !parsed.is_empty() {
                        state.rule_sets.insert(name.clone(), parsed);
                    }
                }
            }
        }
        let rule_count = source_rules.len() as u32;

        // Expand GEOIP / GEOSITE / IP-ASN from the user's downloaded databases (Q1 (a)).
        let geo = crate::geo_data::expansions(
            state.geo_dir.as_deref(),
            &mut state.geo_cache,
            &source_rules,
            &state.rule_sets,
        );

        let compiled_rules = compile_rules(
            &source_rules,
            &CompileOptions {
                generation,
                groups,
                rule_sets: state.rule_sets.clone(),
                geoip: geo.geoip,
                geosite: geo.geosite,
                asn: geo.asn,
            },
        )
        .map_err(|e| AetherError::new(ErrorCode::CompileFailed, e.to_string(), false))?;

        Ok((compiled_rules, rule_count))
    }

    pub fn compile_and_activate(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        profile_id: &str,
    ) -> Result<CompileSummary, AetherError> {
        // Taken first so a failed compile never leaves a stale reason behind.
        let reason = state
            .version_reason
            .take()
            .unwrap_or(crate::guard::VersionReason::Other);
        // M4.15 T7: rows a restore put back into the M4.5 table move first.
        migrate_legacy_rewrite(state)?;
        let (profile, pin_rules, orig_has_nodes) = build_effective_profile(state, profile_id)?;

        let start = Instant::now();
        let disk_max = scan_max_generation(shared_dir);
        let generation = state.next_generation.max(disk_max).saturating_add(1);

        let mut runtime_profile =
            aether_ir::to_runtime_profile(&profile, generation).map_err(map_ir_err)?;
        let mut script_bodies: Vec<Vec<u8>> = Vec::new();
        if let Some(store) = &state.storage {
            // ADR-0019: per-network overrides travel with the generation.
            runtime_profile.network_policies =
                crate::network_policy::compile(&profile, &crate::network_policy::load(store));
            // M4.15 T15: module `[Host]` mappings merge into runtime DNS hosts.
            for (host, val) in crate::modules::collect_enabled_hosts(store) {
                if val.parse::<std::net::IpAddr>().is_ok()
                    && !runtime_profile
                        .dns
                        .hosts
                        .iter()
                        .any(|h| h.pattern.eq_ignore_ascii_case(&host))
                {
                    runtime_profile
                        .dns
                        .hosts
                        .push(aether_runtime::RuntimeHostEntry {
                            pattern: host,
                            ip: val,
                        });
                }
            }
            // M4.15 T10 / T15: script entries of enabled modules, profile, and
            // active config, with bodies already in storage.
            let (script_http, bodies, _script_warnings) =
                crate::scripts::engine_config(store, crate::scripts::collect(state, profile_id));
            script_bodies = bodies;
            // M4.15 T16: HTTP rewrite rules & MITM from the active config / profile.
            let mut config_http: Option<aether_runtime::HttpEngineConfig> = None;
            let mut doc_ids = vec![profile_id];
            if let Some(cfg_id) = state.active_config_id.as_deref()
                && cfg_id != profile_id
            {
                doc_ids.insert(0, cfg_id);
            }
            for doc_id in doc_ids {
                if let Ok(Some(sub)) = store.load_subscription(doc_id)
                    && let Some(flavor) = aether_ir::http_flavor_of(&sub.raw_content)
                {
                    let mut ir_http =
                        aether_ir::http::parse_http_sections(&sub.raw_content, flavor);
                    ir_http.scripts.clear();
                    if !ir_http.is_empty() {
                        let (cfg_opt, _w) = aether_ir::http::to_http_engine_config(
                            &ir_http,
                            &format!("配置：{}", sub.name),
                            &|_| None,
                        );
                        config_http = crate::http_rules::merge_config(config_http, cfg_opt);
                    }
                }
            }
            // M4.15 T15: enabled modules' HTTP rules + MITM hostnames (in list order).
            let (mod_http, mod_bodies) = crate::modules::build_enabled_http_config(store)?;
            script_bodies.extend(mod_bodies);
            let profile_http = crate::http_rules::merge_config(
                crate::http_rules::merge_config(runtime_profile.http.take(), config_http),
                script_http,
            );
            let mod_and_profile = crate::http_rules::merge_config(mod_http, profile_http);
            // M4.15 T7 / T15 / T16: user HTTP rules → enabled modules → active config.
            runtime_profile.http = crate::http_rules::merge_config(
                crate::http_rules::build_config(store)?,
                mod_and_profile,
            );
            // M4.16 T7: Fuse device mesh runtime config (None when disabled; never includes private key).
            runtime_profile.fuse = crate::fuse_store::build_runtime_config(store)?;
        }
        let mut effective_pin_rules = pin_rules;
        if let Some(ref fuse_cfg) = runtime_profile.fuse {
            for peer in &fuse_cfg.peers {
                let target = aether_ir::fuse::format_fuse_target(&peer.device_id);
                if !runtime_profile.groups.iter().any(|g| g.name == target) {
                    runtime_profile.groups.push(aether_runtime::RuntimeGroup {
                        id: target.clone(),
                        name: target.clone(),
                        strategy: aether_runtime::GroupStrategy::Manual,
                        members: vec![aether_runtime::GroupMember::Node(target.clone())],
                        test_url: None,
                        interval_secs: None,
                        smart: None,
                    });
                }
                let domain = format!("{}.fuse", peer.device_id);
                effective_pin_rules.push(SourceRule::DomainExact {
                    domain: domain.clone(),
                    target: target.clone(),
                });
                effective_pin_rules.push(SourceRule::DomainSuffix {
                    suffix: domain,
                    target: target.clone(),
                });
                let vip = std::net::Ipv4Addr::from(peer.virtual_ip);
                effective_pin_rules.push(SourceRule::IpCidr {
                    cidr: format!("{vip}/32"),
                    target,
                    no_resolve: true,
                });
            }
        }
        let runtime_bytes = aether_runtime::encode_runtime_profile(&runtime_profile)
            .map_err(|e| AetherError::new(ErrorCode::CompileFailed, e.to_string(), false))?;

        let groups: Vec<String> = runtime_profile
            .groups
            .iter()
            .map(|g| g.name.clone())
            .collect();
        let tagged_rules = build_tagged_rules(
            state,
            &profile,
            profile_id,
            effective_pin_rules,
            &groups,
            &[],
        )?;
        let (compiled_rules, rule_count) =
            compile_tagged_rules(state, &tagged_rules, groups, generation)?;

        // Schema 5: user rules keep Map Local bodies inline; script bodies
        // travel as `scripts/<sha256>.js` (module data arrives in T15).
        let gen_files: Vec<&[u8]> = script_bodies.iter().map(Vec::as_slice).collect();
        publish_generation(
            shared_dir,
            generation,
            &runtime_bytes,
            &compiled_rules.bytes,
            runtime_profile.http.as_ref(),
            &gen_files,
        )?;
        if runtime_profile.fuse.is_some()
            && let Some(store) = state.storage.as_ref()
        {
            let _ = crate::fuse_store::publish_endpoints_file(store, Path::new(shared_dir));
        }

        state.next_generation = generation;
        if let Ok(mut tables) = state.rule_tables.lock() {
            tables.push_back(RuleTable {
                generation,
                rules: Arc::new(tagged_rules),
            });
            while tables.len() > RULE_TABLE_HISTORY {
                let _ = tables.pop_front();
            }
        }
        if orig_has_nodes || state.active_profile_id.is_none() {
            state.active_profile_id = Some(profile_id.to_string());
        }

        // Best-effort notify running data plane to hot-reload (SPEC §5.7).
        let _ = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::ReloadRuntime { generation },
        );

        crate::guard::record_version(state, reason);

        let compile_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
        let warnings = compiled_rules
            .warnings
            .into_iter()
            .map(|w| CompileWarning {
                rule_index: w.rule_index,
                code: map_compile_warn_code(w.code),
                detail: w.detail,
            })
            .collect();

        let summary = CompileSummary {
            generation,
            runtime_bytes: runtime_bytes.len() as u64,
            rule_blob_bytes: compiled_rules.bytes.len() as u64,
            rule_count,
            compile_ms,
            warnings,
        };
        state.last_compile = Some(summary.clone());
        Ok(summary)
    }

    pub fn select_node(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        group_id: String,
        node_id: String,
    ) -> Result<(), AetherError> {
        if group_id.is_empty() || node_id.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "group_id and node_id must not be empty",
                false,
            ));
        }
        state.selections.insert(group_id.clone(), node_id.clone());
        if let Some(store) = &state.storage {
            store
                .set_selection(&group_id, &node_id, now_ms())
                .map_err(map_storage_err)?;
        }
        crate::guard::record_version(state, crate::guard::VersionReason::Selection);
        write_selection_state(state, shared_dir)?;

        let _ = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::SelectNode { group_id, node_id },
        );
        Ok(())
    }

    /// Publishes the current selections to `shared/state/selection.bin`
    /// (write-temp + rename).
    pub fn write_selection_state(
        state: &ControlPlaneState,
        shared_dir: &str,
    ) -> Result<(), AetherError> {
        let sel = aether_runtime::SelectionState {
            generation: state.next_generation,
            selections: state
                .selections
                .iter()
                .map(|(g, n)| (g.clone(), n.clone()))
                .collect(),
        };
        let bytes = aether_runtime::encode_selection_state(&sel)
            .map_err(|e| AetherError::new(ErrorCode::StorageError, e.to_string(), true))?;

        let state_dir = Path::new(shared_dir).join("state");
        std::fs::create_dir_all(&state_dir).map_err(map_io_err)?;
        let tmp_path = state_dir.join("selection.bin.tmp");
        let final_path = state_dir.join("selection.bin");
        write_and_sync(&tmp_path, &bytes)?;
        if final_path.exists() {
            let _ = std::fs::remove_file(&final_path);
        }
        std::fs::rename(&tmp_path, &final_path).map_err(map_io_err)?;
        Ok(())
    }

    /// Rebuilds the in-memory state from storage (after a restore wrote the
    /// inputs back), keeping runtime-only parts such as telemetry
    /// subscribers, the decision-chain tables and the generation counter.
    fn reload_from_storage(
        state: &mut ControlPlaneState,
        shared_dir: &str,
    ) -> Result<(), AetherError> {
        state.profiles.clear();
        state.subscription_views.clear();
        state.active_profile_id = None;
        state.active_config_id = None;
        state.routing_mode = RoutingMode::default();
        state.rule_sets.clear();
        state.geo_cache = Default::default();
        state.selections = match &state.storage {
            Some(store) => store.list_selections().map_err(map_storage_err)?,
            None => HashMap::new(),
        };
        hydrate_from_storage(state, shared_dir)
    }

    /// Restores config version `id` without network: inputs are written
    /// back, the state is rebuilt, and a new generation is compiled and
    /// published (published generations are never touched).
    pub fn restore_config_version(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        id: &str,
    ) -> Result<crate::RestoreResult, AetherError> {
        crate::guard::write_back_version(state, id)?;
        // An older version may hold M4.5 rows; move them before anything reads.
        migrate_legacy_rewrite(state)?;
        reload_from_storage(state, shared_dir)?;
        write_inbound_conf(state, shared_dir)?;
        write_selection_state(state, shared_dir)?;
        let Some(pid) = state
            .active_profile_id
            .clone()
            .or_else(|| state.active_config_id.clone())
        else {
            crate::guard::record_version(state, crate::guard::VersionReason::Restore);
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "这一版没有任何订阅或配置，已恢复但无法生效",
                false,
            ));
        };
        state.version_reason = Some(crate::guard::VersionReason::Restore);
        let summary = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        let report = crate::guard::check_protected(state)?;
        Ok(crate::RestoreResult { summary, report })
    }

    /// Applies held update `id` (M4.13). Refused when the version in
    /// effect changed since the preview, or when it is blocked and
    /// `override_block` is false (Q19 (a): the UI asks twice).
    pub fn apply_pending_update(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        id: &str,
        override_block: bool,
    ) -> Result<CompileSummary, AetherError> {
        use crate::guard::PendingChange;
        let change = crate::guard::pending_change(state, id, override_block)?;
        state.last_compile = None;
        state.guard_bypass = true;
        let result: Result<(), AetherError> = match change {
            PendingChange::Subscription {
                existing_profile_id,
                url,
                name_override,
                user_agent,
                body,
                suggested_name,
                upload_bytes,
                download_bytes,
                total_bytes,
                expire_unix,
                options,
            } => {
                let opts = options.as_deref().map(decode_sub_options);
                save_fetched_subscription_with_options(
                    state,
                    shared_dir,
                    ipc_endpoint,
                    existing_profile_id.as_deref(),
                    &url,
                    name_override.as_deref(),
                    user_agent.as_deref(),
                    crate::sub_fetch::FetchedSubscription {
                        body,
                        user_info: crate::sub_fetch::SubscriptionUserInfo {
                            upload_bytes,
                            download_bytes,
                            total_bytes,
                            expire_unix,
                        },
                        suggested_name,
                    },
                    opts.as_ref(),
                )
                .map(|_| ())
            }
            PendingChange::ConfigRaw { profile_id, raw } => {
                save_config_raw_content(state, shared_dir, ipc_endpoint, &profile_id, raw)
                    .map(|_| ())
            }
            PendingChange::ActivateConfig { profile_id } => {
                activate_config_file(state, shared_dir, ipc_endpoint, &profile_id).map(|_| ())
            }
            PendingChange::AiRules { rules } => {
                apply_ai_rule_proposal(state, shared_dir, ipc_endpoint, &rules).map(|_| ())
            }
            PendingChange::ModuleUpdate {
                module_id,
                raw_content,
                format,
                dep_hashes_json,
            } => crate::modules::apply_module_content(
                state,
                shared_dir,
                ipc_endpoint,
                &module_id,
                raw_content,
                format,
                dep_hashes_json,
            ),
        };
        state.guard_bypass = false;
        result?;
        let _ = crate::guard::discard_pending(state, id);
        state.last_compile.clone().ok_or_else(|| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                "已应用，但没有可编译的订阅或配置",
                false,
            )
        })
    }

    pub fn subscribe_telemetry(
        state: &mut ControlPlaneState,
        ipc_endpoint: &str,
        sink: Box<dyn super::TelemetrySink>,
    ) -> Result<u64, AetherError> {
        state.next_sub_token = state.next_sub_token.saturating_add(1);
        let token = state.next_sub_token;
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let ep = ipc_endpoint.to_string();
        let recent_conns = Arc::clone(&state.recent_connections);
        let rule_tables = Arc::clone(&state.rule_tables);

        std::thread::Builder::new()
            .name(format!("aether-ipc-sub-{token}"))
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    sink.on_disconnected("failed to build telemetry runtime".to_string());
                    return;
                };
                rt.block_on(async move {
                    let client = match aether_ipc::client::IpcClient::connect(&ep).await {
                        Ok(c) => c,
                        Err(e) => {
                            sink.on_disconnected(e.to_string());
                            return;
                        }
                    };
                    if let Err(e) = client
                        .request(
                            aether_ipc::IpcRequest::SubscribeTelemetry {
                                include_connections: true,
                                snapshot_limit: aether_ipc::SNAPSHOT_LIMIT_MAX,
                            },
                            std::time::Duration::from_secs(3),
                        )
                        .await
                    {
                        sink.on_disconnected(e.to_string());
                        return;
                    }
                    let Some(mut rx) = client.take_event_receiver() else {
                        return;
                    };
                    loop {
                        tokio::select! {
                            _ = &mut stop_rx => {
                                let _ = client
                                    .request(
                                        aether_ipc::IpcRequest::UnsubscribeTelemetry,
                                        std::time::Duration::from_secs(1),
                                    )
                                    .await;
                                break;
                            }
                            maybe_ev = rx.recv() => {
                                match maybe_ev {
                                    Some(aether_ipc::IpcEvent::TrafficTick {
                                        timestamp_ms,
                                        upload_bps,
                                        download_bps,
                                        total_upload_bytes,
                                        total_download_bytes,
                                        active_connections,
                                        memory_footprint_bytes,
                                        active_group_score,
                                    }) => {
                                        sink.on_traffic_tick(super::TrafficTick {
                                            timestamp_ms,
                                            upload_bps,
                                            download_bps,
                                            total_upload_bytes,
                                            total_download_bytes,
                                            active_connections,
                                            memory_footprint_bytes,
                                            active_group_score,
                                        });
                                    }
                                    Some(aether_ipc::IpcEvent::ConnectionBatch { generation, events }) => {
                                        let mapped = events
                                            .into_iter()
                                            .map(|c| map_ipc_summary(&rule_tables, generation, c))
                                            .collect::<Vec<_>>();
                                        if let Ok(mut cache) = recent_conns.lock() {
                                            if cache.len() > 500 {
                                                cache.clear();
                                            }
                                            for item in &mapped {
                                                cache.insert(item.conn_id, item.clone());
                                            }
                                        }
                                        sink.on_connections(mapped);
                                    }
                                    Some(aether_ipc::IpcEvent::MemoryWarning { level, footprint_bytes }) => {
                                        let mapped = match level {
                                            aether_ipc::PressureLevel::Normal => super::MemoryPressureLevel::Normal,
                                            aether_ipc::PressureLevel::Warning => super::MemoryPressureLevel::Warning,
                                            aether_ipc::PressureLevel::Critical => super::MemoryPressureLevel::Critical,
                                        };
                                        sink.on_memory_warning(mapped, footprint_bytes);
                                    }
                                    None => {
                                        sink.on_disconnected("IPC stream closed".to_string());
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            })
            .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

        state.subscriptions.insert(token, stop_tx);
        Ok(token)
    }

    pub fn unsubscribe_telemetry(state: &mut ControlPlaneState, token: u64) {
        if let Some(stop_tx) = state.subscriptions.remove(&token) {
            let _ = stop_tx.send(());
        }
    }

    pub(crate) fn send_ipc_oneshot(
        endpoint: &str,
        req: aether_ipc::IpcRequest,
    ) -> Result<aether_ipc::IpcResponse, AetherError> {
        let ep = endpoint.to_string();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
            rt.block_on(async move {
                let client = aether_ipc::client::IpcClient::connect(&ep)
                    .await
                    .map_err(|e| {
                        AetherError::new(ErrorCode::IpcDisconnected, e.to_string(), true)
                    })?;
                client
                    .request(req, std::time::Duration::from_secs(2))
                    .await
                    .map_err(|e| match e {
                        aether_ipc::client::IpcClientError::ProtocolMismatch { .. } => {
                            AetherError::new(ErrorCode::IpcProtocolMismatch, e.to_string(), false)
                        }
                        aether_ipc::client::IpcClientError::Timeout => {
                            AetherError::new(ErrorCode::IpcTimeout, e.to_string(), true)
                        }
                        // The tunnel answered with an error, so it is running:
                        // do not report it as disconnected (M4.15 phone check).
                        aether_ipc::client::IpcClientError::Remote { .. } => {
                            AetherError::new(ErrorCode::InternalError, e.to_string(), true)
                        }
                        _ => AetherError::new(ErrorCode::IpcDisconnected, e.to_string(), true),
                    })
            })
        });
        handle
            .join()
            .map_err(|_| AetherError::new(ErrorCode::InternalError, "IPC thread panicked", true))?
    }

    /// Atomic publish per SPEC §5.7: write into `gen-<N>.tmp/`, fsync, rename to
    /// `gen-<N>/`, write `current.tmp`, fsync, rename to `current`.
    ///
    /// Schema 5 (ADR-0024): every file `http` references is written into
    /// `scripts/` / `http/` inside the temp directory before the rename; a
    /// reference with no matching body in `gen_files` refuses the publish and
    /// leaves the current generation alone.
    pub(crate) fn publish_generation(
        shared_dir: &str,
        generation: u64,
        runtime_bytes: &[u8],
        rule_bytes: &[u8],
        http: Option<&aether_runtime::HttpEngineConfig>,
        gen_files: &[&[u8]],
    ) -> Result<(), AetherError> {
        let extra = crate::gen_files::resolve(http, gen_files)?;
        let base = Path::new(shared_dir);
        std::fs::create_dir_all(base).map_err(map_io_err)?;

        let gen_name = format!("gen-{generation:06}");
        let tmp_dir = base.join(format!("{gen_name}.tmp"));
        let final_dir = base.join(&gen_name);

        if tmp_dir.exists() {
            std::fs::remove_dir_all(&tmp_dir).map_err(map_io_err)?;
        }
        std::fs::create_dir_all(&tmp_dir).map_err(map_io_err)?;

        write_and_sync(&tmp_dir.join("runtime.bin"), runtime_bytes)?;
        write_and_sync(&tmp_dir.join("rules.arule"), rule_bytes)?;
        for (rel, body) in &extra {
            let path = tmp_dir.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(map_io_err)?;
            }
            write_and_sync(&path, body)?;
        }
        for sub in ["scripts", "http"] {
            let dir = tmp_dir.join(sub);
            if dir.is_dir() {
                sync_dir(&dir)?;
            }
        }
        sync_dir(&tmp_dir)?;

        std::fs::rename(&tmp_dir, &final_dir).map_err(map_io_err)?;

        let current_tmp = base.join("current.tmp");
        let current_path = base.join("current");
        write_and_sync(&current_tmp, format!("{gen_name}\n").as_bytes())?;
        // On Windows, rename fails if target exists; remove old pointer file before rename if needed.
        if current_path.exists() {
            let _ = std::fs::remove_file(&current_path);
        }
        std::fs::rename(&current_tmp, &current_path).map_err(map_io_err)?;
        Ok(())
    }

    /// Flushes a directory's entries where the platform allows opening a
    /// directory (Unix); elsewhere this is a no-op.
    fn sync_dir(dir: &Path) -> Result<(), AetherError> {
        #[cfg(unix)]
        {
            File::open(dir)
                .and_then(|f| f.sync_all())
                .map_err(map_io_err)?;
        }
        #[cfg(not(unix))]
        let _ = dir;
        Ok(())
    }

    fn write_and_sync(path: &Path, data: &[u8]) -> Result<(), AetherError> {
        let mut f = File::create(path).map_err(map_io_err)?;
        f.write_all(data).map_err(map_io_err)?;
        f.sync_all().map_err(map_io_err)?;
        Ok(())
    }

    fn map_io_err(e: std::io::Error) -> AetherError {
        AetherError::new(
            ErrorCode::StorageError,
            format!("publish I/O error: {e}"),
            true,
        )
    }

    pub(crate) fn map_ir_err(err: IrError) -> AetherError {
        match err {
            IrError::ParseFailed(msg) => AetherError::new(ErrorCode::ParseFailed, msg, false),
            IrError::CircularDetour { cycle } => AetherError::new(
                ErrorCode::CircularDetour,
                format!("circular detour: {cycle}"),
                false,
            ),
            IrError::RuntimeEncode(msg) => AetherError::new(ErrorCode::CompileFailed, msg, false),
            IrError::DeadGroupCycle { cycle } => AetherError::new(
                ErrorCode::CompileFailed,
                format!("策略组互相引用且没有可用出口：{cycle}"),
                false,
            ),
        }
    }

    fn map_protocol(p: ProtocolKind) -> ProxyProtocol {
        match p {
            ProtocolKind::Vless => ProxyProtocol::Vless,
            ProtocolKind::Vmess => ProxyProtocol::Vmess,
            ProtocolKind::Trojan => ProxyProtocol::Trojan,
            ProtocolKind::Shadowsocks => ProxyProtocol::Shadowsocks,
            ProtocolKind::Hysteria2 => ProxyProtocol::Hysteria2,
            ProtocolKind::Tuic => ProxyProtocol::Tuic,
            ProtocolKind::WireGuard => ProxyProtocol::WireGuard,
            ProtocolKind::Socks5 => ProxyProtocol::Socks5,
            ProtocolKind::Http => ProxyProtocol::Http,
            ProtocolKind::AnyTls => ProxyProtocol::AnyTls,
        }
    }

    fn map_strategy(s: RtGroupStrategy) -> GroupStrategy {
        match s {
            RtGroupStrategy::Manual => GroupStrategy::Manual,
            RtGroupStrategy::SmartAuto => GroupStrategy::SmartAuto,
            RtGroupStrategy::Fallback => GroupStrategy::Fallback,
            RtGroupStrategy::LoadBalance => GroupStrategy::LoadBalance,
        }
    }

    fn builtin_name(b: BuiltInTarget) -> &'static str {
        match b {
            BuiltInTarget::Direct => "DIRECT",
            BuiltInTarget::Reject => "REJECT",
            BuiltInTarget::RejectDrop => "REJECT-DROP",
            BuiltInTarget::Dns => "DNS",
        }
    }

    fn rule_target_to_string(t: &RuleTarget) -> String {
        match t {
            RuleTarget::BuiltIn(b) => builtin_name(*b).to_string(),
            RuleTarget::GroupOrNode(s) => s.clone(),
        }
    }

    fn ir_rule_to_source(rule: &IrRule) -> SourceRule {
        match rule {
            IrRule::DomainExact { domain, target } => SourceRule::DomainExact {
                domain: domain.clone(),
                target: rule_target_to_string(target),
            },
            IrRule::DomainSuffix { suffix, target } => SourceRule::DomainSuffix {
                suffix: suffix.clone(),
                target: rule_target_to_string(target),
            },
            IrRule::DomainKeyword { keyword, target } => SourceRule::DomainKeyword {
                keyword: keyword.clone(),
                target: rule_target_to_string(target),
            },
            IrRule::IpCidr {
                cidr,
                target,
                no_resolve,
            } => SourceRule::IpCidr {
                cidr: cidr.clone(),
                target: rule_target_to_string(target),
                no_resolve: *no_resolve,
            },
            IrRule::GeoIp {
                code,
                target,
                no_resolve,
            } => SourceRule::GeoIp {
                code: code.clone(),
                target: rule_target_to_string(target),
                no_resolve: *no_resolve,
            },
            IrRule::GeoSite { code, target } => SourceRule::GeoSite {
                code: code.clone(),
                target: rule_target_to_string(target),
            },
            IrRule::IpAsn {
                asn,
                target,
                no_resolve,
            } => SourceRule::IpAsn {
                asn: *asn,
                target: rule_target_to_string(target),
                no_resolve: *no_resolve,
            },
            IrRule::RuleSet { name, target } => SourceRule::RuleSet {
                name: name.clone(),
                target: rule_target_to_string(target),
            },
            IrRule::ProcessName { name, target } => SourceRule::Complex {
                expr: aether_rules::RuleExpr::ProcessName(name.clone()),
                target: rule_target_to_string(target),
            },
            IrRule::Final { target } => SourceRule::Final {
                target: rule_target_to_string(target),
            },
            IrRule::Unsupported { raw, .. } => SourceRule::Unsupported { raw: raw.clone() },
            IrRule::Complex { expr, target } => SourceRule::Complex {
                expr: ir_expr_to_rule_expr(expr),
                target: rule_target_to_string(target),
            },
        }
    }

    /// Maps an IR logical expression to the compiler's (ADR-0012).
    pub(crate) fn ir_expr_to_rule_expr(expr: &aether_ir::IrRuleExpr) -> aether_rules::RuleExpr {
        use aether_ir::{IrNetwork, IrRuleExpr as I};
        use aether_rules::{Network, RuleExpr as R};
        let all = |v: &[I]| v.iter().map(ir_expr_to_rule_expr).collect::<Vec<_>>();
        match expr {
            I::And(c) => R::And(all(c)),
            I::Or(c) => R::Or(all(c)),
            I::Not(e) => R::Not(Box::new(ir_expr_to_rule_expr(e))),
            I::Domain(d) => R::Domain(d.clone()),
            I::DomainSuffix(d) => R::DomainSuffix(d.clone()),
            I::DomainKeyword(k) => R::DomainKeyword(k.clone()),
            I::DomainRegex(r) => R::DomainRegex(r.clone()),
            I::IpCidr { cidr, no_resolve } => R::IpCidr {
                cidr: cidr.clone(),
                no_resolve: *no_resolve,
            },
            I::DstPort(p) => R::DstPort(p.clone()),
            I::Network(IrNetwork::Tcp) => R::Network(Network::Tcp),
            I::Network(IrNetwork::Udp) => R::Network(Network::Udp),
            I::ProcessName(p) => R::ProcessName(p.clone()),
            I::UserAgent(u) => R::UserAgent(u.clone()),
        }
    }

    fn map_parse_warn_code(c: IrWarnCode) -> ParseWarningCode {
        match c {
            IrWarnCode::UnknownScheme => ParseWarningCode::UnknownScheme,
            IrWarnCode::MissingField => ParseWarningCode::MissingField,
            IrWarnCode::InvalidPort => ParseWarningCode::InvalidPort,
            IrWarnCode::InvalidAddress => ParseWarningCode::InvalidAddress,
            IrWarnCode::InvalidBase64 => ParseWarningCode::InvalidBase64,
            IrWarnCode::InvalidJson => ParseWarningCode::InvalidJson,
            IrWarnCode::UnsupportedOption => ParseWarningCode::UnsupportedOption,
            IrWarnCode::DuplicateNode => ParseWarningCode::DuplicateNode,
            IrWarnCode::UnknownDetourTarget => ParseWarningCode::UnknownDetourTarget,
            IrWarnCode::UnknownGroupMember => ParseWarningCode::UnknownGroupMember,
            IrWarnCode::MalformedRule => ParseWarningCode::MalformedRule,
        }
    }

    fn rule_action_to_target(action: &RuleAction) -> String {
        match action {
            RuleAction::ProxyGroup { group_id } => group_id.clone(),
            RuleAction::Direct => "DIRECT".to_string(),
            RuleAction::Reject => "REJECT".to_string(),
            RuleAction::RejectDrop => "REJECT-DROP".to_string(),
        }
    }

    fn match_kind_to_str(kind: RuleMatchKind) -> &'static str {
        match kind {
            RuleMatchKind::DomainExact => "DomainExact",
            RuleMatchKind::DomainSuffix => "DomainSuffix",
            RuleMatchKind::DomainKeyword => "DomainKeyword",
            RuleMatchKind::IpCidr => "IpCidr",
            RuleMatchKind::ProcessName => "ProcessName",
        }
    }

    fn user_override_to_source_rule(ov: &UserOverrideRule) -> Option<SourceRule> {
        let target = ov.action_json.trim().trim_matches('"').to_string();
        match ov.match_kind.as_str() {
            "DomainExact" => Some(SourceRule::DomainExact {
                domain: ov.pattern.clone(),
                target,
            }),
            "DomainSuffix" => Some(SourceRule::DomainSuffix {
                suffix: ov.pattern.clone(),
                target,
            }),
            "DomainKeyword" => Some(SourceRule::DomainKeyword {
                keyword: ov.pattern.clone(),
                target,
            }),
            "IpCidr" => Some(SourceRule::IpCidr {
                cidr: ov.pattern.clone(),
                target,
                no_resolve: true,
            }),
            "ProcessName" => Some(SourceRule::Complex {
                expr: aether_rules::RuleExpr::ProcessName(ov.pattern.clone()),
                target,
            }),
            _ => None,
        }
    }

    pub fn create_rule_from_connection(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        conn_id: u64,
        match_kind: RuleMatchKind,
        action: RuleAction,
    ) -> Result<String, AetherError> {
        let Some(profile_id) = state.active_profile_id.clone() else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "no active profile to attach rule",
                false,
            ));
        };

        let cached_conn = state
            .recent_connections
            .lock()
            .ok()
            .and_then(|c| c.get(&conn_id).cloned());

        let pattern = match (match_kind, cached_conn) {
            (RuleMatchKind::IpCidr, Some(conn)) => {
                let ip = conn.dst_ip.unwrap_or_else(|| "198.18.0.1".to_string());
                if ip.contains('/') {
                    ip
                } else if ip.contains(':') {
                    format!("{ip}/128")
                } else {
                    format!("{ip}/32")
                }
            }
            (RuleMatchKind::IpCidr, None) => {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("connection {conn_id} not found in recent Inspector cache"),
                    false,
                ));
            }
            (_, Some(conn)) if !conn.host.is_empty() => conn.host,
            (_, _) => {
                // Allow deterministic rule creation when conn_id matches a known domain override
                // only if cached; otherwise reject unknown connection ID.
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("connection {conn_id} not found in recent Inspector cache"),
                    false,
                ));
            }
        };

        state.next_rule_seq = state.next_rule_seq.saturating_add(1);
        let rule_id = format!("user-rule-{}-{}", now_ms(), state.next_rule_seq);
        let target_str = rule_action_to_target(&action);
        let override_rule = UserOverrideRule {
            id: rule_id.clone(),
            created_at_ms: now_ms(),
            match_kind: match_kind_to_str(match_kind).to_string(),
            pattern,
            action_json: target_str,
        };

        if let Some(store) = &state.storage {
            store
                .insert_user_override_rule(&override_rule)
                .map_err(map_storage_err)?;
        }

        // Recompile (with user override prepended), publish atomically, and IPC hot-reload.
        state.version_reason = Some(crate::guard::VersionReason::Rules);
        let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &profile_id)?;
        Ok(rule_id)
    }

    pub fn trigger_health_probe(
        ipc_endpoint: &str,
        group_id: Option<String>,
    ) -> Result<(), AetherError> {
        send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::TriggerProbe { group_id },
        )
        .map(|_| ())
    }

    pub fn export_redacted_diagnostics(
        state: &ControlPlaneState,
        shared_dir: &str,
    ) -> Result<String, AetherError> {
        let user_rule_count = state
            .storage
            .as_ref()
            .and_then(|s| s.list_user_override_rules().ok())
            .map_or(0, |v| v.len());
        let recent_count = state
            .recent_connections
            .lock()
            .map(|m| m.len())
            .unwrap_or(0);
        let active_profile = state.active_profile_id.as_deref().unwrap_or("none");
        let node_count = state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id))
            .map_or(0, |p| p.nodes.len());

        let raw = format!(
            "Aether Diagnostics\nactive_profile={active_profile}\ngeneration={}\nshared_dir={shared_dir}\nnodes={node_count}\nuser_override_rules={user_rule_count}\nrecent_connections={recent_count}\nselections={:?}\n",
            state.next_generation, state.selections
        );
        Ok(LogRedactor::redact(&raw))
    }

    pub fn apply_subscription_options(profile: &mut ProfileIR, opts: &SubscriptionImportOptions) {
        if let Some(raw_filter) = opts.filter_pattern.as_deref() {
            let terms: Vec<&str> = raw_filter
                .split(['|', ',', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !terms.is_empty() {
                let includes: Vec<String> = terms
                    .iter()
                    .filter(|t| !t.starts_with('!'))
                    .map(|t| t.to_ascii_lowercase())
                    .collect();
                let excludes: Vec<String> = terms
                    .iter()
                    .filter_map(|t| t.strip_prefix('!'))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect();

                profile.nodes.retain(|node| {
                    let hay = node.name.to_ascii_lowercase();
                    let inc_ok =
                        includes.is_empty() || includes.iter().any(|kw| hay.contains(kw.as_str()));
                    let exc_ok = !excludes.iter().any(|kw| hay.contains(kw.as_str()));
                    inc_ok && exc_ok
                });
            }
        }

        if let Some(max_nodes) = opts.max_nodes
            && max_nodes > 0
            && profile.nodes.len() > max_nodes as usize
        {
            profile.nodes.truncate(max_nodes as usize);
        }

        if let Some(allow_insecure) = opts.allow_insecure {
            for node in &mut profile.nodes {
                if let Some(tls) = &mut node.tls {
                    tls.insecure = allow_insecure;
                }
            }
        }

        // Remove any dangling node references from groups after filtering/truncation.
        let valid_ids: std::collections::HashSet<&str> =
            profile.nodes.iter().map(|n| n.id.as_str()).collect();
        for group in &mut profile.groups {
            group.members.retain(|m| match m {
                GroupMember::Node(id) => valid_ids.contains(id.as_str()),
                GroupMember::Group(_) | GroupMember::BuiltIn(_) => true,
            });
        }
    }

    pub fn encode_sub_options(opts: &SubscriptionImportOptions) -> String {
        let mut lines = Vec::new();
        if let Some(m) = opts.max_nodes {
            lines.push(format!("max_nodes={m}"));
        }
        if let Some(f) = &opts.filter_pattern {
            lines.push(format!("filter={}", f.replace('\n', "|")));
        }
        if let Some(v) = opts.allow_insecure {
            lines.push(format!("allow_insecure={v}"));
        }
        if let Some(v) = opts.udp_relay {
            lines.push(format!("udp_relay={v}"));
        }
        if let Some(v) = opts.tcp_fast_open {
            lines.push(format!("tcp_fast_open={v}"));
        }
        lines.join("\n")
    }

    pub fn decode_sub_options(raw: &str) -> SubscriptionImportOptions {
        let mut opts = SubscriptionImportOptions::default();
        for line in raw.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k.trim() {
                "max_nodes" => opts.max_nodes = v.trim().parse::<u32>().ok(),
                "filter" if !v.trim().is_empty() => {
                    opts.filter_pattern = Some(v.trim().to_string())
                }
                "allow_insecure" => opts.allow_insecure = v.trim().parse::<bool>().ok(),
                "udp_relay" => opts.udp_relay = v.trim().parse::<bool>().ok(),
                "tcp_fast_open" => opts.tcp_fast_open = v.trim().parse::<bool>().ok(),
                _ => {}
            }
        }
        opts
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_fetched_subscription_with_options(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        existing_profile_id: Option<&str>,
        url: &str,
        name_override: Option<&str>,
        user_agent: Option<&str>,
        fetched: crate::sub_fetch::FetchedSubscription,
        options: Option<&SubscriptionImportOptions>,
    ) -> Result<SubscriptionView, AetherError> {
        let mut outcome = parse_source(state, &fetched.body).map_err(map_ir_err)?;
        if let Some(store) = &state.storage {
            crate::network_policy::merge_imported(store, &outcome.extras)?;
        }
        // M4.11: the same URL added again refreshes the existing subscription.
        let existing_profile_id =
            existing_profile_id.or_else(|| find_subscription_by_url(state, url));
        let profile_id = match existing_profile_id {
            Some(id) => id.to_string(),
            None => {
                state.next_profile_seq = state.next_profile_seq.saturating_add(1);
                format!("profile-{}", state.next_profile_seq)
            }
        };
        outcome.profile.profile_id = profile_id.clone();
        let parsed_nodes = outcome.profile.nodes.len();
        if let Some(opts) = options {
            apply_subscription_options(&mut outcome.profile, opts);
        }
        let filtered_out = parsed_nodes.saturating_sub(outcome.profile.nodes.len());
        // A refresh that brings back no usable node (empty list, error page,
        // only broken entries) never replaces a subscription that had nodes.
        let previous_node_count = state.profiles.get(&profile_id).map_or(0, |p| p.nodes.len());
        if outcome.profile.nodes.is_empty() && previous_node_count > 0 {
            let err = AetherError::new(
                ErrorCode::ParseFailed,
                format!(
                    "subscription update returned 0 usable nodes; kept the previous {previous_node_count}"
                ),
                true,
            );
            record_subscription_failure(state, &profile_id, &err);
            return Err(err);
        }
        let renamed_duplicates = make_node_names_unique(&mut outcome.profile);
        ensure_default_group(&mut outcome.profile);
        let previous_names: Vec<String> = state
            .profiles
            .get(&profile_id)
            .map(|p| p.nodes.iter().map(|n| n.name.clone()).collect())
            .unwrap_or_default();

        // M4.13: an update of an existing subscription is previewed against
        // the protected services first; block / unknown is held, not applied.
        if !state.guard_bypass && state.profiles.contains_key(&profile_id) {
            let candidate = outcome.profile.clone();
            let pid = profile_id.clone();
            let report = crate::guard::preview(state, &[], move |s| {
                s.profiles.insert(pid.clone(), candidate);
                s.active_profile_id = Some(pid);
            })?;
            if let Some(report) = report.filter(crate::guard::is_held) {
                let existing_view = state.subscription_views.get(&profile_id).cloned();
                let display_name = existing_view
                    .as_ref()
                    .map(|v| v.name.clone())
                    .or_else(|| name_override.map(str::to_string))
                    .unwrap_or_else(|| profile_id.clone());
                let change = crate::guard::PendingChange::Subscription {
                    existing_profile_id: Some(profile_id.clone()),
                    url: url.to_string(),
                    name_override: name_override.map(str::to_string),
                    user_agent: user_agent.map(str::to_string),
                    body: fetched.body.clone(),
                    suggested_name: fetched.suggested_name.clone(),
                    upload_bytes: fetched.user_info.upload_bytes,
                    download_bytes: fetched.user_info.download_bytes,
                    total_bytes: fetched.user_info.total_bytes,
                    expire_unix: fetched.user_info.expire_unix,
                    options: options.map(encode_sub_options),
                };
                let pending = crate::guard::hold(
                    state,
                    "subscription",
                    &format!("subscription:{profile_id}"),
                    &display_name,
                    report,
                    change,
                )?;
                let new_names: Vec<String> = outcome
                    .profile
                    .nodes
                    .iter()
                    .map(|n| n.name.clone())
                    .collect();
                let added: Vec<String> = new_names
                    .iter()
                    .filter(|n| !previous_names.contains(n))
                    .cloned()
                    .collect();
                let removed: Vec<String> = previous_names
                    .iter()
                    .filter(|n| !new_names.contains(n))
                    .cloned()
                    .collect();
                let report = SubscriptionUpdateReport {
                    profile_id: profile_id.clone(),
                    name: display_name,
                    updated_at_ms: now_ms().max(0) as u64,
                    error: None,
                    node_count: new_names.len() as u32,
                    added_total: added.len() as u32,
                    removed_total: removed.len() as u32,
                    added_nodes: added.into_iter().take(REPORT_NAME_LIMIT).collect(),
                    removed_nodes: removed.into_iter().take(REPORT_NAME_LIMIT).collect(),
                    duplicates_skipped: 0,
                    filtered_out: filtered_out as u32,
                    renamed_duplicates,
                    warnings: Vec::new(),
                    pending_update_id: Some(pending.id.clone()),
                };
                save_subscription_report(state, &report);
                if let Some(view) = existing_view {
                    return Ok(view);
                }
                return Err(crate::guard::held_error(&pending));
            }
        }
        state.version_reason = Some(crate::guard::VersionReason::Subscription);

        if let Some(store) = &state.storage
            && let Some(opts) = options
        {
            let encoded = encode_sub_options(opts);
            let _ = store.set_setting(&format!("sub_opts:{profile_id}"), &encoded);
        }

        let resolved_name = name_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or(fetched.suggested_name)
            .unwrap_or_else(|| {
                url.split("://")
                    .nth(1)
                    .and_then(|rest| rest.split('/').next())
                    .filter(|h| !h.is_empty())
                    .unwrap_or(&profile_id)
                    .to_string()
            });

        let updated_at_ms = now_ms();
        let node_count = outcome.profile.nodes.len() as u32;
        if let Some(store) = &state.storage {
            let meta_json = format!(
                r#"{{"profile_id":"{}","nodes":{},"groups":{},"rules":{}}}"#,
                profile_id,
                outcome.profile.nodes.len(),
                outcome.profile.groups.len(),
                outcome.profile.rules.len()
            );
            let stored = StoredSubscription {
                profile_id: profile_id.clone(),
                name: resolved_name.clone(),
                source_url: Some(url.to_string()),
                user_agent: user_agent.map(ToOwned::to_owned),
                updated_at_ms,
                ir_json: meta_json,
                raw_content: fetched.body,
                upload_bytes: fetched.user_info.upload_bytes,
                download_bytes: fetched.user_info.download_bytes,
                total_bytes: fetched.user_info.total_bytes,
                expire_unix: fetched.user_info.expire_unix.map(|v| v as i64),
            };
            store
                .save_subscription_full(&stored)
                .map_err(map_storage_err)?;
            store
                .set_setting("active_profile_id", &profile_id)
                .map_err(map_storage_err)?;
        }

        let view = SubscriptionView {
            profile_id: profile_id.clone(),
            name: resolved_name,
            source_url: Some(url.to_string()),
            node_count,
            updated_at_ms: updated_at_ms.max(0) as u64,
            upload_bytes: fetched.user_info.upload_bytes,
            download_bytes: fetched.user_info.download_bytes,
            total_bytes: fetched.user_info.total_bytes,
            expire_unix: fetched.user_info.expire_unix,
        };

        let new_names: Vec<String> = outcome
            .profile
            .nodes
            .iter()
            .map(|n| n.name.clone())
            .collect();
        let added: Vec<String> = new_names
            .iter()
            .filter(|n| !previous_names.contains(n))
            .cloned()
            .collect();
        let removed: Vec<String> = previous_names
            .iter()
            .filter(|n| !new_names.contains(n))
            .cloned()
            .collect();
        let duplicates_skipped = outcome
            .warnings
            .iter()
            .filter(|w| w.code == IrWarnCode::DuplicateNode)
            .count();
        let report = SubscriptionUpdateReport {
            profile_id: profile_id.clone(),
            name: view.name.clone(),
            updated_at_ms: view.updated_at_ms,
            error: None,
            node_count,
            added_total: added.len() as u32,
            removed_total: removed.len() as u32,
            added_nodes: added.into_iter().take(REPORT_NAME_LIMIT).collect(),
            removed_nodes: removed.into_iter().take(REPORT_NAME_LIMIT).collect(),
            duplicates_skipped: duplicates_skipped as u32,
            filtered_out: filtered_out as u32,
            renamed_duplicates,
            warnings: map_parse_warnings(std::mem::take(&mut outcome.warnings)),
            pending_update_id: None,
        };
        save_subscription_report(state, &report);

        state.profiles.insert(profile_id.clone(), outcome.profile);
        state
            .subscription_views
            .insert(profile_id.clone(), view.clone());
        state.active_profile_id = Some(profile_id.clone());

        // Automatically compile & activate so newly fetched / refreshed subscriptions take effect.
        let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &profile_id)?;
        Ok(view)
    }

    const REPORT_NAME_LIMIT: usize = 50;
    const AUTO_UPDATE_SETTING: &str = "subscription_auto_update_hours";
    /// Default automatic update interval (M4.11, provisional).
    const AUTO_UPDATE_DEFAULT_HOURS: u32 = 24;
    const AUTO_UPDATE_MAX_HOURS: u32 = 168;

    fn normalize_sub_url(url: &str) -> String {
        url.trim().trim_end_matches('/').to_string()
    }

    fn find_subscription_by_url<'a>(state: &'a ControlPlaneState, url: &str) -> Option<&'a str> {
        let want = normalize_sub_url(url);
        state
            .subscription_views
            .values()
            .find(|v| {
                v.source_url.as_deref().map(normalize_sub_url).as_deref() == Some(want.as_str())
            })
            .map(|v| v.profile_id.as_str())
    }

    /// Appends ` 2`, ` 3`, … to later nodes whose name is already taken.
    /// Node ids (what groups reference) are unchanged.
    fn make_node_names_unique(profile: &mut ProfileIR) -> u32 {
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut renamed = 0u32;
        for node in &mut profile.nodes {
            if seen.insert(node.name.clone()) {
                continue;
            }
            let mut n = 2u32;
            let mut candidate = format!("{} {n}", node.name);
            while seen.contains(&candidate) {
                n = n.saturating_add(1);
                candidate = format!("{} {n}", node.name);
            }
            seen.insert(candidate.clone());
            node.name = candidate;
            renamed = renamed.saturating_add(1);
        }
        renamed
    }

    fn map_parse_warnings(warnings: Vec<aether_ir::ParseWarning>) -> Vec<ParseWarning> {
        warnings
            .into_iter()
            .map(|w| ParseWarning {
                scope: match w.scope {
                    IrWarnScope::Node => WarningScope::Node,
                    IrWarnScope::Group => WarningScope::Group,
                    IrWarnScope::Rule => WarningScope::Rule,
                },
                index: w.index,
                raw_name: w.raw_name,
                code: map_parse_warn_code(w.code),
                detail: w.detail,
            })
            .collect()
    }

    pub fn save_subscription_report(state: &ControlPlaneState, report: &SubscriptionUpdateReport) {
        if let (Some(store), Ok(json)) = (&state.storage, serde_json::to_string(report)) {
            let _ = store.set_setting(&format!("sub_report:{}", report.profile_id), &json);
        }
    }

    pub fn get_subscription_report(
        state: &ControlPlaneState,
        profile_id: &str,
    ) -> Result<Option<SubscriptionUpdateReport>, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(None);
        };
        Ok(store
            .get_setting(&format!("sub_report:{profile_id}"))
            .map_err(map_storage_err)?
            .and_then(|raw| serde_json::from_str(&raw).ok()))
    }

    /// Records a failed update; the subscription keeps its previous nodes.
    pub fn record_subscription_failure(
        state: &ControlPlaneState,
        profile_id: &str,
        error: &AetherError,
    ) {
        let Some(view) = state.subscription_views.get(profile_id) else {
            return;
        };
        let report = SubscriptionUpdateReport {
            profile_id: profile_id.to_string(),
            name: view.name.clone(),
            updated_at_ms: now_ms().max(0) as u64,
            error: Some(error.message.clone()),
            node_count: view.node_count,
            added_nodes: Vec::new(),
            removed_nodes: Vec::new(),
            added_total: 0,
            removed_total: 0,
            duplicates_skipped: 0,
            filtered_out: 0,
            renamed_duplicates: 0,
            warnings: Vec::new(),
            pending_update_id: None,
        };
        save_subscription_report(state, &report);
    }

    pub fn rename_subscription(
        state: &mut ControlPlaneState,
        profile_id: &str,
        name: &str,
    ) -> Result<SubscriptionView, AetherError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "subscription name must not be empty",
                false,
            ));
        }
        let Some(view) = state.subscription_views.get_mut(profile_id) else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("subscription '{profile_id}' not found"),
                false,
            ));
        };
        view.name = name.to_string();
        let view = view.clone();
        if let Some(store) = &state.storage
            && let Some(mut stored) = store
                .load_subscription(profile_id)
                .map_err(map_storage_err)?
        {
            stored.name = name.to_string();
            store
                .save_subscription_full(&stored)
                .map_err(map_storage_err)?;
        }
        Ok(view)
    }

    pub fn get_subscription_auto_update_hours(
        state: &ControlPlaneState,
    ) -> Result<u32, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(AUTO_UPDATE_DEFAULT_HOURS);
        };
        Ok(store
            .get_setting(AUTO_UPDATE_SETTING)
            .map_err(map_storage_err)?
            .and_then(|v| v.trim().parse::<u32>().ok())
            .map_or(AUTO_UPDATE_DEFAULT_HOURS, |h| h.min(AUTO_UPDATE_MAX_HOURS)))
    }

    pub fn set_subscription_auto_update_hours(
        state: &ControlPlaneState,
        hours: u32,
    ) -> Result<(), AetherError> {
        if hours > AUTO_UPDATE_MAX_HOURS {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("auto update interval must be 0 (off) to {AUTO_UPDATE_MAX_HOURS} hours"),
                false,
            ));
        }
        let Some(store) = &state.storage else {
            return Err(AetherError::new(
                ErrorCode::InternalError,
                "storage unavailable",
                false,
            ));
        };
        store
            .set_setting(AUTO_UPDATE_SETTING, &hours.to_string())
            .map_err(map_storage_err)
    }

    /// Remote subscriptions whose last fetch is older than the interval
    /// (empty when automatic updates are off).
    pub fn due_subscriptions(
        state: &ControlPlaneState,
        now_ms: u64,
    ) -> Result<Vec<String>, AetherError> {
        let hours = get_subscription_auto_update_hours(state)?;
        if hours == 0 {
            return Ok(Vec::new());
        }
        let interval_ms = u64::from(hours) * 3_600_000;
        Ok(list_subscriptions(state)
            .into_iter()
            .filter(|v| v.source_url.is_some())
            .filter(|v| now_ms.saturating_sub(v.updated_at_ms) >= interval_ms)
            .map(|v| v.profile_id)
            .collect())
    }

    pub fn list_subscriptions(state: &ControlPlaneState) -> Vec<SubscriptionView> {
        let mut out: Vec<SubscriptionView> = state
            .subscription_views
            .values()
            .filter(|v| {
                // Keep rules-only `.conf` files exclusively in the Config tab, never on Home.
                let is_conf_file = v.profile_id == "default-conf"
                    || (v.node_count == 0 && v.name.to_ascii_lowercase().ends_with(".conf"))
                    || (v.node_count == 0
                        && v.source_url.is_none()
                        && state
                            .profiles
                            .get(&v.profile_id)
                            .is_some_and(|p| !p.rules.is_empty()));
                !is_conf_file
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.profile_id.cmp(&b.profile_id))
        });
        out
    }

    pub fn delete_subscription(
        state: &mut ControlPlaneState,
        profile_id: &str,
    ) -> Result<(), AetherError> {
        let removed_profile = state.profiles.remove(profile_id).is_some();
        let removed_view = state.subscription_views.remove(profile_id).is_some();
        let removed_mem = removed_profile || removed_view;
        let removed_db = if let Some(store) = &state.storage {
            store
                .delete_subscription(profile_id)
                .map_err(map_storage_err)?
        } else {
            false
        };
        if !removed_mem && !removed_db {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("subscription '{profile_id}' not found"),
                false,
            ));
        }
        if state.active_profile_id.as_deref() == Some(profile_id) {
            state.active_profile_id = state.profiles.keys().next().cloned();
            if let Some(store) = &state.storage
                && let Some(next_id) = &state.active_profile_id
            {
                let _ = store.set_setting("active_profile_id", next_id);
            }
        }
        Ok(())
    }

    pub fn set_routing_mode(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        mode: RoutingMode,
    ) -> Result<(), AetherError> {
        state.routing_mode = mode;
        if let Some(store) = &state.storage {
            store
                .set_setting("routing_mode", routing_mode_to_str(mode))
                .map_err(map_storage_err)?;
        }
        if let Some(active_id) = state.active_profile_id.clone() {
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &active_id)?;
        }
        Ok(())
    }

    pub fn add_manual_node(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        uri: &str,
    ) -> Result<NodeView, AetherError> {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "node URI must not be empty",
                false,
            ));
        }
        let parsed = parse_subscription(trimmed).map_err(map_ir_err)?;
        let Some(new_node) = parsed.profile.nodes.into_iter().next() else {
            return Err(AetherError::new(
                ErrorCode::ParseFailed,
                "no valid proxy node found in URI",
                false,
            ));
        };

        let profile_id = if let Some(active) = state.active_profile_id.clone()
            && state.profiles.contains_key(&active)
        {
            active
        } else {
            state.next_profile_seq = state.next_profile_seq.saturating_add(1);
            let pid = format!("profile-{}", state.next_profile_seq);
            let mut profile = ProfileIR {
                profile_id: pid.clone(),
                ..Default::default()
            };
            profile.groups.push(aether_ir::IrGroup {
                id: "Proxy".to_string(),
                name: "Proxy".to_string(),
                strategy: RtGroupStrategy::Manual,
                members: Vec::new(),
                test_url: None,
                interval_secs: None,
                smart: None,
            });
            state.profiles.insert(pid.clone(), profile);
            state.subscription_views.insert(
                pid.clone(),
                SubscriptionView {
                    profile_id: pid.clone(),
                    name: "Manual Nodes".to_string(),
                    source_url: None,
                    node_count: 0,
                    updated_at_ms: now_ms().max(0) as u64,
                    upload_bytes: None,
                    download_bytes: None,
                    total_bytes: None,
                    expire_unix: None,
                },
            );
            state.active_profile_id = Some(pid.clone());
            pid
        };

        let mut node_to_add = new_node;
        if let Some(profile) = state.profiles.get_mut(&profile_id) {
            if profile.nodes.iter().any(|n| n.id == node_to_add.id) {
                node_to_add.id = format!("{}-{}", node_to_add.id, profile.nodes.len() + 1);
            }
            let added_id = node_to_add.id.clone();
            profile.nodes.push(node_to_add.clone());
            if let Some(first_group) = profile.groups.first_mut() {
                first_group.members.push(GroupMember::Node(added_id));
            }
            if let Some(view) = state.subscription_views.get_mut(&profile_id) {
                view.node_count = profile.nodes.len() as u32;
                view.updated_at_ms = now_ms().max(0) as u64;
            }
        }

        // Persist updated raw_content if this profile exists in SQLite.
        if let Some(store) = &state.storage {
            let existing = store
                .load_subscription(&profile_id)
                .map_err(map_storage_err)?;
            let updated_raw = match existing {
                Some(mut sub) => {
                    if !sub.raw_content.is_empty() && !sub.raw_content.ends_with('\n') {
                        sub.raw_content.push('\n');
                    }
                    sub.raw_content.push_str(trimmed);
                    sub.updated_at_ms = now_ms();
                    store
                        .save_subscription_full(&sub)
                        .map_err(map_storage_err)?;
                    sub.raw_content
                }
                None => {
                    let stored = StoredSubscription {
                        profile_id: profile_id.clone(),
                        name: "Manual Nodes".to_string(),
                        source_url: None,
                        user_agent: None,
                        updated_at_ms: now_ms(),
                        ir_json: "{}".to_string(),
                        raw_content: trimmed.to_string(),
                        upload_bytes: None,
                        download_bytes: None,
                        total_bytes: None,
                        expire_unix: None,
                    };
                    store
                        .save_subscription_full(&stored)
                        .map_err(map_storage_err)?;
                    trimmed.to_string()
                }
            };
            let _ = updated_raw;
            let _ = store.set_setting("active_profile_id", &profile_id);
        }

        let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &profile_id)?;

        let protocol = map_protocol(node_to_add.protocol_kind());
        Ok(NodeView {
            id: node_to_add.id,
            name: node_to_add.name,
            protocol,
            server: node_to_add.server,
            port: node_to_add.port,
            region_tag: node_to_add.region_tag,
            detour_node_id: node_to_add.detour,
            health_score: 0,
            rtt_ms: None,
        })
    }

    pub const NODE_REGIONS_CACHE_KEY: &str = "node_regions_cache";

    pub fn is_private_or_local_ip(ip: std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || (o[0] == 100 && (o[1] & 0xC0) == 64)
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unicast_link_local()
                    || (v6.segments()[0] & 0xFE00) == 0xFC00
            }
        }
    }

    pub fn save_node_regions(state: &ControlPlaneState) {
        if let Some(store) = state.storage.as_ref()
            && let Ok(json) = serde_json::to_string(&state.node_regions)
        {
            let _ = store.set_setting(NODE_REGIONS_CACHE_KEY, &json);
        }
    }

    pub fn resolve_node_ips(
        targets: Vec<(String, String, u16)>,
    ) -> Vec<(String, std::net::IpAddr)> {
        if targets.is_empty() {
            return Vec::new();
        }
        let handle = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return Vec::new();
            };
            rt.block_on(async move {
                let mut join_set = tokio::task::JoinSet::new();
                for (id, server, port) in targets {
                    join_set.spawn(async move {
                        if let Ok(ip) = server.parse::<std::net::IpAddr>() {
                            return Some((id, ip));
                        }
                        let addr = format!("{server}:{port}");
                        let res = tokio::time::timeout(
                            std::time::Duration::from_millis(1200),
                            tokio::net::lookup_host(&addr),
                        )
                        .await;
                        if let Ok(Ok(mut addrs)) = res
                            && let Some(sa) = addrs.next()
                        {
                            return Some((id, sa.ip()));
                        }
                        None
                    });
                }
                let mut out = Vec::new();
                while let Some(joined) = join_set.join_next().await {
                    if let Ok(Some(item)) = joined {
                        out.push(item);
                    }
                }
                out
            })
        });
        handle.join().unwrap_or_default()
    }

    pub fn probe_nodes_tcp(
        targets: Vec<(String, String, u16)>,
    ) -> (HashMap<String, u32>, Vec<(String, std::net::IpAddr)>) {
        if targets.is_empty() {
            return (HashMap::new(), Vec::new());
        }
        let handle = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return (HashMap::new(), Vec::new());
            };
            rt.block_on(async move {
                let mut join_set = tokio::task::JoinSet::new();
                for (id, server, port) in targets {
                    join_set.spawn(async move {
                        let start = Instant::now();
                        let addr = format!("{server}:{port}");
                        let res = tokio::time::timeout(
                            std::time::Duration::from_millis(1500),
                            tokio::net::TcpStream::connect(&addr),
                        )
                        .await;
                        match res {
                            Ok(Ok(stream)) => {
                                let ip = stream.peer_addr().ok().map(|sa| sa.ip());
                                let ms = u32::try_from(start.elapsed().as_millis())
                                    .unwrap_or(u32::MAX)
                                    .max(1);
                                (id, Some(ms), ip)
                            }
                            _ => {
                                let ip = server.parse::<std::net::IpAddr>().ok();
                                (id, None, ip)
                            }
                        }
                    });
                }
                let mut rtts = HashMap::new();
                let mut ips = Vec::new();
                while let Some(joined) = join_set.join_next().await {
                    if let Ok((id, rtt, ip)) = joined {
                        if let Some(ms) = rtt {
                            rtts.insert(id.clone(), ms);
                        }
                        if let Some(ip) = ip {
                            ips.push((id, ip));
                        }
                    }
                }
                (rtts, ips)
            })
        });
        handle.join().unwrap_or_default()
    }

    pub fn probe_nodes_via_ipc(ipc_endpoint: &str) -> Option<HashMap<String, u32>> {
        match send_ipc_oneshot(ipc_endpoint, aether_ipc::IpcRequest::GetHealthSnapshot) {
            Ok(aether_ipc::IpcResponse::HealthSnapshot { nodes }) if !nodes.is_empty() => {
                let mut map = HashMap::new();
                for n in nodes {
                    if let Some(ms) = n.rtt_ms {
                        map.insert(n.node_id, ms);
                    }
                }
                Some(map)
            }
            _ => None,
        }
    }

    pub fn parse_ruleset_text(raw: &str) -> Vec<SourceRule> {
        let mut out = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with("//")
                || trimmed.starts_with("payload:")
            {
                continue;
            }
            let cleaned = trimmed
                .strip_prefix("- ")
                .unwrap_or(trimmed)
                .trim()
                .trim_matches('\'')
                .trim_matches('"');
            if cleaned.is_empty() {
                continue;
            }
            let parts: Vec<&str> = cleaned.split(',').map(str::trim).collect();
            if parts.len() >= 2 {
                let kind = parts[0].to_ascii_uppercase();
                let val = parts[1].to_string();
                let target = String::new(); // filled by compiler when expanding RULE-SET
                // Quantumult X list keywords (M4.14 T3).
                let kind = match kind.as_str() {
                    "HOST" => "DOMAIN".to_string(),
                    "HOST-SUFFIX" => "DOMAIN-SUFFIX".to_string(),
                    "HOST-KEYWORD" => "DOMAIN-KEYWORD".to_string(),
                    "IP6-CIDR" => "IP-CIDR6".to_string(),
                    _ => kind,
                };
                match kind.as_str() {
                    "DOMAIN" => out.push(SourceRule::DomainExact {
                        domain: val,
                        target,
                    }),
                    "DOMAIN-SUFFIX" => out.push(SourceRule::DomainSuffix {
                        suffix: val,
                        target,
                    }),
                    "DOMAIN-KEYWORD" => out.push(SourceRule::DomainKeyword {
                        keyword: val,
                        target,
                    }),
                    "IP-CIDR" | "IP-CIDR6" => out.push(SourceRule::IpCidr {
                        cidr: val,
                        target,
                        no_resolve: parts.iter().any(|p| p.eq_ignore_ascii_case("no-resolve")),
                    }),
                    _ => {}
                }
            } else if let Some(suffix) = cleaned
                .strip_prefix("+.")
                .or_else(|| cleaned.strip_prefix('.'))
            {
                out.push(SourceRule::DomainSuffix {
                    suffix: suffix.to_string(),
                    target: String::new(),
                });
            } else if cleaned.contains('/') {
                out.push(SourceRule::IpCidr {
                    cidr: cleaned.to_string(),
                    target: String::new(),
                    no_resolve: true,
                });
            } else if cleaned.contains('.') {
                out.push(SourceRule::DomainExact {
                    domain: cleaned.to_string(),
                    target: String::new(),
                });
            }
        }
        out
    }

    pub fn list_rules(state: &ControlPlaneState) -> Result<Vec<RuleView>, AetherError> {
        let mut out = Vec::new();
        if let Some(store) = &state.storage {
            for ov in store.list_user_override_rules().map_err(map_storage_err)? {
                out.push(RuleView {
                    id: ov.id,
                    match_kind: ov.match_kind,
                    pattern: ov.pattern,
                    target: ov.action_json.trim().trim_matches('"').to_string(),
                    is_user_override: true,
                });
            }
        }
        let rules_profile_id = state
            .active_config_id
            .as_deref()
            .filter(|id| state.profiles.get(*id).is_some_and(|p| !p.rules.is_empty()))
            .or(state.active_profile_id.as_deref());
        if let Some(pid) = rules_profile_id
            && let Some(profile) = state.profiles.get(pid)
        {
            for (idx, rule) in profile.rules.iter().take(500).enumerate() {
                let (kind, pat, tgt) = match rule {
                    IrRule::DomainExact { domain, target } => (
                        "DOMAIN".to_string(),
                        domain.clone(),
                        rule_target_to_string(target),
                    ),
                    IrRule::DomainSuffix { suffix, target } => (
                        "DOMAIN-SUFFIX".to_string(),
                        suffix.clone(),
                        rule_target_to_string(target),
                    ),
                    IrRule::DomainKeyword { keyword, target } => (
                        "DOMAIN-KEYWORD".to_string(),
                        keyword.clone(),
                        rule_target_to_string(target),
                    ),
                    IrRule::IpCidr { cidr, target, .. } => (
                        "IP-CIDR".to_string(),
                        cidr.clone(),
                        rule_target_to_string(target),
                    ),
                    IrRule::GeoIp { code, target, .. } => (
                        "GEOIP".to_string(),
                        code.clone(),
                        rule_target_to_string(target),
                    ),
                    IrRule::GeoSite { code, target } => (
                        "GEOSITE".to_string(),
                        code.clone(),
                        rule_target_to_string(target),
                    ),
                    IrRule::IpAsn { asn, target, .. } => (
                        "IP-ASN".to_string(),
                        asn.to_string(),
                        rule_target_to_string(target),
                    ),
                    IrRule::RuleSet { name, target } => (
                        "RULE-SET".to_string(),
                        name.clone(),
                        rule_target_to_string(target),
                    ),
                    IrRule::ProcessName { name, target } => (
                        "PROCESS-NAME".to_string(),
                        name.clone(),
                        rule_target_to_string(target),
                    ),
                    IrRule::Final { target } => (
                        "FINAL".to_string(),
                        "*".to_string(),
                        rule_target_to_string(target),
                    ),
                    IrRule::Unsupported { raw, .. } => {
                        ("RAW".to_string(), raw.clone(), "SKIP".to_string())
                    }
                    IrRule::Complex { expr, target } => {
                        // `AND,((DOMAIN,a),(NETWORK,udp))` -> kind `AND`, pattern `((...))`.
                        let text = crate::rule_debug::format_rule_expr(&ir_expr_to_rule_expr(expr));
                        let (k, p) = text.split_once(',').unwrap_or((text.as_str(), ""));
                        (k.to_string(), p.to_string(), rule_target_to_string(target))
                    }
                };
                out.push(RuleView {
                    id: format!("sub-rule-{idx}"),
                    match_kind: kind,
                    pattern: pat,
                    target: tgt,
                    is_user_override: false,
                });
            }
        }
        Ok(out)
    }

    pub fn add_user_rule(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        match_kind: RuleMatchKind,
        pattern: String,
        action: RuleAction,
    ) -> Result<String, AetherError> {
        let trimmed = pattern.trim().to_string();
        if trimmed.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "rule pattern must not be empty",
                false,
            ));
        }
        state.next_rule_seq = state.next_rule_seq.saturating_add(1);
        let rule_id = format!("user-rule-{}-{}", now_ms(), state.next_rule_seq);
        let ov = UserOverrideRule {
            id: rule_id.clone(),
            created_at_ms: now_ms(),
            match_kind: match_kind_to_str(match_kind).to_string(),
            pattern: trimmed,
            action_json: rule_action_to_target(&action),
        };
        if let Some(store) = &state.storage {
            store
                .insert_user_override_rule(&ov)
                .map_err(map_storage_err)?;
        }
        if let Some(pid) = state.active_profile_id.clone() {
            state.version_reason = Some(crate::guard::VersionReason::Rules);
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        }
        Ok(rule_id)
    }

    pub fn delete_user_rule(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        rule_id: &str,
    ) -> Result<(), AetherError> {
        if let Some(store) = &state.storage {
            let deleted = store
                .delete_user_override_rule(rule_id)
                .map_err(map_storage_err)?;
            if !deleted {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("user rule '{rule_id}' not found"),
                    false,
                ));
            }
        }
        if let Some(pid) = state.active_profile_id.clone() {
            state.version_reason = Some(crate::guard::VersionReason::Rules);
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        }
        Ok(())
    }

    fn domain_matches_source_rule(
        host_lower: &str,
        rule: &SourceRule,
        rule_sets: &HashMap<String, Vec<SourceRule>>,
    ) -> Option<(String, String)> {
        match rule {
            SourceRule::DomainExact { domain, target } => {
                if host_lower == domain.trim().to_ascii_lowercase() {
                    Some((format!("DOMAIN,{domain}"), target.clone()))
                } else {
                    None
                }
            }
            SourceRule::DomainSuffix { suffix, target } => {
                let s = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
                if host_lower == s || host_lower.ends_with(&format!(".{s}")) {
                    Some((format!("DOMAIN-SUFFIX,{suffix}"), target.clone()))
                } else {
                    None
                }
            }
            SourceRule::DomainKeyword { keyword, target } => {
                if host_lower.contains(&keyword.trim().to_ascii_lowercase()) {
                    Some((format!("DOMAIN-KEYWORD,{keyword}"), target.clone()))
                } else {
                    None
                }
            }
            SourceRule::RuleSet { name, target } => {
                if let Some(entries) = rule_sets.get(name) {
                    for sub in entries {
                        if domain_matches_source_rule(host_lower, sub, rule_sets).is_some() {
                            return Some((format!("RULE-SET,{name}"), target.clone()));
                        }
                    }
                }
                None
            }
            SourceRule::Final { target } => Some(("FINAL".to_string(), target.clone())),
            _ => None,
        }
    }

    pub fn test_domain_rule(
        state: &ControlPlaneState,
        domain: &str,
    ) -> Result<RuleTestResult, AetherError> {
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "domain must not be empty",
                false,
            ));
        }

        let default_group = state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id))
            .and_then(|p| p.groups.first())
            .map(|g| g.name.clone())
            .unwrap_or_else(|| "DIRECT".to_string());

        match state.routing_mode {
            RoutingMode::Direct => {
                return Ok(RuleTestResult {
                    domain: host,
                    matched_rule: "MODE,DIRECT".to_string(),
                    action: "DIRECT".to_string(),
                    rule_priority: Some(0),
                });
            }
            RoutingMode::Global => {
                return Ok(RuleTestResult {
                    domain: host,
                    matched_rule: "MODE,GLOBAL".to_string(),
                    action: default_group,
                    rule_priority: Some(0),
                });
            }
            RoutingMode::Rule => {}
        }

        let mut source_rules: Vec<SourceRule> = Vec::new();
        if let Some(store) = &state.storage {
            for ov in store.list_user_override_rules().map_err(map_storage_err)? {
                if let Some(sr) = user_override_to_source_rule(&ov) {
                    source_rules.push(sr);
                }
            }
            source_rules.extend(collect_enabled_module_rules(store)?);
        }
        if let Some(cfg_id) = state.active_config_id.as_deref()
            && Some(cfg_id) != state.active_profile_id.as_deref()
            && let Some(cfg_profile) = state.profiles.get(cfg_id)
        {
            source_rules.extend(cfg_profile.rules.iter().map(ir_rule_to_source));
        }
        if let Some(pid) = state.active_profile_id.as_deref()
            && let Some(profile) = state.profiles.get(pid)
        {
            source_rules.extend(profile.rules.iter().map(ir_rule_to_source));
        }

        for (idx, rule) in source_rules.iter().enumerate() {
            if let Some((matched_rule, mut action)) =
                domain_matches_source_rule(&host, rule, &state.rule_sets)
            {
                if action.eq_ignore_ascii_case("PROXY") && default_group == "DIRECT" {
                    action = "DIRECT".to_string();
                }
                return Ok(RuleTestResult {
                    domain: host,
                    matched_rule,
                    action,
                    rule_priority: Some(idx as u32),
                });
            }
        }

        Ok(RuleTestResult {
            domain: host,
            matched_rule: "FINAL (implicit)".to_string(),
            action: default_group,
            rule_priority: None,
        })
    }

    pub fn list_host_mappings(
        state: &ControlPlaneState,
    ) -> Result<Vec<HostMappingView>, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(Vec::new());
        };
        let rows = store.list_host_mappings().map_err(map_storage_err)?;
        Ok(rows
            .into_iter()
            .map(|(domain, ip)| HostMappingView { domain, ip })
            .collect())
    }

    pub fn set_host_mapping(
        state: &ControlPlaneState,
        domain: &str,
        ip: &str,
    ) -> Result<(), AetherError> {
        let d = domain.trim().to_ascii_lowercase();
        let ip_trimmed = ip.trim();
        if d.is_empty() || ip_trimmed.parse::<std::net::IpAddr>().is_err() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "invalid domain or IP address for [Host] mapping",
                false,
            ));
        }
        if let Some(store) = &state.storage {
            store
                .set_host_mapping(&d, ip_trimmed)
                .map_err(map_storage_err)?;
        }
        Ok(())
    }

    pub fn delete_host_mapping(state: &ControlPlaneState, domain: &str) -> Result<(), AetherError> {
        if let Some(store) = &state.storage {
            store
                .delete_host_mapping(domain.trim())
                .map_err(map_storage_err)?;
        }
        Ok(())
    }

    pub fn get_daily_traffic(
        state: &ControlPlaneState,
        days: u32,
    ) -> Result<Vec<DailyTrafficView>, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(Vec::new());
        };
        let rows = store
            .list_daily_traffic(days.clamp(1, 90))
            .map_err(map_storage_err)?;
        Ok(rows
            .into_iter()
            .map(|(day_key, t)| DailyTrafficView {
                day_key,
                upload_bytes: t.upload_bytes,
                download_bytes: t.download_bytes,
            })
            .collect())
    }

    pub fn export_encrypted_backup(
        state: &ControlPlaneState,
        passphrase: &str,
    ) -> Result<String, AetherError> {
        let Some(store) = &state.storage else {
            return Err(AetherError::new(
                ErrorCode::StorageError,
                "storage not initialized",
                false,
            ));
        };
        let subs = store.list_subscriptions().map_err(map_storage_err)?;
        let sync_subs = subs
            .into_iter()
            .map(|s| aether_storage::SyncSubscription {
                profile_id: s.profile_id,
                name: s.name,
                source_url: s.source_url,
                user_agent: s.user_agent,
                raw_content: s.raw_content,
            })
            .collect();
        let snap = aether_storage::SyncSnapshot {
            version: 1,
            routing_mode: routing_mode_to_str(state.routing_mode).to_string(),
            subscriptions: sync_subs,
            user_override_rules: store.list_user_override_rules().map_err(map_storage_err)?,
            selections: store.list_selections().map_err(map_storage_err)?,
            detours: store.list_detours().map_err(map_storage_err)?,
            hosts: store.list_host_mappings().map_err(map_storage_err)?,
        };
        aether_storage::encrypt_snapshot(passphrase, &snap).map_err(map_storage_err)
    }

    pub fn import_encrypted_backup(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        passphrase: &str,
        payload: &str,
    ) -> Result<u32, AetherError> {
        let snap =
            aether_storage::decrypt_snapshot(passphrase, payload).map_err(map_storage_err)?;
        let mut restored: u32 = 0;

        if let Some(store) = &state.storage {
            store
                .set_setting("routing_mode", &snap.routing_mode)
                .map_err(map_storage_err)?;
            for sub in &snap.subscriptions {
                let stored = StoredSubscription {
                    profile_id: sub.profile_id.clone(),
                    name: sub.name.clone(),
                    source_url: sub.source_url.clone(),
                    user_agent: sub.user_agent.clone(),
                    updated_at_ms: now_ms(),
                    ir_json: "{}".to_string(),
                    raw_content: sub.raw_content.clone(),
                    upload_bytes: None,
                    download_bytes: None,
                    total_bytes: None,
                    expire_unix: None,
                };
                store
                    .save_subscription_full(&stored)
                    .map_err(map_storage_err)?;
                restored = restored.saturating_add(1);
            }
            for rule in &snap.user_override_rules {
                store
                    .insert_user_override_rule(rule)
                    .map_err(map_storage_err)?;
                restored = restored.saturating_add(1);
            }
            for (g, n) in &snap.selections {
                store
                    .set_selection(g, n, now_ms())
                    .map_err(map_storage_err)?;
                state.selections.insert(g.clone(), n.clone());
            }
            for (n, d) in &snap.detours {
                store.set_detour(n, Some(d)).map_err(map_storage_err)?;
            }
            for (d, ip) in &snap.hosts {
                store.set_host_mapping(d, ip).map_err(map_storage_err)?;
                restored = restored.saturating_add(1);
            }
        }

        state.profiles.clear();
        state.subscription_views.clear();
        hydrate_from_storage(state, shared_dir)?;
        if let Some(active_id) = state.active_profile_id.clone() {
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &active_id)?;
        }
        Ok(restored)
    }

    fn wildcard_matches_ci(pattern: &str, text: &str) -> bool {
        let p: Vec<u8> = pattern.trim().to_ascii_lowercase().into_bytes();
        let t: Vec<u8> = text.trim().to_ascii_lowercase().into_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let mut star_pi: Option<usize> = None;
        let mut star_ti: usize = 0;

        while ti < t.len() {
            if pi < p.len() && (p[pi] == t[ti] || p[pi] == b'?') {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star_pi = Some(pi);
                pi += 1;
                star_ti = ti;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        pi == p.len()
    }

    pub fn get_local_proxy_config(
        state: &ControlPlaneState,
    ) -> Result<LocalProxyConfig, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(LocalProxyConfig {
                enabled: false,
                port: 7890,
                allow_lan: false,
            });
        };
        let enabled = store
            .get_setting("local_proxy_enabled")
            .map_err(map_storage_err)?
            .is_some_and(|v| v == "true");
        let port = store
            .get_setting("local_proxy_port")
            .map_err(map_storage_err)?
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p >= 1024)
            .unwrap_or(7890);
        let allow_lan = store
            .get_setting("local_proxy_allow_lan")
            .map_err(map_storage_err)?
            .is_some_and(|v| v == "true");
        Ok(LocalProxyConfig {
            enabled,
            port,
            allow_lan,
        })
    }

    fn write_inbound_conf(state: &ControlPlaneState, shared_dir: &str) -> Result<(), AetherError> {
        let cfg = get_local_proxy_config(state)?;
        let rules = list_rewrite_rules(state)?;
        let mut conf = format!(
            "enabled={}\nport={}\nallow_lan={}\n",
            cfg.enabled, cfg.port, cfg.allow_lan
        );
        for r in rules {
            if r.enabled {
                let repl = r
                    .replacement
                    .unwrap_or_default()
                    .replace(['\n', '\r', '\t'], " ");
                let pat = r.pattern.replace(['\n', '\r', '\t'], " ");
                let act = r.action.replace(['\n', '\r', '\t'], " ");
                conf.push_str(&format!("rewrite={}\t{pat}\t{act}\t{repl}\n", r.id));
            }
        }
        let state_dir = Path::new(shared_dir).join("state");
        std::fs::create_dir_all(&state_dir).map_err(map_io_err)?;
        let tmp = state_dir.join("inbound.conf.tmp");
        let dst = state_dir.join("inbound.conf");
        write_and_sync(&tmp, conf.as_bytes())?;
        if dst.exists() {
            let _ = std::fs::remove_file(&dst);
        }
        std::fs::rename(&tmp, &dst).map_err(map_io_err)?;
        write_takeover_conf(state, shared_dir)
    }

    pub fn get_takeover_mode(
        state: &ControlPlaneState,
    ) -> Result<crate::TakeoverMode, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(crate::TakeoverMode::Tun);
        };
        Ok(
            match store
                .get_setting("takeover_mode")
                .map_err(map_storage_err)?
                .as_deref()
            {
                Some("system_proxy") => crate::TakeoverMode::SystemProxy,
                _ => crate::TakeoverMode::Tun,
            },
        )
    }

    /// Publishes `shared/state/takeover.conf` (write-temp + rename).
    fn write_takeover_conf(state: &ControlPlaneState, shared_dir: &str) -> Result<(), AetherError> {
        let mode = get_takeover_mode(state)?;
        let port = get_local_proxy_config(state)?.port;
        let conf = format!(
            "mode={}\nproxy_port={port}\n",
            match mode {
                crate::TakeoverMode::Tun => "tun",
                crate::TakeoverMode::SystemProxy => "system_proxy",
            }
        );
        let state_dir = Path::new(shared_dir).join("state");
        std::fs::create_dir_all(&state_dir).map_err(map_io_err)?;
        let tmp = state_dir.join("takeover.conf.tmp");
        let dst = state_dir.join(crate::TAKEOVER_CONF_FILE);
        write_and_sync(&tmp, conf.as_bytes())?;
        std::fs::rename(&tmp, &dst).map_err(map_io_err)?;
        Ok(())
    }

    /// Fake-IP range chosen in Settings (`""` = the profile's, else
    /// 198.18.0.0/15).
    pub fn get_fake_ip_range(state: &ControlPlaneState) -> Result<String, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(String::new());
        };
        Ok(store
            .get_setting(FAKE_IP_RANGE_SETTING)
            .map_err(map_storage_err)?
            .unwrap_or_default())
    }

    /// Sets the Fake-IP range (`""` clears it). Takes effect at the next
    /// compile. Must be an IPv4 CIDR from /8 to /24 (ADR-0016).
    pub fn set_fake_ip_range(state: &ControlPlaneState, cidr: &str) -> Result<(), AetherError> {
        let cidr = cidr.trim();
        if !cidr.is_empty() && !valid_fake_ip_range(cidr) {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "Fake-IP range must be an IPv4 CIDR from /8 to /24, e.g. 28.0.0.0/8",
                false,
            ));
        }
        let Some(store) = &state.storage else {
            return Err(AetherError::new(
                ErrorCode::InternalError,
                "storage unavailable",
                false,
            ));
        };
        store
            .set_setting(FAKE_IP_RANGE_SETTING, cidr)
            .map_err(map_storage_err)
    }

    fn storage_of(state: &ControlPlaneState) -> Result<&aether_storage::Storage, AetherError> {
        state
            .storage
            .as_ref()
            .ok_or_else(|| AetherError::new(ErrorCode::InternalError, "storage unavailable", false))
    }

    fn active_profile_of(state: &ControlPlaneState) -> Result<&ProfileIR, AetherError> {
        state
            .active_profile_id
            .as_deref()
            .and_then(|id| state.profiles.get(id))
            .ok_or_else(|| AetherError::new(ErrorCode::InvalidArgument, "no active profile", false))
    }

    pub fn upgrade_group_to_smart(
        state: &ControlPlaneState,
        group: &str,
    ) -> Result<String, AetherError> {
        crate::smart_config::upgrade(storage_of(state)?, active_profile_of(state)?, group)
    }

    pub fn revert_smart_group(state: &ControlPlaneState, group: &str) -> Result<(), AetherError> {
        crate::smart_config::revert(storage_of(state)?, group)
    }

    pub fn smart_upgrade_candidates(state: &ControlPlaneState) -> Vec<String> {
        active_profile_of(state).map_or_else(
            |_| Vec::new(),
            |p| crate::smart_config::upgrade_candidates(state.storage.as_ref(), p),
        )
    }

    fn map_pin(p: crate::smart_config::SmartSitePin) -> crate::SmartSitePin {
        crate::SmartSitePin {
            group: p.group,
            site: p.site,
            node_name: p.node_name,
            strict: p.strict,
        }
    }

    pub fn pin_smart_site(
        state: &ControlPlaneState,
        group: &str,
        site: &str,
        node_name: &str,
        strict: bool,
    ) -> Result<crate::SmartSitePin, AetherError> {
        crate::smart_config::pin(storage_of(state)?, group, site, node_name, strict).map(map_pin)
    }

    pub fn unpin_smart_site(
        state: &ControlPlaneState,
        group: &str,
        site: &str,
    ) -> Result<(), AetherError> {
        crate::smart_config::unpin(storage_of(state)?, group, site)
    }

    pub fn list_smart_pins(
        state: &ControlPlaneState,
    ) -> Result<Vec<crate::SmartSitePin>, AetherError> {
        Ok(crate::smart_config::list_pins(storage_of(state)?)
            .into_iter()
            .map(map_pin)
            .collect())
    }

    fn group_display_name(state: &ControlPlaneState, id: &str) -> String {
        state
            .active_profile_id
            .as_deref()
            .and_then(|p| state.profiles.get(p))
            .and_then(|p| p.groups.iter().find(|g| g.id == id))
            .map_or_else(|| id.to_string(), |g| g.name.clone())
    }

    fn opt_ms(v: u32) -> Option<u32> {
        (v != u32::MAX).then_some(v)
    }

    fn map_node_stats(
        state: &ControlPlaneState,
        n: aether_ipc::IpcSmartNodeStats,
    ) -> SmartNodeStats {
        SmartNodeStats {
            node_name: node_display_name(state, &n.node_id),
            node_id: n.node_id,
            health: n.health,
            cost_ms: opt_ms(n.cost),
            connect_ms: opt_ms(n.connect_ms),
            ttfb_ms: opt_ms(n.ttfb_ms),
            success_rate: f64::from(n.success_permille) / 1000.0,
            samples: n.samples,
            last_sample_ms: n.last_sample_ms,
        }
    }

    fn unexpected(what: &str) -> AetherError {
        AetherError::new(
            ErrorCode::IpcProtocolMismatch,
            format!("unexpected response to {what}"),
            false,
        )
    }

    fn ipc_err_for_smart(e: AetherError) -> AetherError {
        if e.code == ErrorCode::IpcDisconnected {
            AetherError::new(
                ErrorCode::IpcDisconnected,
                "the tunnel is not running, so there are no smart routing statistics yet",
                true,
            )
        } else {
            e
        }
    }

    pub fn smart_status(
        state: &ControlPlaneState,
        ipc_endpoint: &str,
        group_id: Option<String>,
    ) -> Result<Vec<SmartGroupStatus>, AetherError> {
        let resp = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::GetSmartStatus { group_id },
        )
        .map_err(ipc_err_for_smart)?;
        let aether_ipc::IpcResponse::SmartStatus { groups } = resp else {
            return Err(unexpected("GetSmartStatus"));
        };
        Ok(groups
            .into_iter()
            .map(|g| SmartGroupStatus {
                group_name: group_display_name(state, &g.group_id),
                group_id: g.group_id,
                choices: g
                    .choices
                    .into_iter()
                    .map(|c| SmartSiteChoice {
                        node_name: node_display_name(state, &c.node_id),
                        site: c.site_key,
                        node_id: c.node_id,
                    })
                    .collect(),
                nodes: g
                    .nodes
                    .into_iter()
                    .map(|n| map_node_stats(state, n))
                    .collect(),
            })
            .collect())
    }

    pub fn smart_node_stats(
        state: &ControlPlaneState,
        ipc_endpoint: &str,
        node_id: String,
        site: Option<String>,
    ) -> Result<Option<SmartNodeStats>, AetherError> {
        let site = site
            .map(|s| crate::smart_config::normalize_site(&s))
            .filter(|s| !s.is_empty());
        let resp = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::GetNodeStats { node_id, site },
        )
        .map_err(ipc_err_for_smart)?;
        let aether_ipc::IpcResponse::NodeStats { stats } = resp else {
            return Err(unexpected("GetNodeStats"));
        };
        Ok(stats.map(|n| map_node_stats(state, n)))
    }

    pub fn probe_smart_node(
        ipc_endpoint: &str,
        node_id: String,
        test_url: Option<String>,
    ) -> Result<SmartProbeResult, AetherError> {
        let resp = send_ipc_oneshot(
            ipc_endpoint,
            aether_ipc::IpcRequest::ProbeNode { node_id, test_url },
        )
        .map_err(ipc_err_for_smart)?;
        let aether_ipc::IpcResponse::ProbeResult {
            node_id,
            handshake_ms,
            full_ms,
        } = resp
        else {
            return Err(unexpected("ProbeNode"));
        };
        Ok(SmartProbeResult {
            node_id,
            handshake_ms,
            full_ms,
        })
    }

    fn valid_fake_ip_range(cidr: &str) -> bool {
        let Some((addr, prefix)) = cidr.split_once('/') else {
            return false;
        };
        addr.trim().parse::<std::net::Ipv4Addr>().is_ok()
            && prefix
                .trim()
                .parse::<u8>()
                .is_ok_and(|p| (8..=24).contains(&p))
    }

    const FAKE_IP_RANGE_SETTING: &str = "fake_ip_range";

    /// `own = cfg ++ own` (earlier entries win, first match).
    fn prepend_dns<T: Clone>(own: &mut Vec<T>, cfg: &[T]) {
        let mut merged = cfg.to_vec();
        merged.append(own);
        *own = merged;
    }

    /// Switches between TUN and system-proxy takeover. System proxy turns the
    /// local inbound on (keeping its port and LAN setting); it takes effect
    /// the next time the tunnel connects.
    pub fn set_takeover_mode(
        state: &ControlPlaneState,
        shared_dir: &str,
        mode: crate::TakeoverMode,
    ) -> Result<(), AetherError> {
        if let Some(store) = &state.storage {
            store
                .set_setting(
                    "takeover_mode",
                    match mode {
                        crate::TakeoverMode::Tun => "tun",
                        crate::TakeoverMode::SystemProxy => "system_proxy",
                    },
                )
                .map_err(map_storage_err)?;
        }
        let mut proxy = get_local_proxy_config(state)?;
        if mode == crate::TakeoverMode::SystemProxy && !proxy.enabled {
            proxy.enabled = true;
            set_local_proxy_config(state, shared_dir, &proxy)?;
        }
        // Also refreshes takeover.conf.
        write_inbound_conf(state, shared_dir)
    }

    pub fn set_local_proxy_config(
        state: &ControlPlaneState,
        shared_dir: &str,
        config: &LocalProxyConfig,
    ) -> Result<(), AetherError> {
        if !config.enabled && get_takeover_mode(state)? == crate::TakeoverMode::SystemProxy {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "system proxy mode uses the local proxy; switch the takeover mode to TUN before turning it off",
                false,
            ));
        }
        if config.port < 1024 {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "local proxy port must be >= 1024",
                false,
            ));
        }
        if let Some(store) = &state.storage {
            store
                .set_setting(
                    "local_proxy_enabled",
                    if config.enabled { "true" } else { "false" },
                )
                .map_err(map_storage_err)?;
            store
                .set_setting("local_proxy_port", &config.port.to_string())
                .map_err(map_storage_err)?;
            store
                .set_setting(
                    "local_proxy_allow_lan",
                    if config.allow_lan { "true" } else { "false" },
                )
                .map_err(map_storage_err)?;
        }
        write_inbound_conf(state, shared_dir)?;
        Ok(())
    }

    pub fn list_rewrite_rules(
        state: &ControlPlaneState,
    ) -> Result<Vec<RewriteRuleView>, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(Vec::new());
        };
        // M4.15 T7: the M4.5 rules now live in `http_rules`; these are the
        // ones migrated from (or added through) the old interface.
        Ok(crate::http_rules::legacy_rows(store)?
            .into_iter()
            .map(|(row, legacy)| RewriteRuleView {
                id: row.id,
                pattern: legacy.pattern,
                action: legacy.action,
                replacement: legacy.replacement,
                enabled: row.enabled,
            })
            .collect())
    }

    pub fn add_rewrite_rule(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        pattern: String,
        action: String,
        replacement: Option<String>,
    ) -> Result<String, AetherError> {
        let pat = pattern.trim().to_string();
        let act = action.trim().to_ascii_lowercase();
        if pat.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "rewrite pattern must not be empty",
                false,
            ));
        }
        let valid_actions = [
            "302",
            "307",
            "reject-200",
            "reject-img",
            "reject-dict",
            "reject-array",
            "header-replace",
            "header-delete",
        ];
        if !valid_actions.contains(&act.as_str()) {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("unsupported rewrite action '{act}'"),
                false,
            ));
        }
        state.next_rule_seq = state.next_rule_seq.saturating_add(1);
        let id = format!("rw-{}-{}", now_ms(), state.next_rule_seq);
        let legacy = StoredRewriteRule {
            id: id.clone(),
            pattern: pat,
            action: act,
            replacement: replacement
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            enabled: true,
        };
        if let Some(store) = &state.storage {
            crate::http_rules::ensure_room(store)?;
            let (spec_json, legacy_json) =
                crate::http_rules::legacy_convert(&legacy).ok_or_else(|| {
                    AetherError::new(ErrorCode::InternalError, "rewrite rule conversion", false)
                })?;
            store
                .upsert_http_rule(&aether_storage::StoredHttpRule {
                    id: id.clone(),
                    position: crate::http_rules::next_position(store)?,
                    enabled: true,
                    spec_json,
                    legacy_json: Some(legacy_json),
                    created_at_ms: now_ms(),
                })
                .map_err(map_storage_err)?;
        }
        write_inbound_conf(state, shared_dir)?;
        recompile_for(state, shared_dir, ipc_endpoint)?;
        Ok(id)
    }

    pub fn delete_rewrite_rule(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        rule_id: &str,
    ) -> Result<(), AetherError> {
        if let Some(store) = &state.storage {
            let is_legacy = crate::http_rules::legacy_rows(store)?
                .iter()
                .any(|(row, _)| row.id == rule_id);
            if !is_legacy || !store.delete_http_rule(rule_id).map_err(map_storage_err)? {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("rewrite rule '{rule_id}' not found"),
                    false,
                ));
            }
        }
        write_inbound_conf(state, shared_dir)?;
        recompile_for(state, shared_dir, ipc_endpoint)?;
        Ok(())
    }

    pub fn test_rewrite_url(
        state: &ControlPlaneState,
        url: &str,
    ) -> Result<RewriteTestResult, AetherError> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "URL must not be empty",
                false,
            ));
        }
        let rules = list_rewrite_rules(state)?;
        for r in rules {
            if r.enabled && wildcard_matches_ci(&r.pattern, trimmed) {
                let output = match r.action.as_str() {
                    "302" | "307" => {
                        format!("Redirect -> {}", r.replacement.as_deref().unwrap_or(""))
                    }
                    "reject-dict" => "200 OK {}".to_string(),
                    "reject-array" => "200 OK []".to_string(),
                    "reject-img" => "200 OK 1x1.gif".to_string(),
                    "reject-200" => "200 OK (empty)".to_string(),
                    "header-replace" => {
                        format!("Set Header {}", r.replacement.as_deref().unwrap_or(""))
                    }
                    "header-delete" => {
                        format!("Delete Header {}", r.replacement.as_deref().unwrap_or(""))
                    }
                    other => other.to_string(),
                };
                return Ok(RewriteTestResult {
                    matched: true,
                    rule_id: Some(r.id),
                    action: r.action,
                    output,
                });
            }
        }
        Ok(RewriteTestResult {
            matched: false,
            rule_id: None,
            action: "PASSTHROUGH".to_string(),
            output: "No rewrite rule matched".to_string(),
        })
    }

    // -----------------------------------------------------------------------
    // HTTP rules and MITM settings (M4.15 T7)
    // -----------------------------------------------------------------------

    /// Recompiles the active profile after an HTTP rule / MITM change.
    fn recompile_for(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
    ) -> Result<(), AetherError> {
        if let Some(pid) = state
            .active_profile_id
            .clone()
            .or_else(|| state.active_config_id.clone())
        {
            state.version_reason = Some(crate::guard::VersionReason::Rules);
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        }
        Ok(())
    }

    /// Moves rows left in the M4.5 table into `http_rules` (idempotent).
    pub fn migrate_legacy_rewrite(state: &mut ControlPlaneState) -> Result<usize, AetherError> {
        match state.storage.as_mut() {
            Some(store) => crate::http_rules::migrate_legacy(store, now_ms()),
            None => Ok(0),
        }
    }

    fn require_store(state: &ControlPlaneState) -> Result<&aether_storage::Storage, AetherError> {
        state.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::InternalError, "storage not available", false)
        })
    }

    pub fn get_mitm_settings(state: &ControlPlaneState) -> Result<MitmSettings, AetherError> {
        match &state.storage {
            Some(store) => crate::http_rules::load_mitm_settings(store),
            None => Ok(MitmSettings::default()),
        }
    }

    pub fn set_mitm_settings(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        settings: MitmSettings,
    ) -> Result<MitmSettings, AetherError> {
        let clean = crate::http_rules::normalize_mitm(settings)?;
        crate::http_rules::store_mitm_settings(require_store(state)?, &clean)?;
        recompile_for(state, shared_dir, ipc_endpoint)?;
        Ok(clean)
    }

    pub fn list_http_rules(state: &ControlPlaneState) -> Result<Vec<HttpRuleView>, AetherError> {
        match &state.storage {
            Some(store) => crate::http_rules::load_rules(store),
            None => Ok(Vec::new()),
        }
    }

    pub fn save_http_rule(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        rule: HttpRuleView,
    ) -> Result<String, AetherError> {
        let clean = crate::http_rules::validate(rule)?;
        let spec_json = crate::http_rules::spec_json(&clean)?;
        let id = if clean.id.is_empty() {
            state.next_rule_seq = state.next_rule_seq.saturating_add(1);
            format!("hr-{}-{}", now_ms(), state.next_rule_seq)
        } else {
            clean.id.clone()
        };
        let store = require_store(state)?;
        let rows = store.list_http_rules().map_err(map_storage_err)?;
        let row = match rows.into_iter().find(|r| r.id == id) {
            Some(old) => {
                // Editing a migrated rule makes it a user rule; switching it
                // on or off does not.
                let legacy_json = if old.spec_json == spec_json {
                    old.legacy_json
                } else {
                    None
                };
                aether_storage::StoredHttpRule {
                    enabled: clean.enabled,
                    spec_json,
                    legacy_json,
                    ..old
                }
            }
            None if clean.id.is_empty() => {
                crate::http_rules::ensure_room(store)?;
                aether_storage::StoredHttpRule {
                    id: id.clone(),
                    position: crate::http_rules::next_position(store)?,
                    enabled: clean.enabled,
                    spec_json,
                    legacy_json: None,
                    created_at_ms: now_ms(),
                }
            }
            None => {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("HTTP rule '{id}' not found"),
                    false,
                ));
            }
        };
        store.upsert_http_rule(&row).map_err(map_storage_err)?;
        write_inbound_conf(state, shared_dir)?;
        recompile_for(state, shared_dir, ipc_endpoint)?;
        Ok(id)
    }

    pub fn delete_http_rule(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        rule_id: &str,
    ) -> Result<(), AetherError> {
        if !require_store(state)?
            .delete_http_rule(rule_id.trim())
            .map_err(map_storage_err)?
        {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("HTTP rule '{rule_id}' not found"),
                false,
            ));
        }
        write_inbound_conf(state, shared_dir)?;
        recompile_for(state, shared_dir, ipc_endpoint)
    }

    pub fn move_http_rule(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        rule_id: &str,
        to_index: u32,
    ) -> Result<(), AetherError> {
        let store = state.storage.as_mut().ok_or_else(|| {
            AetherError::new(ErrorCode::InternalError, "storage not available", false)
        })?;
        let mut ids: Vec<String> = store
            .list_http_rules()
            .map_err(map_storage_err)?
            .into_iter()
            .map(|r| r.id)
            .collect();
        let from = ids.iter().position(|i| i == rule_id).ok_or_else(|| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                format!("HTTP rule '{rule_id}' not found"),
                false,
            )
        })?;
        let id = ids.remove(from);
        let to = usize::try_from(to_index)
            .unwrap_or(usize::MAX)
            .min(ids.len());
        ids.insert(to, id);
        store.reorder_http_rules(&ids).map_err(map_storage_err)?;
        write_inbound_conf(state, shared_dir)?;
        recompile_for(state, shared_dir, ipc_endpoint)
    }

    pub fn test_http_rules(
        state: &ControlPlaneState,
        input: &HttpTestInput,
    ) -> Result<HttpTestResult, AetherError> {
        let rules = list_http_rules(state)?;
        crate::http_rules::test(&rules, input)
    }

    fn parse_module_metadata(raw: &str) -> (Option<String>, String) {
        let mut name = None;
        let mut desc = String::new();
        for line in raw.lines().take(20) {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("#!name=") {
                let s = v.trim();
                if !s.is_empty() {
                    name = Some(s.to_string());
                }
            } else if let Some(v) = t.strip_prefix("#!desc=") {
                desc = v.trim().to_string();
            }
        }
        (name, desc)
    }

    pub fn collect_enabled_module_rules(store: &Storage) -> Result<Vec<SourceRule>, AetherError> {
        // M4.15 T15 (ADR-0025): parsed via `aether_ir::module` so all rule types
        // (including logical rules, GEOIP, IP-ASN, etc.) and module argument
        // substitutions work while keeping the exact rule priority unchanged.
        let ir_rules = crate::modules::collect_enabled_rules(store)?;
        Ok(ir_rules.iter().map(ir_rule_to_source).collect())
    }

    pub fn list_config_files(
        state: &ControlPlaneState,
    ) -> Result<Vec<ConfigFileView>, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(Vec::new());
        };
        let default_id = store
            .get_setting("default_profile_id")
            .map_err(map_storage_err)?;
        let active_id = state
            .active_config_id
            .as_deref()
            .or(state.active_profile_id.as_deref());
        let subs = store.list_subscriptions().map_err(map_storage_err)?;
        Ok(subs
            .into_iter()
            .map(|s| {
                let is_active = active_id == Some(s.profile_id.as_str());
                let is_default = default_id.as_deref() == Some(s.profile_id.as_str())
                    || s.name.eq_ignore_ascii_case("default.conf");
                ConfigFileView {
                    profile_id: s.profile_id.clone(),
                    name: if s.name.is_empty() {
                        format!("{}.conf", s.profile_id)
                    } else {
                        s.name
                    },
                    size_bytes: s.raw_content.len() as u64,
                    updated_at_ms: s.updated_at_ms.max(0) as u64,
                    is_active,
                    is_default,
                }
            })
            .collect())
    }

    /// In-memory effect of activating config `profile_id` (what
    /// `activate_config_file` does before compiling), for previews.
    fn activate_config_mem(state: &mut ControlPlaneState, profile_id: &str) {
        let Some(p) = state.profiles.get(profile_id) else {
            return;
        };
        if p.nodes.is_empty() {
            state.active_config_id = Some(profile_id.to_string());
        } else {
            let has_rules = !p.rules.is_empty();
            state.active_profile_id = Some(profile_id.to_string());
            if has_rules {
                state.active_config_id = Some(profile_id.to_string());
            }
        }
    }

    /// Previews activating / editing config `profile_id` (its new parsed
    /// profile in `candidate`, if edited) and holds it when protected
    /// services are blocked or unknown.
    fn guard_config_change(
        state: &mut ControlPlaneState,
        profile_id: &str,
        candidate: Option<ProfileIR>,
        change: crate::guard::PendingChange,
    ) -> Result<(), AetherError> {
        if state.guard_bypass {
            return Ok(());
        }
        let pid = profile_id.to_string();
        let report = crate::guard::preview(state, &[], move |s| {
            if let Some(c) = candidate {
                s.profiles.insert(pid.clone(), c);
            }
            activate_config_mem(s, &pid);
        })?;
        if let Some(report) = report.filter(crate::guard::is_held) {
            let name = state
                .subscription_views
                .get(profile_id)
                .map_or_else(|| profile_id.to_string(), |v| v.name.clone());
            let pending = crate::guard::hold(
                state,
                "config",
                &format!("config:{profile_id}"),
                &name,
                report,
                change,
            )?;
            return Err(crate::guard::held_error(&pending));
        }
        Ok(())
    }

    fn load_config_profile(
        state: &mut ControlPlaneState,
        profile_id: &str,
    ) -> Result<(), AetherError> {
        if !state.profiles.contains_key(profile_id)
            && let Some(store) = &state.storage
            && let Some(sub) = store
                .load_subscription(profile_id)
                .map_err(map_storage_err)?
            && !sub.raw_content.trim().is_empty()
        {
            let mut outcome = parse_source(state, &sub.raw_content).map_err(map_ir_err)?;
            outcome.profile.profile_id = profile_id.to_string();
            ensure_default_group(&mut outcome.profile);
            state
                .profiles
                .insert(profile_id.to_string(), outcome.profile);
        }
        Ok(())
    }

    pub fn activate_config_file(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        profile_id: &str,
    ) -> Result<CompileSummary, AetherError> {
        load_config_profile(state, profile_id)?;
        guard_config_change(
            state,
            profile_id,
            None,
            crate::guard::PendingChange::ActivateConfig {
                profile_id: profile_id.to_string(),
            },
        )?;
        state.version_reason = Some(crate::guard::VersionReason::Config);
        activate_config_file_unguarded(state, shared_dir, ipc_endpoint, profile_id)
    }

    fn activate_config_file_unguarded(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        profile_id: &str,
    ) -> Result<CompileSummary, AetherError> {
        if !state.profiles.contains_key(profile_id)
            && let Some(store) = &state.storage
            && let Some(sub) = store
                .load_subscription(profile_id)
                .map_err(map_storage_err)?
            && !sub.raw_content.trim().is_empty()
        {
            let mut outcome = parse_source(state, &sub.raw_content).map_err(map_ir_err)?;
            outcome.profile.profile_id = profile_id.to_string();
            ensure_default_group(&mut outcome.profile);
            state
                .profiles
                .insert(profile_id.to_string(), outcome.profile);
        }

        let target_has_nodes = state
            .profiles
            .get(profile_id)
            .is_some_and(|p| !p.nodes.is_empty());

        if target_has_nodes {
            state.active_profile_id = Some(profile_id.to_string());
            if state
                .profiles
                .get(profile_id)
                .is_some_and(|p| !p.rules.is_empty())
            {
                state.active_config_id = Some(profile_id.to_string());
                if let Some(store) = &state.storage {
                    let _ = store.set_setting("active_config_id", profile_id);
                }
            }
            if let Some(store) = &state.storage {
                store
                    .set_setting("active_profile_id", profile_id)
                    .map_err(map_storage_err)?;
            }
            compile_and_activate(state, shared_dir, ipc_endpoint, profile_id)
        } else {
            // Rules-only `.conf` file: activate its rules without wiping out the user's node profile.
            state.active_config_id = Some(profile_id.to_string());
            if let Some(store) = &state.storage {
                store
                    .set_setting("active_config_id", profile_id)
                    .map_err(map_storage_err)?;
            }
            let compile_target = state
                .active_profile_id
                .clone()
                .filter(|id| state.profiles.get(id).is_some_and(|p| !p.nodes.is_empty()))
                .or_else(|| {
                    state
                        .profiles
                        .iter()
                        .find(|(_, p)| !p.nodes.is_empty())
                        .map(|(id, _)| id.clone())
                })
                .unwrap_or_else(|| profile_id.to_string());
            compile_and_activate(state, shared_dir, ipc_endpoint, &compile_target)
        }
    }

    pub fn get_config_raw_content(
        state: &ControlPlaneState,
        profile_id: &str,
    ) -> Result<String, AetherError> {
        let Some(store) = &state.storage else {
            return Err(AetherError::new(
                ErrorCode::StorageError,
                "storage not initialized",
                false,
            ));
        };
        let Some(sub) = store
            .load_subscription(profile_id)
            .map_err(map_storage_err)?
        else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("config '{profile_id}' not found"),
                false,
            ));
        };
        Ok(sub.raw_content)
    }

    pub fn save_config_raw_content(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        profile_id: &str,
        raw_content: String,
    ) -> Result<CompileSummary, AetherError> {
        let mut outcome = parse_source(state, &raw_content).map_err(map_ir_err)?;
        outcome.profile.profile_id = profile_id.to_string();
        ensure_default_group(&mut outcome.profile);
        guard_config_change(
            state,
            profile_id,
            Some(outcome.profile.clone()),
            crate::guard::PendingChange::ConfigRaw {
                profile_id: profile_id.to_string(),
                raw: raw_content.clone(),
            },
        )?;
        state.version_reason = Some(crate::guard::VersionReason::Config);

        let updated_at_ms = now_ms();
        let node_count = outcome.profile.nodes.len() as u32;
        if let Some(store) = &state.storage {
            let mut stored = store
                .load_subscription(profile_id)
                .map_err(map_storage_err)?
                .unwrap_or_else(|| StoredSubscription {
                    profile_id: profile_id.to_string(),
                    name: format!("{profile_id}.conf"),
                    source_url: None,
                    user_agent: None,
                    updated_at_ms,
                    ir_json: "{}".to_string(),
                    raw_content: String::new(),
                    upload_bytes: None,
                    download_bytes: None,
                    total_bytes: None,
                    expire_unix: None,
                });
            stored.raw_content = raw_content;
            stored.updated_at_ms = updated_at_ms;
            store
                .save_subscription_full(&stored)
                .map_err(map_storage_err)?;
        }

        state
            .profiles
            .insert(profile_id.to_string(), outcome.profile);
        if let Some(view) = state.subscription_views.get_mut(profile_id) {
            view.node_count = node_count;
            view.updated_at_ms = updated_at_ms.max(0) as u64;
        }

        activate_config_file_unguarded(state, shared_dir, ipc_endpoint, profile_id)
    }

    pub fn reset_default_config(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
    ) -> Result<ConfigFileView, AetherError> {
        // Compliant Shadowrocket-style default.conf template (SPEC §6.1: zero bundled proxy nodes).
        // Routes LAN & common CN/Apple domains DIRECT and everything else via PROXY.
        let default_conf = "[General]\nbypass-system = true\nskip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local\ndns-server = 223.5.5.5, 119.29.29.29, 1.1.1.1, 8.8.8.8\n\n[Rule]\nDOMAIN-SUFFIX,cn,DIRECT\nDOMAIN-SUFFIX,baidu.com,DIRECT\nDOMAIN-SUFFIX,qq.com,DIRECT\nDOMAIN-SUFFIX,weixin.qq.com,DIRECT\nDOMAIN-SUFFIX,taobao.com,DIRECT\nDOMAIN-SUFFIX,jd.com,DIRECT\nDOMAIN-SUFFIX,bilibili.com,DIRECT\nDOMAIN-SUFFIX,zhihu.com,DIRECT\nDOMAIN-SUFFIX,douyin.com,DIRECT\nDOMAIN-SUFFIX,163.com,DIRECT\nDOMAIN-SUFFIX,aliyun.com,DIRECT\nDOMAIN-SUFFIX,apple.com,DIRECT\nDOMAIN-SUFFIX,icloud.com,DIRECT\nIP-CIDR,192.168.0.0/16,DIRECT,no-resolve\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve\nIP-CIDR,172.16.0.0/12,DIRECT,no-resolve\nIP-CIDR,127.0.0.0/8,DIRECT,no-resolve\nFINAL,PROXY\n";
        let profile_id = "default-conf".to_string();
        let updated_at_ms = now_ms();

        let mut outcome = parse_subscription(default_conf).map_err(map_ir_err)?;
        outcome.profile.profile_id = profile_id.clone();
        let profile = outcome.profile;

        if let Some(store) = &state.storage {
            let stored = StoredSubscription {
                profile_id: profile_id.clone(),
                name: "default.conf".to_string(),
                source_url: None,
                user_agent: None,
                updated_at_ms,
                ir_json: "{}".to_string(),
                raw_content: default_conf.to_string(),
                upload_bytes: None,
                download_bytes: None,
                total_bytes: None,
                expire_unix: None,
            };
            store
                .save_subscription_full(&stored)
                .map_err(map_storage_err)?;
            store
                .set_setting("default_profile_id", &profile_id)
                .map_err(map_storage_err)?;
            store
                .set_setting("active_config_id", &profile_id)
                .map_err(map_storage_err)?;
        }

        state.profiles.insert(profile_id.clone(), profile);
        state.active_config_id = Some(profile_id.clone());

        // Preserve the user's node subscription if one exists; never wipe out active proxy nodes!
        let compile_target = state
            .active_profile_id
            .clone()
            .filter(|id| state.profiles.get(id).is_some_and(|p| !p.nodes.is_empty()))
            .or_else(|| {
                state
                    .profiles
                    .iter()
                    .find(|(_, p)| !p.nodes.is_empty())
                    .map(|(id, _)| id.clone())
            })
            .unwrap_or_else(|| profile_id.clone());
        let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &compile_target)?;

        Ok(ConfigFileView {
            profile_id,
            name: "default.conf".to_string(),
            size_bytes: default_conf.len() as u64,
            updated_at_ms: updated_at_ms.max(0) as u64,
            is_active: true,
            is_default: true,
        })
    }

    pub fn list_modules(state: &ControlPlaneState) -> Result<Vec<ModuleView>, AetherError> {
        let Some(store) = &state.storage else {
            return Ok(Vec::new());
        };
        let rows = store.list_modules().map_err(map_storage_err)?;
        Ok(rows
            .into_iter()
            .map(|m| ModuleView {
                id: m.id,
                name: m.name,
                description: m.description,
                source_url: m.source_url,
                enabled: m.enabled,
                updated_at_ms: m.updated_at_ms.max(0) as u64,
            })
            .collect())
    }

    pub fn save_module(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        name_override: Option<&str>,
        raw_content: String,
        source_url: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        if raw_content.trim().is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "module content must not be empty",
                false,
            ));
        }
        let parsed_opt = aether_ir::module::parse_module(&raw_content, source_url.as_deref()).ok();
        let (parsed_name, desc) = match &parsed_opt {
            Some(p) => (
                p.metadata.name.clone(),
                p.metadata.description.clone().unwrap_or_default(),
            ),
            None => parse_module_metadata(&raw_content),
        };
        let format = parsed_opt
            .as_ref()
            .map(|p| p.format.as_str().to_string())
            .unwrap_or_else(|| "surge".to_string());
        state.next_rule_seq = state.next_rule_seq.saturating_add(1);
        let id = format!("mod-{}-{}", now_ms(), state.next_rule_seq);
        let name = name_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or(parsed_name)
            .unwrap_or_else(|| format!("Module {}", state.next_rule_seq));
        let updated_at_ms = now_ms();
        let position = state
            .storage
            .as_ref()
            .map(crate::modules::next_position)
            .unwrap_or(0);

        let stored = StoredModule {
            id: id.clone(),
            name: name.clone(),
            description: desc.clone(),
            source_url: source_url.clone(),
            raw_content,
            enabled: true,
            updated_at_ms,
            format,
            position,
            arguments_json: "{}".to_string(),
            dep_hashes_json: "{}".to_string(),
            update_interval_s: 86_400,
            last_update_status: Some("ok".to_string()),
        };
        if let Some(store) = &state.storage {
            store.save_module(&stored).map_err(map_storage_err)?;
        }
        if let Some(pid) = state.active_profile_id.clone() {
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        }
        Ok(ModuleView {
            id,
            name,
            description: desc,
            source_url,
            enabled: true,
            updated_at_ms: updated_at_ms.max(0) as u64,
        })
    }

    pub fn set_module_enabled(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        module_id: &str,
        enabled: bool,
    ) -> Result<(), AetherError> {
        if let Some(store) = &state.storage {
            let updated = store
                .set_module_enabled(module_id, enabled)
                .map_err(map_storage_err)?;
            if !updated {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("module '{module_id}' not found"),
                    false,
                ));
            }
        }
        if let Some(pid) = state.active_profile_id.clone() {
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        }
        Ok(())
    }

    pub fn delete_module(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        module_id: &str,
    ) -> Result<(), AetherError> {
        if let Some(store) = &state.storage {
            let deleted = store.delete_module(module_id).map_err(map_storage_err)?;
            if !deleted {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("module '{module_id}' not found"),
                    false,
                ));
            }
        }
        if let Some(pid) = state.active_profile_id.clone() {
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        }
        Ok(())
    }

    fn node_to_uri(node: &aether_ir::IrNode) -> String {
        let name = node.name.replace('#', "_");
        match &node.protocol {
            aether_runtime::ProtocolConfig::Trojan { password } => {
                let sni = node
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.as_deref())
                    .unwrap_or(&node.server);
                format!(
                    "trojan://{password}@{}:{}?sni={sni}#{name}",
                    node.server, node.port
                )
            }
            aether_runtime::ProtocolConfig::Vless { uuid, flow, .. } => {
                let sni = node
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.as_deref())
                    .unwrap_or(&node.server);
                let flow_q = flow
                    .as_deref()
                    .map(|f| format!("&flow={f}"))
                    .unwrap_or_default();
                format!(
                    "vless://{uuid}@{}:{}?encryption=none&security=tls&sni={sni}{flow_q}#{name}",
                    node.server, node.port
                )
            }
            aether_runtime::ProtocolConfig::Shadowsocks {
                method, password, ..
            } => {
                format!(
                    "ss://{method}:{password}@{}:{}#{name}",
                    node.server, node.port
                )
            }
            aether_runtime::ProtocolConfig::Hysteria2 { password, .. } => {
                let sni = node
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.as_deref())
                    .unwrap_or(&node.server);
                format!(
                    "hysteria2://{password}@{}:{}?sni={sni}#{name}",
                    node.server, node.port
                )
            }
            aether_runtime::ProtocolConfig::Tuic { uuid, password, .. } => {
                format!(
                    "tuic://{uuid}:{password}@{}:{}#{name}",
                    node.server, node.port
                )
            }
            aether_runtime::ProtocolConfig::Socks5 { username, password } => {
                let auth = match (username, password) {
                    (Some(u), Some(p)) => format!("{u}:{p}@"),
                    _ => String::new(),
                };
                format!("socks5://{auth}{}:{}#{name}", node.server, node.port)
            }
            aether_runtime::ProtocolConfig::Http { username, password } => {
                let auth = match (username, password) {
                    (Some(u), Some(p)) => format!("{u}:{p}@"),
                    _ => String::new(),
                };
                format!("http://{auth}{}:{}#{name}", node.server, node.port)
            }
            aether_runtime::ProtocolConfig::Vmess { uuid, .. } => {
                format!("vmess://{uuid}@{}:{}#{name}", node.server, node.port)
            }
            aether_runtime::ProtocolConfig::WireGuard {
                peer_public_key, ..
            } => {
                format!(
                    "wireguard://@{}:{}?publickey={peer_public_key}#{name}",
                    node.server, node.port
                )
            }
            aether_runtime::ProtocolConfig::AnyTls { password, .. } => {
                format!("anytls://{password}@{}:{}#{name}", node.server, node.port)
            }
        }
    }

    pub fn export_all_nodes_uris(state: &ControlPlaneState) -> String {
        let Some(pid) = state.active_profile_id.as_deref() else {
            return String::new();
        };
        let Some(profile) = state.profiles.get(pid) else {
            return String::new();
        };
        profile
            .nodes
            .iter()
            .map(node_to_uri)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn import_nodes_batch(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
        raw_content: &str,
        overwrite_existing: bool,
        auto_rename: bool,
    ) -> Result<u32, AetherError> {
        let parsed = parse_subscription(raw_content).map_err(map_ir_err)?;
        let mut new_nodes = parsed.profile.nodes;
        if new_nodes.is_empty() {
            return Err(AetherError::new(
                ErrorCode::ParseFailed,
                "no valid nodes found in import payload",
                false,
            ));
        }

        let profile_id = if let Some(active) = state.active_profile_id.clone()
            && state.profiles.contains_key(&active)
        {
            active
        } else {
            state.next_profile_seq = state.next_profile_seq.saturating_add(1);
            let pid = format!("profile-{}", state.next_profile_seq);
            let profile = ProfileIR {
                profile_id: pid.clone(),
                ..Default::default()
            };
            state.profiles.insert(pid.clone(), profile);
            state.active_profile_id = Some(pid.clone());
            pid
        };

        let mut added: u32 = 0;
        if let Some(profile) = state.profiles.get_mut(&profile_id) {
            if overwrite_existing {
                profile.nodes.clear();
                profile.groups.clear();
            }
            for (idx, mut node) in new_nodes.drain(..).enumerate() {
                if auto_rename {
                    let prefix = node.region_tag.as_deref().unwrap_or("Node");
                    node.name = format!("[{prefix}] {} #{}", node.name, idx + 1);
                }
                if profile.nodes.iter().any(|n| n.id == node.id) {
                    node.id = format!("{}-{}", node.id, profile.nodes.len() + 1);
                }
                profile.nodes.push(node);
                added = added.saturating_add(1);
            }
            ensure_default_group(profile);
            if let Some(first_group) = profile.groups.first_mut() {
                first_group.members = profile
                    .nodes
                    .iter()
                    .map(|n| GroupMember::Node(n.id.clone()))
                    .collect();
            }
            if let Some(view) = state.subscription_views.get_mut(&profile_id) {
                view.node_count = profile.nodes.len() as u32;
                view.updated_at_ms = now_ms().max(0) as u64;
            }
        }

        if let Some(store) = &state.storage {
            let exported = export_all_nodes_uris(state);
            let stored = StoredSubscription {
                profile_id: profile_id.clone(),
                name: state
                    .subscription_views
                    .get(&profile_id)
                    .map(|v| v.name.clone())
                    .unwrap_or_else(|| "Imported Nodes".to_string()),
                source_url: None,
                user_agent: None,
                updated_at_ms: now_ms(),
                ir_json: "{}".to_string(),
                raw_content: exported,
                upload_bytes: None,
                download_bytes: None,
                total_bytes: None,
                expire_unix: None,
            };
            store
                .save_subscription_full(&stored)
                .map_err(map_storage_err)?;
        }

        let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &profile_id)?;
        Ok(added)
    }

    pub fn delete_all_nodes(
        state: &mut ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
    ) -> Result<(), AetherError> {
        if let Some(pid) = state.active_profile_id.clone() {
            if let Some(profile) = state.profiles.get_mut(&pid) {
                profile.nodes.clear();
                profile.groups.clear();
            }
            if let Some(view) = state.subscription_views.get_mut(&pid) {
                view.node_count = 0;
                view.updated_at_ms = now_ms().max(0) as u64;
            }
            if let Some(store) = &state.storage
                && let Some(mut sub) = store.load_subscription(&pid).map_err(map_storage_err)?
            {
                sub.raw_content.clear();
                sub.updated_at_ms = now_ms();
                store
                    .save_subscription_full(&sub)
                    .map_err(map_storage_err)?;
            }
            state.node_rtts.clear();
            let _ = compile_and_activate(state, shared_dir, ipc_endpoint, &pid)?;
        }
        Ok(())
    }

    pub fn get_probe_method(state: &ControlPlaneState) -> Result<String, AetherError> {
        let Some(store) = &state.storage else {
            return Ok("tcp".to_string());
        };
        Ok(store
            .get_setting("probe_method")
            .map_err(map_storage_err)?
            .unwrap_or_else(|| "tcp".to_string()))
    }

    pub fn set_probe_method(
        state: &ControlPlaneState,
        shared_dir: &str,
        method: &str,
    ) -> Result<(), AetherError> {
        let norm = match method.trim().to_ascii_lowercase().as_str() {
            "http204" | "url-test" | "connect" => "http204",
            _ => "tcp",
        };
        if let Some(store) = &state.storage {
            store
                .set_setting("probe_method", norm)
                .map_err(map_storage_err)?;
        }
        let state_dir = Path::new(shared_dir).join("state");
        std::fs::create_dir_all(&state_dir).map_err(map_io_err)?;
        let tmp = state_dir.join("probe.conf.tmp");
        let dst = state_dir.join("probe.conf");
        write_and_sync(&tmp, format!("method={norm}\n").as_bytes())?;
        if dst.exists() {
            let _ = std::fs::remove_file(&dst);
        }
        std::fs::rename(&tmp, &dst).map_err(map_io_err)?;
        Ok(())
    }

    fn map_compile_warn_code(c: RulesWarnCode) -> CompileWarningCode {
        match c {
            RulesWarnCode::UnsupportedRuleType => CompileWarningCode::UnsupportedRuleType,
            RulesWarnCode::UnsupportedMatcher => CompileWarningCode::UnsupportedMatcher,
            RulesWarnCode::DeadRuleAfterMatch => CompileWarningCode::DeadRuleAfterMatch,
            RulesWarnCode::UnknownTarget => CompileWarningCode::UnknownTarget,
            RulesWarnCode::GeoDataUnavailable => CompileWarningCode::GeoDataUnavailable,
            RulesWarnCode::EmptyRuleSet => CompileWarningCode::EmptyRuleSet,
            RulesWarnCode::ApproximateMatch => CompileWarningCode::ApproximateMatch,
        }
    }
}

#[cfg(feature = "control-plane")]
impl ControlPlaneFacade {
    fn lock_state(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, control_plane_impl::ControlPlaneState>, AetherError> {
        self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })
    }

    /// Open SQLite, migrate schema, prepare `shared_dir` (SPEC §5.7 layout).
    pub fn init(
        data_dir: String,
        shared_dir: String,
        ipc_endpoint: String,
    ) -> Result<Self, AetherError> {
        if data_dir.is_empty() || shared_dir.is_empty() || ipc_endpoint.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "data_dir, shared_dir, and ipc_endpoint must not be empty",
                false,
            ));
        }
        let db_path = std::path::Path::new(&data_dir).join("control.sqlite");
        let storage =
            aether_storage::Storage::open(&db_path).map_err(control_plane_impl::map_storage_err)?;
        let selections = storage
            .list_selections()
            .map_err(control_plane_impl::map_storage_err)?;
        let node_regions: std::collections::HashMap<String, String> = storage
            .get_setting(control_plane_impl::NODE_REGIONS_CACHE_KEY)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let mut state = control_plane_impl::ControlPlaneState {
            storage: Some(storage),
            selections,
            node_regions,
            geo_dir: Some(std::path::Path::new(&data_dir).join("geo")),
            ..Default::default()
        };
        control_plane_impl::hydrate_from_storage(&mut state, &shared_dir)?;
        // M4.15 T7: M4.5 rewrite rules become HTTP rules (once; idempotent).
        control_plane_impl::migrate_legacy_rewrite(&mut state)?;
        // F3: a Tailscale auth key left in an older tailscale.conf moves to the Keychain.
        tailscale_conf::migrate_file_key(
            std::path::Path::new(&shared_dir),
            secret_store::platform_store().as_ref(),
        );
        // F5: an AI API key left in SQLite settings moves to the Keychain.
        if let Some(store) = state.storage.as_ref() {
            ai_assistant::migrate_sqlite_api_key(store);
        }
        Ok(Self {
            data_dir,
            shared_dir,
            ipc_endpoint,
            state: std::sync::Arc::new(std::sync::Mutex::new(state)),
            mitm_keys: mitm_keystore::platform_store(),
        })
    }

    /// Detect format, parse with per-entry fault tolerance, persist.
    /// M4.15 T16: also fetches QX `[rewrite_remote]` / Loon `[Plugin]` /
    /// `[Remote Rewrite]` / `[Remote Script]` entries and installs them as
    /// modules preserving each entry's `enabled` flag.
    pub fn import_subscription(
        &self,
        raw_content: String,
        source_url: Option<String>,
    ) -> Result<ImportReport, AetherError> {
        let remote_lists = sub_fetch::fetch_remote_lists(&raw_content);
        // Fetch any remote rewrite/plugin modules outside the state lock (best-effort).
        let remote_module_refs = aether_ir::parse_subscription(&raw_content)
            .map(|o| o.extras.remote_modules)
            .unwrap_or_default();
        struct FetchedRemoteMod {
            meta: aether_ir::model::RemoteModuleRef,
            body: String,
            parsed: aether_ir::module::IrModule,
            deps: Vec<(String, String, Vec<u8>)>,
        }
        let mut fetched_modules: Vec<FetchedRemoteMod> = Vec::new();
        for rm in remote_module_refs {
            if let Ok(fetched) = sub_fetch::fetch_subscription_url(&rm.url, None)
                && let Ok(parsed) = aether_ir::module::parse_module(&fetched.body, Some(&rm.url))
            {
                let deps = modules::fetch_dependencies(&parsed).unwrap_or_default();
                fetched_modules.push(FetchedRemoteMod {
                    meta: rm,
                    body: fetched.body,
                    parsed,
                    deps,
                });
            }
        }

        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::store_remote_bodies(&mut guard, remote_lists);
        let mut report = control_plane_impl::import_subscription(
            &mut guard,
            &raw_content,
            source_url.as_deref(),
        )?;

        let mut imported_mods: u32 = 0;
        let existing_by_url: std::collections::HashMap<String, aether_storage::StoredModule> =
            guard
                .storage
                .as_ref()
                .and_then(|s| s.list_modules().ok())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|m| m.source_url.clone().map(|u| (u, m)))
                .collect();

        for FetchedRemoteMod {
            meta: rm,
            body,
            parsed,
            deps,
        } in fetched_modules
        {
            let dep_hashes_json = if let Some(store) = &guard.storage {
                modules::persist_dependencies(store, &deps).unwrap_or_else(|_| "{}".to_string())
            } else {
                "{}".to_string()
            };
            let now = control_plane_impl::now_ms_pub();
            let stored = if let Some(mut prev) = existing_by_url.get(&rm.url).cloned() {
                prev.raw_content = body;
                prev.enabled = rm.enabled;
                prev.format = parsed.format.as_str().to_string();
                prev.dep_hashes_json = dep_hashes_json;
                prev.updated_at_ms = now;
                prev.last_update_status = Some("ok".to_string());
                prev
            } else {
                guard.next_rule_seq = guard.next_rule_seq.saturating_add(1);
                let id = format!("mod-{now}-{}", guard.next_rule_seq);
                let name = rm
                    .name
                    .clone()
                    .or_else(|| parsed.metadata.name.clone())
                    .unwrap_or_else(|| format!("Module {}", guard.next_rule_seq));
                let desc = parsed.metadata.description.clone().unwrap_or_default();
                let position = guard
                    .storage
                    .as_ref()
                    .map(modules::next_position)
                    .unwrap_or(0);
                aether_storage::StoredModule {
                    id,
                    name,
                    description: desc,
                    source_url: Some(rm.url.clone()),
                    raw_content: body,
                    enabled: rm.enabled,
                    updated_at_ms: now,
                    format: parsed.format.as_str().to_string(),
                    position,
                    arguments_json: "{}".to_string(),
                    dep_hashes_json,
                    update_interval_s: 86_400,
                    last_update_status: Some("ok".to_string()),
                }
            };
            if let Some(store) = &guard.storage
                && store.save_module(&stored).is_ok()
            {
                imported_mods = imported_mods.saturating_add(1);
            }
        }
        report.remote_modules_imported = imported_mods;
        Ok(report)
    }

    /// M4.15 T16 (plan §2.2): Explicitly imports the `ca-p12` / `p12` CA
    /// private key embedded in an imported config file into the Keychain
    /// (after separate user confirmation), then scrubs the private key and
    /// passphrase lines from the stored config raw text.
    pub fn import_config_embedded_ca(&self, profile_id: String) -> Result<MitmCaInfo, AetherError> {
        let (p12_bytes, passphrase, scrubbed_raw) = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let Some(store) = &guard.storage else {
                return Err(AetherError::new(
                    ErrorCode::StorageError,
                    "no storage",
                    false,
                ));
            };
            let Some(sub) = store
                .load_subscription(&profile_id)
                .map_err(control_plane_impl::map_storage_err)?
            else {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("config '{profile_id}' not found"),
                    false,
                ));
            };
            let flavor = aether_ir::http_flavor_of(&sub.raw_content).ok_or_else(|| {
                AetherError::new(
                    ErrorCode::InvalidArgument,
                    "config does not contain a MITM section",
                    false,
                )
            })?;
            let http = aether_ir::http::parse_http_sections(&sub.raw_content, flavor);
            let ca = http.mitm.ca.ok_or_else(|| {
                AetherError::new(
                    ErrorCode::InvalidArgument,
                    "config does not contain an embedded CA p12",
                    false,
                )
            })?;
            let bytes =
                aether_ir::util::decode_base64_flexible(&ca.p12_base64).ok_or_else(|| {
                    AetherError::new(
                        ErrorCode::InvalidArgument,
                        "embedded ca-p12 is not valid Base64",
                        false,
                    )
                })?;
            let scrubbed = scrub_embedded_ca_lines(&sub.raw_content);
            (bytes, ca.passphrase, scrubbed)
        };

        let info = self.import_mitm_ca_p12(p12_bytes, passphrase)?;

        // Scrub the private key / passphrase from the stored config raw text.
        if let Ok(guard) = self.state.lock()
            && let Some(store) = &guard.storage
            && let Ok(Some(mut sub)) = store.load_subscription(&profile_id)
        {
            sub.raw_content = scrubbed_raw;
            let _ = store.save_subscription_full(&sub);
        }
        Ok(info)
    }
}

#[cfg(feature = "control-plane")]
fn map_fuse_role_to_runtime(role: FuseDeviceRole) -> aether_runtime::FuseRole {
    match role {
        FuseDeviceRole::Client => aether_runtime::FuseRole::Client,
        FuseDeviceRole::Host => aether_runtime::FuseRole::Host,
    }
}

#[cfg(feature = "control-plane")]
fn map_fuse_role_from_runtime(role: aether_runtime::FuseRole) -> FuseDeviceRole {
    match role {
        aether_runtime::FuseRole::Client => FuseDeviceRole::Client,
        aether_runtime::FuseRole::Host => FuseDeviceRole::Host,
    }
}

#[cfg(feature = "control-plane")]
fn fuse_settings_to_info(
    s: &crate::fuse_store::FuseLocalSettings,
    pub_info: Option<&crate::fuse_store::FusePublicKeyInfo>,
) -> FuseSettingsInfo {
    let vip = if s.device_id.is_empty() {
        String::new()
    } else {
        crate::fuse_store::format_virtual_ip(crate::fuse_store::allocate_virtual_ip(
            &s.device_id,
            &[],
        ))
    };
    FuseSettingsInfo {
        enabled: s.enabled,
        device_id: s.device_id.clone(),
        display_name: s.display_name.clone(),
        role: map_fuse_role_from_runtime(s.role),
        listen_port: s.listen_port,
        virtual_ip: vip,
        public_key_b64: pub_info
            .map(|p| p.public_key_b64.clone())
            .unwrap_or_default(),
        fingerprint: pub_info.map(|p| p.fingerprint.clone()).unwrap_or_default(),
        allow_lan_access: s.allow_lan_access,
        allow_exit_node: s.allow_exit_node,
        lan_cidrs: s.lan_cidrs.clone(),
        default_relay_group: s.default_relay_group.clone(),
    }
}

#[cfg(feature = "control-plane")]
fn stored_peer_to_info(p: aether_storage::StoredFusePeer) -> FusePeerInfo {
    let fingerprint = crate::fuse_store::decode_public_key_b64(&p.public_key_b64)
        .map(|k| crate::fuse_store::public_key_fingerprint(&k))
        .unwrap_or_default();
    let role = map_fuse_role_from_runtime(crate::fuse_store::role_from_str(&p.role));
    FusePeerInfo {
        device_id: p.device_id,
        display_name: p.display_name,
        public_key_b64: p.public_key_b64,
        fingerprint,
        role,
        virtual_ip: p.virtual_ip,
        allow_lan_access: p.allow_lan_access,
        allow_exit_node: p.allow_exit_node,
        lan_cidrs: serde_json::from_str(&p.lan_cidrs_json).unwrap_or_default(),
        relay_group: p.relay_group,
        static_endpoints: serde_json::from_str(&p.static_endpoints_json).unwrap_or_default(),
        lan_endpoints: serde_json::from_str(&p.lan_endpoints_json).unwrap_or_default(),
        wan_endpoints: serde_json::from_str(&p.wan_endpoints_json).unwrap_or_default(),
        source: p.source,
        updated_at_ms: p.updated_at_ms.max(0) as u64,
        path_kind: "offline".to_string(),
        active_endpoint: None,
        rtt_ms: None,
        rx_bytes: 0,
        tx_bytes: 0,
        last_handshake_ms: 0,
        direct_hint: None,
    }
}

#[cfg(feature = "control-plane")]
fn scrub_embedded_ca_lines(raw: &str) -> String {
    let mut in_mitm = false;
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && !trimmed.contains('=') {
            in_mitm = trimmed.eq_ignore_ascii_case("[mitm]");
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if in_mitm
            && let Some((k, _)) = trimmed.split_once('=')
            && matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "ca-p12" | "ca-passphrase" | "p12" | "passphrase"
            )
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[cfg(feature = "control-plane")]
impl ControlPlaneFacade {
    pub fn list_nodes(&self, group_id: Option<String>) -> Result<Vec<NodeView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        Ok(control_plane_impl::list_nodes(&guard, group_id.as_deref()))
    }

    pub fn list_groups(&self) -> Result<Vec<GroupView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        Ok(control_plane_impl::list_groups(&guard))
    }

    /// Persist the manual selection (SQLite + `shared/state/selection.bin`)
    /// and notify the data plane over IPC (SPEC §5.8 state ownership).
    pub fn select_node(&self, group_id: String, node_id: String) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::select_node(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            group_id,
            node_id,
        )
    }

    /// Set or clear a detour; runs cycle detection before persisting.
    /// Takes effect after the next `compile_and_activate`.
    pub fn set_detour(
        &self,
        node_id: String,
        detour_node_id: Option<String>,
    ) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_detour(&mut guard, &node_id, detour_node_id)
    }

    /// Compile `runtime.bin` + `rules.arule` into a new generation directory,
    /// publish it atomically, and ask the data plane to reload (SPEC §5.7).
    pub fn compile_and_activate(&self, profile_id: String) -> Result<CompileSummary, AetherError> {
        // M4.15 T10: script bodies that are missing or due are downloaded
        // without holding the lock; the compile then reads them from storage.
        let due = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            match &guard.storage {
                Some(store) => scripts::due_downloads(
                    store,
                    &scripts::collect(&guard, &profile_id),
                    control_plane_impl::now_ms_pub(),
                ),
                None => Vec::new(),
            }
        };
        let fetched = sub_fetch::fetch_script_bodies(due);
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        if !fetched.is_empty()
            && let Some(store) = &guard.storage
        {
            scripts::store_downloads(store, fetched, control_plane_impl::now_ms_pub());
        }
        control_plane_impl::compile_and_activate(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &profile_id,
        )
    }

    /// Add a rule to the user override layer from an Inspector connection,
    /// recompile and hot-reload.
    pub fn create_rule_from_connection(
        &self,
        conn_id: u64,
        match_kind: RuleMatchKind,
        action: RuleAction,
    ) -> Result<String, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::create_rule_from_connection(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            conn_id,
            match_kind,
            action,
        )
    }

    pub fn trigger_health_probe(&self, group_id: Option<String>) -> Result<(), AetherError> {
        control_plane_impl::trigger_health_probe(&self.ipc_endpoint, group_id)
    }

    /// One subscription per IPC connection; returns a token for unsubscribe.
    pub fn subscribe_telemetry(&self, sink: Box<dyn TelemetrySink>) -> Result<u64, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::subscribe_telemetry(&mut guard, &self.ipc_endpoint, sink)
    }

    /// MUST be called when the app goes to background; closes the socket.
    pub fn unsubscribe_telemetry(&self, token: u64) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::unsubscribe_telemetry(&mut guard, token);
        Ok(())
    }

    pub fn export_redacted_diagnostics(&self) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::export_redacted_diagnostics(&guard, &self.shared_dir)
    }

    /// Fetch a remote subscription URL (HTTP/HTTPS), parse `Subscription-Userinfo`,
    /// persist to SQLite, and compile + activate the profile.
    pub fn add_subscription_url(
        &self,
        url: String,
        name: Option<String>,
        user_agent: Option<String>,
    ) -> Result<SubscriptionView, AetherError> {
        self.add_subscription_with_options(SubscriptionImportOptions {
            url,
            name,
            user_agent,
            ..Default::default()
        })
    }

    /// Fetch a remote subscription URL with optional node filtering, max-node cap,
    /// and TLS/UDP/TFO overrides.
    pub fn add_subscription_with_options(
        &self,
        options: SubscriptionImportOptions,
    ) -> Result<SubscriptionView, AetherError> {
        let fetched =
            sub_fetch::fetch_subscription_url(&options.url, options.user_agent.as_deref())?;
        let remote_lists = sub_fetch::fetch_remote_lists(&fetched.body);
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::store_remote_bodies(&mut guard, remote_lists);
        control_plane_impl::save_fetched_subscription_with_options(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            None,
            &options.url,
            options.name.as_deref(),
            options.user_agent.as_deref(),
            fetched,
            Some(&options),
        )
    }

    /// Re-fetch a previously saved subscription URL without overwriting user override rules.
    pub fn refresh_subscription(
        &self,
        profile_id: String,
    ) -> Result<SubscriptionView, AetherError> {
        let (url, name, ua, saved_opts) = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let stored = guard
                .storage
                .as_ref()
                .and_then(|s| s.load_subscription(&profile_id).ok().flatten());
            let Some(sub) = stored else {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("subscription '{profile_id}' not found"),
                    false,
                ));
            };
            let Some(src_url) = sub.source_url else {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    "subscription has no source URL to refresh",
                    false,
                ));
            };
            let saved_opts = guard
                .storage
                .as_ref()
                .and_then(|s| {
                    s.get_setting(&format!("sub_opts:{profile_id}"))
                        .ok()
                        .flatten()
                })
                .map(|raw| control_plane_impl::decode_sub_options(&raw));
            (src_url, Some(sub.name), sub.user_agent, saved_opts)
        };

        let fetched = sub_fetch::fetch_subscription_url(&url, ua.as_deref())?;
        let remote_lists = sub_fetch::fetch_remote_lists(&fetched.body);
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::store_remote_bodies(&mut guard, remote_lists);
        control_plane_impl::save_fetched_subscription_with_options(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            Some(&profile_id),
            &url,
            name.as_deref(),
            ua.as_deref(),
            fetched,
            saved_opts.as_ref(),
        )
    }

    /// Lists all persisted subscriptions (most recently updated first).
    pub fn list_subscriptions(&self) -> Result<Vec<SubscriptionView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        Ok(control_plane_impl::list_subscriptions(&guard))
    }

    /// Deletes a persisted subscription by `profile_id`.
    pub fn delete_subscription(&self, profile_id: String) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::delete_subscription(&mut guard, &profile_id)
    }

    /// Switches global routing mode (`Rule` / `Global` / `Direct`), persists to SQLite,
    /// and recompiles + hot-reloads the active profile.
    pub fn set_routing_mode(&self, mode: RoutingMode) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_routing_mode(&mut guard, &self.shared_dir, &self.ipc_endpoint, mode)
    }

    /// Returns the currently active routing mode.
    pub fn get_routing_mode(&self) -> Result<RoutingMode, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        Ok(guard.routing_mode)
    }

    /// Concurrently probes all nodes in the active profile (1500 ms timeout)
    /// and returns updated `NodeView`s with measured `rtt_ms` and `health_score`.
    ///
    /// When the data plane (PacketTunnel) is running, delegates probing over IPC
    /// so RTT reflects true remote network latency (bypassing local `utun`/`smoltcp`).
    /// Falls back to local TCP connect when the tunnel is stopped.
    pub fn probe_all_nodes(&self) -> Result<Vec<NodeView>, AetherError> {
        let (targets, unknown_region_targets, geo_dir) = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let nodes = control_plane_impl::list_nodes(&guard, None);
            let all_targets: Vec<(String, String, u16)> = nodes
                .iter()
                .map(|n| (n.id.clone(), n.server.clone(), n.port))
                .collect();
            let unknown: Vec<(String, String, u16)> = nodes
                .iter()
                .filter(|n| n.region_tag.is_none())
                .map(|n| (n.id.clone(), n.server.clone(), n.port))
                .collect();
            (all_targets, unknown, guard.geo_dir.clone())
        };

        let (rtts, mut resolved_ips) =
            if let Some(ipc_rtts) = control_plane_impl::probe_nodes_via_ipc(&self.ipc_endpoint) {
                let ips = control_plane_impl::resolve_node_ips(unknown_region_targets);
                (ipc_rtts, ips)
            } else {
                control_plane_impl::probe_nodes_tcp(targets)
            };

        // Classify private/local IPs as LAN and look up public IPs in local GeoIP DB.
        let mut detected_regions: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut public_ips: Vec<(String, std::net::IpAddr)> = Vec::new();
        for (id, ip) in resolved_ips.drain(..) {
            if control_plane_impl::is_private_or_local_ip(ip) {
                detected_regions.insert(id, "LAN".to_string());
            } else {
                public_ips.push((id, ip));
            }
        }
        for (id, code) in geo_data::lookup_ips_countries(geo_dir.as_deref(), &public_ips) {
            detected_regions.insert(id, code);
        }

        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        guard.node_rtts.clear();
        for (id, ms) in rtts {
            guard.node_rtts.insert(id, ms);
        }
        if !detected_regions.is_empty() {
            let mut changed = false;
            for (id, code) in detected_regions {
                if guard.node_regions.get(&id).map(String::as_str) != Some(code.as_str()) {
                    guard.node_regions.insert(id, code);
                    changed = true;
                }
            }
            if changed {
                control_plane_impl::save_node_regions(&guard);
            }
        }
        Ok(control_plane_impl::list_nodes(&guard, None))
    }

    /// Parses a single proxy URI (`vless://`, `trojan://`, `ss://`, `hysteria2://`, `wg://`, etc.),
    /// appends it to the active profile, persists, and recompiles.
    pub fn add_manual_node(&self, uri: String) -> Result<NodeView, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::add_manual_node(&mut guard, &self.shared_dir, &self.ipc_endpoint, &uri)
    }

    /// Lists user override rules followed by active subscription rules.
    pub fn list_rules(&self) -> Result<Vec<RuleView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::list_rules(&guard)
    }

    /// Adds a user override rule, recompiles, and hot-reloads the active profile.
    pub fn add_user_rule(
        &self,
        match_kind: RuleMatchKind,
        pattern: String,
        action: RuleAction,
    ) -> Result<String, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::add_user_rule(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            match_kind,
            pattern,
            action,
        )
    }

    /// Deletes a user override rule by ID and recompiles the active profile.
    pub fn delete_user_rule(&self, rule_id: String) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::delete_user_rule(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &rule_id,
        )
    }

    // -----------------------------------------------------------------------
    // Fuse (引信) Device Mesh Control Plane (M4.16 T7, ADR-0027)
    // -----------------------------------------------------------------------

    /// Returns local Fuse settings and public identity (never returns private key).
    pub fn get_fuse_settings(&self) -> Result<FuseSettingsInfo, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let settings = crate::fuse_store::load_local_settings(store)?;
        let pub_info = if crate::fuse_store::has_local_keypair().unwrap_or(false) {
            crate::fuse_store::ensure_local_keypair().ok()
        } else {
            None
        };
        Ok(fuse_settings_to_info(&settings, pub_info.as_ref()))
    }

    /// Saves local Fuse settings, ensuring a Keychain X25519 keypair and
    /// `device_id` exist when `enabled == true`.
    #[allow(clippy::too_many_arguments)]
    pub fn save_fuse_settings(
        &self,
        enabled: bool,
        display_name: String,
        role: FuseDeviceRole,
        listen_port: u16,
        allow_lan_access: bool,
        allow_exit_node: bool,
        lan_cidrs: Vec<String>,
        default_relay_group: Option<String>,
    ) -> Result<FuseSettingsInfo, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let mut current = crate::fuse_store::load_local_settings(store)?;
        if current.device_id.is_empty() && enabled {
            current.device_id = crate::fuse_store::generate_device_id(&display_name)?;
        }
        current.enabled = enabled;
        current.display_name = display_name;
        current.role = map_fuse_role_to_runtime(role);
        current.listen_port = if listen_port == 0 && matches!(role, FuseDeviceRole::Host) {
            crate::fuse_store::DEFAULT_FUSE_HOST_PORT
        } else {
            listen_port
        };
        current.allow_lan_access = allow_lan_access;
        current.allow_exit_node = allow_exit_node;
        current.lan_cidrs = lan_cidrs;
        current.default_relay_group = default_relay_group;

        crate::fuse_store::save_local_settings(store, &current)?;
        let pub_info = if enabled {
            Some(crate::fuse_store::ensure_local_keypair()?)
        } else if crate::fuse_store::has_local_keypair().unwrap_or(false) {
            crate::fuse_store::ensure_local_keypair().ok()
        } else {
            None
        };
        let _ = Self::recompile_for_fuse(&mut guard, &self.shared_dir, &self.ipc_endpoint);
        Ok(fuse_settings_to_info(&current, pub_info.as_ref()))
    }

    /// Rotates the local X25519 private key in the OS Keychain and returns the
    /// updated public key and fingerprint.
    pub fn rotate_fuse_keypair(&self) -> Result<FuseSettingsInfo, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let settings = crate::fuse_store::load_local_settings(store)?;
        let pub_info = crate::fuse_store::rotate_local_keypair()?;
        if settings.enabled {
            let _ = Self::recompile_for_fuse(&mut guard, &self.shared_dir, &self.ipc_endpoint);
        }
        Ok(fuse_settings_to_info(&settings, Some(&pub_info)))
    }

    /// Lists all authorized remote Fuse peers stored in SQLite.
    pub fn list_fuse_peers(&self) -> Result<Vec<FusePeerInfo>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let peers = store
            .list_fuse_peers()
            .map_err(control_plane_impl::map_storage_err)?;
        Ok(peers.into_iter().map(stored_peer_to_info).collect())
    }

    /// Returns all Fuse peers merged with live path/RTT/traffic telemetry from
    /// the data plane over IPC v1.6 `GetFuseStatus` (falls back to offline if
    /// the tunnel is not running).
    pub fn get_fuse_status(&self) -> Result<Vec<FusePeerInfo>, AetherError> {
        let mut peers = self.list_fuse_peers()?;
        let live = control_plane_impl::send_ipc_oneshot(
            &self.ipc_endpoint,
            aether_ipc::IpcRequest::GetFuseStatus,
        );
        if let Ok(aether_ipc::IpcResponse::FuseStatus { peers: live_peers }) = live {
            let self_wan = self.fuse_self_wan_endpoints(&[]);
            for lp in live_peers {
                if let Some(p) = peers
                    .iter_mut()
                    .find(|p| p.device_id.eq_ignore_ascii_case(&lp.device_id))
                {
                    p.path_kind = lp.path_kind;
                    p.active_endpoint = lp.active_endpoint;
                    p.rtt_ms = lp.rtt_ms;
                    p.rx_bytes = lp.rx_bytes;
                    p.tx_bytes = lp.tx_bytes;
                    p.last_handshake_ms = lp.last_handshake_ms;
                    p.direct_hint = crate::fuse_store::direct_failure_hint(
                        &crate::fuse_store::DirectHintInput {
                            path_kind: &p.path_kind,
                            self_wan: &self_wan,
                            peer_lan: &p.lan_endpoints,
                            peer_wan: &p.wan_endpoints,
                            peer_static: &p.static_endpoints,
                            relay_group: p.relay_group.as_deref(),
                        },
                    );
                }
            }
        }
        Ok(peers)
    }

    /// This device's own public Fuse endpoints from the data plane, minus any
    /// already listed as LAN endpoints, at most what a signaling record holds.
    fn fuse_self_wan_endpoints(&self, lan_endpoints: &[String]) -> Vec<String> {
        let endpoints = match control_plane_impl::send_ipc_oneshot(
            &self.ipc_endpoint,
            aether_ipc::IpcRequest::GetFuseSelfEndpoints,
        ) {
            Ok(aether_ipc::IpcResponse::FuseSelfEndpoints { endpoints }) => endpoints,
            _ => return Vec::new(),
        };
        let mut out: Vec<String> = Vec::new();
        for ep in endpoints {
            let Ok(addr) = ep.parse::<std::net::SocketAddr>() else {
                continue;
            };
            let s = addr.to_string();
            if lan_endpoints.iter().any(|l| l == &s) || out.contains(&s) {
                continue;
            }
            out.push(s);
        }
        out.truncate(crate::fuse_store::MAX_ENDPOINTS_PER_PEER);
        out
    }

    /// Sends an on-demand IPC v1.6 `FusePing` to measure a peer's active path and RTT.
    pub fn ping_fuse_peer(&self, device_id: String) -> Result<FusePingResult, AetherError> {
        let norm = crate::fuse_store::validate_device_id(&device_id)?;
        match control_plane_impl::send_ipc_oneshot(
            &self.ipc_endpoint,
            aether_ipc::IpcRequest::FusePing {
                device_id: norm.clone(),
            },
        ) {
            Ok(aether_ipc::IpcResponse::FusePong {
                device_id,
                path_kind,
                rtt_ms,
            }) => Ok(FusePingResult {
                device_id,
                path_kind,
                rtt_ms,
            }),
            _ => Ok(FusePingResult {
                device_id: norm,
                path_kind: "offline".to_string(),
                rtt_ms: None,
            }),
        }
    }

    /// Sets or clears a peer's optional L3 UDP proxy relay group (Q50).
    pub fn set_fuse_peer_relay_group(
        &self,
        device_id: String,
        relay_group: Option<String>,
    ) -> Result<bool, AetherError> {
        let norm = crate::fuse_store::validate_device_id(&device_id)?;
        let clean = relay_group
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let updated = store
            .set_fuse_peer_relay_group(&norm, clean.as_deref())
            .map_err(control_plane_impl::map_storage_err)?;
        if updated {
            let _ = Self::recompile_for_fuse(&mut guard, &self.shared_dir, &self.ipc_endpoint);
        }
        Ok(updated)
    }

    /// Revokes and removes a remote Fuse peer from SQLite and updates `fuse_endpoints.bin`.
    pub fn remove_fuse_peer(&self, device_id: String) -> Result<bool, AetherError> {
        let norm = crate::fuse_store::validate_device_id(&device_id)?;
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let deleted = store
            .delete_fuse_peer(&norm)
            .map_err(control_plane_impl::map_storage_err)?;
        if deleted {
            let _ = crate::fuse_store::publish_endpoints_file(
                store,
                std::path::Path::new(&self.shared_dir),
            );
            let _ = Self::recompile_for_fuse(&mut guard, &self.shared_dir, &self.ipc_endpoint);
        }
        Ok(deleted)
    }

    /// Exports a signed `bombx-fuse://pair?v=1&p=...&sig=...` QR pairing URI
    /// for this device (never includes the X25519 private key).
    pub fn export_fuse_qr_uri(&self, endpoints: Vec<String>) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let mut settings = crate::fuse_store::load_local_settings(store)?;
        if settings.device_id.is_empty() {
            settings.device_id = crate::fuse_store::generate_device_id(&settings.display_name)?;
            crate::fuse_store::save_local_settings(store, &settings)?;
        }
        let pub_info = crate::fuse_store::ensure_local_keypair()?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let payload = crate::fuse_store::FuseQrPayload {
            v: crate::fuse_store::FUSE_QR_VERSION,
            device_id: settings.device_id,
            display_name: settings.display_name,
            public_key: pub_info.public_key_b64,
            role: settings.role,
            allow_lan_access: settings.allow_lan_access,
            allow_exit_node: settings.allow_exit_node,
            lan_cidrs: settings.lan_cidrs,
            endpoints,
            created_at_ms: now_ms,
        };
        crate::fuse_store::encode_qr_pairing_uri(&payload)
    }

    /// Verifies and imports a scanned `bombx-fuse://pair?...` QR pairing URI,
    /// stores the peer in SQLite, and publishes `shared/state/fuse_endpoints.bin`.
    pub fn import_fuse_qr_uri(&self, uri: String) -> Result<FusePeerInfo, AetherError> {
        let payload = crate::fuse_store::decode_qr_pairing_uri(&uri)?;
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let existing_peers = store
            .list_fuse_peers()
            .map_err(control_plane_impl::map_storage_err)?;
        let existing_relay = existing_peers
            .iter()
            .find(|p| p.device_id == payload.device_id)
            .and_then(|p| p.relay_group.clone());
        let used_ips: Vec<[u8; 4]> = existing_peers
            .iter()
            .filter_map(|p| crate::fuse_store::parse_virtual_ip(&p.virtual_ip).ok())
            .collect();
        let stored = crate::fuse_store::peer_from_qr_payload(&payload, &used_ips, existing_relay)?;
        store
            .upsert_fuse_peer(&stored)
            .map_err(control_plane_impl::map_storage_err)?;
        let _ = crate::fuse_store::publish_endpoints_file(
            store,
            std::path::Path::new(&self.shared_dir),
        );
        let _ = Self::recompile_for_fuse(&mut guard, &self.shared_dir, &self.ipc_endpoint);
        Ok(stored_peer_to_info(stored))
    }

    /// Serializes and signs the local device's CloudKit signaling record JSON
    /// for the thin Apple shell to save in `CKDatabase.privateCloudDatabase`.
    ///
    /// When `wan_endpoints` is empty, the data plane is asked over IPC v1.7
    /// `GetFuseSelfEndpoints` for this device's own public (STUN) endpoints, so
    /// the record works as a CallMeMaybe for hole punching (ADR-0027 amendment,
    /// Q55). A stopped tunnel simply yields no public endpoints.
    pub fn export_fuse_signaling_record(
        &self,
        lan_endpoints: Vec<String>,
        wan_endpoints: Vec<String>,
    ) -> Result<String, AetherError> {
        let wan_endpoints = if wan_endpoints.is_empty() {
            self.fuse_self_wan_endpoints(&lan_endpoints)
        } else {
            wan_endpoints
        };
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let mut settings = crate::fuse_store::load_local_settings(store)?;
        if settings.device_id.is_empty() {
            settings.device_id = crate::fuse_store::generate_device_id(&settings.display_name)?;
            crate::fuse_store::save_local_settings(store, &settings)?;
        }
        let pub_info = crate::fuse_store::ensure_local_keypair()?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let rec = crate::fuse_store::FuseSignalingRecord {
            v: crate::fuse_store::FUSE_QR_VERSION,
            device_id: settings.device_id,
            display_name: settings.display_name,
            public_key: pub_info.public_key_b64,
            role: settings.role,
            allow_lan_access: settings.allow_lan_access,
            allow_exit_node: settings.allow_exit_node,
            lan_cidrs: settings.lan_cidrs,
            lan_endpoints,
            wan_endpoints,
            updated_at_ms: now_ms,
            checksum: String::new(),
        };
        crate::fuse_store::encode_signaling_record(&rec)
    }

    /// Verifies and merges CloudKit signaling records pushed by the Apple shell,
    /// updates SQLite `fuse_peers`, and atomically publishes `shared/state/fuse_endpoints.bin`.
    pub fn import_fuse_signaling_records(
        &self,
        records_json: Vec<String>,
    ) -> Result<Vec<FusePeerInfo>, AetherError> {
        let mut decoded = Vec::new();
        for raw in records_json {
            if let Ok(rec) = crate::fuse_store::decode_signaling_record(&raw) {
                decoded.push(rec);
            }
        }
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let store = guard.storage.as_ref().ok_or_else(|| {
            AetherError::new(ErrorCode::StorageError, "storage unavailable", false)
        })?;
        let local_id = crate::fuse_store::load_local_settings(store)?.device_id;
        // This device never pairs with itself; drop a self entry left over from
        // an earlier import so it does not show as an offline peer.
        let mut self_removed = false;
        if !local_id.is_empty() {
            self_removed |= store
                .delete_fuse_peer(&local_id.to_ascii_lowercase())
                .unwrap_or(false);
            self_removed |= store.delete_fuse_peer(&local_id).unwrap_or(false);
        }
        let existing = store
            .list_fuse_peers()
            .map_err(control_plane_impl::map_storage_err)?;
        let mut used_ips: Vec<[u8; 4]> = existing
            .iter()
            .filter_map(|p| crate::fuse_store::parse_virtual_ip(&p.virtual_ip).ok())
            .collect();

        let mut new_peer_added = self_removed;
        for rec in decoded {
            if !local_id.is_empty() && rec.device_id.eq_ignore_ascii_case(&local_id) {
                continue;
            }
            let prev = existing
                .iter()
                .find(|p| p.device_id.eq_ignore_ascii_case(&rec.device_id));
            if prev.is_none() {
                new_peer_added = true;
            }
            let stored = crate::fuse_store::peer_from_signaling_record(&rec, prev, &used_ips)?;
            if let Ok(ip) = crate::fuse_store::parse_virtual_ip(&stored.virtual_ip) {
                used_ips.push(ip);
            }
            store
                .upsert_fuse_peer(&stored)
                .map_err(control_plane_impl::map_storage_err)?;
        }

        let _ = crate::fuse_store::publish_endpoints_file(
            store,
            std::path::Path::new(&self.shared_dir),
        );
        let updated = store
            .list_fuse_peers()
            .map_err(control_plane_impl::map_storage_err)?;
        if new_peer_added {
            let _ = Self::recompile_for_fuse(&mut guard, &self.shared_dir, &self.ipc_endpoint);
        }
        Ok(updated.into_iter().map(stored_peer_to_info).collect())
    }

    fn recompile_for_fuse(
        guard: &mut control_plane_impl::ControlPlaneState,
        shared_dir: &str,
        ipc_endpoint: &str,
    ) -> Result<CompileSummary, AetherError> {
        let target_pid = guard
            .active_profile_id
            .clone()
            .or_else(|| guard.active_config_id.clone())
            .or_else(|| guard.profiles.keys().next().cloned())
            .unwrap_or_else(|| {
                let pid = "fuse-direct".to_string();
                guard.profiles.entry(pid.clone()).or_default();
                pid
            });
        control_plane_impl::compile_and_activate(guard, shared_dir, ipc_endpoint, &target_pid)
    }

    /// One-tap helper for creating a user override rule targeting `FUSE:<device_id>`.
    /// `match_kind` accepts `DomainExact`, `DomainSuffix`, `DomainKeyword`, or `IpCidr`.
    pub fn add_fuse_quick_rule(
        &self,
        device_id: String,
        match_kind: RuleMatchKind,
        pattern: String,
    ) -> Result<String, AetherError> {
        let norm = crate::fuse_store::validate_device_id(&device_id)?;
        let target = aether_ir::fuse::format_fuse_target(&norm);
        self.add_user_rule(
            match_kind,
            pattern,
            RuleAction::ProxyGroup { group_id: target },
        )
    }

    /// Evaluates `domain` against the active routing mode, user overrides, and subscription rules.
    pub fn test_domain_rule(&self, domain: String) -> Result<RuleTestResult, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::test_domain_rule(&guard, &domain)
    }

    /// Fetches a remote `RULE-SET` list over HTTP/HTTPS, caches its parsed entries,
    /// and recompiles the active profile. Returns the number of parsed rule entries.
    pub fn fetch_remote_ruleset(&self, url: String, name: String) -> Result<u32, AetherError> {
        let clean_name = name.trim().to_string();
        if clean_name.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "ruleset name must not be empty",
                false,
            ));
        }
        let fetched = sub_fetch::fetch_subscription_url(&url, None)?;
        let parsed = control_plane_impl::parse_ruleset_text(&fetched.body);
        let count = parsed.len() as u32;

        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        if let Some(store) = &guard.storage {
            let _ = store.set_setting(&format!("ruleset:{clean_name}"), &fetched.body);
        }
        guard.rule_sets.insert(clean_name, parsed);
        if let Some(pid) = guard.active_profile_id.clone() {
            let _ = control_plane_impl::compile_and_activate(
                &mut guard,
                &self.shared_dir,
                &self.ipc_endpoint,
                &pid,
            )?;
        }
        Ok(count)
    }

    /// Lists all custom `[Host]` domain -> IP mappings.
    pub fn list_host_mappings(&self) -> Result<Vec<HostMappingView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::list_host_mappings(&guard)
    }

    /// Adds or updates a custom `[Host]` domain -> IP mapping.
    pub fn set_host_mapping(&self, domain: String, ip: String) -> Result<(), AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_host_mapping(&guard, &domain, &ip)
    }

    /// Deletes a custom `[Host]` mapping by domain.
    pub fn delete_host_mapping(&self, domain: String) -> Result<(), AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::delete_host_mapping(&guard, &domain)
    }

    /// Performs a direct UDP DNS `A` lookup for the DNS Diagnostic Toolbox.
    pub fn dns_lookup(
        &self,
        domain: String,
        server: Option<String>,
    ) -> Result<DnsLookupResult, AetherError> {
        dns_tool::udp_dns_lookup(&domain, server.as_deref())
    }

    /// Returns up to `days` recent daily traffic records ordered oldest-to-newest.
    pub fn get_daily_traffic(&self, days: u32) -> Result<Vec<DailyTrafficView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_daily_traffic(&guard, days)
    }

    /// Exports an XChaCha20-Poly1305 E2EE encrypted backup of all subscriptions,
    /// user rules, selections, detours, routing mode, and `[Host]` mappings.
    pub fn export_encrypted_backup(&self, passphrase: String) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::export_encrypted_backup(&guard, &passphrase)
    }

    /// Decrypts and restores an E2EE backup created by [`Self::export_encrypted_backup`],
    /// returning the count of restored items (subscriptions + user rules + hosts).
    pub fn import_encrypted_backup(
        &self,
        passphrase: String,
        payload: String,
    ) -> Result<u32, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::import_encrypted_backup(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &passphrase,
            &payload,
        )
    }

    /// Persists the user's GEO database URLs (empty string = not configured).
    /// Only `http://` and `https://` URLs are accepted. Does not download.
    pub fn set_geo_data_sources(&self, sources: GeoDataSources) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let state = &mut *guard;
        crate::geo_data::set_sources(state.storage.as_ref(), &sources)?;
        state.geo_cache.clear();
        Ok(())
    }

    /// Downloads and validates every configured GEO database, replacing the
    /// previous file only on success. Call `compile_and_activate` afterwards to
    /// apply the new data to rules.
    pub fn refresh_geo_data(&self) -> Result<GeoDataStatus, AetherError> {
        let (status, unknown_targets, geo_dir) = {
            let mut guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let state = &mut *guard;
            let status = crate::geo_data::refresh(
                state.storage.as_ref(),
                state.geo_dir.as_deref(),
                &mut state.geo_cache,
            )?;
            let mut unknown: Vec<(String, String, u16)> = Vec::new();
            if status.geoip.present {
                for profile in state.profiles.values() {
                    for n in &profile.nodes {
                        if n.region_tag.is_none()
                            && aether_ir::extract_region_tag(&n.name).is_none()
                            && !state.node_regions.contains_key(&n.id)
                        {
                            unknown.push((n.id.clone(), n.server.clone(), n.port));
                        }
                    }
                }
            }
            (status, unknown, state.geo_dir.clone())
        };

        // Immediately resolve & classify nodes without a region name once GeoIP
        // is present so the user sees regions without an extra manual probe.
        if !unknown_targets.is_empty() {
            let resolved = control_plane_impl::resolve_node_ips(unknown_targets);
            let mut detected = std::collections::HashMap::new();
            let mut public_ips = Vec::new();
            for (id, ip) in resolved {
                if control_plane_impl::is_private_or_local_ip(ip) {
                    detected.insert(id, "LAN".to_string());
                } else {
                    public_ips.push((id, ip));
                }
            }
            for (id, code) in geo_data::lookup_ips_countries(geo_dir.as_deref(), &public_ips) {
                detected.insert(id, code);
            }
            if !detected.is_empty()
                && let Ok(mut guard) = self.state.lock()
            {
                let mut changed = false;
                for (id, code) in detected {
                    if guard.node_regions.get(&id).map(String::as_str) != Some(code.as_str()) {
                        guard.node_regions.insert(id, code);
                        changed = true;
                    }
                }
                if changed {
                    control_plane_impl::save_node_regions(&guard);
                }
            }
        }

        Ok(status)
    }

    /// Reports configured GEO sources and the state of each downloaded file.
    pub fn get_geo_data_status(&self) -> Result<GeoDataStatus, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        crate::geo_data::status(guard.storage.as_ref(), guard.geo_dir.as_deref())
    }

    /// Reads the local mixed HTTP + SOCKS5 inbound proxy configuration (default OFF).
    pub fn get_local_proxy_config(&self) -> Result<LocalProxyConfig, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_local_proxy_config(&guard)
    }

    /// Persists the local mixed HTTP + SOCKS5 inbound proxy configuration and
    /// publishes `shared/state/inbound.conf` for the data plane.
    pub fn set_local_proxy_config(&self, config: LocalProxyConfig) -> Result<(), AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_local_proxy_config(&guard, &self.shared_dir, &config)
    }

    /// Chooses how the tunnel takes over traffic: TUN (default route) or a
    /// system HTTP / HTTPS proxy to the local inbound. Applies on next connect.
    pub fn set_takeover_mode(&self, mode: TakeoverMode) -> Result<(), AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_takeover_mode(&guard, &self.shared_dir, mode)
    }

    /// Fake-IP range chosen in Settings; `""` = the profile's range, else
    /// 198.18.0.0/15. Change it when an upstream router already uses that range.
    pub fn get_fake_ip_range(&self) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_fake_ip_range(&guard)
    }

    /// Sets the Fake-IP range (IPv4 CIDR /8 to /24; `""` clears). Applies at
    /// the next compile / connect.
    pub fn set_fake_ip_range(&self, cidr: String) -> Result<(), AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_fake_ip_range(&guard, &cidr)
    }

    /// Live state of the smart groups from the tunnel (M4.12, spec
    /// `smart_status`): the node chosen per site and each node's health and
    /// statistics. `None` = every smart group.
    pub fn smart_status(
        &self,
        group_id: Option<String>,
    ) -> Result<Vec<SmartGroupStatus>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::smart_status(&guard, &self.ipc_endpoint, group_id)
    }

    /// Statistics of one node, for `site` or node-wide (spec `node_stats`).
    pub fn smart_node_stats(
        &self,
        node_id: String,
        site: Option<String>,
    ) -> Result<Option<SmartNodeStats>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::smart_node_stats(&guard, &self.ipc_endpoint, node_id, site)
    }

    /// Probes one node now through the tunnel (handshake and test URL).
    pub fn probe_smart_node(
        &self,
        node_id: String,
        test_url: Option<String>,
    ) -> Result<SmartProbeResult, AetherError> {
        control_plane_impl::probe_smart_node(&self.ipc_endpoint, node_id, test_url)
    }

    /// Upgrades an imported `url-test` / `fallback` group to a smart group
    /// (M4.12, spec S9). Takes effect at the next compile; survives
    /// subscription updates. Returns the group name.
    pub fn upgrade_group_to_smart(&self, group: String) -> Result<String, AetherError> {
        let mut guard = self.lock_cp()?;
        let out = control_plane_impl::upgrade_group_to_smart(&guard, &group)?;
        // Versioned at the next compile (M4.13); not guarded (plan deviation).
        guard.version_reason = Some(crate::guard::VersionReason::Smart);
        Ok(out)
    }

    /// Undoes [`Self::upgrade_group_to_smart`].
    pub fn revert_smart_group(&self, group: String) -> Result<(), AetherError> {
        let mut guard = self.lock_cp()?;
        control_plane_impl::revert_smart_group(&guard, &group)?;
        // Versioned at the next compile (M4.13); not guarded (plan deviation).
        guard.version_reason = Some(crate::guard::VersionReason::Smart);
        Ok(())
    }

    /// Automatic groups of the active profile that can be upgraded to smart.
    pub fn smart_upgrade_candidates(&self) -> Result<Vec<String>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        Ok(control_plane_impl::smart_upgrade_candidates(&guard))
    }

    /// Pins `site` to `node_name` inside smart group `group` (spec S5);
    /// `strict` = never use another node for the site. Takes effect at the
    /// next compile.
    pub fn pin_smart_site(
        &self,
        group: String,
        site: String,
        node_name: String,
        strict: bool,
    ) -> Result<SmartSitePin, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::pin_smart_site(&guard, &group, &site, &node_name, strict)
    }

    /// Removes a smart site pin.
    pub fn unpin_smart_site(&self, group: String, site: String) -> Result<(), AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::unpin_smart_site(&guard, &group, &site)
    }

    /// All smart site pins.
    pub fn list_smart_pins(&self) -> Result<Vec<SmartSitePin>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::list_smart_pins(&guard)
    }

    /// Current takeover mode.
    pub fn get_takeover_mode(&self) -> Result<TakeoverMode, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_takeover_mode(&guard)
    }

    /// Lists all persisted URL / Header rewrite rules.
    pub fn list_rewrite_rules(&self) -> Result<Vec<RewriteRuleView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::list_rewrite_rules(&guard)
    }

    /// Adds a URL / Header rewrite rule and updates `shared/state/inbound.conf`.
    pub fn add_rewrite_rule(
        &self,
        pattern: String,
        action: String,
        replacement: Option<String>,
    ) -> Result<String, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::add_rewrite_rule(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            pattern,
            action,
            replacement,
        )
    }

    // -----------------------------------------------------------------------
    // MITM CA (M4.15 T3, ADR-0022 §3)
    // -----------------------------------------------------------------------

    /// Generates a new MITM CA (ECDSA P-256, 10 years). The private key goes
    /// only to the Keychain; the certificate is also kept in SQLite. Replaces
    /// any existing CA, so certificates the old one signed stop being trusted
    /// (the UI says so). `Unsupported` off Apple platforms.
    pub fn generate_mitm_ca(&self) -> Result<MitmCaInfo, AetherError> {
        let material = mitm_ca::generate()?;
        let guard = self.lock_state()?;
        control_plane_impl::save_mitm_ca(
            &guard,
            self.mitm_keys.as_ref(),
            &material,
            MitmCaSource::Generated,
        )
    }

    /// Imports a CA from a PKCS#12 file (`ca-p12` + `ca-passphrase` of a
    /// Surge / Quantumult X configuration, or a pasted `.p12`). The UI asks
    /// for a separate confirmation first: this key can decrypt traffic.
    /// The file must hold a CA certificate and its private key.
    pub fn import_mitm_ca_p12(
        &self,
        p12: Vec<u8>,
        passphrase: String,
    ) -> Result<MitmCaInfo, AetherError> {
        let material = mitm_ca::import_p12(&p12, &passphrase)?;
        let guard = self.lock_state()?;
        control_plane_impl::save_mitm_ca(
            &guard,
            self.mitm_keys.as_ref(),
            &material,
            MitmCaSource::Imported,
        )
    }

    /// The current MITM CA, or `None` when there is none.
    pub fn mitm_ca_info(&self) -> Result<Option<MitmCaInfo>, AetherError> {
        let guard = self.lock_state()?;
        control_plane_impl::mitm_ca_info(&guard, self.mitm_keys.as_ref())
    }

    /// `.mobileconfig` that installs the CA certificate (public part only).
    pub fn mitm_ca_profile(&self) -> Result<Vec<u8>, AetherError> {
        let guard = self.lock_state()?;
        let (cert, _) = control_plane_impl::stored_mitm_ca_cert(&guard)?
            .ok_or_else(|| AetherError::new(ErrorCode::InvalidArgument, "no MITM CA yet", false))?;
        mitm_ca::mobileconfig(&cert)
    }

    /// A fresh certificate signed by the CA for the trust check (see
    /// [`MitmTrustTest`]). Needs the private key from the Keychain.
    pub fn mitm_trust_test_certificate(&self) -> Result<MitmTrustTest, AetherError> {
        let guard = self.lock_state()?;
        let material = control_plane_impl::load_mitm_ca(&guard, self.mitm_keys.as_ref())?;
        mitm_ca::trust_test(&material)
    }

    /// Removes the CA: the Keychain item and the certificate in SQLite.
    pub fn delete_mitm_ca(&self) -> Result<(), AetherError> {
        let guard = self.lock_state()?;
        control_plane_impl::delete_mitm_ca(&guard, self.mitm_keys.as_ref())
    }

    /// Live MITM state from the tunnel: CA loaded, active hosts, the hosts
    /// passed through for a while after a pinning failure, and the leaf
    /// certificate cache. `IpcDisconnected` when the tunnel is not running.
    pub fn mitm_status(&self) -> Result<MitmStatus, AetherError> {
        control_plane_impl::mitm_status(&self.ipc_endpoint)
    }

    /// Ends the temporary pass-through for `host`, or for every host.
    pub fn clear_mitm_bypass(&self, host: Option<String>) -> Result<(), AetherError> {
        control_plane_impl::clear_mitm_bypass(&self.ipc_endpoint, host)
    }

    /// Recent requests that went through the HTTP engine (rewrites, scripts,
    /// status), oldest first; at most `limit`. The tunnel keeps the last 200
    /// in memory only.
    pub fn http_records(&self, limit: u16) -> Result<Vec<HttpRecordView>, AetherError> {
        control_plane_impl::http_records(&self.ipc_endpoint, limit)
    }

    // -----------------------------------------------------------------------
    // MITM settings and HTTP rules (M4.15 T7, plan §2.7)
    // -----------------------------------------------------------------------

    /// The MITM switch, the user's host list and upstream skip-verify.
    pub fn get_mitm_settings(&self) -> Result<MitmSettings, AetherError> {
        let guard = self.lock_state()?;
        control_plane_impl::get_mitm_settings(&guard)
    }

    /// Saves the MITM settings and recompiles. Host entries are cleaned
    /// (lowercase, split on commas, duplicates dropped); a malformed one is
    /// `InvalidArgument`. Returns what was saved.
    pub fn set_mitm_settings(&self, settings: MitmSettings) -> Result<MitmSettings, AetherError> {
        let mut guard = self.lock_state()?;
        control_plane_impl::set_mitm_settings(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            settings,
        )
    }

    /// The user's HTTP rules in the order they run, migrated M4.5 rewrite
    /// rules included (`origin` = `旧改写规则`).
    pub fn list_http_rules(&self) -> Result<Vec<HttpRuleView>, AetherError> {
        let guard = self.lock_state()?;
        control_plane_impl::list_http_rules(&guard)
    }

    /// Adds (empty `id`, appended at the end) or updates an HTTP rule, then
    /// recompiles. Regexes that `regex-lite` cannot run (look-around,
    /// back-references) are `InvalidArgument`. Returns the rule id.
    pub fn save_http_rule(&self, rule: HttpRuleView) -> Result<String, AetherError> {
        let mut guard = self.lock_state()?;
        control_plane_impl::save_http_rule(&mut guard, &self.shared_dir, &self.ipc_endpoint, rule)
    }

    /// Deletes an HTTP rule and recompiles.
    pub fn delete_http_rule(&self, rule_id: String) -> Result<(), AetherError> {
        let mut guard = self.lock_state()?;
        control_plane_impl::delete_http_rule(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &rule_id,
        )
    }

    /// Moves an HTTP rule to `to_index` (0-based; past the end means last)
    /// and recompiles. URL-class rules are first-match, so order matters.
    pub fn move_http_rule(&self, rule_id: String, to_index: u32) -> Result<(), AetherError> {
        let mut guard = self.lock_state()?;
        control_plane_impl::move_http_rule(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &rule_id,
            to_index,
        )
    }

    /// Runs the HTTP rules on a sample request (and optional sample
    /// response) the way the tunnel would, without any network traffic.
    pub fn test_http_rules(&self, input: HttpTestInput) -> Result<HttpTestResult, AetherError> {
        let guard = self.lock_state()?;
        control_plane_impl::test_http_rules(&guard, &input)
    }

    /// Deletes a URL / Header rewrite rule by ID.
    pub fn delete_rewrite_rule(&self, rule_id: String) -> Result<(), AetherError> {
        let mut guard = self.lock_state()?;
        control_plane_impl::delete_rewrite_rule(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &rule_id,
        )
    }

    /// Tests a URL against configured rewrite rules without sending network traffic.
    pub fn test_rewrite_url(&self, url: String) -> Result<RewriteTestResult, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::test_rewrite_url(&guard, &url)
    }

    /// Lists all local configuration files with size, modified timestamp, active & default flags.
    pub fn list_config_files(&self) -> Result<Vec<ConfigFileView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::list_config_files(&guard)
    }

    /// Switches active configuration to `profile_id`, auto-prefetches any remote
    /// `RULE-SET,http(s)://...` URLs, recompiles and hot-reloads.
    pub fn activate_config_file(&self, profile_id: String) -> Result<CompileSummary, AetherError> {
        let missing_urls = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            control_plane_impl::collect_missing_ruleset_urls(&guard, &profile_id)
        };
        let fetched = control_plane_impl::prefetch_ruleset_urls(missing_urls);
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        for (url, body) in fetched {
            if let Some(store) = &guard.storage {
                let _ = store.set_setting(&format!("ruleset:{url}"), &body);
            }
            let parsed = control_plane_impl::parse_ruleset_text(&body);
            if !parsed.is_empty() {
                guard.rule_sets.insert(url, parsed);
            }
        }
        control_plane_impl::activate_config_file(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &profile_id,
        )
    }

    /// Returns the raw text of a saved configuration file (for viewing/exporting).
    pub fn get_config_raw_content(&self, profile_id: String) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_config_raw_content(&guard, &profile_id)
    }

    /// Saves edited raw text for a configuration file, re-parses, and recompiles.
    pub fn save_config_raw_content(
        &self,
        profile_id: String,
        raw_content: String,
    ) -> Result<CompileSummary, AetherError> {
        let remote_lists = sub_fetch::fetch_remote_lists(&raw_content);
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::store_remote_bodies(&mut guard, remote_lists);
        control_plane_impl::save_config_raw_content(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &profile_id,
            raw_content,
        )
    }

    /// Creates or restores a clean `default.conf` (zero bundled nodes) and activates it.
    pub fn reset_default_config(&self) -> Result<ConfigFileView, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::reset_default_config(&mut guard, &self.shared_dir, &self.ipc_endpoint)
    }

    /// Lists all saved Shadowrocket/Surge-style configuration modules.
    pub fn list_modules(&self) -> Result<Vec<ModuleView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::list_modules(&guard)
    }

    /// Saves a new configuration module (`#!name=`, `#!desc=`, `[Rule]`), enables it, and recompiles.
    pub fn save_module(
        &self,
        name: Option<String>,
        raw_content: String,
        source_url: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::save_module(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            name.as_deref(),
            raw_content,
            source_url,
        )
    }

    /// Fetches a remote module file over HTTP/HTTPS, saves and enables it.
    pub fn fetch_module_url(&self, url: String) -> Result<ModuleView, AetherError> {
        let fetched = sub_fetch::fetch_subscription_url(&url, None)?;
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::save_module(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            fetched.suggested_name.as_deref(),
            fetched.body,
            Some(url),
        )
    }

    /// Enables or disables a module and recompiles the active profile.
    pub fn set_module_enabled(&self, module_id: String, enabled: bool) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_module_enabled(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &module_id,
            enabled,
        )
    }

    /// Deletes a module by ID and recompiles the active profile.
    pub fn delete_module(&self, module_id: String) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::delete_module(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &module_id,
        )
    }

    /// M4.15 T15: Installs a module from raw text (Surge / Shadowrocket / QX / Loon),
    /// downloads any remote script / Map Local dependencies, enables it, and recompiles.
    pub fn install_module_text(
        &self,
        name: String,
        content: String,
        source_url: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        let parsed = aether_ir::module::parse_module(&content, source_url.as_deref())
            .map_err(|e| AetherError::new(ErrorCode::InvalidArgument, e.to_string(), false))?;
        // Download dependencies outside the state lock (ADR-0025 §5).
        let deps = modules::fetch_dependencies(&parsed)?;
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let dep_hashes_json = if let Some(store) = &guard.storage {
            modules::persist_dependencies(store, &deps)?
        } else {
            "{}".to_string()
        };
        let final_name =
            {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    trimmed.to_string()
                } else {
                    parsed.metadata.name.clone().unwrap_or_else(|| {
                        format!("Module {}", guard.next_rule_seq.saturating_add(1))
                    })
                }
            };
        let desc = parsed.metadata.description.clone().unwrap_or_default();
        guard.next_rule_seq = guard.next_rule_seq.saturating_add(1);
        let id = format!(
            "mod-{}-{}",
            control_plane_impl::now_ms_pub(),
            guard.next_rule_seq
        );
        let now = control_plane_impl::now_ms_pub();
        let position = guard
            .storage
            .as_ref()
            .map(modules::next_position)
            .unwrap_or(0);
        let stored = aether_storage::StoredModule {
            id: id.clone(),
            name: final_name,
            description: desc,
            source_url,
            raw_content: content,
            enabled: true,
            updated_at_ms: now,
            format: parsed.format.as_str().to_string(),
            position,
            arguments_json: "{}".to_string(),
            dep_hashes_json,
            update_interval_s: 86_400,
            last_update_status: Some("ok".to_string()),
        };
        if let Some(store) = &guard.storage {
            store
                .save_module(&stored)
                .map_err(control_plane_impl::map_storage_err)?;
        }
        guard::record_version(&guard, guard::VersionReason::Rules);
        if let Some(pid) = guard.active_profile_id.clone() {
            let _ = control_plane_impl::compile_and_activate(
                &mut guard,
                &self.shared_dir,
                &self.ipc_endpoint,
                &pid,
            )?;
        }
        Ok(modules::to_view(&stored))
    }

    /// M4.15 T15: Fetches a remote module URL and installs it (with dependencies).
    pub fn install_module_from_url(
        &self,
        url: String,
        name: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        let trimmed = url.trim().to_string();
        if trimmed.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "module URL must not be empty",
                false,
            ));
        }
        let fetched = sub_fetch::fetch_subscription_url(&trimmed, None)?;
        let effective_name = name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or(fetched.suggested_name)
            .unwrap_or_default();
        self.install_module_text(effective_name, fetched.body, Some(trimmed))
    }

    /// M4.15 T15: Returns full parsed detail, arguments, section summary, and audit
    /// report for one installed module.
    pub fn module_detail(&self, id: String) -> Result<ModuleDetail, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let Some(store) = &guard.storage else {
            return Err(AetherError::new(
                ErrorCode::StorageError,
                "no storage",
                false,
            ));
        };
        let Some(stored) = store
            .get_module(&id)
            .map_err(control_plane_impl::map_storage_err)?
        else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("module '{id}' not found"),
                false,
            ));
        };
        Ok(modules::detail_for(store, &stored))
    }

    /// M4.15 T15: Updates user argument overrides for a module and recompiles.
    pub fn set_module_arguments(
        &self,
        id: String,
        arguments: Vec<ModuleArgumentValue>,
    ) -> Result<ModuleDetail, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let args_map: std::collections::HashMap<String, String> = arguments
            .into_iter()
            .map(|kv| (kv.name, kv.value))
            .collect();
        let json = modules::encode_args(&args_map)?;
        if let Some(store) = &guard.storage {
            let updated = store
                .update_module_arguments(&id, &json)
                .map_err(control_plane_impl::map_storage_err)?;
            if !updated {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("module '{id}' not found"),
                    false,
                ));
            }
        }
        guard::record_version(&guard, guard::VersionReason::Rules);
        if let Some(pid) = guard.active_profile_id.clone() {
            let _ = control_plane_impl::compile_and_activate(
                &mut guard,
                &self.shared_dir,
                &self.ipc_endpoint,
                &pid,
            )?;
        }
        let Some(store) = &guard.storage else {
            return Err(AetherError::new(
                ErrorCode::StorageError,
                "no storage",
                false,
            ));
        };
        let Some(stored) = store
            .get_module(&id)
            .map_err(control_plane_impl::map_storage_err)?
        else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                format!("module '{id}' not found"),
                false,
            ));
        };
        Ok(modules::detail_for(store, &stored))
    }

    /// M4.15 T15 (ADR-0025 §6): Fetches a remote module's latest content and
    /// dependencies. Applies directly if only rules/rewrites changed; holds as
    /// a `PendingUpdate` if MITM hostnames were added, scripts were added or
    /// changed, `skip-server-cert-verify` was enabled, or a locked hash mismatches.
    pub fn update_module(&self, id: String) -> Result<ModuleUpdateOutcome, AetherError> {
        let existing = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let Some(store) = &guard.storage else {
                return Err(AetherError::new(
                    ErrorCode::StorageError,
                    "no storage",
                    false,
                ));
            };
            store
                .get_module(&id)
                .map_err(control_plane_impl::map_storage_err)?
                .ok_or_else(|| {
                    AetherError::new(
                        ErrorCode::InvalidArgument,
                        format!("module '{id}' not found"),
                        false,
                    )
                })?
        };
        let Some(url) = existing.source_url.clone().filter(|u| !u.trim().is_empty()) else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "该模块为本地导入，没有远程更新地址",
                false,
            ));
        };

        // 1. Fetch module body and dependencies outside the lock (ADR-0025 §5).
        let fetched = sub_fetch::fetch_subscription_url(&url, None)?;
        let args = modules::decode_args(&existing.arguments_json);
        let parsed_new =
            aether_ir::module::parse_module_with_args(&fetched.body, Some(&url), &args)
                .map_err(|e| AetherError::new(ErrorCode::InvalidArgument, e.to_string(), false))?;
        let deps = modules::fetch_dependencies(&parsed_new)?;
        let new_dep_map: std::collections::HashMap<String, String> = deps
            .iter()
            .map(|(u, h, _)| (u.clone(), h.clone()))
            .collect();

        // 2. Assess security impact under the lock.
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let (decision, dep_hashes_json) = {
            let Some(store) = &guard.storage else {
                return Err(AetherError::new(
                    ErrorCode::StorageError,
                    "no storage",
                    false,
                ));
            };
            let dep_json = modules::persist_dependencies(store, &deps)?;
            let dec = modules::assess_update(store, &existing, &fetched.body, &new_dep_map)?;
            (dec, dep_json)
        };

        match decision {
            modules::UpdateDecision::Unchanged => Ok(ModuleUpdateOutcome {
                module_id: existing.id,
                name: existing.name,
                status: "unchanged".to_string(),
                pending_update_id: None,
                detail: "已是最新版本".to_string(),
            }),
            modules::UpdateDecision::ApplyDirectly => {
                modules::apply_module_content(
                    &mut guard,
                    &self.shared_dir,
                    &self.ipc_endpoint,
                    &existing.id,
                    fetched.body,
                    parsed_new.format.as_str().to_string(),
                    dep_hashes_json,
                )?;
                Ok(ModuleUpdateOutcome {
                    module_id: existing.id,
                    name: existing.name,
                    status: "updated".to_string(),
                    pending_update_id: None,
                    detail: "已更新并生效".to_string(),
                })
            }
            modules::UpdateDecision::Hold { reasons } => {
                let report = modules::build_hold_report(&existing.name, &reasons);
                let pending = guard::hold(
                    &guard,
                    "module",
                    &format!("module:{}", existing.id),
                    &existing.name,
                    report,
                    guard::PendingChange::ModuleUpdate {
                        module_id: existing.id.clone(),
                        raw_content: fetched.body,
                        format: parsed_new.format.as_str().to_string(),
                        dep_hashes_json,
                    },
                )?;
                if let Some(store) = &guard.storage
                    && let Ok(Some(mut row)) = store.get_module(&existing.id)
                {
                    row.last_update_status = Some("pending".to_string());
                    let _ = store.save_module(&row);
                }
                Ok(ModuleUpdateOutcome {
                    module_id: existing.id,
                    name: existing.name,
                    status: "pending".to_string(),
                    pending_update_id: Some(pending.id),
                    detail: reasons.join("；"),
                })
            }
        }
    }

    /// M4.15 T15: Updates every module that has a remote `source_url`.
    pub fn update_all_modules(&self) -> Result<Vec<ModuleUpdateOutcome>, AetherError> {
        let targets: Vec<(String, String)> = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let Some(store) = &guard.storage else {
                return Ok(Vec::new());
            };
            store
                .list_modules()
                .map_err(control_plane_impl::map_storage_err)?
                .into_iter()
                .filter(|m| {
                    m.source_url
                        .as_deref()
                        .is_some_and(|u| !u.trim().is_empty())
                })
                .map(|m| (m.id, m.name))
                .collect()
        };
        let mut out = Vec::with_capacity(targets.len());
        for (id, name) in targets {
            match self.update_module(id.clone()) {
                Ok(res) => out.push(res),
                Err(err) => out.push(ModuleUpdateOutcome {
                    module_id: id,
                    name,
                    status: "failed".to_string(),
                    pending_update_id: None,
                    detail: err.message,
                }),
            }
        }
        Ok(out)
    }

    /// M4.15 T15: Moves a module to `to_index` in the merge order and recompiles.
    pub fn move_module(&self, id: String, to_index: u32) -> Result<Vec<ModuleView>, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let views = {
            let Some(store) = &guard.storage else {
                return Err(AetherError::new(
                    ErrorCode::StorageError,
                    "no storage",
                    false,
                ));
            };
            let rows = store
                .list_modules()
                .map_err(control_plane_impl::map_storage_err)?;
            let mut ids: Vec<String> = rows.iter().map(|m| m.id.clone()).collect();
            let Some(pos) = ids.iter().position(|x| x == &id) else {
                return Err(AetherError::new(
                    ErrorCode::InvalidArgument,
                    format!("module '{id}' not found"),
                    false,
                ));
            };
            let item = ids.remove(pos);
            let dst = (to_index as usize).min(ids.len());
            ids.insert(dst, item);
            store
                .reorder_modules(&ids)
                .map_err(control_plane_impl::map_storage_err)?;
            store
                .list_modules()
                .map_err(control_plane_impl::map_storage_err)?
                .iter()
                .map(modules::to_view)
                .collect::<Vec<_>>()
        };
        guard::record_version(&guard, guard::VersionReason::Rules);
        if let Some(pid) = guard.active_profile_id.clone() {
            let _ = control_plane_impl::compile_and_activate(
                &mut guard,
                &self.shared_dir,
                &self.ipc_endpoint,
                &pid,
            )?;
        }
        Ok(views)
    }

    /// Starts the LAN Web Dashboard Family Console & Wi-Fi Upload HTTP server
    /// (default port 8080) and returns its LAN URL.
    pub fn start_wifi_upload(&self, port: u16) -> Result<String, AetherError> {
        let state_upload = std::sync::Arc::clone(&self.state);
        let shared_upload = self.shared_dir.clone();
        let ipc_upload = self.ipc_endpoint.clone();

        let state_get = std::sync::Arc::clone(&self.state);

        let state_mode = std::sync::Arc::clone(&self.state);
        let shared_mode = self.shared_dir.clone();
        let ipc_mode = self.ipc_endpoint.clone();

        let state_sel = std::sync::Arc::clone(&self.state);
        let shared_sel = self.shared_dir.clone();
        let ipc_sel = self.ipc_endpoint.clone();

        let state_probe = std::sync::Arc::clone(&self.state);
        let ipc_probe = self.ipc_endpoint.clone();

        let hooks = wifi_upload::DashboardHooks {
            on_upload: Box::new(move |filename, content| {
                let mut guard = state_upload
                    .lock()
                    .map_err(|_| "control-plane state lock poisoned".to_string())?;
                let report =
                    control_plane_impl::import_subscription(&mut guard, &content, Some(&filename))
                        .map_err(|e| e.message)?;
                let _ = control_plane_impl::compile_and_activate(
                    &mut guard,
                    &shared_upload,
                    &ipc_upload,
                    &report.profile_id,
                )
                .map_err(|e| e.message)?;
                Ok(format!("{} ({} nodes)", filename, report.imported_nodes))
            }),
            on_get_state: Box::new(move || {
                let guard = state_get
                    .lock()
                    .map_err(|_| "control-plane state lock poisoned".to_string())?;
                let groups = control_plane_impl::list_groups(&guard);
                let default_group = groups
                    .first()
                    .map(|g| g.name.clone())
                    .unwrap_or_else(|| "Proxy".to_string());
                let active_node_id = groups.first().and_then(|g| g.active_node_id.clone());
                let nodes = control_plane_impl::list_nodes(&guard, None);
                let active_node_name = active_node_id.as_deref().and_then(|aid| {
                    nodes
                        .iter()
                        .find(|n| n.id == aid || n.name == aid)
                        .map(|n| n.name.clone())
                });
                let pins = control_plane_impl::list_domain_pins(&guard).unwrap_or_default();
                let mode_str = match guard.routing_mode {
                    RoutingMode::Rule => "rule",
                    RoutingMode::Global => "global",
                    RoutingMode::Direct => "direct",
                };
                let nodes_json: Vec<serde_json::Value> = nodes
                    .iter()
                    .map(|n| {
                        let sel = active_node_id
                            .as_deref()
                            .is_some_and(|aid| aid == n.id || aid == n.name);
                        serde_json::json!({
                            "id": n.id,
                            "name": n.name,
                            "protocol": format!("{:?}", n.protocol),
                            "latency_ms": n.rtt_ms,
                            "selected": sel,
                        })
                    })
                    .collect();
                let pins_json: Vec<serde_json::Value> = pins
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "domain": p.domain,
                            "node_name": p.node_name,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "routing_mode": mode_str,
                    "generation": guard.next_generation,
                    "default_group": default_group,
                    "active_node_id": active_node_id,
                    "active_node_name": active_node_name,
                    "nodes": nodes_json,
                    "domain_pins": pins_json,
                })
                .to_string())
            }),
            on_set_mode: Box::new(move |mode| {
                let parsed = match mode.to_ascii_lowercase().as_str() {
                    "global" => RoutingMode::Global,
                    "direct" => RoutingMode::Direct,
                    _ => RoutingMode::Rule,
                };
                let mut guard = state_mode
                    .lock()
                    .map_err(|_| "control-plane state lock poisoned".to_string())?;
                control_plane_impl::set_routing_mode(&mut guard, &shared_mode, &ipc_mode, parsed)
                    .map_err(|e| e.message)?;
                Ok(serde_json::json!({
                    "ok": true,
                    "generation": guard.next_generation,
                })
                .to_string())
            }),
            on_select_node: Box::new(move |group_id, node_id| {
                let mut guard = state_sel
                    .lock()
                    .map_err(|_| "control-plane state lock poisoned".to_string())?;
                control_plane_impl::select_node(
                    &mut guard,
                    &shared_sel,
                    &ipc_sel,
                    group_id,
                    node_id,
                )
                .map_err(|e| e.message)?;
                Ok(serde_json::json!({ "ok": true }).to_string())
            }),
            on_probe_all: Box::new(move || {
                let rtts =
                    if let Some(ipc_rtts) = control_plane_impl::probe_nodes_via_ipc(&ipc_probe) {
                        ipc_rtts
                    } else {
                        let targets: Vec<(String, String, u16)> = {
                            let guard = state_probe
                                .lock()
                                .map_err(|_| "control-plane state lock poisoned".to_string())?;
                            control_plane_impl::list_nodes(&guard, None)
                                .into_iter()
                                .map(|n| (n.id, n.server, n.port))
                                .collect()
                        };
                        control_plane_impl::probe_nodes_tcp(targets).0
                    };
                let mut guard = state_probe
                    .lock()
                    .map_err(|_| "control-plane state lock poisoned".to_string())?;
                guard.node_rtts.clear();
                let count = rtts.len();
                for (id, ms) in rtts {
                    guard.node_rtts.insert(id, ms);
                }
                Ok(serde_json::json!({
                    "ok": true,
                    "probed": count,
                })
                .to_string())
            }),
        };

        let srv = wifi_upload::start_dashboard_server(port, hooks)?;

        let url = srv.url.clone();
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        guard.wifi_upload = Some(srv);
        Ok(url)
    }

    /// Stops the LAN Wi-Fi Upload HTTP server if running.
    pub fn stop_wifi_upload(&self) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        if let Some(srv) = guard.wifi_upload.take() {
            srv.stop();
        }
        Ok(())
    }

    /// Exports all nodes in the active profile as a newline-separated URI list.
    pub fn export_all_nodes_uris(&self) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        Ok(control_plane_impl::export_all_nodes_uris(&guard))
    }

    /// Batch imports nodes with optional `overwrite_existing` and `auto_rename` flags.
    pub fn import_nodes_batch(
        &self,
        raw_content: String,
        overwrite_existing: bool,
        auto_rename: bool,
    ) -> Result<u32, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::import_nodes_batch(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &raw_content,
            overwrite_existing,
            auto_rename,
        )
    }

    /// Deletes all nodes from the active profile and recompiles.
    pub fn delete_all_nodes(&self) -> Result<(), AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::delete_all_nodes(&mut guard, &self.shared_dir, &self.ipc_endpoint)
    }

    /// Returns the configured latency test method (`"tcp"` or `"http204"`).
    pub fn get_probe_method(&self) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_probe_method(&guard)
    }

    /// Sets the latency test method (`"tcp"` or `"http204"`) and publishes it to `shared/state/probe.conf`.
    pub fn set_probe_method(&self, method: String) -> Result<(), AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_probe_method(&guard, &self.shared_dir, &method)
    }

    /// Refreshes all saved subscriptions that have a remote `source_url`.
    /// Returns the number of subscriptions successfully refreshed.
    pub fn refresh_all_subscriptions(&self) -> Result<u32, AetherError> {
        let ids: Vec<String> = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            control_plane_impl::list_subscriptions(&guard)
                .into_iter()
                .filter(|s| s.source_url.is_some())
                .map(|s| s.profile_id)
                .collect()
        };
        let mut ok_count: u32 = 0;
        for id in ids {
            if self.refresh_subscription(id).is_ok() {
                ok_count = ok_count.saturating_add(1);
            }
        }
        Ok(ok_count)
    }

    /// Renames a subscription; the name survives later updates (M4.11).
    pub fn rename_subscription(
        &self,
        profile_id: String,
        name: String,
    ) -> Result<SubscriptionView, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::rename_subscription(&mut guard, &profile_id, &name)
    }

    /// Report of the latest update of a subscription (`None` before the
    /// first URL fetch).
    pub fn get_subscription_report(
        &self,
        profile_id: String,
    ) -> Result<Option<SubscriptionUpdateReport>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_subscription_report(&guard, &profile_id)
    }

    /// Automatic update interval in hours (0 = off; default 24).
    pub fn get_subscription_auto_update_hours(&self) -> Result<u32, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_subscription_auto_update_hours(&guard)
    }

    /// Sets the automatic update interval (0 = off, at most 168 hours).
    pub fn set_subscription_auto_update_hours(&self, hours: u32) -> Result<(), AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::set_subscription_auto_update_hours(&guard, hours)
    }

    /// Updates every remote subscription whose last fetch is older than the
    /// automatic update interval. The app calls this when it comes to the
    /// foreground and from background refresh. Failures are recorded in the
    /// subscription's report and do not stop the others.
    pub fn refresh_due_subscriptions(&self) -> Result<Vec<SubscriptionUpdateReport>, AetherError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let due = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            control_plane_impl::due_subscriptions(&guard, now)?
        };
        let mut reports = Vec::with_capacity(due.len());
        for id in due {
            let result = self.refresh_subscription(id.clone());
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            if let Err(e) = &result {
                control_plane_impl::record_subscription_failure(&guard, &id, e);
            }
            if let Some(report) = control_plane_impl::get_subscription_report(&guard, &id)? {
                reports.push(report);
            }
        }
        Ok(reports)
    }

    /// Runs concurrent Exit IP + AI & Streaming unlock checks (ChatGPT, Claude, Gemini, Netflix, YouTube, Disney+).
    /// Also records the detected real exit country code for the currently active node when valid.
    pub fn run_unlock_check(&self) -> Result<UnlockCheckReport, AetherError> {
        let report = unlock_check::run_unlock_check()?;
        let code = report.country_code.trim().to_ascii_uppercase();
        if code.len() == 2
            && code.bytes().all(|b| b.is_ascii_alphabetic())
            && let Ok(mut guard) = self.state.lock()
        {
            let active_node_id = control_plane_impl::list_groups(&guard)
                .into_iter()
                .find_map(|g| g.active_node_id);
            if let Some(node_id) = active_node_id
                && guard.node_regions.get(&node_id).map(String::as_str) != Some(code.as_str())
            {
                guard.node_regions.insert(node_id, code);
                control_plane_impl::save_node_regions(&guard);
            }
        }
        Ok(report)
    }

    /// Runs a real bounded 5 MB HTTPS download throughput speedtest against Cloudflare Global Edge.
    pub fn run_throughput_speedtest(&self) -> Result<SpeedtestResult, AetherError> {
        let route = self
            .simulate_rule("speed.cloudflare.com".to_string(), None, Some(443))
            .map(|r| {
                if r.final_action == r.resolved_node || r.resolved_node.is_empty() {
                    format!("{}（{}）", r.final_action, r.matched_rule)
                } else {
                    format!(
                        "{} → {}（{}）",
                        r.final_action, r.resolved_node, r.matched_rule
                    )
                }
            })
            .unwrap_or_default();
        let mut res = unlock_check::run_throughput_speedtest()?;
        res.route = route;
        Ok(res)
    }

    /// Simulates a request (URL/domain, optional IP & port) against all active rules with a full decision trace.
    pub fn simulate_rule(
        &self,
        url_or_domain: String,
        ip: Option<String>,
        port: Option<u16>,
    ) -> Result<RuleSimulationReport, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::simulate_rule(&guard, &url_or_domain, ip.as_deref(), port)
    }

    fn lock_cp(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, control_plane_impl::ControlPlaneState>, AetherError> {
        self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })
    }

    /// Services whose exit, node and DNS updates must not change silently
    /// (M4.13, ADR-0018).
    pub fn list_protected_services(&self) -> Result<Vec<ProtectedService>, AetherError> {
        let guard = self.lock_cp()?;
        crate::guard::list_services(&guard)
    }

    /// Creates (empty `id`) or replaces a protected service; at most 50.
    pub fn save_protected_service(
        &self,
        service: ProtectedService,
    ) -> Result<ProtectedService, AetherError> {
        let guard = self.lock_cp()?;
        crate::guard::save_service(&guard, service)
    }

    pub fn delete_protected_service(&self, id: String) -> Result<(), AetherError> {
        let guard = self.lock_cp()?;
        crate::guard::delete_service(&guard, &id)
    }

    /// Checks every protected service against the version in effect.
    pub fn check_protected_services(&self) -> Result<ProtectionReport, AetherError> {
        let mut guard = self.lock_cp()?;
        crate::guard::check_protected(&mut guard)
    }

    /// Updates held back by the guardrails that are still valid, newest
    /// first (ones previewed against an older version are dropped).
    pub fn list_pending_updates(&self) -> Result<Vec<PendingUpdate>, AetherError> {
        let guard = self.lock_cp()?;
        crate::guard::list_pending(&guard)
    }

    /// Applies a held update; a blocked one needs `override_block`.
    pub fn apply_pending_update(
        &self,
        id: String,
        override_block: bool,
    ) -> Result<CompileSummary, AetherError> {
        let mut guard = self.lock_cp()?;
        control_plane_impl::apply_pending_update(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &id,
            override_block,
        )
    }

    pub fn discard_pending_update(&self, id: String) -> Result<(), AetherError> {
        let guard = self.lock_cp()?;
        crate::guard::discard_pending(&guard, &id)
    }

    /// Config history, newest first (10 versions / 8 MiB; the version in
    /// effect is never pruned).
    pub fn list_config_versions(&self) -> Result<Vec<ConfigVersionView>, AetherError> {
        let guard = self.lock_cp()?;
        crate::guard::list_versions(&guard)
    }

    /// Restores a config version without network: compiles and publishes a
    /// new generation from the stored inputs, then re-checks protections.
    pub fn restore_config_version(&self, id: String) -> Result<RestoreResult, AetherError> {
        let mut guard = self.lock_cp()?;
        control_plane_impl::restore_config_version(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &id,
        )
    }

    /// Full decision chain of one connection from the data-plane decision log:
    /// host source, DNS, the matched rule (with the rules skipped before it),
    /// policy groups, node, timings, and whether the simulator agrees (M4.8).
    pub fn get_connection_trace(&self, conn_id: u64) -> Result<ConnectionTrace, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::get_connection_trace(&guard, &self.ipc_endpoint, conn_id)
    }

    /// Recent connections from the data-plane decision log, oldest first,
    /// including those made while the app was not showing the connection list.
    pub fn list_recent_connections(
        &self,
        limit: u16,
    ) -> Result<Vec<ConnectionSummary>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::list_recent_connections(&guard, &self.ipc_endpoint, limit)
    }

    /// Audits all active rules for duplicates, shadowed/unreachable rules, and unknown targets.
    pub fn audit_rules(&self) -> Result<RuleAuditReport, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::audit_rules(&guard)
    }

    /// Exports the active nodes and rules to `"surge"`, `"clash"`, or `"singbox"` format.
    pub fn export_config_format(&self, format: String) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::export_config_format(&guard, &format)
    }

    /// What the tunnel records in the persistent log (ADR-0020).
    pub fn get_log_settings(&self) -> LogSettings {
        crate::logs::get_settings(&self.shared_dir)
    }

    /// Saves the log settings; the tunnel applies them within a few seconds.
    pub fn set_log_settings(&self, settings: LogSettings) -> Result<(), AetherError> {
        crate::logs::set_settings(&self.shared_dir, &settings)
    }

    /// Days that have a log file, newest first.
    pub fn list_log_days(&self) -> Vec<LogDay> {
        crate::logs::list_days(&self.shared_dir)
    }

    /// One page of `day`'s log, newest first, filtered by kind and keyword.
    /// `limit` is capped at 500.
    pub fn read_log(
        &self,
        day: String,
        kind: Option<LogKind>,
        keyword: Option<String>,
        offset: u32,
        limit: u32,
    ) -> Result<LogPage, AetherError> {
        crate::logs::read(
            &self.shared_dir,
            &day,
            kind,
            keyword.as_deref(),
            offset,
            limit,
        )
    }

    /// The log of `day` (or all days) as JSON lines, redacted again, for
    /// the share sheet.
    pub fn export_log(&self, day: Option<String>) -> Result<String, AetherError> {
        crate::logs::export(&self.shared_dir, day.as_deref())
    }

    /// Deletes every log file; returns how many days were deleted.
    pub fn delete_logs(&self) -> Result<u32, AetherError> {
        crate::logs::delete_all(&self.shared_dir)
    }

    /// Per-network rules in priority order, each with `issues` for parts the
    /// current configuration cannot satisfy (M4.14, ADR-0019).
    pub fn list_network_policies(&self) -> Result<Vec<NetworkPolicy>, AetherError> {
        let guard = self.lock_state()?;
        control_plane_impl::list_network_policies(&guard)
    }

    /// Adds (empty `id`) or replaces a per-network rule, then recompiles so
    /// the tunnel picks it up. Returns the stored rule.
    pub fn save_network_policy(&self, policy: NetworkPolicy) -> Result<NetworkPolicy, AetherError> {
        let mut guard = self.lock_state()?;
        control_plane_impl::save_network_policy(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            policy,
        )
    }

    /// Deletes a per-network rule and recompiles.
    pub fn delete_network_policy(&self, id: String) -> Result<(), AetherError> {
        let mut guard = self.lock_state()?;
        control_plane_impl::delete_network_policy(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &id,
        )
    }

    /// Moves a per-network rule to `to_index` (first match wins) and recompiles.
    pub fn move_network_policy(&self, id: String, to_index: u32) -> Result<(), AetherError> {
        let mut guard = self.lock_state()?;
        control_plane_impl::move_network_policy(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &id,
            to_index,
        )
    }

    /// Wi-Fi names on which the system should turn the VPN off: the shell
    /// installs them as on-demand rules (ADR-0019 §5).
    pub fn vpn_off_wifi_names(&self) -> Result<Vec<String>, AetherError> {
        let guard = self.lock_state()?;
        control_plane_impl::vpn_off_wifi_names(&guard)
    }

    /// Networks the tunnel has been on and the policy switches it made, as
    /// the tunnel recorded them (empty before the first connection).
    pub fn network_history(&self) -> NetworkHistoryView {
        crate::network_policy::history(std::path::Path::new(&self.shared_dir))
    }

    /// Exports the active configuration (nodes, groups, rules, DNS) to
    /// `format`. `include_secrets = false` gives the share copy with every
    /// password, UUID and key replaced by `REPLACE_ME` (M4.14, Q25).
    pub fn export_profile(
        &self,
        format: ExportFormat,
        include_secrets: bool,
    ) -> Result<ExportResult, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::export_profile(&guard, format, include_secrets)
    }

    /// Diagnoses `url_or_domain`: rule, node and why, DNS, and a real
    /// connection test (through the tunnel when it is on), ending in a
    /// verdict. Takes up to about 30 s on a dead path.
    pub fn diagnose_site(&self, url_or_domain: String) -> Result<SiteDiagnosis, AetherError> {
        let (host, port) = site_diagnosis::host_port(&url_or_domain);
        if host.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "请输入网址或域名",
                false,
            ));
        }
        let sim = self.simulate_rule(host.clone(), None, Some(port)).ok();
        let fake_ip_range = self.get_fake_ip_range().unwrap_or_default();
        let (tunnel_on, smart_choice) = match self.smart_status(None) {
            Ok(groups) => {
                let choice = groups.iter().find_map(|g| {
                    g.choices
                        .iter()
                        .filter(|c| c.site != "*" && !c.site.starts_with('@'))
                        .find(|c| host == c.site || host.ends_with(&format!(".{}", c.site)))
                        .map(|c| (g.group_name.clone(), c.node_name.clone()))
                });
                (true, choice)
            }
            Err(e) => (e.code != ErrorCode::IpcDisconnected, None),
        };
        site_diagnosis::run(site_diagnosis::Context {
            host,
            port,
            sim,
            tunnel_on,
            smart_choice,
            fake_ip_range,
        })
    }

    /// Explains why a particular node is recommended for `domain`, including
    /// per-domain pin status, matched rule, and ranked candidate nodes.
    pub fn explain_smart_route(
        &self,
        domain: String,
    ) -> Result<DomainRouteExplanation, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::explain_smart_route(&guard, &domain)
    }

    /// Pins `domain` to `node_name`, recompiling and hot-reloading runtime rules.
    pub fn pin_domain_node(
        &self,
        domain: String,
        node_name: String,
    ) -> Result<CompileSummary, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::pin_domain_node(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &domain,
            &node_name,
        )
    }

    /// Removes a per-domain node pin and recompiles runtime rules.
    pub fn unpin_domain_node(&self, domain: String) -> Result<CompileSummary, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::unpin_domain_node(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &domain,
        )
    }

    /// Lists all active per-domain node pins.
    pub fn list_domain_pins(&self) -> Result<Vec<DomainPinEntry>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::list_domain_pins(&guard)
    }

    /// Audits raw module content for MITM/Script/Rewrite/DNS/Rule permissions and SHA-256 hash.
    pub fn audit_module_content(
        &self,
        name: String,
        raw_content: String,
        module_id: Option<String>,
    ) -> Result<ModuleAuditReport, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::audit_module_content(&guard, &name, &raw_content, module_id.as_deref())
    }

    /// Locks the current SHA-256 fingerprint of an installed module in SQLite.
    pub fn lock_module_hash(&self, module_id: String) -> Result<String, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::lock_module_hash(&guard, &module_id)
    }

    /// Audits all installed modules and checks their SHA-256 hash locks.
    pub fn verify_all_modules_integrity(&self) -> Result<Vec<ModuleAuditReport>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::verify_all_modules_integrity(&guard)
    }

    /// Returns the current BYOK AI Assistant configuration (API key is always masked).
    pub fn get_ai_config(&self) -> Result<AiConfigView, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        Ok(control_plane_impl::get_ai_config(&guard))
    }

    /// Saves BYOK AI Assistant configuration (`api_key = None` keeps existing key).
    pub fn save_ai_config(
        &self,
        base_url: String,
        model: String,
        api_key: Option<String>,
        redact_credentials: bool,
    ) -> Result<AiConfigView, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::save_ai_config(
            &guard,
            &base_url,
            &model,
            api_key.as_deref(),
            redact_credentials,
        )
    }

    /// Tests connectivity to the AI model endpoint with one minimal request (F5).
    /// When `api_key` is `None` or empty, uses the key already saved in the Keychain.
    pub fn test_ai_connection(
        &self,
        base_url: String,
        model: String,
        api_key: Option<String>,
    ) -> Result<AiConnectionTestResult, AetherError> {
        let stored_key = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            ai_assistant::load_raw_api_key(guard.storage.as_ref())
        };
        let effective_key = api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(stored_key.as_deref());
        Ok(ai_assistant::test_ai_connection(
            None,
            &base_url,
            &model,
            effective_key,
        ))
    }

    /// Lists every script in the active profile and active config (M4.15 T13).
    pub fn list_scripts(&self) -> Result<Vec<ScriptView>, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let Some(pid) = guard.active_profile_id.as_deref() else {
            return Ok(Vec::new());
        };
        Ok(scripts::list_views(&guard, pid))
    }

    /// Enables or disables a named script and recompiles the active profile (M4.15 T13).
    pub fn set_script_enabled(
        &self,
        script_name: String,
        enabled: bool,
    ) -> Result<Vec<ScriptView>, AetherError> {
        let profile_id = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let Some(store) = guard.storage.as_ref() else {
                return Err(AetherError::new(
                    ErrorCode::StorageError,
                    "storage unavailable",
                    false,
                ));
            };
            scripts::set_enabled(store, &script_name, enabled)?;
            guard.active_profile_id.clone()
        };
        if let Some(pid) = profile_id {
            let _ = self.compile_and_activate(pid)?;
        }
        self.list_scripts()
    }

    /// Sets or clears a user argument override for a named script and recompiles (M4.15 T13).
    pub fn set_script_argument(
        &self,
        script_name: String,
        argument: Option<String>,
    ) -> Result<Vec<ScriptView>, AetherError> {
        let profile_id = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let Some(store) = guard.storage.as_ref() else {
                return Err(AetherError::new(
                    ErrorCode::StorageError,
                    "storage unavailable",
                    false,
                ));
            };
            scripts::set_argument(store, &script_name, argument.as_deref())?;
            guard.active_profile_id.clone()
        };
        if let Some(pid) = profile_id {
            let _ = self.compile_and_activate(pid)?;
        }
        self.list_scripts()
    }

    /// Forces a fresh download of all enabled scripts in the active profile and recompiles (M4.15 T13).
    pub fn refresh_scripts(&self) -> Result<Vec<ScriptView>, AetherError> {
        let (profile_id, urls) = {
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            let Some(pid) = guard.active_profile_id.clone() else {
                return Ok(Vec::new());
            };
            let entries = scripts::collect(&guard, &pid);
            let mut seen = std::collections::HashSet::new();
            let mut urls = Vec::new();
            for e in entries {
                if seen.insert(e.script_path.clone()) {
                    urls.push(e.script_path);
                }
            }
            (pid, urls)
        };
        if !urls.is_empty() {
            let fetched = sub_fetch::fetch_script_bodies(urls);
            let now_ms = i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis()),
            )
            .unwrap_or(i64::MAX);
            let guard = self.state.lock().map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "control-plane state lock poisoned",
                    false,
                )
            })?;
            if let Some(store) = guard.storage.as_ref() {
                scripts::store_downloads(store, fetched, now_ms);
            }
        }
        let _ = self.compile_and_activate(profile_id)?;
        self.list_scripts()
    }

    /// Runs a stored script offline in the control plane with sample input (M4.15 T13).
    pub fn test_script(&self, input: ScriptTestInput) -> Result<ScriptRunResult, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        let Some(pid) = guard.active_profile_id.as_deref() else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "no active profile",
                false,
            ));
        };
        scripts::dry_run(&guard, pid, &input)
    }

    /// Asks the running tunnel to execute a named script (typically cron) now via IPC (M4.15 T13).
    pub fn run_script_now(&self, script_name: String) -> Result<ScriptRunResult, AetherError> {
        match control_plane_impl::send_ipc_oneshot(
            &self.ipc_endpoint,
            aether_ipc::IpcRequest::RunScriptNow { script_name },
        )? {
            aether_ipc::IpcResponse::ScriptRun { result } => Ok(ScriptRunResult {
                script_name: result.script_name,
                elapsed_ms: result.elapsed_ms,
                outcome: result.outcome,
                logs: result.logs,
                output_summary: None,
            }),
            other => Err(AetherError::new(
                ErrorCode::IpcProtocolMismatch,
                format!("unexpected IPC reply to RunScriptNow: {other:?}"),
                true,
            )),
        }
    }

    /// Lists stored keys (names and byte sizes only) in the tunnel's encrypted script store (M4.15 T13).
    pub fn list_script_store_keys(
        &self,
        script_name: Option<String>,
    ) -> Result<Vec<ScriptStoreKeyView>, AetherError> {
        match control_plane_impl::send_ipc_oneshot(
            &self.ipc_endpoint,
            aether_ipc::IpcRequest::ListScriptStoreKeys { script_name },
        )? {
            aether_ipc::IpcResponse::ScriptStoreKeys { entries } => Ok(entries
                .into_iter()
                .map(|e| ScriptStoreKeyView {
                    script_name: e.script_name,
                    key: e.key,
                    bytes: e.bytes,
                })
                .collect()),
            other => Err(AetherError::new(
                ErrorCode::IpcProtocolMismatch,
                format!("unexpected IPC reply to ListScriptStoreKeys: {other:?}"),
                true,
            )),
        }
    }

    /// Clears one script's store partition, or `None` to clear all script storage (M4.15 T13).
    pub fn clear_script_store(&self, script_name: Option<String>) -> Result<(), AetherError> {
        match control_plane_impl::send_ipc_oneshot(
            &self.ipc_endpoint,
            aether_ipc::IpcRequest::ClearScriptStore { script_name },
        )? {
            aether_ipc::IpcResponse::Ack => Ok(()),
            other => Err(AetherError::new(
                ErrorCode::IpcProtocolMismatch,
                format!("unexpected IPC reply to ClearScriptStore: {other:?}"),
                true,
            )),
        }
    }

    /// Generates a structured rule-edit proposal with diff preview from natural language.
    pub fn ai_propose_rule_edit(&self, instruction: String) -> Result<AiRuleProposal, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::ai_propose_rule_edit(&guard, &instruction)
    }

    /// Applies a previewed AI rule proposal, recording a 1-tap rollback snapshot first.
    pub fn apply_ai_rule_proposal(
        &self,
        added_rules: Vec<String>,
    ) -> Result<AiApplyResult, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::apply_ai_rule_proposal(
            &mut guard,
            &self.shared_dir,
            &self.ipc_endpoint,
            &added_rules,
        )
    }

    /// Rolls back the most recently applied AI rule edit and recompiles runtime rules.
    pub fn rollback_last_ai_edit(&self) -> Result<CompileSummary, AetherError> {
        let mut guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::rollback_last_ai_edit(&mut guard, &self.shared_dir, &self.ipc_endpoint)
    }

    /// Diagnoses a connection or routing issue using redacted context (BYOK LLM or local fallback).
    pub fn ai_diagnose_issue(
        &self,
        symptom: String,
        target_host: Option<String>,
    ) -> Result<AiDiagnosisReport, AetherError> {
        let guard = self.state.lock().map_err(|_| {
            AetherError::new(
                ErrorCode::InternalError,
                "control-plane state lock poisoned",
                false,
            )
        })?;
        control_plane_impl::ai_diagnose_issue(&guard, &symptom, target_host.as_deref())
    }

    /// Atomically publishes native Tailscale / Headscale configuration to
    /// `shared/state/tailscale.conf` so `PacketTunnel` / daemon reloads it live (ADR-0011).
    /// The auth key goes to the Keychain, not the file (F3): a non-empty
    /// `auth_key` replaces the saved key, an empty one keeps it. Platforms
    /// without a Keychain keep the key in the file.
    #[allow(clippy::too_many_arguments)]
    pub fn save_tailscale_config(
        &self,
        enabled: bool,
        auth_key: String,
        control_url: String,
        exit_node: String,
        always_derp: bool,
        use_subnets: bool,
        device_id: String,
    ) -> Result<(), AetherError> {
        let auth_key = zeroize::Zeroizing::new(auth_key);
        let settings = tailscale_conf::TailscaleSettings {
            enabled,
            control_url,
            exit_node,
            always_derp,
            use_subnets,
            device_id,
        };
        tailscale_conf::save(
            std::path::Path::new(&self.shared_dir),
            secret_store::platform_store().as_ref(),
            &settings,
            &auth_key,
        )
    }

    /// Whether a Tailscale auth key is saved (F3). The key itself is never
    /// handed back to the UI.
    pub fn has_tailscale_auth_key(&self) -> Result<bool, AetherError> {
        tailscale_conf::has_key(
            std::path::Path::new(&self.shared_dir),
            secret_store::platform_store().as_ref(),
        )
    }

    /// Deletes the saved Tailscale auth key (Keychain and file); the tunnel
    /// then stops Tailscale on its next check (F3).
    pub fn delete_tailscale_auth_key(&self) -> Result<(), AetherError> {
        tailscale_conf::delete_key(
            std::path::Path::new(&self.shared_dir),
            secret_store::platform_store().as_ref(),
        )
    }

    /// Reads the latest Tailscale runtime status snapshot written by `DataPlaneFacade`.
    pub fn get_tailscale_status(&self) -> Result<TailscaleStatusView, AetherError> {
        let status_path = std::path::Path::new(&self.shared_dir)
            .join("state")
            .join("tailscale_status.json");
        let Ok(raw) = std::fs::read_to_string(&status_path) else {
            return Ok(TailscaleStatusView {
                connected: false,
                state: "disabled".to_string(),
                self_ip: String::new(),
                self_name: String::new(),
                derp_region: 0,
                peers: Vec::new(),
                advertised_subnets: Vec::new(),
                last_error: None,
                updated_at_ms: 0,
            });
        };
        serde_json::from_str::<TailscaleStatusView>(&raw).map_err(|e| {
            AetherError::new(
                ErrorCode::ParseFailed,
                format!("invalid tailscale_status.json: {e}"),
                true,
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Data Plane Facade (iOS PacketTunnel / Android :vpn / Windows & Linux Daemon)
// ---------------------------------------------------------------------------

#[cfg(feature = "data-plane")]
mod data_plane_impl {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use aether_engine::tun::{TunPumpHandle, TunTcpStack, UdpNatTable};
    use aether_engine::{GenerationStore, SelectionStore};
    use aether_ipc::server::{HandlerFuture, IpcHandler, TelemetryHub};
    use aether_ipc::{IpcErrorCode, IpcEvent, IpcRequest, IpcResponse, PressureLevel};

    use super::MemoryPressureLevel;

    pub struct EngineIpcHandler {
        pub shared_dir: PathBuf,
        pub generations: Arc<GenerationStore>,
        pub selections: Arc<SelectionStore>,
    }

    impl IpcHandler for EngineIpcHandler {
        fn handle(&self, req: IpcRequest) -> HandlerFuture<'_> {
            Box::pin(async move {
                match req {
                    IpcRequest::Ping { seq } => Ok(IpcResponse::Pong { seq }),
                    IpcRequest::ReloadRuntime { generation } => {
                        match self.generations.reload(&self.shared_dir, Some(generation)) {
                            Ok(gen_id) => {
                                aether_engine::logfile::event(
                                    aether_engine::logfile::Level::Info,
                                    &format!("配置已更新（第 {gen_id} 代）"),
                                );
                                if let Some(loaded) = self.generations.current() {
                                    self.selections
                                        .restore_from_shared_dir(&self.shared_dir, &loaded.profile);
                                }
                                sync_fuse(
                                    &self.generations,
                                    &self.selections,
                                    &tokio::runtime::Handle::current(),
                                );
                                Ok(IpcResponse::ReloadDone { generation: gen_id })
                            }
                            Err(aether_engine::EngineError::GenerationMismatch { .. })
                            | Err(aether_engine::EngineError::InvalidCurrentPointer(_)) => Err((
                                IpcErrorCode::GenerationNotFound,
                                format!("generation {generation} not found in shared/current"),
                            )),
                            Err(e) => Err((IpcErrorCode::ValidationFailed, e.to_string())),
                        }
                    }
                    IpcRequest::SelectNode { group_id, node_id } => {
                        self.selections.select(group_id, node_id);
                        Ok(IpcResponse::Ack)
                    }
                    IpcRequest::TriggerProbe { .. }
                    | IpcRequest::SubscribeTelemetry { .. }
                    | IpcRequest::UnsubscribeTelemetry => Ok(IpcResponse::Ack),
                    IpcRequest::GetConnectionTrace { conn_id } => {
                        Ok(IpcResponse::ConnectionTrace {
                            trace: aether_engine::DecisionLog::global()
                                .get(conn_id)
                                .map(Box::new),
                        })
                    }
                    IpcRequest::GetRecentConnections { limit } => {
                        Ok(IpcResponse::RecentConnections {
                            traces: aether_engine::DecisionLog::global().recent(limit),
                        })
                    }
                    req @ (IpcRequest::GetHttpRecords { .. }
                    | IpcRequest::GetMitmStatus
                    | IpcRequest::ClearMitmBypass { .. }) => {
                        aether_engine::http::handle_ipc(&req, || {
                            aether_engine::mitm::MitmRuntime::global()
                                .active_host_count(&self.generations)
                        })
                        .ok_or((
                            IpcErrorCode::Internal,
                            "HTTP / MITM request not handled".to_string(),
                        ))
                    }
                    req @ (IpcRequest::RunScriptNow { .. }
                    | IpcRequest::ListScriptStoreKeys { .. }
                    | IpcRequest::ClearScriptStore { .. }) => {
                        aether_engine::scripting::ScriptRuntime::global()
                            .handle_ipc(&req, &self.generations)
                            .await
                            .unwrap_or_else(|| {
                                Err((
                                    IpcErrorCode::Internal,
                                    "script request not handled".to_string(),
                                ))
                            })
                    }
                    req @ (IpcRequest::GetFuseStatus
                    | IpcRequest::FusePing { .. }
                    | IpcRequest::GetFuseSelfEndpoints) => {
                        aether_engine::fuse::FuseRuntime::global()
                            .handle_ipc(&req)
                            .await
                            .ok_or((
                                IpcErrorCode::Internal,
                                "fuse request not handled".to_string(),
                            ))
                    }
                    req @ (IpcRequest::GetSmartStatus { .. }
                    | IpcRequest::GetNodeStats { .. }
                    | IpcRequest::ProbeNode { .. }) => {
                        aether_engine::smart::runtime::SmartRuntime::global()
                            .handle_ipc(&req)
                            .await
                            .ok_or((
                                IpcErrorCode::Internal,
                                "smart request not handled".to_string(),
                            ))
                    }
                    IpcRequest::GetHealthSnapshot => {
                        let Some(loaded) = self.generations.current() else {
                            return Ok(IpcResponse::HealthSnapshot { nodes: Vec::new() });
                        };
                        let use_http204 = std::fs::read_to_string(
                            self.shared_dir.join("state").join("probe.conf"),
                        )
                        .map(|s| s.contains("method=http204"))
                        .unwrap_or(false);
                        let registry = if use_http204 {
                            Some(std::sync::Arc::new(
                                aether_engine::OutboundRegistry::from_runtime_profile(
                                    &loaded.profile,
                                ),
                            ))
                        } else {
                            None
                        };
                        let mut join_set = tokio::task::JoinSet::new();
                        for node in &loaded.profile.nodes {
                            let id = node.id.clone();
                            let target = match node.server.parse::<std::net::IpAddr>() {
                                Ok(ip) => aether_engine::TargetAddr::Ip(std::net::SocketAddr::new(
                                    ip, node.port,
                                )),
                                Err(_) => aether_engine::TargetAddr::Domain(
                                    node.server.clone(),
                                    node.port,
                                ),
                            };
                            let ob_opt = registry.as_ref().and_then(|r| r.get(&id));
                            join_set.spawn(async move {
                                let start = std::time::Instant::now();
                                let ok = if let Some(ob) = ob_opt {
                                    let url_target = aether_engine::TargetAddr::Domain(
                                        "www.gstatic.com".to_string(),
                                        80,
                                    );
                                    tokio::time::timeout(
                                        std::time::Duration::from_millis(2500),
                                        async {
                                            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                                            let mut s = ob.dial_tcp(&url_target, None).await.ok()?;
                                            s.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n")
                                                .await
                                                .ok()?;
                                            let mut b = [0u8; 32];
                                            let n = s.read(&mut b).await.ok()?;
                                            if n > 0 { Some(()) } else { None }
                                        },
                                    )
                                    .await
                                    .ok()
                                    .flatten()
                                    .is_some()
                                } else {
                                    tokio::time::timeout(
                                        std::time::Duration::from_millis(1500),
                                        <aether_engine::DirectOutbound as aether_engine::Outbound>::dial_tcp(
                                            &aether_engine::DirectOutbound,
                                            &target,
                                            None,
                                        ),
                                    )
                                    .await
                                    .is_ok_and(|r| r.is_ok())
                                };
                                if ok {
                                    let ms = u32::try_from(start.elapsed().as_millis())
                                        .unwrap_or(u32::MAX)
                                        .max(1);
                                    let score = if ms < 100 {
                                        100
                                    } else if ms < 250 {
                                        85
                                    } else if ms < 500 {
                                        65
                                    } else if ms < 1000 {
                                        40
                                    } else {
                                        20
                                    };
                                    aether_ipc::NodeHealthSnapshot {
                                        node_id: id,
                                        score,
                                        rtt_ms: Some(ms),
                                        success_ratio_permille: 1000,
                                    }
                                } else {
                                    aether_ipc::NodeHealthSnapshot {
                                        node_id: id,
                                        score: 0,
                                        rtt_ms: None,
                                        success_ratio_permille: 0,
                                    }
                                }
                            });
                        }
                        let mut nodes = Vec::new();
                        while let Some(joined) = join_set.join_next().await {
                            if let Ok(snap) = joined {
                                nodes.push(snap);
                            }
                        }
                        Ok(IpcResponse::HealthSnapshot { nodes })
                    }
                }
            })
        }
    }

    pub struct DataPlaneRuntimeState {
        pub generations: Arc<GenerationStore>,
        pub selections: Arc<SelectionStore>,
        pub telemetry_hub: Arc<TelemetryHub>,
        pub tcp_stack: Arc<Mutex<TunTcpStack>>,
        pub udp_nat: Mutex<UdpNatTable<u64>>,
        pub pump_handle: Mutex<TunPumpHandle>,
        pub inbound_handle: Mutex<Option<aether_engine::inbound::MixedInboundHandle>>,
        pub shutdown_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        /// Last network path reported by the shell (smart routing, S7).
        pub last_path: Mutex<Option<String>>,
        /// Last Wi-Fi name from `notify_wifi`, to log only changes.
        pub last_wifi: Mutex<Option<String>>,
        /// Re-punches direct paths on network changes (ADR-0021).
        pub tailscale: std::sync::Arc<aether_engine::tailscale::TailscaleManager>,
        /// Cron scripts of the generation in use (M4.15 T11); stops on drop.
        pub _script_cron: aether_engine::scripting::cron::CronHandle,
        pub _runtime: tokio::runtime::Runtime,
    }

    pub fn map_pressure(level: MemoryPressureLevel) -> PressureLevel {
        match level {
            MemoryPressureLevel::Normal => PressureLevel::Normal,
            MemoryPressureLevel::Warning => PressureLevel::Warning,
            MemoryPressureLevel::Critical => PressureLevel::Critical,
        }
    }

    /// Loads the MITM CA from the shared Keychain item when the generation
    /// in use turns HTTPS decryption on, and drops it from memory when it is
    /// off (ADR-0022). Without a CA every listed host is passed through.
    pub fn sync_mitm_ca(generations: &GenerationStore) {
        let mitm = aether_engine::mitm::MitmRuntime::global();
        let enabled = generations
            .current()
            .and_then(|g| mitm.policy_for(&g))
            .is_some();
        if !enabled {
            mitm.clear_ca();
            return;
        }
        let note = |msg: &str| {
            aether_engine::logfile::event(aether_engine::logfile::Level::Warn, msg);
        };
        match crate::mitm_keystore::platform_store().load() {
            Ok(Some(material)) => {
                if mitm
                    .set_ca(&material.cert_der, &material.key_pkcs8)
                    .is_err()
                {
                    mitm.clear_ca();
                    note("HTTPS 解密：钥匙串里的 CA 无法使用，列表中的网站将直接转发");
                }
            }
            Ok(None) => {
                mitm.clear_ca();
                note("HTTPS 解密：还没有 CA 证书，列表中的网站将直接转发");
            }
            Err(e) => {
                mitm.clear_ca();
                if e.code != crate::ErrorCode::Unsupported {
                    note("HTTPS 解密：读取 CA 失败，列表中的网站将直接转发");
                }
            }
        }
    }

    /// Gives the script runtime its network (through the rules), its
    /// encrypted store and starts the cron timer (M4.15 T11, ADR-0024 §3).
    /// Without a Keychain key the store lives in memory for this run.
    pub fn start_scripts(
        shared_dir: &std::path::Path,
        generations: &Arc<GenerationStore>,
        selections: &Arc<SelectionStore>,
        handle: &tokio::runtime::Handle,
    ) -> aether_engine::scripting::cron::CronHandle {
        use aether_engine::scripting::{ScriptRuntime, net, store};
        let scripts = ScriptRuntime::global();
        let router = Arc::new(net::GenerationRouter {
            generations: Arc::clone(generations),
            selections: Arc::clone(selections),
        });
        scripts.set_network(Arc::new(net::EngineNetwork::new(router, handle.clone())));
        let keys = crate::script_keystore::platform_store();
        match crate::script_keystore::get_or_create(
            keys.as_ref(),
            store::EncryptedScriptStore::new_key,
        ) {
            Ok(key) => {
                let path = store::EncryptedScriptStore::path_in(shared_dir);
                scripts.set_encrypted_store(Arc::new(store::EncryptedScriptStore::new(path, &key)));
            }
            Err(e) => {
                if e.code != crate::ErrorCode::Unsupported {
                    aether_engine::logfile::event(
                        aether_engine::logfile::Level::Warn,
                        "脚本存储：读取钥匙串失败，本次运行的脚本数据只保存在内存里",
                    );
                }
            }
        }
        aether_engine::scripting::cron::spawn_scheduler(handle, Arc::clone(generations), scripts)
    }

    /// Hands script notifications to the shell's [`crate::ScriptEventSink`].
    pub struct ScriptSinkAdapter(pub Box<dyn crate::ScriptEventSink>);

    impl aether_engine::scripting::ScriptEventSink for ScriptSinkAdapter {
        fn notify(&self, script: &str, n: &aether_engine::scripting::ScriptNotification) {
            self.0.on_script_notification(crate::ScriptNotice {
                script_name: script.to_string(),
                title: n.title.clone(),
                subtitle: n.subtitle.clone(),
                body: n.body.clone(),
                open_url: n.open_url.clone(),
                media_url: n.media_url.clone(),
            });
        }
    }

    /// Synchronizes `FuseRuntime::global()` with the current generation's
    /// `fuse` config and the local X25519 private key from the OS Keychain.
    pub fn sync_fuse(
        generations: &Arc<aether_engine::GenerationStore>,
        selections: &Arc<aether_engine::SelectionStore>,
        handle: &tokio::runtime::Handle,
    ) {
        let fuse_cfg = generations.current().and_then(|g| g.profile.fuse.clone());
        let priv_key = if fuse_cfg.as_ref().is_some_and(|c| c.enabled) {
            crate::secret_store::load_fuse_private_key(
                crate::secret_store::platform_store().as_ref(),
            )
            .ok()
            .flatten()
            .map(|k| *k)
        } else {
            None
        };
        let relay_dialer: Arc<dyn aether_engine::fuse::FuseRelayDialer> =
            Arc::new(aether_engine::fuse::EngineFuseRelayDialer::new(
                Arc::clone(generations),
                Arc::clone(selections),
            ));
        handle.spawn(async move {
            let _ = aether_engine::fuse::FuseRuntime::global()
                .sync_config(fuse_cfg.as_ref(), priv_key, Some(relay_dialer), None)
                .await;
        });
    }

    pub fn emit_pressure_warning(hub: &TelemetryHub, level: MemoryPressureLevel) {
        if hub.subscriber_count() == 0 {
            return;
        }
        let mapped = map_pressure(level);
        if matches!(mapped, PressureLevel::Warning | PressureLevel::Critical) {
            hub.publish(IpcEvent::MemoryWarning {
                level: mapped,
                footprint_bytes: 0,
            });
        }
    }
}

#[cfg(feature = "data-plane")]
#[allow(dead_code)]
pub struct DataPlaneFacade {
    shared_dir: String,
    ipc_endpoint: String,
    inner: data_plane_impl::DataPlaneRuntimeState,
}

#[cfg(feature = "data-plane")]
impl DataPlaneFacade {
    /// Start the constrained tokio runtime, load the generation named by
    /// `shared/current`, start the IPC server.
    pub fn start_with_tun_fd(
        tun_fd: i32,
        shared_dir: String,
        ipc_endpoint: String,
        is_mobile_constrained: bool,
    ) -> Result<Self, AetherError> {
        if tun_fd < 0 {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "tun_fd must be a valid non-negative file descriptor",
                false,
            ));
        }
        if shared_dir.is_empty() || ipc_endpoint.is_empty() {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "shared_dir and ipc_endpoint must not be empty",
                false,
            ));
        }

        let runtime = aether_engine::build_tokio_runtime(is_mobile_constrained)
            .map_err(|e| AetherError::new(ErrorCode::EngineStartFailed, e.to_string(), false))?;

        let generations = std::sync::Arc::new(aether_engine::GenerationStore::new());
        let selections = std::sync::Arc::new(aether_engine::SelectionStore::new());
        let telemetry_hub = std::sync::Arc::new(aether_ipc::server::TelemetryHub::new());

        let shared_path = std::path::PathBuf::from(&shared_dir);
        aether_engine::smart::runtime::SmartRuntime::global().init_persistence(&shared_path);
        if shared_path.join("current").is_file() {
            generations.reload(&shared_path, None).map_err(|e| {
                AetherError::new(ErrorCode::EngineStartFailed, e.to_string(), false)
            })?;
            if let Some(loaded) = generations.current() {
                selections.restore_from_shared_dir(&shared_path, &loaded.profile);
            }
        }

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let handler = std::sync::Arc::new(data_plane_impl::EngineIpcHandler {
            shared_dir: shared_path,
            generations: std::sync::Arc::clone(&generations),
            selections: std::sync::Arc::clone(&selections),
        });
        let ep_clone = ipc_endpoint.clone();
        let hub_clone = std::sync::Arc::clone(&telemetry_hub);
        runtime.spawn(async move {
            let _ = aether_ipc::server::run_server(ep_clone, handler, hub_clone, shutdown_rx).await;
        });

        // Persistent log (ADR-0020): writer, network-rule switches, periodic flush.
        aether_engine::logfile::init_global(&std::path::Path::new(&shared_dir).join("logs"));
        aether_engine::nethistory::init_global(std::path::Path::new(&shared_dir));
        aether_engine::netpolicy::set_switch_hook(Box::new(|sw| {
            if let Some(h) = aether_engine::nethistory::global() {
                h.set_policy(sw.to.clone(), aether_engine::nethistory::now_ms());
            }
            let msg = match (&sw.from, &sw.to) {
                (_, Some(to)) => format!("网络规则生效：{to}"),
                (Some(from), None) => format!("网络规则「{from}」不再适用，恢复配置本身的设置"),
                (None, None) => return,
            };
            aether_engine::logfile::event(aether_engine::logfile::Level::Info, &msg);
        }));
        runtime.spawn(async {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(
                aether_engine::limits::LOG_FLUSH_SECS,
            ));
            loop {
                tick.tick().await;
                aether_engine::logfile::flush();
            }
        });
        aether_engine::logfile::event(aether_engine::logfile::Level::Info, "隧道已启动");

        let tailscale_mgr =
            aether_engine::tailscale::TailscaleManager::new(std::path::PathBuf::from(&shared_dir));
        // F3: the auth key comes from the Keychain, not tailscale.conf.
        tailscale_mgr.set_auth_key_source(std::sync::Arc::new(|| {
            crate::secret_store::platform_store()
                .load(crate::secret_store::SecretItem::TailscaleAuthKey)
                .ok()
                .flatten()
                .map(|k| k.as_str().to_string())
        }));
        tailscale_mgr.spawn_background(runtime.handle());
        let tailscale_for_net = std::sync::Arc::clone(&tailscale_mgr);

        let tcp_stack = std::sync::Arc::new(std::sync::Mutex::new(
            aether_engine::tun::TunTcpStack::new(1500, false),
        ));
        let pump_handle = aether_engine::tun::spawn_tun_fd_pump(
            tun_fd,
            runtime.handle(),
            std::sync::Arc::clone(&tcp_stack),
            std::sync::Arc::clone(&generations),
            std::sync::Arc::clone(&selections),
            std::sync::Arc::clone(&telemetry_hub),
            Some(tailscale_mgr),
        );

        let inbound_handle = {
            let conf_path = std::path::Path::new(&shared_dir)
                .join("state")
                .join("inbound.conf");
            if let Ok(raw) = std::fs::read_to_string(&conf_path) {
                let cfg = aether_engine::inbound::LocalInboundConfig::parse_conf(&raw);
                if cfg.enabled {
                    runtime
                        .block_on(aether_engine::inbound::start_mixed_inbound(
                            cfg,
                            std::sync::Arc::clone(&generations),
                            std::sync::Arc::clone(&selections),
                        ))
                        .ok()
                } else {
                    None
                }
            } else {
                None
            }
        };

        data_plane_impl::sync_mitm_ca(&generations);
        data_plane_impl::sync_fuse(&generations, &selections, runtime.handle());
        aether_engine::fuse::FuseRuntime::global()
            .start_endpoints_watcher(std::path::PathBuf::from(&shared_dir), runtime.handle());
        let script_cron = data_plane_impl::start_scripts(
            std::path::Path::new(&shared_dir),
            &generations,
            &selections,
            runtime.handle(),
        );

        Ok(Self {
            shared_dir,
            ipc_endpoint,
            inner: data_plane_impl::DataPlaneRuntimeState {
                generations,
                selections,
                telemetry_hub,
                tcp_stack,
                udp_nat: std::sync::Mutex::new(aether_engine::tun::UdpNatTable::new()),
                pump_handle: std::sync::Mutex::new(pump_handle),
                inbound_handle: std::sync::Mutex::new(inbound_handle),
                shutdown_tx: std::sync::Mutex::new(Some(shutdown_tx)),
                last_path: std::sync::Mutex::new(None),
                last_wifi: std::sync::Mutex::new(None),
                tailscale: tailscale_for_net,
                _script_cron: script_cron,
                _runtime: runtime,
            },
        })
    }

    /// Re-read `shared/current` and atomically switch to that generation
    /// without interrupting existing connections. Returns the generation now
    /// in use.
    pub fn reload_runtime(&self) -> Result<u64, AetherError> {
        let shared_path = std::path::Path::new(&self.shared_dir);
        let gen_id = self
            .inner
            .generations
            .reload(shared_path, None)
            .map_err(|e| AetherError::new(ErrorCode::CompileFailed, e.to_string(), true))?;
        if let Some(loaded) = self.inner.generations.current() {
            self.inner
                .selections
                .restore_from_shared_dir(shared_path, &loaded.profile);
        }
        data_plane_impl::sync_mitm_ca(&self.inner.generations);
        data_plane_impl::sync_fuse(
            &self.inner.generations,
            &self.inner.selections,
            self.inner._runtime.handle(),
        );
        Ok(gen_id)
    }

    /// Network path update from the shell. `interface_name` identifies the
    /// path (the iOS shell sends `<status>|<cellular>|<constrained>`); smart
    /// routing treats a different value than last time as a network change
    /// (S7). A trailing `|1` / `|true` marks a constrained (Low Data) path.
    pub fn notify_network_changed(
        &self,
        interface_name: String,
        is_cellular: bool,
        mtu: u32,
    ) -> Result<(), AetherError> {
        if let Ok(mut nat) = self.inner.udp_nat.lock() {
            nat.clear();
        }
        if let Ok(mut stack) = self.inner.tcp_stack.lock() {
            stack.set_mtu(mtu as usize);
        }
        let changed = self.inner.last_path.lock().is_ok_and(|mut last| {
            let changed = last.as_deref().is_some_and(|l| l != interface_name);
            *last = Some(interface_name.clone());
            changed
        });
        aether_engine::netpolicy::NetworkPolicyState::global().set_cellular(is_cellular);
        if let Some(h) = aether_engine::nethistory::global() {
            h.set_cellular(is_cellular, aether_engine::nethistory::now_ms());
        }
        let rt = aether_engine::smart::runtime::SmartRuntime::global();
        let low_data = interface_name.ends_with("|1") || interface_name.ends_with("|true");
        rt.with_core(|c| c.set_low_data(low_data));
        if changed {
            self.inner.tailscale.network_changed();
            aether_engine::fuse::FuseRuntime::global()
                .notify_network_changed(self.inner._runtime.handle());
            aether_engine::logfile::event(
                aether_engine::logfile::Level::Info,
                if is_cellular {
                    "网络切换：蜂窝网络"
                } else {
                    "网络切换：Wi-Fi 或有线"
                },
            );
        }
        if changed {
            let _guard = self.inner._runtime.enter();
            let kind = if is_cellular {
                aether_engine::smart::NetKind::Cellular
            } else {
                aether_engine::smart::NetKind::Wifi
            };
            rt.network_changed(kind);
        }
        Ok(())
    }

    /// The current Wi-Fi name (`NEHotspotNetwork.fetchCurrent`), `None` when
    /// not on Wi-Fi or the name is unavailable. Per-network rules
    /// (ADR-0019) are re-evaluated for new connections; existing ones stay.
    pub fn notify_wifi(&self, ssid: Option<String>) {
        let changed = self.inner.last_wifi.lock().is_ok_and(|mut last| {
            let changed = *last != ssid;
            last.clone_from(&ssid);
            changed
        });
        if changed && let Some(name) = &ssid {
            aether_engine::logfile::event(
                aether_engine::logfile::Level::Info,
                &format!("已连上 Wi-Fi「{name}」"),
            );
        }
        if let Some(h) = aether_engine::nethistory::global() {
            h.set_wifi(ssid.clone(), aether_engine::nethistory::now_ms());
        }
        aether_engine::netpolicy::NetworkPolicyState::global().set_wifi(ssid);
    }

    pub fn notify_power_state(&self, _is_screen_on: bool, is_low_power_mode: bool) {
        aether_engine::smart::runtime::SmartRuntime::global()
            .with_core(|c| c.set_low_power(is_low_power_mode));
        // Cron scripts wait while Low Power Mode is on (plan §2.4).
        aether_engine::scripting::ScriptRuntime::global().set_low_power(is_low_power_mode);
        aether_engine::fuse::FuseRuntime::global()
            .set_low_power(is_low_power_mode, self.inner._runtime.handle());
    }

    /// Where script notifications go (M4.15 T11): the PacketTunnel shell
    /// shows them as local notifications. `None` stops them; at most three
    /// per script per minute are delivered, the rest dropped and counted.
    pub fn set_script_event_sink(&self, sink: Option<Box<dyn ScriptEventSink>>) {
        let adapter = sink.map(|s| {
            std::sync::Arc::new(data_plane_impl::ScriptSinkAdapter(s))
                as std::sync::Arc<dyn aether_engine::scripting::ScriptEventSink>
        });
        aether_engine::scripting::ScriptRuntime::global().set_event_sink(adapter);
    }

    /// The tunnel is going to sleep (`NEPacketTunnelProvider.sleep`): smart
    /// routing stops probing and writes its stats (S7).
    pub fn sleep(&self) {
        aether_engine::smart::runtime::SmartRuntime::global().sleep();
        aether_engine::fuse::FuseRuntime::global().sleep(self.inner._runtime.handle());
        aether_engine::logfile::flush();
    }

    /// The tunnel woke up (`NEPacketTunnelProvider.wake`).
    pub fn wake(&self) {
        let _guard = self.inner._runtime.enter();
        aether_engine::smart::runtime::SmartRuntime::global().wake();
        aether_engine::fuse::FuseRuntime::global().wake(self.inner._runtime.handle());
    }

    /// The shell's latest measurement of the extension's physical memory
    /// footprint; shown in the app's statistics page via `TrafficTick`.
    pub fn report_memory_footprint(&self, bytes: u64) {
        aether_engine::trace::set_memory_footprint(bytes);
    }

    pub fn notify_memory_pressure(&self, level: MemoryPressureLevel) {
        if let Ok(mut stack) = self.inner.tcp_stack.lock() {
            stack.set_memory_pressure(data_plane_impl::map_pressure(level));
        }
        // Warning / Critical empty the leaf cache; Critical stops decrypting.
        aether_engine::mitm::MitmRuntime::global()
            .set_pressure(data_plane_impl::map_pressure(level));
        aether_engine::fuse::FuseRuntime::global().set_pressure(
            data_plane_impl::map_pressure(level),
            self.inner._runtime.handle(),
        );
        data_plane_impl::emit_pressure_warning(&self.inner.telemetry_hub, level);
    }

    pub fn stop(&self) -> Result<(), AetherError> {
        if let Ok(mut ib) = self.inner.inbound_handle.lock()
            && let Some(mut handle) = ib.take()
        {
            handle.stop();
        }
        aether_engine::smart::runtime::SmartRuntime::global().maybe_flush(true);
        aether_engine::logfile::event(aether_engine::logfile::Level::Info, "隧道已停止");
        aether_engine::logfile::flush();
        if let Ok(mut pump) = self.inner.pump_handle.lock() {
            pump.stop();
        }
        // Keep the CA private key in memory only while the tunnel runs.
        aether_engine::mitm::MitmRuntime::global().clear_ca();
        self.inner
            ._runtime
            .block_on(aether_engine::fuse::FuseRuntime::global().shutdown());
        if let Ok(mut guard) = self.inner.shutdown_tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn hello_facade_reports_version() {
        assert!(hello_facade().starts_with("aether-facade v"));
    }

    #[cfg(feature = "control-plane")]
    #[test]
    fn control_plane_init_rejects_empty_paths() {
        let err = ControlPlaneFacade::init(String::new(), "s".into(), "i".into())
            .err()
            .expect("empty data_dir must be rejected");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(!err.recoverable);
    }

    #[cfg(feature = "control-plane")]
    #[test]
    fn control_plane_import_detour_and_compile_publish() {
        let tmp =
            std::env::temp_dir().join(format!("aether_facade_m1_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let shared = tmp.join("shared");
        let facade = ControlPlaneFacade::init(
            tmp.join("data").to_string_lossy().into_owned(),
            shared.to_string_lossy().into_owned(),
            "ipc://test".into(),
        )
        .expect("init");

        let yaml = r#"
proxies:
  - {name: "NodeA", type: trojan, server: a.example.com, port: 443, password: p1}
  - {name: "NodeB", type: trojan, server: b.example.com, port: 443, password: p2}
proxy-groups:
  - {name: "Proxy", type: select, proxies: ["NodeA", "NodeB", DIRECT]}
rules:
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,DIRECT
"#;
        let report = facade
            .import_subscription(yaml.to_string(), None)
            .expect("import");
        assert_eq!(report.imported_nodes, 2);
        assert_eq!(report.imported_groups, 1);
        assert_eq!(report.imported_rules, 2);
        assert!(report.warnings.is_empty());

        assert_eq!(facade.list_nodes(None).expect("list_nodes").len(), 2);
        assert_eq!(
            facade
                .list_nodes(Some("Proxy".into()))
                .expect("list_nodes by group")
                .len(),
            2
        );
        assert_eq!(facade.list_groups().expect("list_groups").len(), 1);

        // Valid detour A -> B succeeds; adding B -> A must fail with CircularDetour.
        facade
            .set_detour("NodeA".into(), Some("NodeB".into()))
            .expect("valid detour");
        let cycle_err = facade
            .set_detour("NodeB".into(), Some("NodeA".into()))
            .unwrap_err();
        assert_eq!(cycle_err.code, ErrorCode::CircularDetour);

        let summary = facade
            .compile_and_activate(report.profile_id)
            .expect("compile_and_activate");
        assert_eq!(summary.generation, 1);
        assert!(summary.runtime_bytes > 0);
        assert!(summary.rule_blob_bytes >= 256);
        assert_eq!(summary.rule_count, 2);

        let current = std::fs::read_to_string(shared.join("current")).expect("read current");
        assert_eq!(current.trim(), "gen-000001");
        assert!(shared.join("gen-000001/runtime.bin").is_file());
        assert!(shared.join("gen-000001/rules.arule").is_file());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "control-plane")]
    #[test]
    fn subscription_options_filter_cap_and_tls_override() {
        let yaml = r#"
proxies:
  - {name: "HK-01", type: trojan, server: hk1.example.com, port: 443, password: p1}
  - {name: "HK-Expired", type: trojan, server: hk2.example.com, port: 443, password: p2}
  - {name: "JP-01", type: trojan, server: jp1.example.com, port: 443, password: p3}
  - {name: "US-01", type: trojan, server: us1.example.com, port: 443, password: p4}
proxy-groups:
  - {name: "Proxy", type: select, proxies: ["HK-01", "HK-Expired", "JP-01", "US-01"]}
rules:
  - MATCH,Proxy
"#;
        let mut outcome = aether_ir::parse_subscription(yaml).expect("parse");
        let opts = SubscriptionImportOptions {
            url: "https://example.com/sub".into(),
            name: Some("Test".into()),
            user_agent: None,
            max_nodes: Some(1),
            filter_pattern: Some("HK|JP|!Expired".into()),
            allow_insecure: Some(true),
            udp_relay: Some(true),
            tcp_fast_open: Some(false),
        };
        control_plane_impl::apply_subscription_options(&mut outcome.profile, &opts);
        assert_eq!(outcome.profile.nodes.len(), 1);
        assert_eq!(outcome.profile.nodes[0].name, "HK-01");
        assert!(
            outcome.profile.nodes[0]
                .tls
                .as_ref()
                .is_some_and(|t| t.insecure)
        );
        assert_eq!(outcome.profile.groups[0].members.len(), 1);
    }

    #[cfg(feature = "data-plane")]
    #[test]
    fn data_plane_rejects_negative_fd() {
        let err = DataPlaneFacade::start_with_tun_fd(-1, "s".into(), "i".into(), true)
            .err()
            .expect("negative fd must be rejected");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }
}

#[cfg(all(test, feature = "control-plane"))]
mod m414_ruleset_tests {
    #[test]
    fn quanx_list_keywords_are_read() {
        let rules = crate::control_plane_impl::parse_ruleset_text(
            "HOST,a.example.com,proxy\nhost-suffix, example.org, proxy\nHOST-KEYWORD,ads,reject\nIP6-CIDR,2001:db8::/32,direct\n",
        );
        assert_eq!(rules.len(), 4);
    }
}

/// M4.15 T2: generation publish with `scripts/` and `http/` (ADR-0024).
/// Nothing in the public API feeds the HTTP section yet, so the file path is
/// checked here; `tests/m415_publish.rs` covers the public compile path.
#[cfg(all(test, feature = "control-plane"))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod m415_publish_tests {
    use aether_runtime::{
        HttpAction, HttpEngineConfig, HttpMapBody, HttpMapLocal, HttpRule, HttpScript,
        HttpScriptKind, HttpScriptOrigin,
    };

    use crate::control_plane_impl::publish_generation;
    use crate::gen_files::sha256_hex;

    fn temp_shared(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aether-m415-pub-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }

    fn http_for(js: &[u8], data: &[u8]) -> HttpEngineConfig {
        HttpEngineConfig {
            rules: vec![HttpRule {
                pattern: r"^https://api\.example\.com/".into(),
                action: HttpAction::MapLocal(HttpMapLocal {
                    body: HttpMapBody::File {
                        sha256: sha256_hex(data),
                    },
                    status: 200,
                    headers: Vec::new(),
                }),
                source: "fixture".into(),
            }],
            scripts: vec![HttpScript {
                name: "fixture".into(),
                kind: HttpScriptKind::HttpResponse,
                pattern: Some(r"^https://api\.example\.com/".into()),
                sha256: sha256_hex(js),
                requires_body: true,
                binary_body_mode: false,
                max_size: 65_536,
                timeout_ms: 1000,
                argument: None,
                origin: HttpScriptOrigin::Surge,
                cron: None,
            }],
            ..HttpEngineConfig::default()
        }
    }

    #[test]
    fn writes_referenced_files_and_refuses_missing_ones() {
        let shared = temp_shared("files");
        let s = shared.to_string_lossy().to_string();

        publish_generation(&s, 1, b"rt1", b"ar1", None, &[]).unwrap();
        let g1 = shared.join("gen-000001");
        assert!(!g1.join("scripts").exists() && !g1.join("http").exists());

        let js: &[u8] = b"$done({ body: 'fixture' })";
        let data: &[u8] = b"{\"fixture\":true}";
        let http = http_for(js, data);
        publish_generation(&s, 2, b"rt2", b"ar2", Some(&http), &[data, js]).unwrap();
        let g2 = shared.join("gen-000002");
        assert_eq!(
            std::fs::read(g2.join(format!("scripts/{}.js", sha256_hex(js)))).unwrap(),
            js
        );
        assert_eq!(
            std::fs::read(g2.join(format!("http/{}", sha256_hex(data)))).unwrap(),
            data
        );
        assert_eq!(
            std::fs::read_to_string(shared.join("current"))
                .unwrap()
                .trim(),
            "gen-000002"
        );
        // The previous generation is untouched.
        assert_eq!(std::fs::read(g1.join("runtime.bin")).unwrap(), b"rt1");

        // A referenced script without its body: refused, nothing published.
        let err = publish_generation(&s, 3, b"rt3", b"ar3", Some(&http), &[data]).unwrap_err();
        assert_eq!(err.code, crate::ErrorCode::CompileFailed);
        assert!(!shared.join("gen-000003").exists());
        assert!(!shared.join("gen-000003.tmp").exists());
        assert_eq!(
            std::fs::read_to_string(shared.join("current"))
                .unwrap()
                .trim(),
            "gen-000002"
        );
        let _ = std::fs::remove_dir_all(&shared);
    }
}

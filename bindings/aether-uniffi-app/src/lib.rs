//! UniFFI control-plane bindings (`AetherCoreApp`).
//!
//! Exposes `aether_facade::ControlPlaneFacade` and shared view/telemetry types
//! to SwiftUI (and Kotlin control-plane if needed). Never links `aether-engine`.

// UniFFI proc-macros generate FFI extern glue that requires unsafe code.
#![allow(unsafe_code)]

use std::sync::Arc;
use thiserror::Error;

uniffi::setup_scaffolding!();

// ---------------------------------------------------------------------------
// Error Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ErrorCode {
    InvalidArgument,
    StorageError,
    ParseFailed,
    CircularDetour,
    CompileFailed,
    IpcDisconnected,
    IpcTimeout,
    IpcProtocolMismatch,
    EngineStartFailed,
    MemoryLimitExceeded,
    SyncCryptoFailed,
    InternalError,
    Unsupported,
}

impl From<aether_facade::ErrorCode> for ErrorCode {
    fn from(value: aether_facade::ErrorCode) -> Self {
        match value {
            aether_facade::ErrorCode::InvalidArgument => Self::InvalidArgument,
            aether_facade::ErrorCode::StorageError => Self::StorageError,
            aether_facade::ErrorCode::ParseFailed => Self::ParseFailed,
            aether_facade::ErrorCode::CircularDetour => Self::CircularDetour,
            aether_facade::ErrorCode::CompileFailed => Self::CompileFailed,
            aether_facade::ErrorCode::IpcDisconnected => Self::IpcDisconnected,
            aether_facade::ErrorCode::IpcTimeout => Self::IpcTimeout,
            aether_facade::ErrorCode::IpcProtocolMismatch => Self::IpcProtocolMismatch,
            aether_facade::ErrorCode::EngineStartFailed => Self::EngineStartFailed,
            aether_facade::ErrorCode::MemoryLimitExceeded => Self::MemoryLimitExceeded,
            aether_facade::ErrorCode::SyncCryptoFailed => Self::SyncCryptoFailed,
            aether_facade::ErrorCode::InternalError => Self::InternalError,
            aether_facade::ErrorCode::Unsupported => Self::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Error, uniffi::Error)]
pub enum AetherError {
    #[error("[{code:?}] {message}")]
    Facade {
        code: ErrorCode,
        message: String,
        recoverable: bool,
    },
}

impl From<aether_facade::AetherError> for AetherError {
    fn from(err: aether_facade::AetherError) -> Self {
        Self::Facade {
            code: err.code.into(),
            message: err.message,
            recoverable: err.recoverable,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared View & Telemetry Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FuseDeviceRole {
    Client,
    Host,
}

impl From<aether_facade::FuseDeviceRole> for FuseDeviceRole {
    fn from(v: aether_facade::FuseDeviceRole) -> Self {
        match v {
            aether_facade::FuseDeviceRole::Client => Self::Client,
            aether_facade::FuseDeviceRole::Host => Self::Host,
        }
    }
}

impl From<FuseDeviceRole> for aether_facade::FuseDeviceRole {
    fn from(v: FuseDeviceRole) -> Self {
        match v {
            FuseDeviceRole::Client => Self::Client,
            FuseDeviceRole::Host => Self::Host,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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

impl From<aether_facade::FuseSettingsInfo> for FuseSettingsInfo {
    fn from(v: aether_facade::FuseSettingsInfo) -> Self {
        Self {
            enabled: v.enabled,
            device_id: v.device_id,
            display_name: v.display_name,
            role: v.role.into(),
            listen_port: v.listen_port,
            virtual_ip: v.virtual_ip,
            public_key_b64: v.public_key_b64,
            fingerprint: v.fingerprint,
            allow_lan_access: v.allow_lan_access,
            allow_exit_node: v.allow_exit_node,
            lan_cidrs: v.lan_cidrs,
            default_relay_group: v.default_relay_group,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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
    pub source: String,
    pub updated_at_ms: u64,
    pub path_kind: String,
    pub active_endpoint: Option<String>,
    pub rtt_ms: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake_ms: u64,
    pub direct_hint: Option<String>,
}

impl From<aether_facade::FusePeerInfo> for FusePeerInfo {
    fn from(v: aether_facade::FusePeerInfo) -> Self {
        Self {
            device_id: v.device_id,
            display_name: v.display_name,
            public_key_b64: v.public_key_b64,
            fingerprint: v.fingerprint,
            role: v.role.into(),
            virtual_ip: v.virtual_ip,
            allow_lan_access: v.allow_lan_access,
            allow_exit_node: v.allow_exit_node,
            lan_cidrs: v.lan_cidrs,
            relay_group: v.relay_group,
            static_endpoints: v.static_endpoints,
            lan_endpoints: v.lan_endpoints,
            wan_endpoints: v.wan_endpoints,
            source: v.source,
            updated_at_ms: v.updated_at_ms,
            path_kind: v.path_kind,
            active_endpoint: v.active_endpoint,
            rtt_ms: v.rtt_ms,
            rx_bytes: v.rx_bytes,
            tx_bytes: v.tx_bytes,
            last_handshake_ms: v.last_handshake_ms,
            direct_hint: v.direct_hint,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FusePingResult {
    pub device_id: String,
    pub path_kind: String,
    pub rtt_ms: Option<u32>,
}

impl From<aether_facade::FusePingResult> for FusePingResult {
    fn from(v: aether_facade::FusePingResult) -> Self {
        Self {
            device_id: v.device_id,
            path_kind: v.path_kind,
            rtt_ms: v.rtt_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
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

impl From<aether_facade::ProxyProtocol> for ProxyProtocol {
    fn from(v: aether_facade::ProxyProtocol) -> Self {
        match v {
            aether_facade::ProxyProtocol::Vless => Self::Vless,
            aether_facade::ProxyProtocol::Vmess => Self::Vmess,
            aether_facade::ProxyProtocol::Trojan => Self::Trojan,
            aether_facade::ProxyProtocol::Shadowsocks => Self::Shadowsocks,
            aether_facade::ProxyProtocol::Hysteria2 => Self::Hysteria2,
            aether_facade::ProxyProtocol::Tuic => Self::Tuic,
            aether_facade::ProxyProtocol::WireGuard => Self::WireGuard,
            aether_facade::ProxyProtocol::Socks5 => Self::Socks5,
            aether_facade::ProxyProtocol::Http => Self::Http,
            aether_facade::ProxyProtocol::AnyTls => Self::AnyTls,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GroupStrategy {
    Manual,
    SmartAuto,
    Fallback,
    LoadBalance,
    Smart,
}

impl From<aether_facade::GroupStrategy> for GroupStrategy {
    fn from(v: aether_facade::GroupStrategy) -> Self {
        match v {
            aether_facade::GroupStrategy::Manual => Self::Manual,
            aether_facade::GroupStrategy::SmartAuto => Self::SmartAuto,
            aether_facade::GroupStrategy::Fallback => Self::Fallback,
            aether_facade::GroupStrategy::LoadBalance => Self::LoadBalance,
            aether_facade::GroupStrategy::Smart => Self::Smart,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RuleMatchKind {
    DomainExact,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    ProcessName,
}

impl From<RuleMatchKind> for aether_facade::RuleMatchKind {
    fn from(v: RuleMatchKind) -> Self {
        match v {
            RuleMatchKind::DomainExact => Self::DomainExact,
            RuleMatchKind::DomainSuffix => Self::DomainSuffix,
            RuleMatchKind::DomainKeyword => Self::DomainKeyword,
            RuleMatchKind::IpCidr => Self::IpCidr,
            RuleMatchKind::ProcessName => Self::ProcessName,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RuleAction {
    ProxyGroup { group_id: String },
    Direct,
    Reject,
    RejectDrop,
}

impl From<RuleAction> for aether_facade::RuleAction {
    fn from(v: RuleAction) -> Self {
        match v {
            RuleAction::ProxyGroup { group_id } => Self::ProxyGroup { group_id },
            RuleAction::Direct => Self::Direct,
            RuleAction::Reject => Self::Reject,
            RuleAction::RejectDrop => Self::RejectDrop,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MemoryPressureLevel {
    Normal,
    Warning,
    Critical,
}

impl From<aether_facade::MemoryPressureLevel> for MemoryPressureLevel {
    fn from(v: aether_facade::MemoryPressureLevel) -> Self {
        match v {
            aether_facade::MemoryPressureLevel::Normal => Self::Normal,
            aether_facade::MemoryPressureLevel::Warning => Self::Warning,
            aether_facade::MemoryPressureLevel::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransportKind {
    Tcp,
    Udp,
}

impl From<aether_facade::TransportKind> for TransportKind {
    fn from(v: aether_facade::TransportKind) -> Self {
        match v {
            aether_facade::TransportKind::Tcp => Self::Tcp,
            aether_facade::TransportKind::Udp => Self::Udp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TakeoverMode {
    Tun,
    SystemProxy,
}

impl From<aether_facade::TakeoverMode> for TakeoverMode {
    fn from(v: aether_facade::TakeoverMode) -> Self {
        match v {
            aether_facade::TakeoverMode::Tun => Self::Tun,
            aether_facade::TakeoverMode::SystemProxy => Self::SystemProxy,
        }
    }
}

impl From<TakeoverMode> for aether_facade::TakeoverMode {
    fn from(v: TakeoverMode) -> Self {
        match v {
            TakeoverMode::Tun => Self::Tun,
            TakeoverMode::SystemProxy => Self::SystemProxy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TraceStage {
    HostSource,
    Dns,
    RouteOverride,
    Rule,
    PolicyGroup,
    Node,
    Outcome,
    Mitm,
}

impl From<aether_facade::TraceStage> for TraceStage {
    fn from(v: aether_facade::TraceStage) -> Self {
        match v {
            aether_facade::TraceStage::HostSource => Self::HostSource,
            aether_facade::TraceStage::Dns => Self::Dns,
            aether_facade::TraceStage::RouteOverride => Self::RouteOverride,
            aether_facade::TraceStage::Rule => Self::Rule,
            aether_facade::TraceStage::PolicyGroup => Self::PolicyGroup,
            aether_facade::TraceStage::Node => Self::Node,
            aether_facade::TraceStage::Outcome => Self::Outcome,
            aether_facade::TraceStage::Mitm => Self::Mitm,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TraceStep {
    pub stage: TraceStage,
    pub title: String,
    pub detail: String,
    pub elapsed_ms: Option<u32>,
}

impl From<aether_facade::TraceStep> for TraceStep {
    fn from(v: aether_facade::TraceStep) -> Self {
        Self {
            stage: v.stage.into(),
            title: v.title,
            detail: v.detail,
            elapsed_ms: v.elapsed_ms,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ConnectionTrace {
    pub connection: ConnectionSummary,
    pub generation: u64,
    pub steps: Vec<TraceStep>,
    pub matched_rule: String,
    pub matched_source: String,
    pub matched_index: Option<u32>,
    pub skipped_rules: Vec<String>,
    pub skipped_total: u32,
    pub policy_groups: Vec<String>,
    pub final_node: String,
    pub simulator_agrees: Option<bool>,
    pub simulator_note: String,
}

impl From<aether_facade::ConnectionTrace> for ConnectionTrace {
    fn from(v: aether_facade::ConnectionTrace) -> Self {
        Self {
            connection: v.connection.into(),
            generation: v.generation,
            steps: v.steps.into_iter().map(Into::into).collect(),
            matched_rule: v.matched_rule,
            matched_source: v.matched_source,
            matched_index: v.matched_index,
            skipped_rules: v.skipped_rules,
            skipped_total: v.skipped_total,
            policy_groups: v.policy_groups,
            final_node: v.final_node,
            simulator_agrees: v.simulator_agrees,
            simulator_note: v.simulator_note,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RoutingMode {
    Rule,
    Global,
    Direct,
}

impl From<aether_facade::RoutingMode> for RoutingMode {
    fn from(v: aether_facade::RoutingMode) -> Self {
        match v {
            aether_facade::RoutingMode::Rule => Self::Rule,
            aether_facade::RoutingMode::Global => Self::Global,
            aether_facade::RoutingMode::Direct => Self::Direct,
        }
    }
}

impl From<RoutingMode> for aether_facade::RoutingMode {
    fn from(v: RoutingMode) -> Self {
        match v {
            RoutingMode::Rule => Self::Rule,
            RoutingMode::Global => Self::Global,
            RoutingMode::Direct => Self::Direct,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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

impl From<aether_facade::SubscriptionView> for SubscriptionView {
    fn from(v: aether_facade::SubscriptionView) -> Self {
        Self {
            profile_id: v.profile_id,
            name: v.name,
            source_url: v.source_url,
            node_count: v.node_count,
            updated_at_ms: v.updated_at_ms,
            upload_bytes: v.upload_bytes,
            download_bytes: v.download_bytes,
            total_bytes: v.total_bytes,
            expire_unix: v.expire_unix,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SubscriptionUpdateReport {
    pub profile_id: String,
    pub name: String,
    pub updated_at_ms: u64,
    pub error: Option<String>,
    pub node_count: u32,
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub added_total: u32,
    pub removed_total: u32,
    pub duplicates_skipped: u32,
    pub filtered_out: u32,
    pub renamed_duplicates: u32,
    pub warnings: Vec<ParseWarning>,
    /// Set when the update was held by the guardrails (M4.13).
    pub pending_update_id: Option<String>,
}

impl From<aether_facade::SubscriptionUpdateReport> for SubscriptionUpdateReport {
    fn from(r: aether_facade::SubscriptionUpdateReport) -> Self {
        Self {
            profile_id: r.profile_id,
            name: r.name,
            updated_at_ms: r.updated_at_ms,
            error: r.error,
            node_count: r.node_count,
            added_nodes: r.added_nodes,
            removed_nodes: r.removed_nodes,
            added_total: r.added_total,
            removed_total: r.removed_total,
            duplicates_skipped: r.duplicates_skipped,
            filtered_out: r.filtered_out,
            renamed_duplicates: r.renamed_duplicates,
            warnings: r.warnings.into_iter().map(Into::into).collect(),
            pending_update_id: r.pending_update_id,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RuleView {
    pub id: String,
    pub match_kind: String,
    pub pattern: String,
    pub target: String,
    pub is_user_override: bool,
}

impl From<aether_facade::RuleView> for RuleView {
    fn from(v: aether_facade::RuleView) -> Self {
        Self {
            id: v.id,
            match_kind: v.match_kind,
            pattern: v.pattern,
            target: v.target,
            is_user_override: v.is_user_override,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RuleTestResult {
    pub domain: String,
    pub matched_rule: String,
    pub action: String,
    pub rule_priority: Option<u32>,
}

impl From<aether_facade::RuleTestResult> for RuleTestResult {
    fn from(v: aether_facade::RuleTestResult) -> Self {
        Self {
            domain: v.domain,
            matched_rule: v.matched_rule,
            action: v.action,
            rule_priority: v.rule_priority,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HostMappingView {
    pub domain: String,
    pub ip: String,
}

impl From<aether_facade::HostMappingView> for HostMappingView {
    fn from(v: aether_facade::HostMappingView) -> Self {
        Self {
            domain: v.domain,
            ip: v.ip,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DailyTrafficView {
    pub day_key: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl From<aether_facade::DailyTrafficView> for DailyTrafficView {
    fn from(v: aether_facade::DailyTrafficView) -> Self {
        Self {
            day_key: v.day_key,
            upload_bytes: v.upload_bytes,
            download_bytes: v.download_bytes,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DnsLookupResult {
    pub domain: String,
    pub ips: Vec<String>,
    pub elapsed_ms: u32,
    pub server: String,
}

impl From<aether_facade::DnsLookupResult> for DnsLookupResult {
    fn from(v: aether_facade::DnsLookupResult) -> Self {
        Self {
            domain: v.domain,
            ips: v.ips,
            elapsed_ms: v.elapsed_ms,
            server: v.server,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeoDataSources {
    pub geoip_url: String,
    pub geosite_url: String,
    pub asn_url: String,
}

impl From<aether_facade::GeoDataSources> for GeoDataSources {
    fn from(v: aether_facade::GeoDataSources) -> Self {
        Self {
            geoip_url: v.geoip_url,
            geosite_url: v.geosite_url,
            asn_url: v.asn_url,
        }
    }
}

impl From<GeoDataSources> for aether_facade::GeoDataSources {
    fn from(v: GeoDataSources) -> Self {
        Self {
            geoip_url: v.geoip_url,
            geosite_url: v.geosite_url,
            asn_url: v.asn_url,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeoFileStatus {
    pub kind: String,
    pub url: String,
    pub present: bool,
    pub format: String,
    pub size_bytes: u64,
    pub updated_at_ms: u64,
    pub last_error: Option<String>,
}

impl From<aether_facade::GeoFileStatus> for GeoFileStatus {
    fn from(v: aether_facade::GeoFileStatus) -> Self {
        Self {
            kind: v.kind,
            url: v.url,
            present: v.present,
            format: v.format,
            size_bytes: v.size_bytes,
            updated_at_ms: v.updated_at_ms,
            last_error: v.last_error,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeoDataStatus {
    pub geoip: GeoFileStatus,
    pub geosite: GeoFileStatus,
    pub asn: GeoFileStatus,
}

impl From<aether_facade::GeoDataStatus> for GeoDataStatus {
    fn from(v: aether_facade::GeoDataStatus) -> Self {
        Self {
            geoip: v.geoip.into(),
            geosite: v.geosite.into(),
            asn: v.asn.into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LocalProxyConfig {
    pub enabled: bool,
    pub port: u16,
    pub allow_lan: bool,
}

impl From<aether_facade::LocalProxyConfig> for LocalProxyConfig {
    fn from(v: aether_facade::LocalProxyConfig) -> Self {
        Self {
            enabled: v.enabled,
            port: v.port,
            allow_lan: v.allow_lan,
        }
    }
}

impl From<LocalProxyConfig> for aether_facade::LocalProxyConfig {
    fn from(v: LocalProxyConfig) -> Self {
        Self {
            enabled: v.enabled,
            port: v.port,
            allow_lan: v.allow_lan,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RewriteRuleView {
    pub id: String,
    pub pattern: String,
    pub action: String,
    pub replacement: Option<String>,
    pub enabled: bool,
}

impl From<aether_facade::RewriteRuleView> for RewriteRuleView {
    fn from(v: aether_facade::RewriteRuleView) -> Self {
        Self {
            id: v.id,
            pattern: v.pattern,
            action: v.action,
            replacement: v.replacement,
            enabled: v.enabled,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RewriteTestResult {
    pub matched: bool,
    pub rule_id: Option<String>,
    pub action: String,
    pub output: String,
}

impl From<aether_facade::RewriteTestResult> for RewriteTestResult {
    fn from(v: aether_facade::RewriteTestResult) -> Self {
        Self {
            matched: v.matched,
            rule_id: v.rule_id,
            action: v.action,
            output: v.output,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ModuleView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source_url: Option<String>,
    pub enabled: bool,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ModuleArgumentKind {
    Input,
    Select,
    Switch,
}

impl From<aether_facade::ModuleArgumentKind> for ModuleArgumentKind {
    fn from(v: aether_facade::ModuleArgumentKind) -> Self {
        match v {
            aether_facade::ModuleArgumentKind::Input => Self::Input,
            aether_facade::ModuleArgumentKind::Select => Self::Select,
            aether_facade::ModuleArgumentKind::Switch => Self::Switch,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ModuleArgument {
    pub name: String,
    pub kind: ModuleArgumentKind,
    pub default_value: String,
    pub current_value: String,
    pub options: Vec<String>,
    pub description: Option<String>,
}

impl From<aether_facade::ModuleArgument> for ModuleArgument {
    fn from(v: aether_facade::ModuleArgument) -> Self {
        Self {
            name: v.name,
            kind: v.kind.into(),
            default_value: v.default_value,
            current_value: v.current_value,
            options: v.options,
            description: v.description,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ModuleArgumentValue {
    pub name: String,
    pub value: String,
}

impl From<ModuleArgumentValue> for aether_facade::ModuleArgumentValue {
    fn from(v: ModuleArgumentValue) -> Self {
        Self {
            name: v.name,
            value: v.value,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ModuleSectionSummary {
    pub rule_count: u32,
    pub http_rule_count: u32,
    pub script_count: u32,
    pub mitm_host_count: u32,
    pub host_count: u32,
    pub skipped_sections: Vec<String>,
    pub warning_count: u32,
}

impl From<aether_facade::ModuleSectionSummary> for ModuleSectionSummary {
    fn from(v: aether_facade::ModuleSectionSummary) -> Self {
        Self {
            rule_count: v.rule_count,
            http_rule_count: v.http_rule_count,
            script_count: v.script_count,
            mitm_host_count: v.mitm_host_count,
            host_count: v.host_count,
            skipped_sections: v.skipped_sections,
            warning_count: v.warning_count,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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

impl From<aether_facade::ModuleDetail> for ModuleDetail {
    fn from(v: aether_facade::ModuleDetail) -> Self {
        Self {
            id: v.id,
            name: v.name,
            description: v.description,
            category: v.category,
            format: v.format,
            source_url: v.source_url,
            enabled: v.enabled,
            updated_at_ms: v.updated_at_ms,
            last_update_status: v.last_update_status,
            arguments: v.arguments.into_iter().map(Into::into).collect(),
            mitm_hostnames: v.mitm_hostnames,
            script_names: v.script_names,
            summary: v.summary.into(),
            audit: v.audit.into(),
            warnings: v.warnings,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ModuleUpdateOutcome {
    pub module_id: String,
    pub name: String,
    pub status: String,
    pub pending_update_id: Option<String>,
    pub detail: String,
}

impl From<aether_facade::ModuleUpdateOutcome> for ModuleUpdateOutcome {
    fn from(v: aether_facade::ModuleUpdateOutcome) -> Self {
        Self {
            module_id: v.module_id,
            name: v.name,
            status: v.status,
            pending_update_id: v.pending_update_id,
            detail: v.detail,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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

impl From<SubscriptionImportOptions> for aether_facade::SubscriptionImportOptions {
    fn from(v: SubscriptionImportOptions) -> Self {
        Self {
            url: v.url,
            name: v.name,
            user_agent: v.user_agent,
            max_nodes: v.max_nodes,
            filter_pattern: v.filter_pattern,
            allow_insecure: v.allow_insecure,
            udp_relay: v.udp_relay,
            tcp_fast_open: v.tcp_fast_open,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct UnlockServiceResult {
    pub service: String,
    pub status: String,
    pub region: String,
    pub detail: String,
    pub latency_ms: u32,
}

impl From<aether_facade::UnlockServiceResult> for UnlockServiceResult {
    fn from(v: aether_facade::UnlockServiceResult) -> Self {
        Self {
            service: v.service,
            status: v.status,
            region: v.region,
            detail: v.detail,
            latency_ms: v.latency_ms,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct UnlockCheckReport {
    pub exit_ip: String,
    pub country_code: String,
    pub colo: String,
    pub exit_latency_ms: u32,
    pub services: Vec<UnlockServiceResult>,
}

impl From<aether_facade::UnlockCheckReport> for UnlockCheckReport {
    fn from(v: aether_facade::UnlockCheckReport) -> Self {
        Self {
            exit_ip: v.exit_ip,
            country_code: v.country_code,
            colo: v.colo,
            exit_latency_ms: v.exit_latency_ms,
            services: v.services.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SpeedtestResult {
    pub download_mbps: f64,
    pub bytes_transferred: u64,
    pub ttfb_ms: u32,
    pub elapsed_ms: u32,
    pub server_name: String,
    pub route: String,
}

impl From<aether_facade::SpeedtestResult> for SpeedtestResult {
    fn from(v: aether_facade::SpeedtestResult) -> Self {
        Self {
            download_mbps: v.download_mbps,
            bytes_transferred: v.bytes_transferred,
            ttfb_ms: v.ttfb_ms,
            elapsed_ms: v.elapsed_ms,
            server_name: v.server_name,
            route: v.route,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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

impl From<aether_facade::RuleSimulationReport> for RuleSimulationReport {
    fn from(v: aether_facade::RuleSimulationReport) -> Self {
        Self {
            host: v.host,
            port: v.port,
            matched_rule: v.matched_rule,
            matched_source: v.matched_source,
            final_action: v.final_action,
            resolved_node: v.resolved_node,
            evaluated_count: v.evaluated_count,
            matched_index: v.matched_index,
            skipped_sample: v.skipped_sample,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RuleAuditIssue {
    pub rule_index: u32,
    pub severity: String,
    pub kind: String,
    pub rule_text: String,
    pub reason: String,
}

impl From<aether_facade::RuleAuditIssue> for RuleAuditIssue {
    fn from(v: aether_facade::RuleAuditIssue) -> Self {
        Self {
            rule_index: v.rule_index,
            severity: v.severity,
            kind: v.kind,
            rule_text: v.rule_text,
            reason: v.reason,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RuleAuditReport {
    pub total_rules: u32,
    pub issue_count: u32,
    pub issues: Vec<RuleAuditIssue>,
}

impl From<aether_facade::RuleAuditReport> for RuleAuditReport {
    fn from(v: aether_facade::RuleAuditReport) -> Self {
        Self {
            total_rules: v.total_rules,
            issue_count: v.issue_count,
            issues: v.issues.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<aether_facade::ModuleView> for ModuleView {
    fn from(v: aether_facade::ModuleView) -> Self {
        Self {
            id: v.id,
            name: v.name,
            description: v.description,
            source_url: v.source_url,
            enabled: v.enabled,
            updated_at_ms: v.updated_at_ms,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ConfigFileView {
    pub profile_id: String,
    pub name: String,
    pub size_bytes: u64,
    pub updated_at_ms: u64,
    pub is_active: bool,
    pub is_default: bool,
}

impl From<aether_facade::ConfigFileView> for ConfigFileView {
    fn from(v: aether_facade::ConfigFileView) -> Self {
        Self {
            profile_id: v.profile_id,
            name: v.name,
            size_bytes: v.size_bytes,
            updated_at_ms: v.updated_at_ms,
            is_active: v.is_active,
            is_default: v.is_default,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WarningScope {
    Node,
    Group,
    Rule,
}

impl From<aether_facade::WarningScope> for WarningScope {
    fn from(v: aether_facade::WarningScope) -> Self {
        match v {
            aether_facade::WarningScope::Node => Self::Node,
            aether_facade::WarningScope::Group => Self::Group,
            aether_facade::WarningScope::Rule => Self::Rule,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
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
    UnknownGroupMember,
    MalformedRule,
}

impl From<aether_facade::ParseWarningCode> for ParseWarningCode {
    fn from(v: aether_facade::ParseWarningCode) -> Self {
        match v {
            aether_facade::ParseWarningCode::UnknownScheme => Self::UnknownScheme,
            aether_facade::ParseWarningCode::MissingField => Self::MissingField,
            aether_facade::ParseWarningCode::InvalidPort => Self::InvalidPort,
            aether_facade::ParseWarningCode::InvalidAddress => Self::InvalidAddress,
            aether_facade::ParseWarningCode::InvalidBase64 => Self::InvalidBase64,
            aether_facade::ParseWarningCode::InvalidJson => Self::InvalidJson,
            aether_facade::ParseWarningCode::UnsupportedOption => Self::UnsupportedOption,
            aether_facade::ParseWarningCode::DuplicateNode => Self::DuplicateNode,
            aether_facade::ParseWarningCode::UnknownDetourTarget => Self::UnknownDetourTarget,
            aether_facade::ParseWarningCode::UnknownGroupMember => Self::UnknownGroupMember,
            aether_facade::ParseWarningCode::MalformedRule => Self::MalformedRule,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ParseWarning {
    pub scope: WarningScope,
    pub index: u32,
    pub raw_name: Option<String>,
    pub code: ParseWarningCode,
    pub detail: String,
}

impl From<aether_facade::ParseWarning> for ParseWarning {
    fn from(v: aether_facade::ParseWarning) -> Self {
        Self {
            scope: v.scope.into(),
            index: v.index,
            raw_name: v.raw_name,
            code: v.code.into(),
            detail: v.detail,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ImportReport {
    pub profile_id: String,
    pub imported_nodes: u32,
    pub imported_groups: u32,
    pub imported_rules: u32,
    pub warnings: Vec<ParseWarning>,
    pub skipped_sections: Vec<SkippedSectionView>,
    pub remote_lists_total: u32,
    pub remote_lists_fetched: u32,
    pub network_policies_added: u32,
    pub imported_http_rules: u32,
    pub imported_scripts: u32,
    pub imported_mitm_hosts: u32,
    pub remote_modules_total: u32,
    pub remote_modules_imported: u32,
    pub has_embedded_ca: bool,
}

impl From<aether_facade::ImportReport> for ImportReport {
    fn from(v: aether_facade::ImportReport) -> Self {
        Self {
            profile_id: v.profile_id,
            imported_nodes: v.imported_nodes,
            imported_groups: v.imported_groups,
            imported_rules: v.imported_rules,
            warnings: v.warnings.into_iter().map(Into::into).collect(),
            skipped_sections: v.skipped_sections.into_iter().map(Into::into).collect(),
            remote_lists_total: v.remote_lists_total,
            remote_lists_fetched: v.remote_lists_fetched,
            network_policies_added: v.network_policies_added,
            imported_http_rules: v.imported_http_rules,
            imported_scripts: v.imported_scripts,
            imported_mitm_hosts: v.imported_mitm_hosts,
            remote_modules_total: v.remote_modules_total,
            remote_modules_imported: v.remote_modules_imported,
            has_embedded_ca: v.has_embedded_ca,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SkippedSectionView {
    pub name: String,
    pub lines: u32,
}

impl From<aether_facade::SkippedSectionView> for SkippedSectionView {
    fn from(v: aether_facade::SkippedSectionView) -> Self {
        Self {
            name: v.name,
            lines: v.lines,
        }
    }
}

// --- M4.14: export ---------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ExportFormat {
    Clash,
    SingBox,
    Surge,
    Shadowrocket,
    QuantumultX,
    Loon,
}

impl From<ExportFormat> for aether_facade::ExportFormat {
    fn from(v: ExportFormat) -> Self {
        match v {
            ExportFormat::Clash => Self::Clash,
            ExportFormat::SingBox => Self::SingBox,
            ExportFormat::Surge => Self::Surge,
            ExportFormat::Shadowrocket => Self::Shadowrocket,
            ExportFormat::QuantumultX => Self::QuantumultX,
            ExportFormat::Loon => Self::Loon,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ExportResult {
    pub text: String,
    pub file_name: String,
    pub unsupported: Vec<String>,
    pub includes_secrets: bool,
}

impl From<aether_facade::ExportResult> for ExportResult {
    fn from(v: aether_facade::ExportResult) -> Self {
        Self {
            text: v.text,
            file_name: v.file_name,
            unsupported: v.unsupported,
            includes_secrets: v.includes_secrets,
        }
    }
}

// --- M4.14: per-network policies (ADR-0019) ---------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkMatch {
    Wifi { ssid: String },
    AnyWifi,
    Cellular,
}

impl From<aether_facade::NetworkMatch> for NetworkMatch {
    fn from(v: aether_facade::NetworkMatch) -> Self {
        match v {
            aether_facade::NetworkMatch::Wifi { ssid } => Self::Wifi { ssid },
            aether_facade::NetworkMatch::AnyWifi => Self::AnyWifi,
            aether_facade::NetworkMatch::Cellular => Self::Cellular,
        }
    }
}

impl From<NetworkMatch> for aether_facade::NetworkMatch {
    fn from(v: NetworkMatch) -> Self {
        match v {
            NetworkMatch::Wifi { ssid } => Self::Wifi { ssid },
            NetworkMatch::AnyWifi => Self::AnyWifi,
            NetworkMatch::Cellular => Self::Cellular,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkRouteMode {
    Rule,
    Global { group: String },
    Direct,
}

impl From<aether_facade::NetworkRouteMode> for NetworkRouteMode {
    fn from(v: aether_facade::NetworkRouteMode) -> Self {
        match v {
            aether_facade::NetworkRouteMode::Rule => Self::Rule,
            aether_facade::NetworkRouteMode::Global { group } => Self::Global { group },
            aether_facade::NetworkRouteMode::Direct => Self::Direct,
        }
    }
}

impl From<NetworkRouteMode> for aether_facade::NetworkRouteMode {
    fn from(v: NetworkRouteMode) -> Self {
        match v {
            NetworkRouteMode::Rule => Self::Rule,
            NetworkRouteMode::Global { group } => Self::Global { group },
            NetworkRouteMode::Direct => Self::Direct,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NetworkSelection {
    pub group: String,
    pub target: String,
}

impl From<aether_facade::NetworkSelection> for NetworkSelection {
    fn from(v: aether_facade::NetworkSelection) -> Self {
        Self {
            group: v.group,
            target: v.target,
        }
    }
}

impl From<NetworkSelection> for aether_facade::NetworkSelection {
    fn from(v: NetworkSelection) -> Self {
        Self {
            group: v.group,
            target: v.target,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NetworkPolicy {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub matcher: NetworkMatch,
    pub mode: Option<NetworkRouteMode>,
    pub selections: Vec<NetworkSelection>,
    pub disconnect_vpn: bool,
    pub issues: Vec<String>,
}

impl From<aether_facade::NetworkPolicy> for NetworkPolicy {
    fn from(v: aether_facade::NetworkPolicy) -> Self {
        Self {
            id: v.id,
            name: v.name,
            enabled: v.enabled,
            matcher: v.matcher.into(),
            mode: v.mode.map(Into::into),
            selections: v.selections.into_iter().map(Into::into).collect(),
            disconnect_vpn: v.disconnect_vpn,
            issues: v.issues,
        }
    }
}

impl From<NetworkPolicy> for aether_facade::NetworkPolicy {
    fn from(v: NetworkPolicy) -> Self {
        Self {
            id: v.id,
            name: v.name,
            enabled: v.enabled,
            matcher: v.matcher.into(),
            mode: v.mode.map(Into::into),
            selections: v.selections.into_iter().map(Into::into).collect(),
            disconnect_vpn: v.disconnect_vpn,
            issues: v.issues,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SeenWifiView {
    pub ssid: String,
    pub last_seen_ms: u64,
    pub times: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct NetworkEventView {
    pub t_ms: u64,
    pub is_policy_change: bool,
    pub network: String,
    pub ssid: Option<String>,
    pub policy: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct NetworkHistoryView {
    pub current_network: Option<String>,
    pub current_wifi: Option<String>,
    pub active_policy: Option<String>,
    pub since_ms: u64,
    pub recent_wifi: Vec<SeenWifiView>,
    pub events: Vec<NetworkEventView>,
}

impl From<aether_facade::NetworkHistoryView> for NetworkHistoryView {
    fn from(v: aether_facade::NetworkHistoryView) -> Self {
        Self {
            current_network: v.current_network,
            current_wifi: v.current_wifi,
            active_policy: v.active_policy,
            since_ms: v.since_ms,
            recent_wifi: v
                .recent_wifi
                .into_iter()
                .map(|w| SeenWifiView {
                    ssid: w.ssid,
                    last_seen_ms: w.last_seen_ms,
                    times: w.times,
                })
                .collect(),
            events: v
                .events
                .into_iter()
                .map(|e| NetworkEventView {
                    t_ms: e.t_ms,
                    is_policy_change: e.is_policy_change,
                    network: e.network,
                    ssid: e.ssid,
                    policy: e.policy,
                })
                .collect(),
        }
    }
}

// --- M4.14: persistent log (ADR-0020) --------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LogSettings {
    pub events_enabled: bool,
    pub connections_enabled: bool,
    pub retention_days: u32,
    pub utc_offset_minutes: i32,
}

impl From<aether_facade::LogSettings> for LogSettings {
    fn from(v: aether_facade::LogSettings) -> Self {
        Self {
            events_enabled: v.events_enabled,
            connections_enabled: v.connections_enabled,
            retention_days: v.retention_days,
            utc_offset_minutes: v.utc_offset_minutes,
        }
    }
}

impl From<LogSettings> for aether_facade::LogSettings {
    fn from(v: LogSettings) -> Self {
        Self {
            events_enabled: v.events_enabled,
            connections_enabled: v.connections_enabled,
            retention_days: v.retention_days,
            utc_offset_minutes: v.utc_offset_minutes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LogKind {
    Event,
    Connection,
}

impl From<aether_facade::LogKind> for LogKind {
    fn from(v: aether_facade::LogKind) -> Self {
        match v {
            aether_facade::LogKind::Event => Self::Event,
            aether_facade::LogKind::Connection => Self::Connection,
        }
    }
}

impl From<LogKind> for aether_facade::LogKind {
    fn from(v: LogKind) -> Self {
        match v {
            LogKind::Event => Self::Event,
            LogKind::Connection => Self::Connection,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LogDay {
    pub day: String,
    pub bytes: u64,
}

impl From<aether_facade::LogDay> for LogDay {
    fn from(v: aether_facade::LogDay) -> Self {
        Self {
            day: v.day,
            bytes: v.bytes,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LogEntry {
    pub t_ms: u64,
    pub kind: LogKind,
    pub level: String,
    pub message: String,
    pub chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub duration_ms: u64,
    pub error: Option<String>,
}

impl From<aether_facade::LogEntry> for LogEntry {
    fn from(v: aether_facade::LogEntry) -> Self {
        Self {
            t_ms: v.t_ms,
            kind: v.kind.into(),
            level: v.level,
            message: v.message,
            chain: v.chain,
            upload_bytes: v.upload_bytes,
            download_bytes: v.download_bytes,
            duration_ms: v.duration_ms,
            error: v.error,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LogPage {
    pub entries: Vec<LogEntry>,
    pub total: u32,
}

impl From<aether_facade::LogPage> for LogPage {
    fn from(v: aether_facade::LogPage) -> Self {
        Self {
            entries: v.entries.into_iter().map(Into::into).collect(),
            total: v.total,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CompileWarningCode {
    UnsupportedRuleType,
    UnsupportedMatcher,
    DeadRuleAfterMatch,
    UnknownTarget,
    GeoDataUnavailable,
    EmptyRuleSet,
    ApproximateMatch,
}

impl From<aether_facade::CompileWarningCode> for CompileWarningCode {
    fn from(v: aether_facade::CompileWarningCode) -> Self {
        match v {
            aether_facade::CompileWarningCode::UnsupportedRuleType => Self::UnsupportedRuleType,
            aether_facade::CompileWarningCode::UnsupportedMatcher => Self::UnsupportedMatcher,
            aether_facade::CompileWarningCode::DeadRuleAfterMatch => Self::DeadRuleAfterMatch,
            aether_facade::CompileWarningCode::UnknownTarget => Self::UnknownTarget,
            aether_facade::CompileWarningCode::GeoDataUnavailable => Self::GeoDataUnavailable,
            aether_facade::CompileWarningCode::EmptyRuleSet => Self::EmptyRuleSet,
            aether_facade::CompileWarningCode::ApproximateMatch => Self::ApproximateMatch,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CompileWarning {
    pub rule_index: u32,
    pub code: CompileWarningCode,
    pub detail: String,
}

impl From<aether_facade::CompileWarning> for CompileWarning {
    fn from(v: aether_facade::CompileWarning) -> Self {
        Self {
            rule_index: v.rule_index,
            code: v.code.into(),
            detail: v.detail,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CompileSummary {
    pub generation: u64,
    pub runtime_bytes: u64,
    pub rule_blob_bytes: u64,
    pub rule_count: u32,
    pub compile_ms: u32,
    pub warnings: Vec<CompileWarning>,
}

impl From<aether_facade::CompileSummary> for CompileSummary {
    fn from(v: aether_facade::CompileSummary) -> Self {
        Self {
            generation: v.generation,
            runtime_bytes: v.runtime_bytes,
            rule_blob_bytes: v.rule_blob_bytes,
            rule_count: v.rule_count,
            compile_ms: v.compile_ms,
            warnings: v.warnings.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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

impl From<aether_facade::NodeView> for NodeView {
    fn from(v: aether_facade::NodeView) -> Self {
        Self {
            id: v.id,
            name: v.name,
            protocol: v.protocol.into(),
            server: v.server,
            port: v.port,
            region_tag: v.region_tag,
            detour_node_id: v.detour_node_id,
            health_score: v.health_score,
            rtt_ms: v.rtt_ms,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupView {
    pub id: String,
    pub name: String,
    pub strategy: GroupStrategy,
    pub active_node_id: Option<String>,
    pub member_ids: Vec<String>,
    pub health_score: u8,
}

impl From<aether_facade::GroupView> for GroupView {
    fn from(v: aether_facade::GroupView) -> Self {
        Self {
            id: v.id,
            name: v.name,
            strategy: v.strategy.into(),
            active_node_id: v.active_node_id,
            member_ids: v.member_ids,
            health_score: v.health_score,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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

impl From<aether_facade::TrafficTick> for TrafficTick {
    fn from(v: aether_facade::TrafficTick) -> Self {
        Self {
            timestamp_ms: v.timestamp_ms,
            upload_bps: v.upload_bps,
            download_bps: v.download_bps,
            total_upload_bytes: v.total_upload_bytes,
            total_download_bytes: v.total_download_bytes,
            active_connections: v.active_connections,
            memory_footprint_bytes: v.memory_footprint_bytes,
            active_group_score: v.active_group_score,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ConnectionSummary {
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub host: String,
    pub dst_ip: Option<String>,
    pub dst_port: u16,
    pub network: TransportKind,
    pub dns_ms: u32,
    pub handshake_ms: u32,
    pub matched_rule: String,
    pub outbound_chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub is_active: bool,
    pub error_reason: Option<String>,
}

impl From<aether_facade::ConnectionSummary> for ConnectionSummary {
    fn from(v: aether_facade::ConnectionSummary) -> Self {
        Self {
            conn_id: v.conn_id,
            started_at_ms: v.started_at_ms,
            host: v.host,
            dst_ip: v.dst_ip,
            dst_port: v.dst_port,
            network: v.network.into(),
            dns_ms: v.dns_ms,
            handshake_ms: v.handshake_ms,
            matched_rule: v.matched_rule,
            outbound_chain: v.outbound_chain,
            upload_bytes: v.upload_bytes,
            download_bytes: v.download_bytes,
            is_active: v.is_active,
            error_reason: v.error_reason,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SmartNodeStats {
    pub node_id: String,
    pub node_name: String,
    pub health: String,
    pub cost_ms: Option<u32>,
    pub connect_ms: Option<u32>,
    pub ttfb_ms: Option<u32>,
    pub success_rate: f64,
    pub samples: u32,
    pub last_sample_ms: u64,
}

impl From<aether_facade::SmartNodeStats> for SmartNodeStats {
    fn from(v: aether_facade::SmartNodeStats) -> Self {
        Self {
            node_id: v.node_id,
            node_name: v.node_name,
            health: v.health,
            cost_ms: v.cost_ms,
            connect_ms: v.connect_ms,
            ttfb_ms: v.ttfb_ms,
            success_rate: v.success_rate,
            samples: v.samples,
            last_sample_ms: v.last_sample_ms,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SmartSiteChoice {
    pub site: String,
    pub node_id: String,
    pub node_name: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SmartGroupStatus {
    pub group_id: String,
    pub group_name: String,
    pub choices: Vec<SmartSiteChoice>,
    pub nodes: Vec<SmartNodeStats>,
}

impl From<aether_facade::SmartGroupStatus> for SmartGroupStatus {
    fn from(v: aether_facade::SmartGroupStatus) -> Self {
        Self {
            group_id: v.group_id,
            group_name: v.group_name,
            choices: v
                .choices
                .into_iter()
                .map(|c| SmartSiteChoice {
                    site: c.site,
                    node_id: c.node_id,
                    node_name: c.node_name,
                })
                .collect(),
            nodes: v.nodes.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SmartProbeResult {
    pub node_id: String,
    pub handshake_ms: Option<u32>,
    pub full_ms: Option<u32>,
}

impl From<aether_facade::SmartProbeResult> for SmartProbeResult {
    fn from(v: aether_facade::SmartProbeResult) -> Self {
        Self {
            node_id: v.node_id,
            handshake_ms: v.handshake_ms,
            full_ms: v.full_ms,
        }
    }
}

// --- M4.13 update guardrails (ADR-0018) ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NodeRef {
    pub profile_id: String,
    pub node_name: String,
}

impl From<aether_facade::NodeRef> for NodeRef {
    fn from(v: aether_facade::NodeRef) -> Self {
        Self {
            profile_id: v.profile_id,
            node_name: v.node_name,
        }
    }
}

impl From<NodeRef> for aether_facade::NodeRef {
    fn from(v: NodeRef) -> Self {
        Self {
            profile_id: v.profile_id,
            node_name: v.node_name,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProtectedService {
    pub id: String,
    pub name: String,
    pub target: String,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub udp: bool,
    pub allowed_targets: Vec<String>,
    pub pinned_node: Option<NodeRef>,
    pub allowed_dns: Vec<String>,
}

impl From<aether_facade::ProtectedService> for ProtectedService {
    fn from(v: aether_facade::ProtectedService) -> Self {
        Self {
            id: v.id,
            name: v.name,
            target: v.target,
            ip: v.ip,
            port: v.port,
            udp: v.udp,
            allowed_targets: v.allowed_targets,
            pinned_node: v.pinned_node.map(Into::into),
            allowed_dns: v.allowed_dns,
        }
    }
}

impl From<ProtectedService> for aether_facade::ProtectedService {
    fn from(v: ProtectedService) -> Self {
        Self {
            id: v.id,
            name: v.name,
            target: v.target,
            ip: v.ip,
            port: v.port,
            udp: v.udp,
            allowed_targets: v.allowed_targets,
            pinned_node: v.pinned_node.map(Into::into),
            allowed_dns: v.allowed_dns,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ProtectionStatus {
    Block,
    Unknown,
    Changed,
    Unchanged,
}

impl From<aether_facade::ProtectionStatus> for ProtectionStatus {
    fn from(v: aether_facade::ProtectionStatus) -> Self {
        match v {
            aether_facade::ProtectionStatus::Block => Self::Block,
            aether_facade::ProtectionStatus::Unknown => Self::Unknown,
            aether_facade::ProtectionStatus::Changed => Self::Changed,
            aether_facade::ProtectionStatus::Unchanged => Self::Unchanged,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RouteOutcome {
    pub target: Option<String>,
    pub rule: Option<String>,
    pub node: Option<String>,
    pub dns: Option<String>,
}

impl From<aether_facade::RouteOutcome> for RouteOutcome {
    fn from(v: aether_facade::RouteOutcome) -> Self {
        Self {
            target: v.target,
            rule: v.rule,
            node: v.node,
            dns: v.dns,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProtectionItem {
    pub service_id: String,
    pub service_name: String,
    pub status: ProtectionStatus,
    pub before: RouteOutcome,
    pub after: RouteOutcome,
    pub reasons: Vec<String>,
    pub missing: Vec<String>,
}

impl From<aether_facade::ProtectionItem> for ProtectionItem {
    fn from(v: aether_facade::ProtectionItem) -> Self {
        Self {
            service_id: v.service_id,
            service_name: v.service_name,
            status: v.status.into(),
            before: v.before.into(),
            after: v.after.into(),
            reasons: v.reasons,
            missing: v.missing,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProtectionReport {
    pub overall: ProtectionStatus,
    pub items: Vec<ProtectionItem>,
}

impl From<aether_facade::ProtectionReport> for ProtectionReport {
    fn from(v: aether_facade::ProtectionReport) -> Self {
        Self {
            overall: v.overall.into(),
            items: v.items.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PendingUpdate {
    pub id: String,
    pub source_kind: String,
    pub source_name: String,
    pub created_at_ms: u64,
    pub base_version_id: String,
    pub report: ProtectionReport,
}

impl From<aether_facade::PendingUpdate> for PendingUpdate {
    fn from(v: aether_facade::PendingUpdate) -> Self {
        Self {
            id: v.id,
            source_kind: v.source_kind,
            source_name: v.source_name,
            created_at_ms: v.created_at_ms,
            base_version_id: v.base_version_id,
            report: v.report.into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ConfigVersionView {
    pub id: String,
    pub created_at_ms: u64,
    pub reason: String,
    pub summary: String,
    pub is_active: bool,
}

impl From<aether_facade::ConfigVersionView> for ConfigVersionView {
    fn from(v: aether_facade::ConfigVersionView) -> Self {
        Self {
            id: v.id,
            created_at_ms: v.created_at_ms,
            reason: v.reason,
            summary: v.summary,
            is_active: v.is_active,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RestoreResult {
    pub summary: CompileSummary,
    pub report: ProtectionReport,
}

impl From<aether_facade::RestoreResult> for RestoreResult {
    fn from(v: aether_facade::RestoreResult) -> Self {
        Self {
            summary: v.summary.into(),
            report: v.report.into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SmartSitePin {
    pub group: String,
    pub site: String,
    pub node_name: String,
    pub strict: bool,
}

impl From<aether_facade::SmartSitePin> for SmartSitePin {
    fn from(v: aether_facade::SmartSitePin) -> Self {
        Self {
            group: v.group,
            site: v.site,
            node_name: v.node_name,
            strict: v.strict,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DomainPinEntry {
    pub domain: String,
    pub node_name: String,
    pub updated_at_ms: u64,
}

impl From<aether_facade::DomainPinEntry> for DomainPinEntry {
    fn from(v: aether_facade::DomainPinEntry) -> Self {
        Self {
            domain: v.domain,
            node_name: v.node_name,
            updated_at_ms: v.updated_at_ms,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct NodeRouteCandidate {
    pub node_id: String,
    pub node_name: String,
    pub latency_ms: Option<u32>,
    pub score: u8,
    pub status: String,
    pub summary: String,
}

impl From<aether_facade::NodeRouteCandidate> for NodeRouteCandidate {
    fn from(v: aether_facade::NodeRouteCandidate) -> Self {
        Self {
            node_id: v.node_id,
            node_name: v.node_name,
            latency_ms: v.latency_ms,
            score: v.score,
            status: v.status,
            summary: v.summary,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SiteDiagnosis {
    pub host: String,
    pub port: u16,
    pub tunnel_connected: bool,
    pub matched_rule: String,
    pub action: String,
    pub node: String,
    pub route_reason: String,
    pub resolved_ips: Vec<String>,
    pub fake_ip: bool,
    pub dns_ms: Option<u32>,
    pub connect_ms: Option<u32>,
    pub tls_ms: Option<u32>,
    pub ttfb_ms: Option<u32>,
    pub http_status: Option<u16>,
    pub failed_at: Option<String>,
    pub error: Option<String>,
    pub ok: bool,
    pub verdict: String,
    pub report_text: String,
}

impl From<aether_facade::SiteDiagnosis> for SiteDiagnosis {
    fn from(v: aether_facade::SiteDiagnosis) -> Self {
        Self {
            host: v.host,
            port: v.port,
            tunnel_connected: v.tunnel_connected,
            matched_rule: v.matched_rule,
            action: v.action,
            node: v.node,
            route_reason: v.route_reason,
            resolved_ips: v.resolved_ips,
            fake_ip: v.fake_ip,
            dns_ms: v.dns_ms,
            connect_ms: v.connect_ms,
            tls_ms: v.tls_ms,
            ttfb_ms: v.ttfb_ms,
            http_status: v.http_status,
            failed_at: v.failed_at,
            error: v.error,
            ok: v.ok,
            verdict: v.verdict,
            report_text: v.report_text,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DomainRouteExplanation {
    pub domain: String,
    pub recommended_node: String,
    pub pinned_node: Option<String>,
    pub reason: String,
    pub matched_rule_summary: String,
    pub latency_ms: Option<u32>,
    pub candidates: Vec<NodeRouteCandidate>,
}

impl From<aether_facade::DomainRouteExplanation> for DomainRouteExplanation {
    fn from(v: aether_facade::DomainRouteExplanation) -> Self {
        Self {
            domain: v.domain,
            recommended_node: v.recommended_node,
            pinned_node: v.pinned_node,
            reason: v.reason,
            matched_rule_summary: v.matched_rule_summary,
            latency_ms: v.latency_ms,
            candidates: v.candidates.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ModulePermissionItem {
    pub kind: String,
    pub risk_level: String,
    pub summary: String,
    pub targets: Vec<String>,
}

impl From<aether_facade::ModulePermissionItem> for ModulePermissionItem {
    fn from(v: aether_facade::ModulePermissionItem) -> Self {
        Self {
            kind: v.kind,
            risk_level: v.risk_level,
            summary: v.summary,
            targets: v.targets,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ModuleAuditReport {
    pub module_id: Option<String>,
    pub name: String,
    pub sha256_hex: String,
    pub pinned_sha256: Option<String>,
    pub hash_locked: bool,
    pub hash_mismatch: bool,
    pub overall_risk: String,
    pub summary: String,
    pub permissions: Vec<ModulePermissionItem>,
}

impl From<aether_facade::ModuleAuditReport> for ModuleAuditReport {
    fn from(v: aether_facade::ModuleAuditReport) -> Self {
        Self {
            module_id: v.module_id,
            name: v.name,
            sha256_hex: v.sha256_hex,
            pinned_sha256: v.pinned_sha256,
            hash_locked: v.hash_locked,
            hash_mismatch: v.hash_mismatch,
            overall_risk: v.overall_risk,
            summary: v.summary,
            permissions: v.permissions.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AiConfigView {
    pub base_url: String,
    pub model: String,
    pub api_key_set: bool,
    pub api_key_masked: String,
    pub redact_credentials: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AiConnectionTestResult {
    pub ok: bool,
    pub latency_ms: u32,
    pub message: String,
}

impl From<aether_facade::AiConnectionTestResult> for AiConnectionTestResult {
    fn from(v: aether_facade::AiConnectionTestResult) -> Self {
        Self {
            ok: v.ok,
            latency_ms: v.latency_ms,
            message: v.message,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ScriptView {
    pub name: String,
    pub kind: String,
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

impl From<aether_facade::ScriptView> for ScriptView {
    fn from(v: aether_facade::ScriptView) -> Self {
        Self {
            name: v.name,
            kind: v.kind,
            origin: v.origin,
            pattern: v.pattern,
            cron: v.cron,
            script_url: v.script_url,
            enabled: v.enabled,
            argument: v.argument,
            requires_body: v.requires_body,
            timeout_s: v.timeout_s,
            max_size: v.max_size,
            downloaded: v.downloaded,
            sha256: v.sha256,
            last_error: v.last_error,
            fetched_at_ms: v.fetched_at_ms,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ScriptTestInput {
    pub script_name: String,
    pub url: String,
    pub method: String,
    pub headers: Vec<HttpHeaderField>,
    pub body: Option<String>,
    pub status: u16,
    pub argument: Option<String>,
}

impl From<ScriptTestInput> for aether_facade::ScriptTestInput {
    fn from(v: ScriptTestInput) -> Self {
        Self {
            script_name: v.script_name,
            url: v.url,
            method: v.method,
            headers: v.headers.into_iter().map(Into::into).collect(),
            body: v.body,
            status: v.status,
            argument: v.argument,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ScriptRunResult {
    pub script_name: String,
    pub elapsed_ms: u32,
    pub outcome: String,
    pub logs: Vec<String>,
    pub output_summary: Option<String>,
}

impl From<aether_facade::ScriptRunResult> for ScriptRunResult {
    fn from(v: aether_facade::ScriptRunResult) -> Self {
        Self {
            script_name: v.script_name,
            elapsed_ms: v.elapsed_ms,
            outcome: v.outcome,
            logs: v.logs,
            output_summary: v.output_summary,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ScriptStoreKeyView {
    pub script_name: String,
    pub key: String,
    pub bytes: u32,
}

impl From<aether_facade::ScriptStoreKeyView> for ScriptStoreKeyView {
    fn from(v: aether_facade::ScriptStoreKeyView) -> Self {
        Self {
            script_name: v.script_name,
            key: v.key,
            bytes: v.bytes,
        }
    }
}

impl From<aether_facade::AiConfigView> for AiConfigView {
    fn from(v: aether_facade::AiConfigView) -> Self {
        Self {
            base_url: v.base_url,
            model: v.model,
            api_key_set: v.api_key_set,
            api_key_masked: v.api_key_masked,
            redact_credentials: v.redact_credentials,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AiRuleProposal {
    pub used_llm: bool,
    pub explanation: String,
    pub added_rules: Vec<String>,
    pub diff_preview: String,
    pub redacted_prompt_preview: String,
}

impl From<aether_facade::AiRuleProposal> for AiRuleProposal {
    fn from(v: aether_facade::AiRuleProposal) -> Self {
        Self {
            used_llm: v.used_llm,
            explanation: v.explanation,
            added_rules: v.added_rules,
            diff_preview: v.diff_preview,
            redacted_prompt_preview: v.redacted_prompt_preview,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AiApplyResult {
    pub applied_count: u32,
    pub generation: u64,
    pub can_rollback: bool,
}

impl From<aether_facade::AiApplyResult> for AiApplyResult {
    fn from(v: aether_facade::AiApplyResult) -> Self {
        Self {
            applied_count: v.applied_count,
            generation: v.generation,
            can_rollback: v.can_rollback,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AiDiagnosisReport {
    pub used_llm: bool,
    pub summary: String,
    pub root_cause: String,
    pub suggested_steps: Vec<String>,
    pub suggested_rule: Option<String>,
    pub redacted_context_preview: String,
}

impl From<aether_facade::AiDiagnosisReport> for AiDiagnosisReport {
    fn from(v: aether_facade::AiDiagnosisReport) -> Self {
        Self {
            used_llm: v.used_llm,
            summary: v.summary,
            root_cause: v.root_cause,
            suggested_steps: v.suggested_steps,
            suggested_rule: v.suggested_rule,
            redacted_context_preview: v.redacted_context_preview,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TailscalePeerView {
    pub name: String,
    pub tailscale_ip: String,
    pub subnets: Vec<String>,
    pub is_exit_node: bool,
    pub home_derp: u16,
    pub path: String,
    pub endpoint: Option<String>,
    pub rtt_ms: Option<u32>,
    pub last_change_reason: String,
}

impl From<aether_facade::TailscalePeerView> for TailscalePeerView {
    fn from(v: aether_facade::TailscalePeerView) -> Self {
        Self {
            name: v.name,
            tailscale_ip: v.tailscale_ip,
            subnets: v.subnets,
            is_exit_node: v.is_exit_node,
            home_derp: v.home_derp,
            path: v.path,
            endpoint: v.endpoint,
            rtt_ms: v.rtt_ms,
            last_change_reason: v.last_change_reason,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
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

impl From<aether_facade::TailscaleStatusView> for TailscaleStatusView {
    fn from(v: aether_facade::TailscaleStatusView) -> Self {
        Self {
            connected: v.connected,
            state: v.state,
            self_ip: v.self_ip,
            self_name: v.self_name,
            derp_region: v.derp_region,
            peers: v.peers.into_iter().map(Into::into).collect(),
            advertised_subnets: v.advertised_subnets,
            last_error: v.last_error,
            updated_at_ms: v.updated_at_ms,
        }
    }
}

// ---------------------------------------------------------------------------
// Callback Interface
// ---------------------------------------------------------------------------

#[uniffi::export(callback_interface)]
pub trait TelemetrySink: Send + Sync {
    fn on_traffic_tick(&self, tick: TrafficTick);
    fn on_connections(&self, events: Vec<ConnectionSummary>);
    fn on_memory_warning(&self, level: MemoryPressureLevel, footprint_bytes: u64);
    fn on_disconnected(&self, reason: String);
}

struct SinkAdapter {
    inner: Box<dyn TelemetrySink>,
}

impl aether_facade::TelemetrySink for SinkAdapter {
    fn on_traffic_tick(&self, tick: aether_facade::TrafficTick) {
        self.inner.on_traffic_tick(tick.into());
    }

    fn on_connections(&self, events: Vec<aether_facade::ConnectionSummary>) {
        self.inner
            .on_connections(events.into_iter().map(Into::into).collect());
    }

    fn on_memory_warning(&self, level: aether_facade::MemoryPressureLevel, footprint_bytes: u64) {
        self.inner.on_memory_warning(level.into(), footprint_bytes);
    }

    fn on_disconnected(&self, reason: String) {
        self.inner.on_disconnected(reason);
    }
}

// ---------------------------------------------------------------------------
// Entrypoints
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// MITM CA, MITM settings, HTTP rules and records (M4.15 T3 / T6 / T7)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MitmCaSource {
    Generated,
    Imported,
}

impl From<aether_facade::MitmCaSource> for MitmCaSource {
    fn from(v: aether_facade::MitmCaSource) -> Self {
        match v {
            aether_facade::MitmCaSource::Generated => Self::Generated,
            aether_facade::MitmCaSource::Imported => Self::Imported,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HttpRuleKind {
    Reject,
    Redirect,
    UrlRewrite,
    Header,
    Body,
    MapLocal,
}

impl From<aether_facade::HttpRuleKind> for HttpRuleKind {
    fn from(v: aether_facade::HttpRuleKind) -> Self {
        match v {
            aether_facade::HttpRuleKind::Reject => Self::Reject,
            aether_facade::HttpRuleKind::Redirect => Self::Redirect,
            aether_facade::HttpRuleKind::UrlRewrite => Self::UrlRewrite,
            aether_facade::HttpRuleKind::Header => Self::Header,
            aether_facade::HttpRuleKind::Body => Self::Body,
            aether_facade::HttpRuleKind::MapLocal => Self::MapLocal,
        }
    }
}

impl From<HttpRuleKind> for aether_facade::HttpRuleKind {
    fn from(v: HttpRuleKind) -> Self {
        match v {
            HttpRuleKind::Reject => Self::Reject,
            HttpRuleKind::Redirect => Self::Redirect,
            HttpRuleKind::UrlRewrite => Self::UrlRewrite,
            HttpRuleKind::Header => Self::Header,
            HttpRuleKind::Body => Self::Body,
            HttpRuleKind::MapLocal => Self::MapLocal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HttpRulePhase {
    Request,
    Response,
}

impl From<aether_facade::HttpRulePhase> for HttpRulePhase {
    fn from(v: aether_facade::HttpRulePhase) -> Self {
        match v {
            aether_facade::HttpRulePhase::Request => Self::Request,
            aether_facade::HttpRulePhase::Response => Self::Response,
        }
    }
}

impl From<HttpRulePhase> for aether_facade::HttpRulePhase {
    fn from(v: HttpRulePhase) -> Self {
        match v {
            HttpRulePhase::Request => Self::Request,
            HttpRulePhase::Response => Self::Response,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HttpRejectVariant {
    Reject,
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
    RejectVideo,
    RejectDrop,
}

impl From<aether_facade::HttpRejectVariant> for HttpRejectVariant {
    fn from(v: aether_facade::HttpRejectVariant) -> Self {
        match v {
            aether_facade::HttpRejectVariant::Reject => Self::Reject,
            aether_facade::HttpRejectVariant::Reject200 => Self::Reject200,
            aether_facade::HttpRejectVariant::RejectImg => Self::RejectImg,
            aether_facade::HttpRejectVariant::RejectDict => Self::RejectDict,
            aether_facade::HttpRejectVariant::RejectArray => Self::RejectArray,
            aether_facade::HttpRejectVariant::RejectVideo => Self::RejectVideo,
            aether_facade::HttpRejectVariant::RejectDrop => Self::RejectDrop,
        }
    }
}

impl From<HttpRejectVariant> for aether_facade::HttpRejectVariant {
    fn from(v: HttpRejectVariant) -> Self {
        match v {
            HttpRejectVariant::Reject => Self::Reject,
            HttpRejectVariant::Reject200 => Self::Reject200,
            HttpRejectVariant::RejectImg => Self::RejectImg,
            HttpRejectVariant::RejectDict => Self::RejectDict,
            HttpRejectVariant::RejectArray => Self::RejectArray,
            HttpRejectVariant::RejectVideo => Self::RejectVideo,
            HttpRejectVariant::RejectDrop => Self::RejectDrop,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HttpHeaderOpKind {
    Add,
    Delete,
    Replace,
    ReplaceRegex,
    Set,
}

impl From<aether_facade::HttpHeaderOpKind> for HttpHeaderOpKind {
    fn from(v: aether_facade::HttpHeaderOpKind) -> Self {
        match v {
            aether_facade::HttpHeaderOpKind::Add => Self::Add,
            aether_facade::HttpHeaderOpKind::Delete => Self::Delete,
            aether_facade::HttpHeaderOpKind::Replace => Self::Replace,
            aether_facade::HttpHeaderOpKind::ReplaceRegex => Self::ReplaceRegex,
            aether_facade::HttpHeaderOpKind::Set => Self::Set,
        }
    }
}

impl From<HttpHeaderOpKind> for aether_facade::HttpHeaderOpKind {
    fn from(v: HttpHeaderOpKind) -> Self {
        match v {
            HttpHeaderOpKind::Add => Self::Add,
            HttpHeaderOpKind::Delete => Self::Delete,
            HttpHeaderOpKind::Replace => Self::Replace,
            HttpHeaderOpKind::ReplaceRegex => Self::ReplaceRegex,
            HttpHeaderOpKind::Set => Self::Set,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MitmCaInfo {
    pub common_name: String,
    pub fingerprint_sha256: String,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub source: MitmCaSource,
    pub key_algorithm: String,
    pub private_key_available: bool,
    pub certificate_der: Vec<u8>,
}

impl From<aether_facade::MitmCaInfo> for MitmCaInfo {
    fn from(v: aether_facade::MitmCaInfo) -> Self {
        Self {
            common_name: v.common_name,
            fingerprint_sha256: v.fingerprint_sha256,
            not_before_ms: v.not_before_ms,
            not_after_ms: v.not_after_ms,
            source: v.source.into(),
            key_algorithm: v.key_algorithm,
            private_key_available: v.private_key_available,
            certificate_der: v.certificate_der,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MitmTrustTest {
    pub hostname: String,
    pub leaf_der: Vec<u8>,
    pub ca_der: Vec<u8>,
}

impl From<aether_facade::MitmTrustTest> for MitmTrustTest {
    fn from(v: aether_facade::MitmTrustTest) -> Self {
        Self {
            hostname: v.hostname,
            leaf_der: v.leaf_der,
            ca_der: v.ca_der,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MitmBypassEntry {
    pub host: String,
    pub until_ms: u64,
    pub reason: String,
}

impl From<aether_facade::MitmBypassEntry> for MitmBypassEntry {
    fn from(v: aether_facade::MitmBypassEntry) -> Self {
        Self {
            host: v.host,
            until_ms: v.until_ms,
            reason: v.reason,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MitmStatus {
    pub ca_loaded: bool,
    pub active_hosts: u32,
    pub bypass: Vec<MitmBypassEntry>,
    pub leaf_cache_len: u32,
}

impl From<aether_facade::MitmStatus> for MitmStatus {
    fn from(v: aether_facade::MitmStatus) -> Self {
        Self {
            ca_loaded: v.ca_loaded,
            active_hosts: v.active_hosts,
            bypass: v.bypass.into_iter().map(Into::into).collect(),
            leaf_cache_len: v.leaf_cache_len,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpScriptRunView {
    pub script_name: String,
    pub phase: String,
    pub elapsed_ms: u32,
    pub outcome: String,
    pub error: Option<String>,
}

impl From<aether_facade::HttpScriptRunView> for HttpScriptRunView {
    fn from(v: aether_facade::HttpScriptRunView) -> Self {
        Self {
            script_name: v.script_name,
            phase: v.phase,
            elapsed_ms: v.elapsed_ms,
            outcome: v.outcome,
            error: v.error,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpRecordView {
    pub conn_id: u64,
    pub started_at_ms: u64,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub rewrites: Vec<String>,
    pub scripts: Vec<HttpScriptRunView>,
    pub decrypted: bool,
}

impl From<aether_facade::HttpRecordView> for HttpRecordView {
    fn from(v: aether_facade::HttpRecordView) -> Self {
        Self {
            conn_id: v.conn_id,
            started_at_ms: v.started_at_ms,
            method: v.method,
            url: v.url,
            status: v.status,
            rewrites: v.rewrites,
            scripts: v.scripts.into_iter().map(Into::into).collect(),
            decrypted: v.decrypted,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MitmSettings {
    pub enabled: bool,
    pub hostnames: Vec<String>,
    pub skip_server_cert_verify: bool,
}

impl From<aether_facade::MitmSettings> for MitmSettings {
    fn from(v: aether_facade::MitmSettings) -> Self {
        Self {
            enabled: v.enabled,
            hostnames: v.hostnames,
            skip_server_cert_verify: v.skip_server_cert_verify,
        }
    }
}

impl From<MitmSettings> for aether_facade::MitmSettings {
    fn from(v: MitmSettings) -> Self {
        Self {
            enabled: v.enabled,
            hostnames: v.hostnames,
            skip_server_cert_verify: v.skip_server_cert_verify,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpRuleView {
    pub id: String,
    pub kind: HttpRuleKind,
    pub pattern: String,
    pub enabled: bool,
    pub reject: HttpRejectVariant,
    pub status: u16,
    pub phase: HttpRulePhase,
    pub header_op: HttpHeaderOpKind,
    pub header_name: String,
    pub regex: String,
    pub value: String,
    pub content_type: String,
    pub note: String,
    pub origin: String,
}

impl From<aether_facade::HttpRuleView> for HttpRuleView {
    fn from(v: aether_facade::HttpRuleView) -> Self {
        Self {
            id: v.id,
            kind: v.kind.into(),
            pattern: v.pattern,
            enabled: v.enabled,
            reject: v.reject.into(),
            status: v.status,
            phase: v.phase.into(),
            header_op: v.header_op.into(),
            header_name: v.header_name,
            regex: v.regex,
            value: v.value,
            content_type: v.content_type,
            note: v.note,
            origin: v.origin,
        }
    }
}

impl From<HttpRuleView> for aether_facade::HttpRuleView {
    fn from(v: HttpRuleView) -> Self {
        Self {
            id: v.id,
            kind: v.kind.into(),
            pattern: v.pattern,
            enabled: v.enabled,
            reject: v.reject.into(),
            status: v.status,
            phase: v.phase.into(),
            header_op: v.header_op.into(),
            header_name: v.header_name,
            regex: v.regex,
            value: v.value,
            content_type: v.content_type,
            note: v.note,
            origin: v.origin,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpHeaderField {
    pub name: String,
    pub value: String,
}

impl From<aether_facade::HttpHeaderField> for HttpHeaderField {
    fn from(v: aether_facade::HttpHeaderField) -> Self {
        Self {
            name: v.name,
            value: v.value,
        }
    }
}

impl From<HttpHeaderField> for aether_facade::HttpHeaderField {
    fn from(v: HttpHeaderField) -> Self {
        Self {
            name: v.name,
            value: v.value,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpTestInput {
    pub url: String,
    pub method: String,
    pub headers: Vec<HttpHeaderField>,
    pub body: Option<String>,
    pub response_headers: Vec<HttpHeaderField>,
    pub response_body: Option<String>,
}

impl From<aether_facade::HttpTestInput> for HttpTestInput {
    fn from(v: aether_facade::HttpTestInput) -> Self {
        Self {
            url: v.url,
            method: v.method,
            headers: v.headers.into_iter().map(Into::into).collect(),
            body: v.body,
            response_headers: v.response_headers.into_iter().map(Into::into).collect(),
            response_body: v.response_body,
        }
    }
}

impl From<HttpTestInput> for aether_facade::HttpTestInput {
    fn from(v: HttpTestInput) -> Self {
        Self {
            url: v.url,
            method: v.method,
            headers: v.headers.into_iter().map(Into::into).collect(),
            body: v.body,
            response_headers: v.response_headers.into_iter().map(Into::into).collect(),
            response_body: v.response_body,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpTestStep {
    pub rule_id: String,
    pub origin: String,
    pub kind: HttpRuleKind,
    pub phase: HttpRulePhase,
    pub effect: String,
}

impl From<aether_facade::HttpTestStep> for HttpTestStep {
    fn from(v: aether_facade::HttpTestStep) -> Self {
        Self {
            rule_id: v.rule_id,
            origin: v.origin,
            kind: v.kind.into(),
            phase: v.phase.into(),
            effect: v.effect,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpTestLocalResponse {
    pub status: u16,
    pub headers: Vec<HttpHeaderField>,
    pub body: String,
    pub closed: bool,
}

impl From<aether_facade::HttpTestLocalResponse> for HttpTestLocalResponse {
    fn from(v: aether_facade::HttpTestLocalResponse) -> Self {
        Self {
            status: v.status,
            headers: v.headers.into_iter().map(Into::into).collect(),
            body: v.body,
            closed: v.closed,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpTestResult {
    pub steps: Vec<HttpTestStep>,
    pub local_response: Option<HttpTestLocalResponse>,
    pub final_url: String,
    pub request_headers: Vec<HttpHeaderField>,
    pub request_body: Option<String>,
    pub response_headers: Vec<HttpHeaderField>,
    pub response_body: Option<String>,
    pub skipped: Vec<String>,
}

impl From<aether_facade::HttpTestResult> for HttpTestResult {
    fn from(v: aether_facade::HttpTestResult) -> Self {
        Self {
            steps: v.steps.into_iter().map(Into::into).collect(),
            local_response: v.local_response.map(Into::into),
            final_url: v.final_url,
            request_headers: v.request_headers.into_iter().map(Into::into).collect(),
            request_body: v.request_body,
            response_headers: v.response_headers.into_iter().map(Into::into).collect(),
            response_body: v.response_body,
            skipped: v.skipped,
        }
    }
}

#[uniffi::export]
pub fn hello_facade() -> String {
    aether_facade::hello_facade()
}

#[derive(uniffi::Object)]
pub struct ControlPlaneFacade {
    inner: aether_facade::ControlPlaneFacade,
}

#[uniffi::export]
impl ControlPlaneFacade {
    #[uniffi::constructor]
    pub fn init(
        data_dir: String,
        shared_dir: String,
        ipc_endpoint: String,
    ) -> Result<Arc<Self>, AetherError> {
        let inner = aether_facade::ControlPlaneFacade::init(data_dir, shared_dir, ipc_endpoint)?;
        Ok(Arc::new(Self { inner }))
    }

    pub fn import_subscription(
        &self,
        raw_content: String,
        source_url: Option<String>,
    ) -> Result<ImportReport, AetherError> {
        self.inner
            .import_subscription(raw_content, source_url)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn import_config_embedded_ca(&self, profile_id: String) -> Result<MitmCaInfo, AetherError> {
        self.inner
            .import_config_embedded_ca(profile_id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_nodes(&self, group_id: Option<String>) -> Result<Vec<NodeView>, AetherError> {
        self.inner
            .list_nodes(group_id)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn list_groups(&self) -> Result<Vec<GroupView>, AetherError> {
        self.inner
            .list_groups()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn select_node(&self, group_id: String, node_id: String) -> Result<(), AetherError> {
        self.inner
            .select_node(group_id, node_id)
            .map_err(Into::into)
    }

    pub fn set_detour(
        &self,
        node_id: String,
        detour_node_id: Option<String>,
    ) -> Result<(), AetherError> {
        self.inner
            .set_detour(node_id, detour_node_id)
            .map_err(Into::into)
    }

    pub fn compile_and_activate(&self, profile_id: String) -> Result<CompileSummary, AetherError> {
        self.inner
            .compile_and_activate(profile_id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn create_rule_from_connection(
        &self,
        conn_id: u64,
        match_kind: RuleMatchKind,
        action: RuleAction,
    ) -> Result<String, AetherError> {
        self.inner
            .create_rule_from_connection(conn_id, match_kind.into(), action.into())
            .map_err(Into::into)
    }

    pub fn trigger_health_probe(&self, group_id: Option<String>) -> Result<(), AetherError> {
        self.inner
            .trigger_health_probe(group_id)
            .map_err(Into::into)
    }

    pub fn subscribe_telemetry(&self, sink: Box<dyn TelemetrySink>) -> Result<u64, AetherError> {
        self.inner
            .subscribe_telemetry(Box::new(SinkAdapter { inner: sink }))
            .map_err(Into::into)
    }

    pub fn unsubscribe_telemetry(&self, token: u64) -> Result<(), AetherError> {
        self.inner.unsubscribe_telemetry(token).map_err(Into::into)
    }

    pub fn export_redacted_diagnostics(&self) -> Result<String, AetherError> {
        self.inner.export_redacted_diagnostics().map_err(Into::into)
    }

    pub fn add_subscription_url(
        &self,
        url: String,
        name: Option<String>,
        user_agent: Option<String>,
    ) -> Result<SubscriptionView, AetherError> {
        self.inner
            .add_subscription_url(url, name, user_agent)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn refresh_subscription(
        &self,
        profile_id: String,
    ) -> Result<SubscriptionView, AetherError> {
        self.inner
            .refresh_subscription(profile_id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn rename_subscription(
        &self,
        profile_id: String,
        name: String,
    ) -> Result<SubscriptionView, AetherError> {
        self.inner
            .rename_subscription(profile_id, name)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn get_subscription_report(
        &self,
        profile_id: String,
    ) -> Result<Option<SubscriptionUpdateReport>, AetherError> {
        self.inner
            .get_subscription_report(profile_id)
            .map(|r| r.map(Into::into))
            .map_err(Into::into)
    }

    pub fn get_subscription_auto_update_hours(&self) -> Result<u32, AetherError> {
        self.inner
            .get_subscription_auto_update_hours()
            .map_err(Into::into)
    }

    pub fn set_subscription_auto_update_hours(&self, hours: u32) -> Result<(), AetherError> {
        self.inner
            .set_subscription_auto_update_hours(hours)
            .map_err(Into::into)
    }

    pub fn refresh_due_subscriptions(&self) -> Result<Vec<SubscriptionUpdateReport>, AetherError> {
        self.inner
            .refresh_due_subscriptions()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn list_subscriptions(&self) -> Result<Vec<SubscriptionView>, AetherError> {
        self.inner
            .list_subscriptions()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn delete_subscription(&self, profile_id: String) -> Result<(), AetherError> {
        self.inner
            .delete_subscription(profile_id)
            .map_err(Into::into)
    }

    pub fn set_routing_mode(&self, mode: RoutingMode) -> Result<(), AetherError> {
        self.inner.set_routing_mode(mode.into()).map_err(Into::into)
    }

    pub fn get_routing_mode(&self) -> Result<RoutingMode, AetherError> {
        self.inner
            .get_routing_mode()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn probe_all_nodes(&self) -> Result<Vec<NodeView>, AetherError> {
        self.inner
            .probe_all_nodes()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn add_manual_node(&self, uri: String) -> Result<NodeView, AetherError> {
        self.inner
            .add_manual_node(uri)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_rules(&self) -> Result<Vec<RuleView>, AetherError> {
        self.inner
            .list_rules()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn add_user_rule(
        &self,
        match_kind: RuleMatchKind,
        pattern: String,
        action: RuleAction,
    ) -> Result<String, AetherError> {
        self.inner
            .add_user_rule(match_kind.into(), pattern, action.into())
            .map_err(Into::into)
    }

    pub fn delete_user_rule(&self, rule_id: String) -> Result<(), AetherError> {
        self.inner.delete_user_rule(rule_id).map_err(Into::into)
    }

    pub fn test_domain_rule(&self, domain: String) -> Result<RuleTestResult, AetherError> {
        self.inner
            .test_domain_rule(domain)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn fetch_remote_ruleset(&self, url: String, name: String) -> Result<u32, AetherError> {
        self.inner
            .fetch_remote_ruleset(url, name)
            .map_err(Into::into)
    }

    pub fn list_host_mappings(&self) -> Result<Vec<HostMappingView>, AetherError> {
        self.inner
            .list_host_mappings()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn set_host_mapping(&self, domain: String, ip: String) -> Result<(), AetherError> {
        self.inner.set_host_mapping(domain, ip).map_err(Into::into)
    }

    pub fn delete_host_mapping(&self, domain: String) -> Result<(), AetherError> {
        self.inner.delete_host_mapping(domain).map_err(Into::into)
    }

    pub fn dns_lookup(
        &self,
        domain: String,
        server: Option<String>,
    ) -> Result<DnsLookupResult, AetherError> {
        self.inner
            .dns_lookup(domain, server)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn get_daily_traffic(&self, days: u32) -> Result<Vec<DailyTrafficView>, AetherError> {
        self.inner
            .get_daily_traffic(days)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn export_encrypted_backup(&self, passphrase: String) -> Result<String, AetherError> {
        self.inner
            .export_encrypted_backup(passphrase)
            .map_err(Into::into)
    }

    pub fn import_encrypted_backup(
        &self,
        passphrase: String,
        payload: String,
    ) -> Result<u32, AetherError> {
        self.inner
            .import_encrypted_backup(passphrase, payload)
            .map_err(Into::into)
    }

    pub fn set_geo_data_sources(&self, sources: GeoDataSources) -> Result<(), AetherError> {
        self.inner
            .set_geo_data_sources(sources.into())
            .map_err(Into::into)
    }

    pub fn refresh_geo_data(&self) -> Result<GeoDataStatus, AetherError> {
        self.inner
            .refresh_geo_data()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn get_geo_data_status(&self) -> Result<GeoDataStatus, AetherError> {
        self.inner
            .get_geo_data_status()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn set_takeover_mode(&self, mode: TakeoverMode) -> Result<(), AetherError> {
        self.inner
            .set_takeover_mode(mode.into())
            .map_err(Into::into)
    }

    pub fn get_fake_ip_range(&self) -> Result<String, AetherError> {
        self.inner.get_fake_ip_range().map_err(Into::into)
    }

    pub fn set_fake_ip_range(&self, cidr: String) -> Result<(), AetherError> {
        self.inner.set_fake_ip_range(cidr).map_err(Into::into)
    }

    pub fn smart_status(
        &self,
        group_id: Option<String>,
    ) -> Result<Vec<SmartGroupStatus>, AetherError> {
        self.inner
            .smart_status(group_id)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn smart_node_stats(
        &self,
        node_id: String,
        site: Option<String>,
    ) -> Result<Option<SmartNodeStats>, AetherError> {
        self.inner
            .smart_node_stats(node_id, site)
            .map(|v| v.map(Into::into))
            .map_err(Into::into)
    }

    pub fn probe_smart_node(
        &self,
        node_id: String,
        test_url: Option<String>,
    ) -> Result<SmartProbeResult, AetherError> {
        self.inner
            .probe_smart_node(node_id, test_url)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn upgrade_group_to_smart(&self, group: String) -> Result<String, AetherError> {
        self.inner.upgrade_group_to_smart(group).map_err(Into::into)
    }

    pub fn revert_smart_group(&self, group: String) -> Result<(), AetherError> {
        self.inner.revert_smart_group(group).map_err(Into::into)
    }

    pub fn smart_upgrade_candidates(&self) -> Result<Vec<String>, AetherError> {
        self.inner.smart_upgrade_candidates().map_err(Into::into)
    }

    pub fn pin_smart_site(
        &self,
        group: String,
        site: String,
        node_name: String,
        strict: bool,
    ) -> Result<SmartSitePin, AetherError> {
        self.inner
            .pin_smart_site(group, site, node_name, strict)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn unpin_smart_site(&self, group: String, site: String) -> Result<(), AetherError> {
        self.inner.unpin_smart_site(group, site).map_err(Into::into)
    }

    pub fn list_smart_pins(&self) -> Result<Vec<SmartSitePin>, AetherError> {
        self.inner
            .list_smart_pins()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn get_takeover_mode(&self) -> Result<TakeoverMode, AetherError> {
        self.inner
            .get_takeover_mode()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn get_local_proxy_config(&self) -> Result<LocalProxyConfig, AetherError> {
        self.inner
            .get_local_proxy_config()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn set_local_proxy_config(&self, config: LocalProxyConfig) -> Result<(), AetherError> {
        self.inner
            .set_local_proxy_config(config.into())
            .map_err(Into::into)
    }

    pub fn list_rewrite_rules(&self) -> Result<Vec<RewriteRuleView>, AetherError> {
        self.inner
            .list_rewrite_rules()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn add_rewrite_rule(
        &self,
        pattern: String,
        action: String,
        replacement: Option<String>,
    ) -> Result<String, AetherError> {
        self.inner
            .add_rewrite_rule(pattern, action, replacement)
            .map_err(Into::into)
    }

    pub fn delete_rewrite_rule(&self, rule_id: String) -> Result<(), AetherError> {
        self.inner.delete_rewrite_rule(rule_id).map_err(Into::into)
    }

    pub fn test_rewrite_url(&self, url: String) -> Result<RewriteTestResult, AetherError> {
        self.inner
            .test_rewrite_url(url)
            .map(Into::into)
            .map_err(Into::into)
    }

    // MITM CA (M4.15 T3)

    pub fn generate_mitm_ca(&self) -> Result<MitmCaInfo, AetherError> {
        self.inner
            .generate_mitm_ca()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn import_mitm_ca_p12(
        &self,
        p12: Vec<u8>,
        passphrase: String,
    ) -> Result<MitmCaInfo, AetherError> {
        self.inner
            .import_mitm_ca_p12(p12, passphrase)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn mitm_ca_info(&self) -> Result<Option<MitmCaInfo>, AetherError> {
        self.inner
            .mitm_ca_info()
            .map(|v| v.map(Into::into))
            .map_err(Into::into)
    }

    pub fn mitm_ca_profile(&self) -> Result<Vec<u8>, AetherError> {
        self.inner.mitm_ca_profile().map_err(Into::into)
    }

    pub fn mitm_trust_test_certificate(&self) -> Result<MitmTrustTest, AetherError> {
        self.inner
            .mitm_trust_test_certificate()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn delete_mitm_ca(&self) -> Result<(), AetherError> {
        self.inner.delete_mitm_ca().map_err(Into::into)
    }

    // MITM status and HTTP records (M4.15 T6)

    pub fn mitm_status(&self) -> Result<MitmStatus, AetherError> {
        self.inner.mitm_status().map(Into::into).map_err(Into::into)
    }

    pub fn clear_mitm_bypass(&self, host: Option<String>) -> Result<(), AetherError> {
        self.inner.clear_mitm_bypass(host).map_err(Into::into)
    }

    pub fn http_records(&self, limit: u16) -> Result<Vec<HttpRecordView>, AetherError> {
        self.inner
            .http_records(limit)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    // MITM settings and HTTP rules (M4.15 T7)

    pub fn get_mitm_settings(&self) -> Result<MitmSettings, AetherError> {
        self.inner
            .get_mitm_settings()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn set_mitm_settings(&self, settings: MitmSettings) -> Result<MitmSettings, AetherError> {
        self.inner
            .set_mitm_settings(settings.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_http_rules(&self) -> Result<Vec<HttpRuleView>, AetherError> {
        self.inner
            .list_http_rules()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn save_http_rule(&self, rule: HttpRuleView) -> Result<String, AetherError> {
        self.inner.save_http_rule(rule.into()).map_err(Into::into)
    }

    pub fn delete_http_rule(&self, rule_id: String) -> Result<(), AetherError> {
        self.inner.delete_http_rule(rule_id).map_err(Into::into)
    }

    pub fn move_http_rule(&self, rule_id: String, to_index: u32) -> Result<(), AetherError> {
        self.inner
            .move_http_rule(rule_id, to_index)
            .map_err(Into::into)
    }

    pub fn test_http_rules(&self, input: HttpTestInput) -> Result<HttpTestResult, AetherError> {
        self.inner
            .test_http_rules(input.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_config_files(&self) -> Result<Vec<ConfigFileView>, AetherError> {
        self.inner
            .list_config_files()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn activate_config_file(&self, profile_id: String) -> Result<CompileSummary, AetherError> {
        self.inner
            .activate_config_file(profile_id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn get_config_raw_content(&self, profile_id: String) -> Result<String, AetherError> {
        self.inner
            .get_config_raw_content(profile_id)
            .map_err(Into::into)
    }

    pub fn reset_default_config(&self) -> Result<ConfigFileView, AetherError> {
        self.inner
            .reset_default_config()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_modules(&self) -> Result<Vec<ModuleView>, AetherError> {
        self.inner
            .list_modules()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn save_module(
        &self,
        name: Option<String>,
        raw_content: String,
        source_url: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        self.inner
            .save_module(name, raw_content, source_url)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn fetch_module_url(&self, url: String) -> Result<ModuleView, AetherError> {
        self.inner
            .fetch_module_url(url)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn set_module_enabled(&self, module_id: String, enabled: bool) -> Result<(), AetherError> {
        self.inner
            .set_module_enabled(module_id, enabled)
            .map_err(Into::into)
    }

    pub fn delete_module(&self, module_id: String) -> Result<(), AetherError> {
        self.inner.delete_module(module_id).map_err(Into::into)
    }

    pub fn install_module_text(
        &self,
        name: String,
        content: String,
        source_url: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        self.inner
            .install_module_text(name, content, source_url)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn install_module_from_url(
        &self,
        url: String,
        name: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        self.inner
            .install_module_from_url(url, name)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn module_detail(&self, id: String) -> Result<ModuleDetail, AetherError> {
        self.inner
            .module_detail(id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn set_module_arguments(
        &self,
        id: String,
        arguments: Vec<ModuleArgumentValue>,
    ) -> Result<ModuleDetail, AetherError> {
        self.inner
            .set_module_arguments(id, arguments.into_iter().map(Into::into).collect())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn update_module(&self, id: String) -> Result<ModuleUpdateOutcome, AetherError> {
        self.inner
            .update_module(id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn update_all_modules(&self) -> Result<Vec<ModuleUpdateOutcome>, AetherError> {
        self.inner
            .update_all_modules()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn move_module(&self, id: String, to_index: u32) -> Result<Vec<ModuleView>, AetherError> {
        self.inner
            .move_module(id, to_index)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn start_wifi_upload(&self, port: u16) -> Result<String, AetherError> {
        self.inner.start_wifi_upload(port).map_err(Into::into)
    }

    pub fn stop_wifi_upload(&self) -> Result<(), AetherError> {
        self.inner.stop_wifi_upload().map_err(Into::into)
    }

    pub fn export_all_nodes_uris(&self) -> Result<String, AetherError> {
        self.inner.export_all_nodes_uris().map_err(Into::into)
    }

    pub fn import_nodes_batch(
        &self,
        raw_content: String,
        overwrite_existing: bool,
        auto_rename: bool,
    ) -> Result<u32, AetherError> {
        self.inner
            .import_nodes_batch(raw_content, overwrite_existing, auto_rename)
            .map_err(Into::into)
    }

    pub fn delete_all_nodes(&self) -> Result<(), AetherError> {
        self.inner.delete_all_nodes().map_err(Into::into)
    }

    pub fn get_probe_method(&self) -> Result<String, AetherError> {
        self.inner.get_probe_method().map_err(Into::into)
    }

    pub fn set_probe_method(&self, method: String) -> Result<(), AetherError> {
        self.inner.set_probe_method(method).map_err(Into::into)
    }

    pub fn refresh_all_subscriptions(&self) -> Result<u32, AetherError> {
        self.inner.refresh_all_subscriptions().map_err(Into::into)
    }

    pub fn add_subscription_with_options(
        &self,
        options: SubscriptionImportOptions,
    ) -> Result<SubscriptionView, AetherError> {
        self.inner
            .add_subscription_with_options(options.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn save_config_raw_content(
        &self,
        profile_id: String,
        raw_content: String,
    ) -> Result<CompileSummary, AetherError> {
        self.inner
            .save_config_raw_content(profile_id, raw_content)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn run_unlock_check(&self) -> Result<UnlockCheckReport, AetherError> {
        self.inner
            .run_unlock_check()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn run_throughput_speedtest(&self) -> Result<SpeedtestResult, AetherError> {
        self.inner
            .run_throughput_speedtest()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn simulate_rule(
        &self,
        url_or_domain: String,
        ip: Option<String>,
        port: Option<u16>,
    ) -> Result<RuleSimulationReport, AetherError> {
        self.inner
            .simulate_rule(url_or_domain, ip, port)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn get_connection_trace(&self, conn_id: u64) -> Result<ConnectionTrace, AetherError> {
        self.inner
            .get_connection_trace(conn_id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_recent_connections(
        &self,
        limit: u16,
    ) -> Result<Vec<ConnectionSummary>, AetherError> {
        self.inner
            .list_recent_connections(limit)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn list_protected_services(&self) -> Result<Vec<ProtectedService>, AetherError> {
        self.inner
            .list_protected_services()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn save_protected_service(
        &self,
        service: ProtectedService,
    ) -> Result<ProtectedService, AetherError> {
        self.inner
            .save_protected_service(service.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn delete_protected_service(&self, id: String) -> Result<(), AetherError> {
        self.inner.delete_protected_service(id).map_err(Into::into)
    }

    pub fn check_protected_services(&self) -> Result<ProtectionReport, AetherError> {
        self.inner
            .check_protected_services()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_pending_updates(&self) -> Result<Vec<PendingUpdate>, AetherError> {
        self.inner
            .list_pending_updates()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn apply_pending_update(
        &self,
        id: String,
        override_block: bool,
    ) -> Result<CompileSummary, AetherError> {
        self.inner
            .apply_pending_update(id, override_block)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn discard_pending_update(&self, id: String) -> Result<(), AetherError> {
        self.inner.discard_pending_update(id).map_err(Into::into)
    }

    pub fn list_config_versions(&self) -> Result<Vec<ConfigVersionView>, AetherError> {
        self.inner
            .list_config_versions()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn restore_config_version(&self, id: String) -> Result<RestoreResult, AetherError> {
        self.inner
            .restore_config_version(id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn audit_rules(&self) -> Result<RuleAuditReport, AetherError> {
        self.inner.audit_rules().map(Into::into).map_err(Into::into)
    }

    pub fn export_config_format(&self, format: String) -> Result<String, AetherError> {
        self.inner.export_config_format(format).map_err(Into::into)
    }

    pub fn export_profile(
        &self,
        format: ExportFormat,
        include_secrets: bool,
    ) -> Result<ExportResult, AetherError> {
        self.inner
            .export_profile(format.into(), include_secrets)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_network_policies(&self) -> Result<Vec<NetworkPolicy>, AetherError> {
        self.inner
            .list_network_policies()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn save_network_policy(&self, policy: NetworkPolicy) -> Result<NetworkPolicy, AetherError> {
        self.inner
            .save_network_policy(policy.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn delete_network_policy(&self, id: String) -> Result<(), AetherError> {
        self.inner.delete_network_policy(id).map_err(Into::into)
    }

    pub fn move_network_policy(&self, id: String, to_index: u32) -> Result<(), AetherError> {
        self.inner
            .move_network_policy(id, to_index)
            .map_err(Into::into)
    }

    pub fn vpn_off_wifi_names(&self) -> Result<Vec<String>, AetherError> {
        self.inner.vpn_off_wifi_names().map_err(Into::into)
    }

    pub fn network_history(&self) -> NetworkHistoryView {
        self.inner.network_history().into()
    }

    pub fn get_log_settings(&self) -> LogSettings {
        self.inner.get_log_settings().into()
    }

    pub fn set_log_settings(&self, settings: LogSettings) -> Result<(), AetherError> {
        self.inner
            .set_log_settings(settings.into())
            .map_err(Into::into)
    }

    pub fn list_log_days(&self) -> Vec<LogDay> {
        self.inner
            .list_log_days()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn read_log(
        &self,
        day: String,
        kind: Option<LogKind>,
        keyword: Option<String>,
        offset: u32,
        limit: u32,
    ) -> Result<LogPage, AetherError> {
        self.inner
            .read_log(day, kind.map(Into::into), keyword, offset, limit)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn export_log(&self, day: Option<String>) -> Result<String, AetherError> {
        self.inner.export_log(day).map_err(Into::into)
    }

    pub fn delete_logs(&self) -> Result<u32, AetherError> {
        self.inner.delete_logs().map_err(Into::into)
    }

    pub fn diagnose_site(&self, url_or_domain: String) -> Result<SiteDiagnosis, AetherError> {
        self.inner
            .diagnose_site(url_or_domain)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn explain_smart_route(
        &self,
        domain: String,
    ) -> Result<DomainRouteExplanation, AetherError> {
        self.inner
            .explain_smart_route(domain)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn pin_domain_node(
        &self,
        domain: String,
        node_name: String,
    ) -> Result<CompileSummary, AetherError> {
        self.inner
            .pin_domain_node(domain, node_name)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn unpin_domain_node(&self, domain: String) -> Result<CompileSummary, AetherError> {
        self.inner
            .unpin_domain_node(domain)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_domain_pins(&self) -> Result<Vec<DomainPinEntry>, AetherError> {
        self.inner
            .list_domain_pins()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn audit_module_content(
        &self,
        name: String,
        raw_content: String,
        module_id: Option<String>,
    ) -> Result<ModuleAuditReport, AetherError> {
        self.inner
            .audit_module_content(name, raw_content, module_id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn lock_module_hash(&self, module_id: String) -> Result<String, AetherError> {
        self.inner.lock_module_hash(module_id).map_err(Into::into)
    }

    pub fn verify_all_modules_integrity(&self) -> Result<Vec<ModuleAuditReport>, AetherError> {
        self.inner
            .verify_all_modules_integrity()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn get_ai_config(&self) -> Result<AiConfigView, AetherError> {
        self.inner
            .get_ai_config()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn save_ai_config(
        &self,
        base_url: String,
        model: String,
        api_key: Option<String>,
        redact_credentials: bool,
    ) -> Result<AiConfigView, AetherError> {
        self.inner
            .save_ai_config(base_url, model, api_key, redact_credentials)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn test_ai_connection(
        &self,
        base_url: String,
        model: String,
        api_key: Option<String>,
    ) -> Result<AiConnectionTestResult, AetherError> {
        self.inner
            .test_ai_connection(base_url, model, api_key)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_scripts(&self) -> Result<Vec<ScriptView>, AetherError> {
        self.inner
            .list_scripts()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn set_script_enabled(
        &self,
        script_name: String,
        enabled: bool,
    ) -> Result<Vec<ScriptView>, AetherError> {
        self.inner
            .set_script_enabled(script_name, enabled)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn set_script_argument(
        &self,
        script_name: String,
        argument: Option<String>,
    ) -> Result<Vec<ScriptView>, AetherError> {
        self.inner
            .set_script_argument(script_name, argument)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn refresh_scripts(&self) -> Result<Vec<ScriptView>, AetherError> {
        self.inner
            .refresh_scripts()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn test_script(&self, input: ScriptTestInput) -> Result<ScriptRunResult, AetherError> {
        self.inner
            .test_script(input.into())
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn run_script_now(&self, script_name: String) -> Result<ScriptRunResult, AetherError> {
        self.inner
            .run_script_now(script_name)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_script_store_keys(
        &self,
        script_name: Option<String>,
    ) -> Result<Vec<ScriptStoreKeyView>, AetherError> {
        self.inner
            .list_script_store_keys(script_name)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn clear_script_store(&self, script_name: Option<String>) -> Result<(), AetherError> {
        self.inner
            .clear_script_store(script_name)
            .map_err(Into::into)
    }

    pub fn ai_propose_rule_edit(&self, instruction: String) -> Result<AiRuleProposal, AetherError> {
        self.inner
            .ai_propose_rule_edit(instruction)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn apply_ai_rule_proposal(
        &self,
        added_rules: Vec<String>,
    ) -> Result<AiApplyResult, AetherError> {
        self.inner
            .apply_ai_rule_proposal(added_rules)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn rollback_last_ai_edit(&self) -> Result<CompileSummary, AetherError> {
        self.inner
            .rollback_last_ai_edit()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn ai_diagnose_issue(
        &self,
        symptom: String,
        target_host: Option<String>,
    ) -> Result<AiDiagnosisReport, AetherError> {
        self.inner
            .ai_diagnose_issue(symptom, target_host)
            .map(Into::into)
            .map_err(Into::into)
    }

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
        self.inner
            .save_tailscale_config(
                enabled,
                auth_key,
                control_url,
                exit_node,
                always_derp,
                use_subnets,
                device_id,
            )
            .map_err(Into::into)
    }

    /// Whether a Tailscale auth key is saved in the Keychain (F3).
    pub fn has_tailscale_auth_key(&self) -> Result<bool, AetherError> {
        self.inner.has_tailscale_auth_key().map_err(Into::into)
    }

    /// Deletes the saved Tailscale auth key (F3).
    pub fn delete_tailscale_auth_key(&self) -> Result<(), AetherError> {
        self.inner.delete_tailscale_auth_key().map_err(Into::into)
    }

    pub fn get_tailscale_status(&self) -> Result<TailscaleStatusView, AetherError> {
        self.inner
            .get_tailscale_status()
            .map(Into::into)
            .map_err(Into::into)
    }

    // -----------------------------------------------------------------------
    // Fuse (引信) Device Mesh (M4.16 T7)
    // -----------------------------------------------------------------------

    pub fn get_fuse_settings(&self) -> Result<FuseSettingsInfo, AetherError> {
        self.inner
            .get_fuse_settings()
            .map(Into::into)
            .map_err(Into::into)
    }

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
        self.inner
            .save_fuse_settings(
                enabled,
                display_name,
                role.into(),
                listen_port,
                allow_lan_access,
                allow_exit_node,
                lan_cidrs,
                default_relay_group,
            )
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn rotate_fuse_keypair(&self) -> Result<FuseSettingsInfo, AetherError> {
        self.inner
            .rotate_fuse_keypair()
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn list_fuse_peers(&self) -> Result<Vec<FusePeerInfo>, AetherError> {
        self.inner
            .list_fuse_peers()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn get_fuse_status(&self) -> Result<Vec<FusePeerInfo>, AetherError> {
        self.inner
            .get_fuse_status()
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn ping_fuse_peer(&self, device_id: String) -> Result<FusePingResult, AetherError> {
        self.inner
            .ping_fuse_peer(device_id)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn set_fuse_peer_relay_group(
        &self,
        device_id: String,
        relay_group: Option<String>,
    ) -> Result<bool, AetherError> {
        self.inner
            .set_fuse_peer_relay_group(device_id, relay_group)
            .map_err(Into::into)
    }

    pub fn remove_fuse_peer(&self, device_id: String) -> Result<bool, AetherError> {
        self.inner.remove_fuse_peer(device_id).map_err(Into::into)
    }

    pub fn export_fuse_qr_uri(&self, endpoints: Vec<String>) -> Result<String, AetherError> {
        self.inner.export_fuse_qr_uri(endpoints).map_err(Into::into)
    }

    pub fn import_fuse_qr_uri(&self, uri: String) -> Result<FusePeerInfo, AetherError> {
        self.inner
            .import_fuse_qr_uri(uri)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn export_fuse_signaling_record(
        &self,
        lan_endpoints: Vec<String>,
        wan_endpoints: Vec<String>,
    ) -> Result<String, AetherError> {
        self.inner
            .export_fuse_signaling_record(lan_endpoints, wan_endpoints)
            .map_err(Into::into)
    }

    pub fn import_fuse_signaling_records(
        &self,
        records_json: Vec<String>,
    ) -> Result<Vec<FusePeerInfo>, AetherError> {
        self.inner
            .import_fuse_signaling_records(records_json)
            .map(|v| v.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn add_fuse_quick_rule(
        &self,
        device_id: String,
        match_kind: RuleMatchKind,
        pattern: String,
    ) -> Result<String, AetherError> {
        self.inner
            .add_fuse_quick_rule(device_id, match_kind.into(), pattern)
            .map_err(Into::into)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn hello_facade_delegates() {
        assert!(hello_facade().starts_with("aether-facade v"));
    }
}

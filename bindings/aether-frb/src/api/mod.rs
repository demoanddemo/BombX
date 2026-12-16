//! Public Dart-facing API scanned by `flutter_rust_bridge_codegen`.

use aether_facade::{
    AetherError, CompileSummary, ConnectionSummary, ControlPlaneFacade, DailyTrafficView,
    DnsLookupResult, GroupView, HostMappingView, ImportReport, LocalProxyConfig,
    MemoryPressureLevel, NodeView, RewriteRuleView, RewriteTestResult, RoutingMode, RuleAction,
    RuleMatchKind, RuleTestResult, RuleView, SubscriptionView, TelemetryEvent, TelemetrySink,
    TrafficTick,
};
use flutter_rust_bridge::frb;

#[frb(sync)]
pub fn hello_facade() -> String {
    aether_facade::hello_facade()
}

#[frb(opaque)]
pub struct FrbControlPlane {
    inner: ControlPlaneFacade,
}

impl FrbControlPlane {
    #[frb(sync)]
    pub fn init(
        data_dir: String,
        shared_dir: String,
        ipc_endpoint: String,
    ) -> Result<Self, AetherError> {
        let inner = ControlPlaneFacade::init(data_dir, shared_dir, ipc_endpoint)?;
        Ok(Self { inner })
    }

    pub fn import_subscription(
        &self,
        raw_content: String,
        source_url: Option<String>,
    ) -> Result<ImportReport, AetherError> {
        self.inner.import_subscription(raw_content, source_url)
    }

    pub fn list_nodes(&self, group_id: Option<String>) -> Result<Vec<NodeView>, AetherError> {
        self.inner.list_nodes(group_id)
    }

    pub fn list_groups(&self) -> Result<Vec<GroupView>, AetherError> {
        self.inner.list_groups()
    }

    pub fn select_node(&self, group_id: String, node_id: String) -> Result<(), AetherError> {
        self.inner.select_node(group_id, node_id)
    }

    pub fn set_detour(
        &self,
        node_id: String,
        detour_node_id: Option<String>,
    ) -> Result<(), AetherError> {
        self.inner.set_detour(node_id, detour_node_id)
    }

    pub fn compile_and_activate(&self, profile_id: String) -> Result<CompileSummary, AetherError> {
        self.inner.compile_and_activate(profile_id)
    }

    pub fn create_rule_from_connection(
        &self,
        conn_id: u64,
        match_kind: RuleMatchKind,
        action: RuleAction,
    ) -> Result<String, AetherError> {
        self.inner
            .create_rule_from_connection(conn_id, match_kind, action)
    }

    pub fn trigger_health_probe(&self, group_id: Option<String>) -> Result<(), AetherError> {
        self.inner.trigger_health_probe(group_id)
    }

    pub fn unsubscribe_telemetry(&self, token: u64) -> Result<(), AetherError> {
        self.inner.unsubscribe_telemetry(token)
    }

    pub fn export_redacted_diagnostics(&self) -> Result<String, AetherError> {
        self.inner.export_redacted_diagnostics()
    }

    pub fn add_subscription_url(
        &self,
        url: String,
        name: Option<String>,
        user_agent: Option<String>,
    ) -> Result<SubscriptionView, AetherError> {
        self.inner.add_subscription_url(url, name, user_agent)
    }

    pub fn refresh_subscription(
        &self,
        profile_id: String,
    ) -> Result<SubscriptionView, AetherError> {
        self.inner.refresh_subscription(profile_id)
    }

    pub fn list_subscriptions(&self) -> Result<Vec<SubscriptionView>, AetherError> {
        self.inner.list_subscriptions()
    }

    pub fn delete_subscription(&self, profile_id: String) -> Result<(), AetherError> {
        self.inner.delete_subscription(profile_id)
    }

    pub fn set_routing_mode(&self, mode: RoutingMode) -> Result<(), AetherError> {
        self.inner.set_routing_mode(mode)
    }

    pub fn get_routing_mode(&self) -> Result<RoutingMode, AetherError> {
        self.inner.get_routing_mode()
    }

    pub fn probe_all_nodes(&self) -> Result<Vec<NodeView>, AetherError> {
        self.inner.probe_all_nodes()
    }

    pub fn add_manual_node(&self, uri: String) -> Result<NodeView, AetherError> {
        self.inner.add_manual_node(uri)
    }

    pub fn list_rules(&self) -> Result<Vec<RuleView>, AetherError> {
        self.inner.list_rules()
    }

    pub fn add_user_rule(
        &self,
        match_kind: RuleMatchKind,
        pattern: String,
        action: RuleAction,
    ) -> Result<String, AetherError> {
        self.inner.add_user_rule(match_kind, pattern, action)
    }

    pub fn delete_user_rule(&self, rule_id: String) -> Result<(), AetherError> {
        self.inner.delete_user_rule(rule_id)
    }

    pub fn test_domain_rule(&self, domain: String) -> Result<RuleTestResult, AetherError> {
        self.inner.test_domain_rule(domain)
    }

    pub fn fetch_remote_ruleset(&self, url: String, name: String) -> Result<u32, AetherError> {
        self.inner.fetch_remote_ruleset(url, name)
    }

    pub fn list_host_mappings(&self) -> Result<Vec<HostMappingView>, AetherError> {
        self.inner.list_host_mappings()
    }

    pub fn set_host_mapping(&self, domain: String, ip: String) -> Result<(), AetherError> {
        self.inner.set_host_mapping(domain, ip)
    }

    pub fn delete_host_mapping(&self, domain: String) -> Result<(), AetherError> {
        self.inner.delete_host_mapping(domain)
    }

    pub fn dns_lookup(
        &self,
        domain: String,
        server: Option<String>,
    ) -> Result<DnsLookupResult, AetherError> {
        self.inner.dns_lookup(domain, server)
    }

    pub fn get_daily_traffic(&self, days: u32) -> Result<Vec<DailyTrafficView>, AetherError> {
        self.inner.get_daily_traffic(days)
    }

    pub fn export_encrypted_backup(&self, passphrase: String) -> Result<String, AetherError> {
        self.inner.export_encrypted_backup(passphrase)
    }

    pub fn import_encrypted_backup(
        &self,
        passphrase: String,
        payload: String,
    ) -> Result<u32, AetherError> {
        self.inner.import_encrypted_backup(passphrase, payload)
    }

    pub fn get_local_proxy_config(&self) -> Result<LocalProxyConfig, AetherError> {
        self.inner.get_local_proxy_config()
    }

    pub fn set_local_proxy_config(&self, config: LocalProxyConfig) -> Result<(), AetherError> {
        self.inner.set_local_proxy_config(config)
    }

    pub fn list_rewrite_rules(&self) -> Result<Vec<RewriteRuleView>, AetherError> {
        self.inner.list_rewrite_rules()
    }

    pub fn add_rewrite_rule(
        &self,
        pattern: String,
        action: String,
        replacement: Option<String>,
    ) -> Result<String, AetherError> {
        self.inner.add_rewrite_rule(pattern, action, replacement)
    }

    pub fn delete_rewrite_rule(&self, rule_id: String) -> Result<(), AetherError> {
        self.inner.delete_rewrite_rule(rule_id)
    }

    pub fn test_rewrite_url(&self, url: String) -> Result<RewriteTestResult, AetherError> {
        self.inner.test_rewrite_url(url)
    }
}

/// Adapter that converts [`TelemetrySink`] callbacks into [`TelemetryEvent`]s.
/// Wired to FRB `StreamSink<TelemetryEvent>` when `frb_generated` is generated.
pub struct EventChannelSink<F>
where
    F: Fn(TelemetryEvent) + Send + Sync,
{
    emit: F,
}

impl<F> EventChannelSink<F>
where
    F: Fn(TelemetryEvent) + Send + Sync,
{
    pub fn new(emit: F) -> Self {
        Self { emit }
    }
}

impl<F> TelemetrySink for EventChannelSink<F>
where
    F: Fn(TelemetryEvent) + Send + Sync,
{
    fn on_traffic_tick(&self, tick: TrafficTick) {
        (self.emit)(TelemetryEvent::Tick { tick });
    }

    fn on_connections(&self, events: Vec<ConnectionSummary>) {
        (self.emit)(TelemetryEvent::Connections { events });
    }

    fn on_memory_warning(&self, level: MemoryPressureLevel, footprint_bytes: u64) {
        (self.emit)(TelemetryEvent::MemoryWarning {
            level,
            footprint_bytes,
        });
    }

    fn on_disconnected(&self, reason: String) {
        (self.emit)(TelemetryEvent::Disconnected { reason });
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

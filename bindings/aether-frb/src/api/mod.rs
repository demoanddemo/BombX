//! Public Dart-facing API scanned by `flutter_rust_bridge_codegen`.

use aether_facade::{
    AetherError, CompileSummary, ConnectionSummary, ControlPlaneFacade, GroupView, ImportReport,
    MemoryPressureLevel, NodeView, RuleAction, RuleMatchKind, TelemetryEvent, TelemetrySink,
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

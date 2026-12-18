//! Public Dart-facing API scanned by `flutter_rust_bridge_codegen`.

use aether_facade::{
    AetherError, AiApplyResult, AiConfigView, AiDiagnosisReport, AiRuleProposal, CompileSummary,
    ConfigFileView, ConfigVersionView, ConnectionSummary, ConnectionTrace, ControlPlaneFacade,
    DailyTrafficView, DnsLookupResult, DomainPinEntry, DomainRouteExplanation, ExportFormat,
    ExportResult, GeoDataSources, GeoDataStatus, GroupView, HostMappingView, HttpRecordView,
    HttpRuleView, HttpTestInput, HttpTestResult, ImportReport, LocalProxyConfig, LogDay, LogKind,
    LogPage, LogSettings, MemoryPressureLevel, MitmCaInfo, MitmSettings, MitmStatus, MitmTrustTest,
    ModuleArgumentValue, ModuleAuditReport, ModuleDetail, ModuleUpdateOutcome, ModuleView,
    NetworkHistoryView, NetworkPolicy, NodeView, PendingUpdate, ProtectedService, ProtectionReport,
    RestoreResult, RewriteRuleView, RewriteTestResult, RoutingMode, RuleAction, RuleAuditReport,
    RuleMatchKind, RuleSimulationReport, RuleTestResult, RuleView, SiteDiagnosis, SmartGroupStatus,
    SmartNodeStats, SmartProbeResult, SmartSitePin, SpeedtestResult, SubscriptionImportOptions,
    SubscriptionUpdateReport, SubscriptionView, TailscaleStatusView, TakeoverMode, TelemetryEvent,
    TelemetrySink, TrafficTick, UnlockCheckReport,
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

    pub fn import_config_embedded_ca(&self, profile_id: String) -> Result<MitmCaInfo, AetherError> {
        self.inner.import_config_embedded_ca(profile_id)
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

    pub fn set_geo_data_sources(&self, sources: GeoDataSources) -> Result<(), AetherError> {
        self.inner.set_geo_data_sources(sources)
    }

    pub fn refresh_geo_data(&self) -> Result<GeoDataStatus, AetherError> {
        self.inner.refresh_geo_data()
    }

    pub fn get_geo_data_status(&self) -> Result<GeoDataStatus, AetherError> {
        self.inner.get_geo_data_status()
    }

    pub fn set_takeover_mode(&self, mode: TakeoverMode) -> Result<(), AetherError> {
        self.inner.set_takeover_mode(mode)
    }

    pub fn get_fake_ip_range(&self) -> Result<String, AetherError> {
        self.inner.get_fake_ip_range()
    }

    pub fn set_fake_ip_range(&self, cidr: String) -> Result<(), AetherError> {
        self.inner.set_fake_ip_range(cidr)
    }

    pub fn get_takeover_mode(&self) -> Result<TakeoverMode, AetherError> {
        self.inner.get_takeover_mode()
    }

    pub fn smart_status(
        &self,
        group_id: Option<String>,
    ) -> Result<Vec<SmartGroupStatus>, AetherError> {
        self.inner.smart_status(group_id)
    }

    pub fn smart_node_stats(
        &self,
        node_id: String,
        site: Option<String>,
    ) -> Result<Option<SmartNodeStats>, AetherError> {
        self.inner.smart_node_stats(node_id, site)
    }

    pub fn probe_smart_node(
        &self,
        node_id: String,
        test_url: Option<String>,
    ) -> Result<SmartProbeResult, AetherError> {
        self.inner.probe_smart_node(node_id, test_url)
    }

    pub fn upgrade_group_to_smart(&self, group: String) -> Result<String, AetherError> {
        self.inner.upgrade_group_to_smart(group)
    }

    pub fn revert_smart_group(&self, group: String) -> Result<(), AetherError> {
        self.inner.revert_smart_group(group)
    }

    pub fn smart_upgrade_candidates(&self) -> Result<Vec<String>, AetherError> {
        self.inner.smart_upgrade_candidates()
    }

    pub fn pin_smart_site(
        &self,
        group: String,
        site: String,
        node_name: String,
        strict: bool,
    ) -> Result<SmartSitePin, AetherError> {
        self.inner.pin_smart_site(group, site, node_name, strict)
    }

    pub fn unpin_smart_site(&self, group: String, site: String) -> Result<(), AetherError> {
        self.inner.unpin_smart_site(group, site)
    }

    pub fn list_smart_pins(&self) -> Result<Vec<SmartSitePin>, AetherError> {
        self.inner.list_smart_pins()
    }

    pub fn list_protected_services(&self) -> Result<Vec<ProtectedService>, AetherError> {
        self.inner.list_protected_services()
    }

    pub fn save_protected_service(
        &self,
        service: ProtectedService,
    ) -> Result<ProtectedService, AetherError> {
        self.inner.save_protected_service(service)
    }

    pub fn delete_protected_service(&self, id: String) -> Result<(), AetherError> {
        self.inner.delete_protected_service(id)
    }

    pub fn check_protected_services(&self) -> Result<ProtectionReport, AetherError> {
        self.inner.check_protected_services()
    }

    pub fn list_pending_updates(&self) -> Result<Vec<PendingUpdate>, AetherError> {
        self.inner.list_pending_updates()
    }

    pub fn apply_pending_update(
        &self,
        id: String,
        override_block: bool,
    ) -> Result<CompileSummary, AetherError> {
        self.inner.apply_pending_update(id, override_block)
    }

    pub fn discard_pending_update(&self, id: String) -> Result<(), AetherError> {
        self.inner.discard_pending_update(id)
    }

    pub fn list_config_versions(&self) -> Result<Vec<ConfigVersionView>, AetherError> {
        self.inner.list_config_versions()
    }

    pub fn restore_config_version(&self, id: String) -> Result<RestoreResult, AetherError> {
        self.inner.restore_config_version(id)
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

    // MITM CA (M4.15 T3)

    pub fn generate_mitm_ca(&self) -> Result<MitmCaInfo, AetherError> {
        self.inner.generate_mitm_ca()
    }

    pub fn import_mitm_ca_p12(
        &self,
        p12: Vec<u8>,
        passphrase: String,
    ) -> Result<MitmCaInfo, AetherError> {
        self.inner.import_mitm_ca_p12(p12, passphrase)
    }

    pub fn mitm_ca_info(&self) -> Result<Option<MitmCaInfo>, AetherError> {
        self.inner.mitm_ca_info()
    }

    pub fn mitm_ca_profile(&self) -> Result<Vec<u8>, AetherError> {
        self.inner.mitm_ca_profile()
    }

    pub fn mitm_trust_test_certificate(&self) -> Result<MitmTrustTest, AetherError> {
        self.inner.mitm_trust_test_certificate()
    }

    pub fn delete_mitm_ca(&self) -> Result<(), AetherError> {
        self.inner.delete_mitm_ca()
    }

    // MITM status and HTTP records (M4.15 T6)

    pub fn mitm_status(&self) -> Result<MitmStatus, AetherError> {
        self.inner.mitm_status()
    }

    pub fn clear_mitm_bypass(&self, host: Option<String>) -> Result<(), AetherError> {
        self.inner.clear_mitm_bypass(host)
    }

    pub fn http_records(&self, limit: u16) -> Result<Vec<HttpRecordView>, AetherError> {
        self.inner.http_records(limit)
    }

    // MITM settings and HTTP rules (M4.15 T7)

    pub fn get_mitm_settings(&self) -> Result<MitmSettings, AetherError> {
        self.inner.get_mitm_settings()
    }

    pub fn set_mitm_settings(&self, settings: MitmSettings) -> Result<MitmSettings, AetherError> {
        self.inner.set_mitm_settings(settings)
    }

    pub fn list_http_rules(&self) -> Result<Vec<HttpRuleView>, AetherError> {
        self.inner.list_http_rules()
    }

    pub fn save_http_rule(&self, rule: HttpRuleView) -> Result<String, AetherError> {
        self.inner.save_http_rule(rule)
    }

    pub fn delete_http_rule(&self, rule_id: String) -> Result<(), AetherError> {
        self.inner.delete_http_rule(rule_id)
    }

    pub fn move_http_rule(&self, rule_id: String, to_index: u32) -> Result<(), AetherError> {
        self.inner.move_http_rule(rule_id, to_index)
    }

    pub fn test_http_rules(&self, input: HttpTestInput) -> Result<HttpTestResult, AetherError> {
        self.inner.test_http_rules(input)
    }

    pub fn list_config_files(&self) -> Result<Vec<ConfigFileView>, AetherError> {
        self.inner.list_config_files()
    }

    pub fn activate_config_file(&self, profile_id: String) -> Result<CompileSummary, AetherError> {
        self.inner.activate_config_file(profile_id)
    }

    pub fn get_config_raw_content(&self, profile_id: String) -> Result<String, AetherError> {
        self.inner.get_config_raw_content(profile_id)
    }

    pub fn reset_default_config(&self) -> Result<ConfigFileView, AetherError> {
        self.inner.reset_default_config()
    }

    pub fn list_modules(&self) -> Result<Vec<ModuleView>, AetherError> {
        self.inner.list_modules()
    }

    pub fn save_module(
        &self,
        name: Option<String>,
        raw_content: String,
        source_url: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        self.inner.save_module(name, raw_content, source_url)
    }

    pub fn fetch_module_url(&self, url: String) -> Result<ModuleView, AetherError> {
        self.inner.fetch_module_url(url)
    }

    pub fn set_module_enabled(&self, module_id: String, enabled: bool) -> Result<(), AetherError> {
        self.inner.set_module_enabled(module_id, enabled)
    }

    pub fn delete_module(&self, module_id: String) -> Result<(), AetherError> {
        self.inner.delete_module(module_id)
    }

    pub fn install_module_text(
        &self,
        name: String,
        content: String,
        source_url: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        self.inner.install_module_text(name, content, source_url)
    }

    pub fn install_module_from_url(
        &self,
        url: String,
        name: Option<String>,
    ) -> Result<ModuleView, AetherError> {
        self.inner.install_module_from_url(url, name)
    }

    pub fn module_detail(&self, id: String) -> Result<ModuleDetail, AetherError> {
        self.inner.module_detail(id)
    }

    pub fn set_module_arguments(
        &self,
        id: String,
        arguments: Vec<ModuleArgumentValue>,
    ) -> Result<ModuleDetail, AetherError> {
        self.inner.set_module_arguments(id, arguments)
    }

    pub fn update_module(&self, id: String) -> Result<ModuleUpdateOutcome, AetherError> {
        self.inner.update_module(id)
    }

    pub fn update_all_modules(&self) -> Result<Vec<ModuleUpdateOutcome>, AetherError> {
        self.inner.update_all_modules()
    }

    pub fn move_module(&self, id: String, to_index: u32) -> Result<Vec<ModuleView>, AetherError> {
        self.inner.move_module(id, to_index)
    }

    pub fn start_wifi_upload(&self, port: u16) -> Result<String, AetherError> {
        self.inner.start_wifi_upload(port)
    }

    pub fn stop_wifi_upload(&self) -> Result<(), AetherError> {
        self.inner.stop_wifi_upload()
    }

    pub fn export_all_nodes_uris(&self) -> Result<String, AetherError> {
        self.inner.export_all_nodes_uris()
    }

    pub fn import_nodes_batch(
        &self,
        raw_content: String,
        overwrite_existing: bool,
        auto_rename: bool,
    ) -> Result<u32, AetherError> {
        self.inner
            .import_nodes_batch(raw_content, overwrite_existing, auto_rename)
    }

    pub fn delete_all_nodes(&self) -> Result<(), AetherError> {
        self.inner.delete_all_nodes()
    }

    pub fn get_probe_method(&self) -> Result<String, AetherError> {
        self.inner.get_probe_method()
    }

    pub fn set_probe_method(&self, method: String) -> Result<(), AetherError> {
        self.inner.set_probe_method(method)
    }

    pub fn refresh_all_subscriptions(&self) -> Result<u32, AetherError> {
        self.inner.refresh_all_subscriptions()
    }

    pub fn rename_subscription(
        &self,
        profile_id: String,
        name: String,
    ) -> Result<SubscriptionView, AetherError> {
        self.inner.rename_subscription(profile_id, name)
    }

    pub fn get_subscription_report(
        &self,
        profile_id: String,
    ) -> Result<Option<SubscriptionUpdateReport>, AetherError> {
        self.inner.get_subscription_report(profile_id)
    }

    pub fn get_subscription_auto_update_hours(&self) -> Result<u32, AetherError> {
        self.inner.get_subscription_auto_update_hours()
    }

    pub fn set_subscription_auto_update_hours(&self, hours: u32) -> Result<(), AetherError> {
        self.inner.set_subscription_auto_update_hours(hours)
    }

    pub fn refresh_due_subscriptions(&self) -> Result<Vec<SubscriptionUpdateReport>, AetherError> {
        self.inner.refresh_due_subscriptions()
    }

    pub fn add_subscription_with_options(
        &self,
        options: SubscriptionImportOptions,
    ) -> Result<SubscriptionView, AetherError> {
        self.inner.add_subscription_with_options(options)
    }

    pub fn save_config_raw_content(
        &self,
        profile_id: String,
        raw_content: String,
    ) -> Result<CompileSummary, AetherError> {
        self.inner.save_config_raw_content(profile_id, raw_content)
    }

    pub fn run_unlock_check(&self) -> Result<UnlockCheckReport, AetherError> {
        self.inner.run_unlock_check()
    }

    pub fn run_throughput_speedtest(&self) -> Result<SpeedtestResult, AetherError> {
        self.inner.run_throughput_speedtest()
    }

    pub fn simulate_rule(
        &self,
        url_or_domain: String,
        ip: Option<String>,
        port: Option<u16>,
    ) -> Result<RuleSimulationReport, AetherError> {
        self.inner.simulate_rule(url_or_domain, ip, port)
    }

    pub fn get_connection_trace(&self, conn_id: u64) -> Result<ConnectionTrace, AetherError> {
        self.inner.get_connection_trace(conn_id)
    }

    pub fn list_recent_connections(
        &self,
        limit: u16,
    ) -> Result<Vec<ConnectionSummary>, AetherError> {
        self.inner.list_recent_connections(limit)
    }

    pub fn audit_rules(&self) -> Result<RuleAuditReport, AetherError> {
        self.inner.audit_rules()
    }

    pub fn export_config_format(&self, format: String) -> Result<String, AetherError> {
        self.inner.export_config_format(format)
    }

    pub fn export_profile(
        &self,
        format: ExportFormat,
        include_secrets: bool,
    ) -> Result<ExportResult, AetherError> {
        self.inner.export_profile(format, include_secrets)
    }

    pub fn list_network_policies(&self) -> Result<Vec<NetworkPolicy>, AetherError> {
        self.inner.list_network_policies()
    }

    pub fn save_network_policy(&self, policy: NetworkPolicy) -> Result<NetworkPolicy, AetherError> {
        self.inner.save_network_policy(policy)
    }

    pub fn delete_network_policy(&self, id: String) -> Result<(), AetherError> {
        self.inner.delete_network_policy(id)
    }

    pub fn move_network_policy(&self, id: String, to_index: u32) -> Result<(), AetherError> {
        self.inner.move_network_policy(id, to_index)
    }

    pub fn vpn_off_wifi_names(&self) -> Result<Vec<String>, AetherError> {
        self.inner.vpn_off_wifi_names()
    }

    pub fn network_history(&self) -> NetworkHistoryView {
        self.inner.network_history()
    }

    #[frb(sync)]
    pub fn get_log_settings(&self) -> LogSettings {
        self.inner.get_log_settings()
    }

    pub fn set_log_settings(&self, settings: LogSettings) -> Result<(), AetherError> {
        self.inner.set_log_settings(settings)
    }

    pub fn list_log_days(&self) -> Vec<LogDay> {
        self.inner.list_log_days()
    }

    pub fn read_log(
        &self,
        day: String,
        kind: Option<LogKind>,
        keyword: Option<String>,
        offset: u32,
        limit: u32,
    ) -> Result<LogPage, AetherError> {
        self.inner.read_log(day, kind, keyword, offset, limit)
    }

    pub fn export_log(&self, day: Option<String>) -> Result<String, AetherError> {
        self.inner.export_log(day)
    }

    pub fn delete_logs(&self) -> Result<u32, AetherError> {
        self.inner.delete_logs()
    }

    pub fn diagnose_site(&self, url_or_domain: String) -> Result<SiteDiagnosis, AetherError> {
        self.inner.diagnose_site(url_or_domain)
    }

    pub fn explain_smart_route(
        &self,
        domain: String,
    ) -> Result<DomainRouteExplanation, AetherError> {
        self.inner.explain_smart_route(domain)
    }

    pub fn pin_domain_node(
        &self,
        domain: String,
        node_name: String,
    ) -> Result<CompileSummary, AetherError> {
        self.inner.pin_domain_node(domain, node_name)
    }

    pub fn unpin_domain_node(&self, domain: String) -> Result<CompileSummary, AetherError> {
        self.inner.unpin_domain_node(domain)
    }

    pub fn list_domain_pins(&self) -> Result<Vec<DomainPinEntry>, AetherError> {
        self.inner.list_domain_pins()
    }

    pub fn audit_module_content(
        &self,
        name: String,
        raw_content: String,
        module_id: Option<String>,
    ) -> Result<ModuleAuditReport, AetherError> {
        self.inner
            .audit_module_content(name, raw_content, module_id)
    }

    pub fn lock_module_hash(&self, module_id: String) -> Result<String, AetherError> {
        self.inner.lock_module_hash(module_id)
    }

    pub fn verify_all_modules_integrity(&self) -> Result<Vec<ModuleAuditReport>, AetherError> {
        self.inner.verify_all_modules_integrity()
    }

    pub fn get_ai_config(&self) -> Result<AiConfigView, AetherError> {
        self.inner.get_ai_config()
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
    }

    pub fn test_ai_connection(
        &self,
        base_url: String,
        model: String,
        api_key: Option<String>,
    ) -> Result<aether_facade::AiConnectionTestResult, AetherError> {
        self.inner.test_ai_connection(base_url, model, api_key)
    }

    pub fn list_scripts(&self) -> Result<Vec<aether_facade::ScriptView>, AetherError> {
        self.inner.list_scripts()
    }

    pub fn set_script_enabled(
        &self,
        script_name: String,
        enabled: bool,
    ) -> Result<Vec<aether_facade::ScriptView>, AetherError> {
        self.inner.set_script_enabled(script_name, enabled)
    }

    pub fn set_script_argument(
        &self,
        script_name: String,
        argument: Option<String>,
    ) -> Result<Vec<aether_facade::ScriptView>, AetherError> {
        self.inner.set_script_argument(script_name, argument)
    }

    pub fn refresh_scripts(&self) -> Result<Vec<aether_facade::ScriptView>, AetherError> {
        self.inner.refresh_scripts()
    }

    pub fn test_script(
        &self,
        input: aether_facade::ScriptTestInput,
    ) -> Result<aether_facade::ScriptRunResult, AetherError> {
        self.inner.test_script(input)
    }

    pub fn run_script_now(
        &self,
        script_name: String,
    ) -> Result<aether_facade::ScriptRunResult, AetherError> {
        self.inner.run_script_now(script_name)
    }

    pub fn list_script_store_keys(
        &self,
        script_name: Option<String>,
    ) -> Result<Vec<aether_facade::ScriptStoreKeyView>, AetherError> {
        self.inner.list_script_store_keys(script_name)
    }

    pub fn clear_script_store(&self, script_name: Option<String>) -> Result<(), AetherError> {
        self.inner.clear_script_store(script_name)
    }

    pub fn ai_propose_rule_edit(&self, instruction: String) -> Result<AiRuleProposal, AetherError> {
        self.inner.ai_propose_rule_edit(instruction)
    }

    pub fn apply_ai_rule_proposal(
        &self,
        added_rules: Vec<String>,
    ) -> Result<AiApplyResult, AetherError> {
        self.inner.apply_ai_rule_proposal(added_rules)
    }

    pub fn rollback_last_ai_edit(&self) -> Result<CompileSummary, AetherError> {
        self.inner.rollback_last_ai_edit()
    }

    pub fn ai_diagnose_issue(
        &self,
        symptom: String,
        target_host: Option<String>,
    ) -> Result<AiDiagnosisReport, AetherError> {
        self.inner.ai_diagnose_issue(symptom, target_host)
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
        self.inner.save_tailscale_config(
            enabled,
            auth_key,
            control_url,
            exit_node,
            always_derp,
            use_subnets,
            device_id,
        )
    }

    /// Whether a Tailscale auth key is saved in the Keychain (F3).
    pub fn has_tailscale_auth_key(&self) -> Result<bool, AetherError> {
        self.inner.has_tailscale_auth_key()
    }

    /// Deletes the saved Tailscale auth key (F3).
    pub fn delete_tailscale_auth_key(&self) -> Result<(), AetherError> {
        self.inner.delete_tailscale_auth_key()
    }

    pub fn get_tailscale_status(&self) -> Result<TailscaleStatusView, AetherError> {
        self.inner.get_tailscale_status()
    }

    // -----------------------------------------------------------------------
    // Fuse (引信) Device Mesh (M4.16 T7)
    // -----------------------------------------------------------------------

    pub fn get_fuse_settings(&self) -> Result<aether_facade::FuseSettingsInfo, AetherError> {
        self.inner.get_fuse_settings()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_fuse_settings(
        &self,
        enabled: bool,
        display_name: String,
        role: aether_facade::FuseDeviceRole,
        listen_port: u16,
        allow_lan_access: bool,
        allow_exit_node: bool,
        lan_cidrs: Vec<String>,
        default_relay_group: Option<String>,
    ) -> Result<aether_facade::FuseSettingsInfo, AetherError> {
        self.inner.save_fuse_settings(
            enabled,
            display_name,
            role,
            listen_port,
            allow_lan_access,
            allow_exit_node,
            lan_cidrs,
            default_relay_group,
        )
    }

    pub fn rotate_fuse_keypair(&self) -> Result<aether_facade::FuseSettingsInfo, AetherError> {
        self.inner.rotate_fuse_keypair()
    }

    pub fn list_fuse_peers(&self) -> Result<Vec<aether_facade::FusePeerInfo>, AetherError> {
        self.inner.list_fuse_peers()
    }

    pub fn get_fuse_status(&self) -> Result<Vec<aether_facade::FusePeerInfo>, AetherError> {
        self.inner.get_fuse_status()
    }

    pub fn ping_fuse_peer(
        &self,
        device_id: String,
    ) -> Result<aether_facade::FusePingResult, AetherError> {
        self.inner.ping_fuse_peer(device_id)
    }

    pub fn set_fuse_peer_relay_group(
        &self,
        device_id: String,
        relay_group: Option<String>,
    ) -> Result<bool, AetherError> {
        self.inner.set_fuse_peer_relay_group(device_id, relay_group)
    }

    pub fn remove_fuse_peer(&self, device_id: String) -> Result<bool, AetherError> {
        self.inner.remove_fuse_peer(device_id)
    }

    pub fn export_fuse_qr_uri(&self, endpoints: Vec<String>) -> Result<String, AetherError> {
        self.inner.export_fuse_qr_uri(endpoints)
    }

    pub fn import_fuse_qr_uri(
        &self,
        uri: String,
    ) -> Result<aether_facade::FusePeerInfo, AetherError> {
        self.inner.import_fuse_qr_uri(uri)
    }

    pub fn export_fuse_signaling_record(
        &self,
        lan_endpoints: Vec<String>,
        wan_endpoints: Vec<String>,
    ) -> Result<String, AetherError> {
        self.inner
            .export_fuse_signaling_record(lan_endpoints, wan_endpoints)
    }

    pub fn import_fuse_signaling_records(
        &self,
        records_json: Vec<String>,
    ) -> Result<Vec<aether_facade::FusePeerInfo>, AetherError> {
        self.inner.import_fuse_signaling_records(records_json)
    }

    pub fn add_fuse_quick_rule(
        &self,
        device_id: String,
        match_kind: RuleMatchKind,
        pattern: String,
    ) -> Result<String, AetherError> {
        self.inner
            .add_fuse_quick_rule(device_id, match_kind, pattern)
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

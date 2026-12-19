# FACADE_INDEX — generated, do not edit

Source of truth: `crates/aether-facade/src/lib.rs`.
Regenerate with `python3 scripts/gen_facade_index.py`; every gate runs it with `--check`.

## Free functions

- `hello_facade() -> String`
- `read_takeover_config(shared_dir: String) -> TakeoverConfig`

## `AetherError`

- `new(code: ErrorCode, message: impl Into<String>, recoverable: bool) -> Self`

## trait `TelemetrySink`

- `on_traffic_tick(&self, tick: TrafficTick)`
- `on_connections(&self, events: Vec<ConnectionSummary>)`
- `on_memory_warning(&self, level: MemoryPressureLevel, footprint_bytes: u64)`
- `on_disconnected(&self, reason: String)`

## trait `ScriptEventSink`

- `on_script_notification(&self, notice: ScriptNotice)`

## `ControlPlaneFacade` — feature `control-plane`

- `init(data_dir: String, shared_dir: String, ipc_endpoint: String) -> Result<Self, AetherError>`
- `import_subscription(&self, raw_content: String, source_url: Option<String>) -> Result<ImportReport, AetherError>`
- `import_config_embedded_ca(&self, profile_id: String) -> Result<MitmCaInfo, AetherError>`
- `list_nodes(&self, group_id: Option<String>) -> Result<Vec<NodeView>, AetherError>`
- `list_groups(&self) -> Result<Vec<GroupView>, AetherError>`
- `select_node(&self, group_id: String, node_id: String) -> Result<(), AetherError>`
- `set_detour(&self, node_id: String, detour_node_id: Option<String>) -> Result<(), AetherError>`
- `compile_and_activate(&self, profile_id: String) -> Result<CompileSummary, AetherError>`
- `create_rule_from_connection(&self, conn_id: u64, match_kind: RuleMatchKind, action: RuleAction) -> Result<String, AetherError>`
- `trigger_health_probe(&self, group_id: Option<String>) -> Result<(), AetherError>`
- `subscribe_telemetry(&self, sink: Box<dyn TelemetrySink>) -> Result<u64, AetherError>`
- `unsubscribe_telemetry(&self, token: u64) -> Result<(), AetherError>`
- `export_redacted_diagnostics(&self) -> Result<String, AetherError>`
- `add_subscription_url(&self, url: String, name: Option<String>, user_agent: Option<String>) -> Result<SubscriptionView, AetherError>`
- `add_subscription_with_options(&self, options: SubscriptionImportOptions) -> Result<SubscriptionView, AetherError>`
- `refresh_subscription(&self, profile_id: String) -> Result<SubscriptionView, AetherError>`
- `list_subscriptions(&self) -> Result<Vec<SubscriptionView>, AetherError>`
- `delete_subscription(&self, profile_id: String) -> Result<(), AetherError>`
- `set_routing_mode(&self, mode: RoutingMode) -> Result<(), AetherError>`
- `get_routing_mode(&self) -> Result<RoutingMode, AetherError>`
- `probe_all_nodes(&self) -> Result<Vec<NodeView>, AetherError>`
- `add_manual_node(&self, uri: String) -> Result<NodeView, AetherError>`
- `list_rules(&self) -> Result<Vec<RuleView>, AetherError>`
- `add_user_rule(&self, match_kind: RuleMatchKind, pattern: String, action: RuleAction) -> Result<String, AetherError>`
- `delete_user_rule(&self, rule_id: String) -> Result<(), AetherError>`
- `get_fuse_settings(&self) -> Result<FuseSettingsInfo, AetherError>`
- `save_fuse_settings(&self, enabled: bool, display_name: String, role: FuseDeviceRole, listen_port: u16, allow_lan_access: bool, allow_exit_node: bool, lan_cidrs: Vec<String>, default_relay_group: Option<String>) -> Result<FuseSettingsInfo, AetherError>`
- `rotate_fuse_keypair(&self) -> Result<FuseSettingsInfo, AetherError>`
- `list_fuse_peers(&self) -> Result<Vec<FusePeerInfo>, AetherError>`
- `get_fuse_status(&self) -> Result<Vec<FusePeerInfo>, AetherError>`
- `ping_fuse_peer(&self, device_id: String) -> Result<FusePingResult, AetherError>`
- `set_fuse_peer_relay_group(&self, device_id: String, relay_group: Option<String>) -> Result<bool, AetherError>`
- `remove_fuse_peer(&self, device_id: String) -> Result<bool, AetherError>`
- `export_fuse_qr_uri(&self, endpoints: Vec<String>) -> Result<String, AetherError>`
- `import_fuse_qr_uri(&self, uri: String) -> Result<FusePeerInfo, AetherError>`
- `export_fuse_signaling_record(&self, lan_endpoints: Vec<String>, wan_endpoints: Vec<String>) -> Result<String, AetherError>`
- `import_fuse_signaling_records(&self, records_json: Vec<String>) -> Result<Vec<FusePeerInfo>, AetherError>`
- `add_fuse_quick_rule(&self, device_id: String, match_kind: RuleMatchKind, pattern: String) -> Result<String, AetherError>`
- `test_domain_rule(&self, domain: String) -> Result<RuleTestResult, AetherError>`
- `fetch_remote_ruleset(&self, url: String, name: String) -> Result<u32, AetherError>`
- `list_host_mappings(&self) -> Result<Vec<HostMappingView>, AetherError>`
- `set_host_mapping(&self, domain: String, ip: String) -> Result<(), AetherError>`
- `delete_host_mapping(&self, domain: String) -> Result<(), AetherError>`
- `dns_lookup(&self, domain: String, server: Option<String>) -> Result<DnsLookupResult, AetherError>`
- `get_daily_traffic(&self, days: u32) -> Result<Vec<DailyTrafficView>, AetherError>`
- `export_encrypted_backup(&self, passphrase: String) -> Result<String, AetherError>`
- `import_encrypted_backup(&self, passphrase: String, payload: String) -> Result<u32, AetherError>`
- `set_geo_data_sources(&self, sources: GeoDataSources) -> Result<(), AetherError>`
- `refresh_geo_data(&self) -> Result<GeoDataStatus, AetherError>`
- `get_geo_data_status(&self) -> Result<GeoDataStatus, AetherError>`
- `get_local_proxy_config(&self) -> Result<LocalProxyConfig, AetherError>`
- `set_local_proxy_config(&self, config: LocalProxyConfig) -> Result<(), AetherError>`
- `set_takeover_mode(&self, mode: TakeoverMode) -> Result<(), AetherError>`
- `get_fake_ip_range(&self) -> Result<String, AetherError>`
- `set_fake_ip_range(&self, cidr: String) -> Result<(), AetherError>`
- `smart_status(&self, group_id: Option<String>) -> Result<Vec<SmartGroupStatus>, AetherError>`
- `smart_node_stats(&self, node_id: String, site: Option<String>) -> Result<Option<SmartNodeStats>, AetherError>`
- `probe_smart_node(&self, node_id: String, test_url: Option<String>) -> Result<SmartProbeResult, AetherError>`
- `upgrade_group_to_smart(&self, group: String) -> Result<String, AetherError>`
- `revert_smart_group(&self, group: String) -> Result<(), AetherError>`
- `smart_upgrade_candidates(&self) -> Result<Vec<String>, AetherError>`
- `pin_smart_site(&self, group: String, site: String, node_name: String, strict: bool) -> Result<SmartSitePin, AetherError>`
- `unpin_smart_site(&self, group: String, site: String) -> Result<(), AetherError>`
- `list_smart_pins(&self) -> Result<Vec<SmartSitePin>, AetherError>`
- `get_takeover_mode(&self) -> Result<TakeoverMode, AetherError>`
- `list_rewrite_rules(&self) -> Result<Vec<RewriteRuleView>, AetherError>`
- `add_rewrite_rule(&self, pattern: String, action: String, replacement: Option<String>) -> Result<String, AetherError>`
- `generate_mitm_ca(&self) -> Result<MitmCaInfo, AetherError>`
- `import_mitm_ca_p12(&self, p12: Vec<u8>, passphrase: String) -> Result<MitmCaInfo, AetherError>`
- `mitm_ca_info(&self) -> Result<Option<MitmCaInfo>, AetherError>`
- `mitm_ca_profile(&self) -> Result<Vec<u8>, AetherError>`
- `mitm_trust_test_certificate(&self) -> Result<MitmTrustTest, AetherError>`
- `delete_mitm_ca(&self) -> Result<(), AetherError>`
- `mitm_status(&self) -> Result<MitmStatus, AetherError>`
- `clear_mitm_bypass(&self, host: Option<String>) -> Result<(), AetherError>`
- `http_records(&self, limit: u16) -> Result<Vec<HttpRecordView>, AetherError>`
- `get_mitm_settings(&self) -> Result<MitmSettings, AetherError>`
- `set_mitm_settings(&self, settings: MitmSettings) -> Result<MitmSettings, AetherError>`
- `list_http_rules(&self) -> Result<Vec<HttpRuleView>, AetherError>`
- `save_http_rule(&self, rule: HttpRuleView) -> Result<String, AetherError>`
- `delete_http_rule(&self, rule_id: String) -> Result<(), AetherError>`
- `move_http_rule(&self, rule_id: String, to_index: u32) -> Result<(), AetherError>`
- `test_http_rules(&self, input: HttpTestInput) -> Result<HttpTestResult, AetherError>`
- `delete_rewrite_rule(&self, rule_id: String) -> Result<(), AetherError>`
- `test_rewrite_url(&self, url: String) -> Result<RewriteTestResult, AetherError>`
- `list_config_files(&self) -> Result<Vec<ConfigFileView>, AetherError>`
- `activate_config_file(&self, profile_id: String) -> Result<CompileSummary, AetherError>`
- `get_config_raw_content(&self, profile_id: String) -> Result<String, AetherError>`
- `save_config_raw_content(&self, profile_id: String, raw_content: String) -> Result<CompileSummary, AetherError>`
- `reset_default_config(&self) -> Result<ConfigFileView, AetherError>`
- `list_modules(&self) -> Result<Vec<ModuleView>, AetherError>`
- `save_module(&self, name: Option<String>, raw_content: String, source_url: Option<String>) -> Result<ModuleView, AetherError>`
- `fetch_module_url(&self, url: String) -> Result<ModuleView, AetherError>`
- `set_module_enabled(&self, module_id: String, enabled: bool) -> Result<(), AetherError>`
- `delete_module(&self, module_id: String) -> Result<(), AetherError>`
- `install_module_text(&self, name: String, content: String, source_url: Option<String>) -> Result<ModuleView, AetherError>`
- `install_module_from_url(&self, url: String, name: Option<String>) -> Result<ModuleView, AetherError>`
- `module_detail(&self, id: String) -> Result<ModuleDetail, AetherError>`
- `set_module_arguments(&self, id: String, arguments: Vec<ModuleArgumentValue>) -> Result<ModuleDetail, AetherError>`
- `update_module(&self, id: String) -> Result<ModuleUpdateOutcome, AetherError>`
- `update_all_modules(&self) -> Result<Vec<ModuleUpdateOutcome>, AetherError>`
- `move_module(&self, id: String, to_index: u32) -> Result<Vec<ModuleView>, AetherError>`
- `start_wifi_upload(&self, port: u16) -> Result<String, AetherError>`
- `stop_wifi_upload(&self) -> Result<(), AetherError>`
- `export_all_nodes_uris(&self) -> Result<String, AetherError>`
- `import_nodes_batch(&self, raw_content: String, overwrite_existing: bool, auto_rename: bool) -> Result<u32, AetherError>`
- `delete_all_nodes(&self) -> Result<(), AetherError>`
- `get_probe_method(&self) -> Result<String, AetherError>`
- `set_probe_method(&self, method: String) -> Result<(), AetherError>`
- `refresh_all_subscriptions(&self) -> Result<u32, AetherError>`
- `rename_subscription(&self, profile_id: String, name: String) -> Result<SubscriptionView, AetherError>`
- `get_subscription_report(&self, profile_id: String) -> Result<Option<SubscriptionUpdateReport>, AetherError>`
- `get_subscription_auto_update_hours(&self) -> Result<u32, AetherError>`
- `set_subscription_auto_update_hours(&self, hours: u32) -> Result<(), AetherError>`
- `refresh_due_subscriptions(&self) -> Result<Vec<SubscriptionUpdateReport>, AetherError>`
- `run_unlock_check(&self) -> Result<UnlockCheckReport, AetherError>`
- `run_throughput_speedtest(&self) -> Result<SpeedtestResult, AetherError>`
- `simulate_rule(&self, url_or_domain: String, ip: Option<String>, port: Option<u16>) -> Result<RuleSimulationReport, AetherError>`
- `list_protected_services(&self) -> Result<Vec<ProtectedService>, AetherError>`
- `save_protected_service(&self, service: ProtectedService) -> Result<ProtectedService, AetherError>`
- `delete_protected_service(&self, id: String) -> Result<(), AetherError>`
- `check_protected_services(&self) -> Result<ProtectionReport, AetherError>`
- `list_pending_updates(&self) -> Result<Vec<PendingUpdate>, AetherError>`
- `apply_pending_update(&self, id: String, override_block: bool) -> Result<CompileSummary, AetherError>`
- `discard_pending_update(&self, id: String) -> Result<(), AetherError>`
- `list_config_versions(&self) -> Result<Vec<ConfigVersionView>, AetherError>`
- `restore_config_version(&self, id: String) -> Result<RestoreResult, AetherError>`
- `get_connection_trace(&self, conn_id: u64) -> Result<ConnectionTrace, AetherError>`
- `list_recent_connections(&self, limit: u16) -> Result<Vec<ConnectionSummary>, AetherError>`
- `audit_rules(&self) -> Result<RuleAuditReport, AetherError>`
- `export_config_format(&self, format: String) -> Result<String, AetherError>`
- `get_log_settings(&self) -> LogSettings`
- `set_log_settings(&self, settings: LogSettings) -> Result<(), AetherError>`
- `list_log_days(&self) -> Vec<LogDay>`
- `read_log(&self, day: String, kind: Option<LogKind>, keyword: Option<String>, offset: u32, limit: u32) -> Result<LogPage, AetherError>`
- `export_log(&self, day: Option<String>) -> Result<String, AetherError>`
- `delete_logs(&self) -> Result<u32, AetherError>`
- `list_network_policies(&self) -> Result<Vec<NetworkPolicy>, AetherError>`
- `save_network_policy(&self, policy: NetworkPolicy) -> Result<NetworkPolicy, AetherError>`
- `delete_network_policy(&self, id: String) -> Result<(), AetherError>`
- `move_network_policy(&self, id: String, to_index: u32) -> Result<(), AetherError>`
- `vpn_off_wifi_names(&self) -> Result<Vec<String>, AetherError>`
- `network_history(&self) -> NetworkHistoryView`
- `export_profile(&self, format: ExportFormat, include_secrets: bool) -> Result<ExportResult, AetherError>`
- `diagnose_site(&self, url_or_domain: String) -> Result<SiteDiagnosis, AetherError>`
- `explain_smart_route(&self, domain: String) -> Result<DomainRouteExplanation, AetherError>`
- `pin_domain_node(&self, domain: String, node_name: String) -> Result<CompileSummary, AetherError>`
- `unpin_domain_node(&self, domain: String) -> Result<CompileSummary, AetherError>`
- `list_domain_pins(&self) -> Result<Vec<DomainPinEntry>, AetherError>`
- `audit_module_content(&self, name: String, raw_content: String, module_id: Option<String>) -> Result<ModuleAuditReport, AetherError>`
- `lock_module_hash(&self, module_id: String) -> Result<String, AetherError>`
- `verify_all_modules_integrity(&self) -> Result<Vec<ModuleAuditReport>, AetherError>`
- `get_ai_config(&self) -> Result<AiConfigView, AetherError>`
- `save_ai_config(&self, base_url: String, model: String, api_key: Option<String>, redact_credentials: bool) -> Result<AiConfigView, AetherError>`
- `test_ai_connection(&self, base_url: String, model: String, api_key: Option<String>) -> Result<AiConnectionTestResult, AetherError>`
- `list_scripts(&self) -> Result<Vec<ScriptView>, AetherError>`
- `set_script_enabled(&self, script_name: String, enabled: bool) -> Result<Vec<ScriptView>, AetherError>`
- `set_script_argument(&self, script_name: String, argument: Option<String>) -> Result<Vec<ScriptView>, AetherError>`
- `refresh_scripts(&self) -> Result<Vec<ScriptView>, AetherError>`
- `test_script(&self, input: ScriptTestInput) -> Result<ScriptRunResult, AetherError>`
- `run_script_now(&self, script_name: String) -> Result<ScriptRunResult, AetherError>`
- `list_script_store_keys(&self, script_name: Option<String>) -> Result<Vec<ScriptStoreKeyView>, AetherError>`
- `clear_script_store(&self, script_name: Option<String>) -> Result<(), AetherError>`
- `ai_propose_rule_edit(&self, instruction: String) -> Result<AiRuleProposal, AetherError>`
- `apply_ai_rule_proposal(&self, added_rules: Vec<String>) -> Result<AiApplyResult, AetherError>`
- `rollback_last_ai_edit(&self) -> Result<CompileSummary, AetherError>`
- `ai_diagnose_issue(&self, symptom: String, target_host: Option<String>) -> Result<AiDiagnosisReport, AetherError>`
- `save_tailscale_config(&self, enabled: bool, auth_key: String, control_url: String, exit_node: String, always_derp: bool, use_subnets: bool, device_id: String) -> Result<(), AetherError>`
- `has_tailscale_auth_key(&self) -> Result<bool, AetherError>`
- `delete_tailscale_auth_key(&self) -> Result<(), AetherError>`
- `get_tailscale_status(&self) -> Result<TailscaleStatusView, AetherError>`

## `DataPlaneFacade` — feature `data-plane`

- `start_with_tun_fd(tun_fd: i32, shared_dir: String, ipc_endpoint: String, is_mobile_constrained: bool) -> Result<Self, AetherError>`
- `reload_runtime(&self) -> Result<u64, AetherError>`
- `notify_network_changed(&self, interface_name: String, is_cellular: bool, mtu: u32) -> Result<(), AetherError>`
- `notify_wifi(&self, ssid: Option<String>)`
- `notify_power_state(&self, is_screen_on: bool, is_low_power_mode: bool)`
- `set_script_event_sink(&self, sink: Option<Box<dyn ScriptEventSink>>)`
- `sleep(&self)`
- `wake(&self)`
- `report_memory_footprint(&self, bytes: u64)`
- `notify_memory_pressure(&self, level: MemoryPressureLevel)`
- `stop(&self) -> Result<(), AetherError>`

## Types

| kind | name | fields / variants |
|---|---|---|
| enum | `ErrorCode` | `InvalidArgument`, `StorageError`, `ParseFailed`, `CircularDetour`, `CompileFailed`, `IpcDisconnected`, `IpcTimeout`, `IpcProtocolMismatch`, `EngineStartFailed`, `MemoryLimitExceeded`, `SyncCryptoFailed`, `InternalError`, `Unsupported` |
| struct | `AetherError` | `code: ErrorCode`, `message: String`, `recoverable: bool` |
| enum | `ProxyProtocol` | `Vless`, `Vmess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `Tuic`, `WireGuard`, `Socks5`, `Http`, `AnyTls` |
| enum | `GroupStrategy` | `Manual`, `SmartAuto`, `Fallback`, `LoadBalance`, `Smart` |
| enum | `RuleMatchKind` | `DomainExact`, `DomainSuffix`, `DomainKeyword`, `IpCidr`, `ProcessName` |
| enum | `RuleAction` | `ProxyGroup { … }`, `Direct`, `Reject`, `RejectDrop` |
| enum | `MemoryPressureLevel` | `Normal`, `Warning`, `Critical` |
| enum | `TransportKind` | `Tcp`, `Udp` |
| enum | `RoutingMode` | `Rule`, `Global`, `Direct` |
| struct | `SubscriptionView` | `profile_id: String`, `name: String`, `source_url: Option<String>`, `node_count: u32`, `updated_at_ms: u64`, `upload_bytes: Option<u64>`, `download_bytes: Option<u64>`, `total_bytes: Option<u64>`, `expire_unix: Option<u64>` |
| struct | `SubscriptionUpdateReport` | `profile_id: String`, `name: String`, `updated_at_ms: u64`, `error: Option<String>`, `node_count: u32`, `added_nodes: Vec<String>`, `removed_nodes: Vec<String>`, `added_total: u32`, `removed_total: u32`, `duplicates_skipped: u32`, `filtered_out: u32`, `renamed_duplicates: u32`, `warnings: Vec<ParseWarning>`, `pending_update_id: Option<String>` |
| struct | `RuleView` | `id: String`, `match_kind: String`, `pattern: String`, `target: String`, `is_user_override: bool` |
| struct | `RuleTestResult` | `domain: String`, `matched_rule: String`, `action: String`, `rule_priority: Option<u32>` |
| struct | `HostMappingView` | `domain: String`, `ip: String` |
| struct | `DailyTrafficView` | `day_key: String`, `upload_bytes: u64`, `download_bytes: u64` |
| struct | `DnsLookupResult` | `domain: String`, `ips: Vec<String>`, `elapsed_ms: u32`, `server: String` |
| struct | `GeoDataSources` | `geoip_url: String`, `geosite_url: String`, `asn_url: String` |
| struct | `GeoFileStatus` | `kind: String`, `url: String`, `present: bool`, `format: String`, `size_bytes: u64`, `updated_at_ms: u64`, `last_error: Option<String>` |
| struct | `GeoDataStatus` | `geoip: GeoFileStatus`, `geosite: GeoFileStatus`, `asn: GeoFileStatus` |
| struct | `LocalProxyConfig` | `enabled: bool`, `port: u16`, `allow_lan: bool` |
| struct | `RewriteRuleView` | `id: String`, `pattern: String`, `action: String`, `replacement: Option<String>`, `enabled: bool` |
| struct | `RewriteTestResult` | `matched: bool`, `rule_id: Option<String>`, `action: String`, `output: String` |
| struct | `MitmSettings` | `enabled: bool`, `hostnames: Vec<String>`, `skip_server_cert_verify: bool` |
| enum | `HttpRuleKind` | `Reject`, `Redirect`, `UrlRewrite`, `Header`, `Body`, `MapLocal` |
| enum | `HttpRulePhase` | `Request`, `Response` |
| enum | `HttpRejectVariant` | `Reject`, `Reject200`, `RejectImg`, `RejectDict`, `RejectArray`, `RejectVideo`, `RejectDrop` |
| enum | `HttpHeaderOpKind` | `Add`, `Delete`, `Replace`, `ReplaceRegex`, `Set` |
| struct | `HttpRuleView` | `id: String`, `kind: HttpRuleKind`, `pattern: String`, `enabled: bool`, `reject: HttpRejectVariant`, `status: u16`, `phase: HttpRulePhase`, `header_op: HttpHeaderOpKind`, `header_name: String`, `regex: String`, `value: String`, `content_type: String`, `note: String`, `origin: String` |
| struct | `HttpHeaderField` | `name: String`, `value: String` |
| struct | `HttpTestInput` | `url: String`, `method: String`, `headers: Vec<HttpHeaderField>`, `body: Option<String>`, `response_headers: Vec<HttpHeaderField>`, `response_body: Option<String>` |
| struct | `HttpTestStep` | `rule_id: String`, `origin: String`, `kind: HttpRuleKind`, `phase: HttpRulePhase`, `effect: String` |
| struct | `HttpTestLocalResponse` | `status: u16`, `headers: Vec<HttpHeaderField>`, `body: String`, `closed: bool` |
| struct | `HttpTestResult` | `steps: Vec<HttpTestStep>`, `local_response: Option<HttpTestLocalResponse>`, `final_url: String`, `request_headers: Vec<HttpHeaderField>`, `request_body: Option<String>`, `response_headers: Vec<HttpHeaderField>`, `response_body: Option<String>`, `skipped: Vec<String>` |
| enum | `MitmCaSource` | `Generated`, `Imported` |
| struct | `MitmCaInfo` | `common_name: String`, `fingerprint_sha256: String`, `not_before_ms: u64`, `not_after_ms: u64`, `source: MitmCaSource`, `key_algorithm: String`, `private_key_available: bool`, `certificate_der: Vec<u8>` |
| struct | `MitmTrustTest` | `hostname: String`, `leaf_der: Vec<u8>`, `ca_der: Vec<u8>` |
| struct | `MitmBypassEntry` | `host: String`, `until_ms: u64`, `reason: String` |
| struct | `MitmStatus` | `ca_loaded: bool`, `active_hosts: u32`, `bypass: Vec<MitmBypassEntry>`, `leaf_cache_len: u32` |
| struct | `HttpScriptRunView` | `script_name: String`, `phase: String`, `elapsed_ms: u32`, `outcome: String`, `error: Option<String>` |
| struct | `HttpRecordView` | `conn_id: u64`, `started_at_ms: u64`, `method: String`, `url: String`, `status: Option<u16>`, `rewrites: Vec<String>`, `scripts: Vec<HttpScriptRunView>`, `decrypted: bool` |
| struct | `ModuleView` | `id: String`, `name: String`, `description: String`, `source_url: Option<String>`, `enabled: bool`, `updated_at_ms: u64` |
| enum | `ModuleArgumentKind` | `Input`, `Select`, `Switch` |
| struct | `ModuleArgument` | `name: String`, `kind: ModuleArgumentKind`, `default_value: String`, `current_value: String`, `options: Vec<String>`, `description: Option<String>` |
| struct | `ModuleArgumentValue` | `name: String`, `value: String` |
| struct | `ModuleSectionSummary` | `rule_count: u32`, `http_rule_count: u32`, `script_count: u32`, `mitm_host_count: u32`, `host_count: u32`, `skipped_sections: Vec<String>`, `warning_count: u32` |
| struct | `ModuleDetail` | `id: String`, `name: String`, `description: String`, `category: Option<String>`, `format: String`, `source_url: Option<String>`, `enabled: bool`, `updated_at_ms: u64`, `last_update_status: Option<String>`, `arguments: Vec<ModuleArgument>`, `mitm_hostnames: Vec<String>`, `script_names: Vec<String>`, `summary: ModuleSectionSummary`, `audit: ModuleAuditReport`, `warnings: Vec<String>` |
| struct | `ModuleUpdateOutcome` | `module_id: String`, `name: String`, `status: String`, `pending_update_id: Option<String>`, `detail: String` |
| struct | `ConfigFileView` | `profile_id: String`, `name: String`, `size_bytes: u64`, `updated_at_ms: u64`, `is_active: bool`, `is_default: bool` |
| struct | `SubscriptionImportOptions` | `url: String`, `name: Option<String>`, `user_agent: Option<String>`, `max_nodes: Option<u32>`, `filter_pattern: Option<String>`, `allow_insecure: Option<bool>`, `udp_relay: Option<bool>`, `tcp_fast_open: Option<bool>` |
| struct | `UnlockServiceResult` | `service: String`, `status: String`, `region: String`, `detail: String`, `latency_ms: u32` |
| struct | `UnlockCheckReport` | `exit_ip: String`, `country_code: String`, `colo: String`, `exit_latency_ms: u32`, `services: Vec<UnlockServiceResult>` |
| enum | `FuseDeviceRole` | `Client`, `Host` |
| struct | `FuseSettingsInfo` | `enabled: bool`, `device_id: String`, `display_name: String`, `role: FuseDeviceRole`, `listen_port: u16`, `virtual_ip: String`, `public_key_b64: String`, `fingerprint: String`, `allow_lan_access: bool`, `allow_exit_node: bool`, `lan_cidrs: Vec<String>`, `default_relay_group: Option<String>` |
| struct | `FusePeerInfo` | `device_id: String`, `display_name: String`, `public_key_b64: String`, `fingerprint: String`, `role: FuseDeviceRole`, `virtual_ip: String`, `allow_lan_access: bool`, `allow_exit_node: bool`, `lan_cidrs: Vec<String>`, `relay_group: Option<String>`, `static_endpoints: Vec<String>`, `lan_endpoints: Vec<String>`, `wan_endpoints: Vec<String>`, `source: String`, `updated_at_ms: u64`, `path_kind: String`, `active_endpoint: Option<String>`, `rtt_ms: Option<u32>`, `rx_bytes: u64`, `tx_bytes: u64`, `last_handshake_ms: u64`, `direct_hint: Option<String>` |
| struct | `FusePingResult` | `device_id: String`, `path_kind: String`, `rtt_ms: Option<u32>` |
| struct | `SpeedtestResult` | `download_mbps: f64`, `bytes_transferred: u64`, `ttfb_ms: u32`, `elapsed_ms: u32`, `server_name: String`, `route: String` |
| struct | `SiteDiagnosis` | `host: String`, `port: u16`, `tunnel_connected: bool`, `matched_rule: String`, `action: String`, `node: String`, `route_reason: String`, `resolved_ips: Vec<String>`, `fake_ip: bool`, `dns_ms: Option<u32>`, `connect_ms: Option<u32>`, `tls_ms: Option<u32>`, `ttfb_ms: Option<u32>`, `http_status: Option<u16>`, `failed_at: Option<String>`, `error: Option<String>`, `ok: bool`, `verdict: String`, `report_text: String` |
| struct | `RuleSimulationReport` | `host: String`, `port: u16`, `matched_rule: String`, `matched_source: String`, `final_action: String`, `resolved_node: String`, `evaluated_count: u32`, `matched_index: Option<u32>`, `skipped_sample: Vec<String>` |
| struct | `RuleAuditIssue` | `rule_index: u32`, `severity: String`, `kind: String`, `rule_text: String`, `reason: String` |
| struct | `RuleAuditReport` | `total_rules: u32`, `issue_count: u32`, `issues: Vec<RuleAuditIssue>` |
| enum | `WarningScope` | `Node`, `Group`, `Rule` |
| enum | `ParseWarningCode` | `UnknownScheme`, `MissingField`, `InvalidPort`, `InvalidAddress`, `InvalidBase64`, `InvalidJson`, `UnsupportedOption`, `DuplicateNode`, `UnknownDetourTarget`, `UnknownGroupMember`, `MalformedRule` |
| struct | `ParseWarning` | `scope: WarningScope`, `index: u32`, `raw_name: Option<String>`, `code: ParseWarningCode`, `detail: String` |
| struct | `ImportReport` | `profile_id: String`, `imported_nodes: u32`, `imported_groups: u32`, `imported_rules: u32`, `warnings: Vec<ParseWarning>`, `skipped_sections: Vec<SkippedSectionView>`, `remote_lists_total: u32`, `remote_lists_fetched: u32`, `network_policies_added: u32`, `imported_http_rules: u32`, `imported_scripts: u32`, `imported_mitm_hosts: u32`, `remote_modules_total: u32`, `remote_modules_imported: u32`, `has_embedded_ca: bool` |
| struct | `SkippedSectionView` | `name: String`, `lines: u32` |
| enum | `NetworkMatch` | `Wifi { … }`, `AnyWifi`, `Cellular` |
| enum | `NetworkRouteMode` | `Rule`, `Global { … }`, `Direct` |
| struct | `NetworkSelection` | `group: String`, `target: String` |
| struct | `NetworkPolicy` | `id: String`, `name: String`, `enabled: bool`, `matcher: NetworkMatch`, `mode: Option<NetworkRouteMode>`, `selections: Vec<NetworkSelection>`, `disconnect_vpn: bool`, `issues: Vec<String>` |
| struct | `SeenWifiView` | `ssid: String`, `last_seen_ms: u64`, `times: u32` |
| struct | `NetworkEventView` | `t_ms: u64`, `is_policy_change: bool`, `network: String`, `ssid: Option<String>`, `policy: Option<String>` |
| struct | `NetworkHistoryView` | `current_network: Option<String>`, `current_wifi: Option<String>`, `active_policy: Option<String>`, `since_ms: u64`, `recent_wifi: Vec<SeenWifiView>`, `events: Vec<NetworkEventView>` |
| struct | `LogSettings` | `events_enabled: bool`, `connections_enabled: bool`, `retention_days: u32`, `utc_offset_minutes: i32` |
| enum | `LogKind` | `Event`, `Connection` |
| struct | `LogDay` | `day: String`, `bytes: u64` |
| struct | `LogEntry` | `t_ms: u64`, `kind: LogKind`, `level: String`, `message: String`, `chain: Vec<String>`, `upload_bytes: u64`, `download_bytes: u64`, `duration_ms: u64`, `error: Option<String>` |
| struct | `LogPage` | `entries: Vec<LogEntry>`, `total: u32` |
| enum | `ExportFormat` | `Clash`, `SingBox`, `Surge`, `Shadowrocket`, `QuantumultX`, `Loon` |
| struct | `ExportResult` | `text: String`, `file_name: String`, `unsupported: Vec<String>`, `includes_secrets: bool` |
| enum | `CompileWarningCode` | `UnsupportedRuleType`, `UnsupportedMatcher`, `DeadRuleAfterMatch`, `UnknownTarget`, `GeoDataUnavailable`, `EmptyRuleSet`, `ApproximateMatch` |
| struct | `CompileWarning` | `rule_index: u32`, `code: CompileWarningCode`, `detail: String` |
| struct | `CompileSummary` | `generation: u64`, `runtime_bytes: u64`, `rule_blob_bytes: u64`, `rule_count: u32`, `compile_ms: u32`, `warnings: Vec<CompileWarning>` |
| struct | `NodeRef` | `profile_id: String`, `node_name: String` |
| struct | `ProtectedService` | `id: String`, `name: String`, `target: String`, `ip: Option<String>`, `port: Option<u16>`, `udp: bool`, `allowed_targets: Vec<String>`, `pinned_node: Option<NodeRef>`, `allowed_dns: Vec<String>` |
| enum | `ProtectionStatus` | `Block`, `Unknown`, `Changed`, `Unchanged` |
| struct | `RouteOutcome` | `target: Option<String>`, `rule: Option<String>`, `node: Option<String>`, `dns: Option<String>` |
| struct | `ProtectionItem` | `service_id: String`, `service_name: String`, `status: ProtectionStatus`, `before: RouteOutcome`, `after: RouteOutcome`, `reasons: Vec<String>`, `missing: Vec<String>` |
| struct | `ProtectionReport` | `overall: ProtectionStatus`, `items: Vec<ProtectionItem>` |
| struct | `PendingUpdate` | `id: String`, `source_kind: String`, `source_name: String`, `created_at_ms: u64`, `base_version_id: String`, `report: ProtectionReport` |
| struct | `ConfigVersionView` | `id: String`, `created_at_ms: u64`, `reason: String`, `summary: String`, `is_active: bool` |
| struct | `RestoreResult` | `summary: CompileSummary`, `report: ProtectionReport` |
| struct | `NodeView` | `id: String`, `name: String`, `protocol: ProxyProtocol`, `server: String`, `port: u16`, `region_tag: Option<String>`, `detour_node_id: Option<String>`, `health_score: u8`, `rtt_ms: Option<u32>` |
| struct | `GroupView` | `id: String`, `name: String`, `strategy: GroupStrategy`, `active_node_id: Option<String>`, `member_ids: Vec<String>`, `health_score: u8` |
| struct | `TrafficTick` | `timestamp_ms: u64`, `upload_bps: u64`, `download_bps: u64`, `total_upload_bytes: u64`, `total_download_bytes: u64`, `active_connections: u32`, `memory_footprint_bytes: u64`, `active_group_score: u8` |
| struct | `ConnectionSummary` | `conn_id: u64`, `started_at_ms: u64`, `host: String`, `dst_ip: Option<String>`, `dst_port: u16`, `network: TransportKind`, `dns_ms: u32`, `handshake_ms: u32`, `matched_rule: String`, `outbound_chain: Vec<String>`, `upload_bytes: u64`, `download_bytes: u64`, `is_active: bool`, `error_reason: Option<String>` |
| enum | `TraceStage` | `HostSource`, `Dns`, `RouteOverride`, `Rule`, `PolicyGroup`, `Node`, `Outcome`, `Mitm` |
| struct | `TraceStep` | `stage: TraceStage`, `title: String`, `detail: String`, `elapsed_ms: Option<u32>` |
| struct | `ConnectionTrace` | `connection: ConnectionSummary`, `generation: u64`, `steps: Vec<TraceStep>`, `matched_rule: String`, `matched_source: String`, `matched_index: Option<u32>`, `skipped_rules: Vec<String>`, `skipped_total: u32`, `policy_groups: Vec<String>`, `final_node: String`, `simulator_agrees: Option<bool>`, `simulator_note: String` |
| enum | `TelemetryEvent` | `Tick { … }`, `Connections { … }`, `MemoryWarning { … }`, `Disconnected { … }` |
| struct | `ScriptNotice` | `script_name: String`, `title: String`, `subtitle: String`, `body: String`, `open_url: Option<String>`, `media_url: Option<String>` |
| struct | `SmartNodeStats` | `node_id: String`, `node_name: String`, `health: String`, `cost_ms: Option<u32>`, `connect_ms: Option<u32>`, `ttfb_ms: Option<u32>`, `success_rate: f64`, `samples: u32`, `last_sample_ms: u64` |
| struct | `SmartSiteChoice` | `site: String`, `node_id: String`, `node_name: String` |
| struct | `SmartGroupStatus` | `group_id: String`, `group_name: String`, `choices: Vec<SmartSiteChoice>`, `nodes: Vec<SmartNodeStats>` |
| struct | `SmartProbeResult` | `node_id: String`, `handshake_ms: Option<u32>`, `full_ms: Option<u32>` |
| struct | `SmartSitePin` | `group: String`, `site: String`, `node_name: String`, `strict: bool` |
| struct | `DomainPinEntry` | `domain: String`, `node_name: String`, `updated_at_ms: u64` |
| struct | `NodeRouteCandidate` | `node_id: String`, `node_name: String`, `latency_ms: Option<u32>`, `score: u8`, `status: String`, `summary: String` |
| struct | `DomainRouteExplanation` | `domain: String`, `recommended_node: String`, `pinned_node: Option<String>`, `reason: String`, `matched_rule_summary: String`, `latency_ms: Option<u32>`, `candidates: Vec<NodeRouteCandidate>` |
| struct | `ModulePermissionItem` | `kind: String`, `risk_level: String`, `summary: String`, `targets: Vec<String>` |
| struct | `ModuleAuditReport` | `module_id: Option<String>`, `name: String`, `sha256_hex: String`, `pinned_sha256: Option<String>`, `hash_locked: bool`, `hash_mismatch: bool`, `overall_risk: String`, `summary: String`, `permissions: Vec<ModulePermissionItem>` |
| struct | `AiConfigView` | `base_url: String`, `model: String`, `api_key_set: bool`, `api_key_masked: String`, `redact_credentials: bool` |
| struct | `AiConnectionTestResult` | `ok: bool`, `latency_ms: u32`, `message: String` |
| struct | `ScriptView` | `name: String`, `kind: String`, `origin: String`, `pattern: Option<String>`, `cron: Option<String>`, `script_url: String`, `enabled: bool`, `argument: Option<String>`, `requires_body: bool`, `timeout_s: u32`, `max_size: u32`, `downloaded: bool`, `sha256: Option<String>`, `last_error: Option<String>`, `fetched_at_ms: i64` |
| struct | `ScriptTestInput` | `script_name: String`, `url: String`, `method: String`, `headers: Vec<HttpHeaderField>`, `body: Option<String>`, `status: u16`, `argument: Option<String>` |
| struct | `ScriptRunResult` | `script_name: String`, `elapsed_ms: u32`, `outcome: String`, `logs: Vec<String>`, `output_summary: Option<String>` |
| struct | `ScriptStoreKeyView` | `script_name: String`, `key: String`, `bytes: u32` |
| struct | `AiRuleProposal` | `used_llm: bool`, `explanation: String`, `added_rules: Vec<String>`, `diff_preview: String`, `redacted_prompt_preview: String` |
| struct | `AiApplyResult` | `applied_count: u32`, `generation: u64`, `can_rollback: bool` |
| struct | `AiDiagnosisReport` | `used_llm: bool`, `summary: String`, `root_cause: String`, `suggested_steps: Vec<String>`, `suggested_rule: Option<String>`, `redacted_context_preview: String` |
| struct | `TailscalePeerView` | `name: String`, `tailscale_ip: String`, `subnets: Vec<String>`, `is_exit_node: bool`, `home_derp: u16`, `path: String`, `endpoint: Option<String>`, `rtt_ms: Option<u32>`, `last_change_reason: String` |
| struct | `TailscaleStatusView` | `connected: bool`, `state: String`, `self_ip: String`, `self_name: String`, `derp_region: u16`, `peers: Vec<TailscalePeerView>`, `advertised_subnets: Vec<String>`, `last_error: Option<String>`, `updated_at_ms: u64` |
| enum | `TakeoverMode` | `Tun`, `SystemProxy` |
| struct | `TakeoverConfig` | `mode: TakeoverMode`, `proxy_port: u16` |
| struct | `ControlPlaneFacade` |  |
| struct | `DataPlaneFacade` |  |

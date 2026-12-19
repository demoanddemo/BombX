import Foundation
import Network
import NetworkExtension
import SwiftUI
import AetherKit
#if canImport(WidgetKit)
import WidgetKit
#endif
#if canImport(ActivityKit) && os(iOS)
import ActivityKit
#endif

private func describeError(_ error: Error) -> String {
    if let aetherErr = error as? AetherError {
        switch aetherErr {
        case .Facade(_, let message, _):
            return message
        }
    }
    return error.localizedDescription
}

/// Thin SwiftUI view model delegating all business logic to Rust `ControlPlaneFacade`
/// (SPEC §3: Core-heavy, shell-thin).
@MainActor
final class AetherViewModel: ObservableObject {
    @Published var isConnected: Bool = false
    @Published var statusText: String = "Disconnected"
    @Published var activeProfileId: String? = nil
    @Published var routingMode: RoutingMode = .rule
    @Published var subscriptions: [SubscriptionView] = []
    @Published var groups: [GroupView] = []
    /// Live Activity / Dynamic Island while connected (off by default).
    @Published var liveActivityEnabled: Bool = UserDefaults.standard.bool(forKey: "live_activity_enabled")
    // Site diagnosis (P1-7)
    @Published var siteDiagnosis: SiteDiagnosis? = nil
    @Published var siteDiagnosisError: String? = nil
    @Published var isDiagnosingSite = false
    // Smart routing (M4.12)
    @Published var smartGroups: [SmartGroupStatus] = []
    @Published var smartPins: [SmartSitePin] = []
    @Published var smartUpgradeCandidates: [String] = []
    @Published var smartStatusError: String? = nil
    @Published var isLoadingSmartStatus = false
    @Published var smartProbeResults: [String: SmartProbeResult] = [:]
    @Published var nodes: [NodeView] = []
    @Published var isBusy: Bool = false
    @Published var isProbing: Bool = false
    @Published var rules: [RuleView] = []
    @Published var ruleTestResult: RuleTestResult? = nil
    @Published var hostMappings: [HostMappingView] = []
    @Published var fakeIpRange: String = ""
    @Published var subscriptionAutoUpdateHours: UInt32 = 24
    @Published var subscriptionReport: SubscriptionUpdateReport?
    @Published var dnsLookupResult: DnsLookupResult? = nil
    @Published var dailyTraffic: [DailyTrafficView] = []
    @Published var localProxyConfig: LocalProxyConfig = LocalProxyConfig(enabled: false, port: 7890, allowLan: false)
    @Published var takeoverMode: TakeoverMode = .tun
    @Published var geoDataStatus: GeoDataStatus? = nil
    @Published var isRefreshingGeoData: Bool = false
    // M4.15: MITM and HTTP rules (replace the M4.5 rewrite list)
    @Published var httpRules: [HttpRuleView] = []
    @Published var httpTestResult: HttpTestResult? = nil
    @Published var mitmSettings: MitmSettings? = nil
    @Published var mitmCaInfo: MitmCaInfo? = nil
    /// nil when the tunnel is not running or did not answer.
    @Published var mitmStatus: MitmStatus? = nil
    /// Result of the last trust check: nil = not checked yet.
    @Published var mitmTrusted: Bool? = nil
    @Published var mitmTrustDetail: String? = nil
    @Published var httpRecords: [HttpRecordView] = []
    /// False when the last `http_records` call failed (tunnel not running).
    @Published var httpRecordsAvailable: Bool = true
    @Published var configFiles: [ConfigFileView] = []
    @Published var modules: [ModuleView] = []
    @Published var wifiUploadUrl: String? = nil
    @Published var probeMethod: String = "tcp"
    @Published var recentConnections: [ConnectionSummary] = []
    @Published var connectionTrace: ConnectionTrace?
    @Published var connectionTraceError: String?
    /// Why the tunnel's connection list could not be read (nil = read fine).
    @Published var connectionsError: String?
    @Published var latestTick: TrafficTick? = nil
    /// Highest extension footprint seen since the app opened (bytes).
    @Published var peakTunnelMemoryBytes: UInt64 = 0
    @Published var downloadHistory: [UInt64] = []
    @Published var memoryWarning: String? = nil
    @Published var lastError: String? = nil
    @Published var diagnosticsText: String? = nil
    @Published var backupMessage: String? = nil
    @Published var connectedSince: Date? = nil
    @Published var smartBanner: String? = nil
    @Published var unlockReport: UnlockCheckReport? = nil
    @Published var isCheckingUnlock: Bool = false
    @Published var speedtestResult: SpeedtestResult? = nil
    @Published var isRunningSpeedtest: Bool = false
    @Published var speedtestError: String? = nil
    @Published var simulationReport: RuleSimulationReport? = nil
    @Published var auditReport: RuleAuditReport? = nil
    @Published var routeExplanation: DomainRouteExplanation? = nil
    @Published var domainPins: [DomainPinEntry] = []
    @Published var moduleAudits: [ModuleAuditReport] = []
    @Published var aiConfig: AiConfigView? = nil
    @Published var aiConnectionTest: AiConnectionTestResult? = nil
    @Published var isTestingAiConnection: Bool = false
    @Published var aiRuleProposal: AiRuleProposal? = nil
    @Published var aiDiagnosis: AiDiagnosisReport? = nil
    @Published var isAiWorking: Bool = false
    @Published var canRollbackAiEdit: Bool = false
    @Published var aiStatusBanner: String? = nil
    @Published var tailscaleStatus: TailscaleStatusView? = nil
    // M4.13 update guardrails
    @Published var protectedServices: [ProtectedService] = []
    @Published var protectionReport: ProtectionReport? = nil
    @Published var pendingUpdates: [PendingUpdate] = []
    @Published var configVersions: [ConfigVersionView] = []
    @Published var guardMessage: String? = nil
    // M4.14
    @Published var lastImportReport: ImportReport? = nil
    @Published var networkPolicies: [NetworkPolicy] = []
    @Published var logSettings: LogSettings? = nil
    @Published var logDays: [LogDay] = []
    @Published var networkHistory: NetworkHistoryView? = nil
    // M4.15 T13 scripts
    @Published var scripts: [ScriptView] = []
    @Published var scriptStoreKeys: [ScriptStoreKeyView] = []
    @Published var lastScriptRun: ScriptRunResult? = nil
    @Published var isRunningScript: Bool = false
    // M4.15 T17 modules
    @Published var selectedModuleDetail: ModuleDetail? = nil
    @Published var lastModuleUpdateOutcomes: [ModuleUpdateOutcome] = []
    // M4.16 Fuse（引信·设备互联）
    @Published var fuseSettings: FuseSettingsInfo? = nil
    @Published var fusePeers: [FusePeerInfo] = []
    @Published var fuseSyncMessage: String? = nil
    @Published var isSyncingFuse: Bool = false
    /// Wi-Fi name the app itself read (works with the VPN off).
    @Published var currentWifiName: String? = nil
    /// Short success notice shown as a banner on any page.
    @Published var toastMessage: String? = nil

    private var facade: ControlPlaneFacade?
    private var telemetryToken: UInt64?
    /// Bumped on every subscription, so a drop reported by an old sink is ignored.
    private var telemetryEpoch: UInt64 = 0
    /// Wait before the next re-subscribe after the telemetry stream dropped.
    private var telemetryRetryDelay: UInt64 = 2
    private var telemetryRetryScheduled = false
    private var sceneIsActive = true
    private var tunnelManager: NETunnelProviderManager?
    private var vpnStatusObserver: NSObjectProtocol?
    /// M4.16 T14: background CloudKit signaling (publish our record, read peers').
    private var fuseAutoSyncTask: Task<Void, Never>?
    private var fusePathMonitor: NWPathMonitor?
    private var fuseLastPublishAt: Date?
    private var fusePublishPending = true

    init() {
        initializeFacade()
        vpnStatusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.syncTunnelStatus()
                if self?.tunnelManager?.connection.status == .connected {
                    self?.subscribeTelemetryIfNeeded()
                    // The tunnel learns its public endpoints by STUN right after
                    // start; republish so the Mac can punch towards them.
                    self?.kickFuseAutoSync(publish: true, after: 3)
                }
            }
        }
        Task { await loadTunnelManager() }
    }

    private func initializeFacade() {
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.temporaryDirectory
        let dataDir = appSupport.appendingPathComponent("BombXData", isDirectory: true)
        let appGroupDir = fm.containerURL(forSecurityApplicationGroupIdentifier: AetherSharedConstants.appGroupIdentifier)
            ?? appSupport.appendingPathComponent("BombXShared", isDirectory: true)
        let sharedDir = appGroupDir.appendingPathComponent("shared", isDirectory: true)
        let ipcPath = appGroupDir.appendingPathComponent("ipc.sock").path

        do {
            try fm.createDirectory(at: dataDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: sharedDir, withIntermediateDirectories: true)
            self.facade = try ControlPlaneFacade.`init`(
                dataDir: dataDir.path,
                sharedDir: sharedDir.path,
                ipcEndpoint: ipcPath
            )
            dropLegacyTailscaleKeyIfMoved()
            refreshViews()
        } catch {
            self.lastError = "Init failed: \(describeError(error))"
        }
    }

    func handleScenePhase(_ phase: ScenePhase) {
        switch phase {
        case .active:
            sceneIsActive = true
            subscribeTelemetryIfNeeded()
            refreshViews()
            refreshDueSubscriptions()
        case .background:
            sceneIsActive = false
            unsubscribeTelemetryIfNeeded()
        default:
            break
        }
    }

    func refreshViews() {
        guard let facade else { return }
        do {
            self.subscriptions = try facade.listSubscriptions()
            self.routingMode = try facade.getRoutingMode()
            self.networkPolicies = (try? facade.listNetworkPolicies()) ?? self.networkPolicies
            self.fuseSettings = (try? facade.getFuseSettings()) ?? self.fuseSettings
            self.fusePeers = (try? facade.listFusePeers()) ?? self.fusePeers
            updateFuseAutoSync()
            self.groups = try facade.listGroups()
            self.smartUpgradeCandidates = (try? facade.smartUpgradeCandidates()) ?? []
            self.nodes = try facade.listNodes(groupId: nil)
            self.rules = try facade.listRules()
            self.hostMappings = try facade.listHostMappings()
            self.fakeIpRange = try facade.getFakeIpRange()
            self.subscriptionAutoUpdateHours = try facade.getSubscriptionAutoUpdateHours()
            self.dailyTraffic = try facade.getDailyTraffic(days: 7)
            self.localProxyConfig = try facade.getLocalProxyConfig()
            self.takeoverMode = try facade.getTakeoverMode()
            self.httpRules = (try? facade.listHttpRules()) ?? self.httpRules
            self.scripts = (try? facade.listScripts()) ?? self.scripts
            self.configFiles = try facade.listConfigFiles()
            self.modules = try facade.listModules()
            self.probeMethod = try facade.getProbeMethod()
            self.pendingUpdates = (try? facade.listPendingUpdates()) ?? []
            publishWidgetState()
            if self.activeProfileId == nil
                || !self.subscriptions.contains(where: { $0.profileId == self.activeProfileId && $0.nodeCount > 0 })
            {
                self.activeProfileId = self.subscriptions.first(where: { $0.nodeCount > 0 })?.profileId
                    ?? self.subscriptions.first?.profileId
            }
        } catch {
            self.lastError = describeError(error)
        }
    }

    func addSubscriptionUrl(url: String, name: String?, userAgent: String?) {
        addSubscriptionWithOptions(
            SubscriptionImportOptions(
                url: url,
                name: name,
                userAgent: userAgent,
                maxNodes: nil,
                filterPattern: nil,
                allowInsecure: nil,
                udpRelay: nil,
                tcpFastOpen: nil
            )
        )
    }

    func addSubscriptionWithOptions(_ options: SubscriptionImportOptions) {
        guard let facade else { return }
        let trimmedUrl = options.url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedUrl.isEmpty else { return }
        let cleanName = options.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUa = options.userAgent?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanFilter = options.filterPattern?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = SubscriptionImportOptions(
            url: trimmedUrl,
            name: (cleanName?.isEmpty == false) ? cleanName : nil,
            userAgent: (cleanUa?.isEmpty == false) ? cleanUa : nil,
            maxNodes: options.maxNodes,
            filterPattern: (cleanFilter?.isEmpty == false) ? cleanFilter : nil,
            allowInsecure: options.allowInsecure,
            udpRelay: options.udpRelay,
            tcpFastOpen: options.tcpFastOpen
        )
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try facade.addSubscriptionWithOptions(options: normalized)
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let sub):
                    self.activeProfileId = sub.profileId
                    self.lastError = nil
                    self.refreshViews()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func refreshSubscription(profileId: String) {
        guard let facade else { return }
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try facade.refreshSubscription(profileId: profileId)
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success:
                    self.lastError = nil
                    self.refreshViews()
                    self.announceSubscriptionUpdates([profileId])
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    /// Tells the user what an update did, from the reports the core keeps.
    private func announceSubscriptionUpdates(_ profileIds: [String]) {
        guard let facade else { return }
        let reports = profileIds.compactMap { try? facade.getSubscriptionReport(profileId: $0) }
        guard !reports.isEmpty else {
            self.toastMessage = profileIds.isEmpty ? "没有可以更新的远程订阅" : "订阅已更新"
            return
        }
        let failed = reports.filter { $0.error != nil }
        let held = reports.filter { $0.error == nil && $0.pendingUpdateId != nil }
        let ok = reports.filter { $0.error == nil && $0.pendingUpdateId == nil }
        if reports.count == 1, let r = reports.first {
            if let err = r.error {
                self.lastError = "「\(r.name)」更新失败，继续用上次的节点：\(err)"
            } else if r.pendingUpdateId != nil {
                self.toastMessage = "「\(r.name)」的更新会影响受保护的服务，已暂缓，等你确认"
            } else {
                var line = "「\(r.name)」已更新：\(r.nodeCount) 个节点"
                if r.addedTotal > 0 || r.removedTotal > 0 {
                    line += "，新增 \(r.addedTotal)，移除 \(r.removedTotal)"
                } else {
                    line += "，没有变化"
                }
                self.toastMessage = line
            }
            return
        }
        var parts = ["已更新 \(ok.count) 个订阅"]
        let added = ok.reduce(0) { $0 + Int($1.addedTotal) }
        let removed = ok.reduce(0) { $0 + Int($1.removedTotal) }
        if added > 0 || removed > 0 { parts.append("新增 \(added) 个、移除 \(removed) 个节点") }
        if !held.isEmpty { parts.append("\(held.count) 个已暂缓等你确认") }
        if failed.isEmpty {
            self.toastMessage = parts.joined(separator: "，")
        } else {
            let names = failed.map { "「\($0.name)」" }.joined(separator: "、")
            self.lastError = parts.joined(separator: "，") + "；\(names)更新失败，继续用上次的节点"
        }
    }

    func deleteSubscription(profileId: String) {
        guard let facade else { return }
        do {
            try facade.deleteSubscription(profileId: profileId)
            if self.activeProfileId == profileId {
                self.activeProfileId = nil
            }
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func setRoutingMode(_ mode: RoutingMode) {
        guard let facade else { return }
        do {
            try facade.setRoutingMode(mode: mode)
            self.routingMode = mode
            self.lastError = nil
            publishWidgetState()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func probeAllNodes() {
        probeAllNodes(autoSelectFastest: false)
    }

    /// Signature BombX feature: probes all nodes using the configured method
    /// (TCP or HTTP 204 URL-Test) and automatically switches to the lowest-latency
    /// healthy node with haptic feedback.
    func smartSelectFastestNode() {
        probeAllNodes(autoSelectFastest: true)
    }

    private func probeAllNodes(autoSelectFastest: Bool) {
        guard let facade, !isProbing else { return }
        self.isProbing = true
        self.lastError = nil
        if autoSelectFastest {
            self.smartBanner = "正在智能测速并优选最快节点..."
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try facade.probeAllNodes()
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isProbing = false
                switch result {
                case .success(let updated):
                    self.nodes = updated
                    self.lastError = nil
                    if autoSelectFastest {
                        if let best = updated
                            .filter({ $0.rttMs != nil })
                            .min(by: { ($0.rttMs ?? UInt32.max) < ($1.rttMs ?? UInt32.max) }),
                           let ms = best.rttMs
                        {
                            self.selectNode(groupId: self.defaultGroupId, nodeId: best.id)
                            let flag = NodeDisplayHelper.flagEmoji(for: best)
                            self.smartBanner = "已自动切换至最优节点：\(flag) \(best.name) (\(ms) ms)"
                        } else {
                            self.smartBanner = "未检测到可用低延迟节点，请检查网络或订阅"
                        }
                    }
                case .failure(let err):
                    self.smartBanner = nil
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func addManualNode(uri: String) {
        guard let facade else { return }
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        do {
            let _ = try facade.addManualNode(uri: trimmed)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func addUserRule(matchKind: RuleMatchKind, pattern: String, action: RuleAction) {
        guard let facade else { return }
        do {
            let _ = try facade.addUserRule(matchKind: matchKind, pattern: pattern, action: action)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func deleteUserRule(ruleId: String) {
        guard let facade else { return }
        do {
            try facade.deleteUserRule(ruleId: ruleId)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func testDomainRule(domain: String) {
        guard let facade else { return }
        do {
            self.ruleTestResult = try facade.testDomainRule(domain: domain)
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func fetchRemoteRuleset(url: String, name: String) {
        guard let facade else { return }
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try facade.fetchRemoteRuleset(url: url, name: name)
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success:
                    self.lastError = nil
                    self.refreshViews()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func setHostMapping(domain: String, ip: String) {
        guard let facade else { return }
        do {
            try facade.setHostMapping(domain: domain, ip: ip)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Fake-IP range (M4.10); "" = the profile's, else 198.18.0.0/15.
    /// Applies at the next connect.
    func setFakeIpRange(_ cidr: String) {
        guard let facade else { return }
        do {
            try facade.setFakeIpRange(cidr: cidr.trimmingCharacters(in: .whitespacesAndNewlines))
            self.fakeIpRange = try facade.getFakeIpRange()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func deleteHostMapping(domain: String) {
        guard let facade else { return }
        do {
            try facade.deleteHostMapping(domain: domain)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func runDnsLookup(domain: String, server: String?) {
        guard let facade else { return }
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try facade.dnsLookup(domain: domain, server: server)
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let res):
                    self.dnsLookupResult = res
                    self.lastError = nil
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func handleScannedPayload(_ payload: String) {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://") {
            addSubscriptionUrl(url: trimmed, name: nil, userAgent: nil)
        } else if !trimmed.contains("\n") {
            addManualNode(uri: trimmed)
        } else {
            importSubscription(rawContent: trimmed, sourceUrl: nil)
        }
    }

    @discardableResult
    func importSubscription(rawContent: String, sourceUrl: String?) -> Bool {
        guard let facade else { return false }
        do {
            let report = try facade.importSubscription(rawContent: rawContent, sourceUrl: sourceUrl)
            self.lastImportReport = report
            if report.networkPoliciesAdded > 0 { reapplyOnDemandRules() }
            if report.importedNodes > 0 {
                self.activeProfileId = report.profileId
                let _ = try facade.compileAndActivate(profileId: report.profileId)
            } else {
                // Rules-only `.conf` preset: activate rules without overwriting node subscriptions.
                let _ = try facade.activateConfigFile(profileId: report.profileId)
            }
            self.lastError = nil
            refreshViews()
            return true
        } catch {
            self.lastError = describeError(error)
            return false
        }
    }

    var activeNodeId: String? {
        groups.first?.activeNodeId
    }

    var defaultGroupId: String {
        groups.first?.id ?? "Proxy"
    }

    func selectNode(groupId: String, nodeId: String) {
        guard let facade else { return }
        do {
            try facade.selectNode(groupId: groupId, nodeId: nodeId)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    // MARK: - GEO databases (M4.6: user-supplied URLs, nothing bundled)

    func loadGeoDataStatus() {
        guard let facade else { return }
        do {
            self.geoDataStatus = try facade.getGeoDataStatus()
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Saves the three URLs, downloads them, then recompiles the active profile so
    /// GEOIP / GEOSITE / IP-ASN rules take effect.
    func saveAndRefreshGeoData(geoipUrl: String, geositeUrl: String, asnUrl: String) {
        guard let facade, !isRefreshingGeoData else { return }
        let sources = GeoDataSources(geoipUrl: geoipUrl, geositeUrl: geositeUrl, asnUrl: asnUrl)
        let profileId = self.activeProfileId
        self.isRefreshingGeoData = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { () -> (GeoDataStatus, [NodeView]) in
                try facade.setGeoDataSources(sources: sources)
                let status = try facade.refreshGeoData()
                if let profileId {
                    let _ = try facade.compileAndActivate(profileId: profileId)
                }
                let updatedNodes = (try? facade.listNodes(groupId: nil)) ?? []
                return (status, updatedNodes)
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isRefreshingGeoData = false
                switch result {
                case .success(let (status, updatedNodes)):
                    self.geoDataStatus = status
                    if !updatedNodes.isEmpty {
                        self.nodes = updatedNodes
                    }
                    self.lastError = nil
                case .failure(let err):
                    self.lastError = describeError(err)
                    self.loadGeoDataStatus()
                }
            }
        }
    }

    // MARK: - Site diagnosis

    func diagnoseSite(_ input: String) {
        guard let facade, !isDiagnosingSite else { return }
        let target = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }
        isDiagnosingSite = true
        siteDiagnosisError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try facade.diagnoseSite(urlOrDomain: target) }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isDiagnosingSite = false
                switch result {
                case .success(let d):
                    self.siteDiagnosis = d
                case .failure(let err):
                    self.siteDiagnosis = nil
                    self.siteDiagnosisError = describeError(err)
                }
            }
        }
    }

    // MARK: - Smart routing (M4.12)

    /// Upgrades, pins and the live per-group state. The live state comes from
    /// the tunnel over IPC (up to 2 s), so it is read off the main thread.
    func refreshSmartRouting() {
        guard let facade else { return }
        self.smartPins = (try? facade.listSmartPins()) ?? []
        self.smartUpgradeCandidates = (try? facade.smartUpgradeCandidates()) ?? []
        self.isLoadingSmartStatus = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try facade.smartStatus(groupId: nil) }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isLoadingSmartStatus = false
                switch result {
                case .success(let groups):
                    self.smartGroups = groups
                    self.smartStatusError = nil
                case .failure(let err):
                    self.smartGroups = []
                    self.smartStatusError = describeError(err)
                }
            }
        }
    }

    // MARK: - Update guardrails (M4.13): display only, the core decides.

    func refreshGuardrails() {
        guard let facade else { return }
        do {
            self.protectedServices = try facade.listProtectedServices()
            self.pendingUpdates = try facade.listPendingUpdates()
            self.configVersions = try facade.listConfigVersions()
            self.protectionReport = self.protectedServices.isEmpty
                ? nil : try facade.checkProtectedServices()
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Returns an error message, or nil when saved.
    func saveProtectedService(_ service: ProtectedService) -> String? {
        guard let facade else { return "核心未初始化" }
        do {
            _ = try facade.saveProtectedService(service: service)
            refreshGuardrails()
            return nil
        } catch {
            return describeError(error)
        }
    }

    func deleteProtectedService(id: String) {
        guard let facade else { return }
        do {
            try facade.deleteProtectedService(id: id)
            refreshGuardrails()
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Returns an error message, or nil when applied.
    func applyPendingUpdate(id: String, overrideBlock: Bool) -> String? {
        guard let facade else { return "核心未初始化" }
        do {
            let summary = try facade.applyPendingUpdate(id: id, overrideBlock: overrideBlock)
            self.guardMessage = "已应用，新配置第 \(summary.generation) 代已生效。"
            refreshViews()
            refreshGuardrails()
            return nil
        } catch {
            refreshGuardrails()
            return describeError(error)
        }
    }

    func discardPendingUpdate(id: String) {
        guard let facade else { return }
        do {
            try facade.discardPendingUpdate(id: id)
            self.guardMessage = "已放弃这次更新，配置保持不变。"
            refreshGuardrails()
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Returns an error message, or nil when restored.
    func restoreConfigVersion(id: String) -> String? {
        guard let facade else { return "核心未初始化" }
        do {
            let result = try facade.restoreConfigVersion(id: id)
            var msg = "已恢复，新配置第 \(result.summary.generation) 代已生效。"
            switch result.report.overall {
            case .block: msg += " 注意：有受保护的服务不符合要求，请查看保护清单。"
            case .unknown: msg += " 有受保护的服务无法确认，请查看保护清单。"
            default: break
            }
            self.guardMessage = msg
            refreshViews()
            refreshGuardrails()
            return nil
        } catch {
            return describeError(error)
        }
    }

    private func recompileActive() throws {
        guard let facade, let profileId = activeProfileId else { return }
        let _ = try facade.compileAndActivate(profileId: profileId)
    }

    func upgradeGroupToSmart(_ group: String) {
        guard let facade else { return }
        do {
            _ = try facade.upgradeGroupToSmart(group: group)
            try recompileActive()
            self.lastError = nil
            refreshViews()
            refreshSmartRouting()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func revertSmartGroup(_ group: String) {
        guard let facade else { return }
        do {
            try facade.revertSmartGroup(group: group)
            try recompileActive()
            self.lastError = nil
            refreshViews()
            refreshSmartRouting()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func pinSmartSite(group: String, site: String, nodeName: String, strict: Bool) {
        guard let facade else { return }
        do {
            _ = try facade.pinSmartSite(group: group, site: site, nodeName: nodeName, strict: strict)
            try recompileActive()
            self.lastError = nil
            refreshSmartRouting()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func unpinSmartSite(group: String, site: String) {
        guard let facade else { return }
        do {
            try facade.unpinSmartSite(group: group, site: site)
            try recompileActive()
            self.lastError = nil
            refreshSmartRouting()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func probeSmartNode(nodeId: String) {
        guard let facade else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try facade.probeSmartNode(nodeId: nodeId, testUrl: nil) }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                switch result {
                case .success(let r):
                    self.smartProbeResults[nodeId] = r
                    self.lastError = nil
                    self.refreshSmartRouting()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func setDetour(nodeId: String, detourNodeId: String?) {
        guard let facade else { return }
        do {
            try facade.setDetour(nodeId: nodeId, detourNodeId: detourNodeId)
            if let profileId = activeProfileId {
                let _ = try facade.compileAndActivate(profileId: profileId)
            }
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Decision chain of one connection (rule debugger, M4.8). The facade asks
    /// the tunnel over IPC (up to 2 s), so it runs off the main thread.
    func loadConnectionTrace(connId: UInt64) {
        guard let facade else { return }
        self.connectionTrace = nil
        self.connectionTraceError = nil
        Task.detached {
            do {
                let trace = try facade.getConnectionTrace(connId: connId)
                await MainActor.run { self.connectionTrace = trace }
            } catch {
                let message = describeError(error)
                await MainActor.run { self.connectionTraceError = message }
            }
        }
    }

    /// Pulls the tunnel's decision log so connections made while this screen
    /// was closed show up too.
    func refreshConnectionsFromDecisionLog() {
        guard let facade else { return }
        subscribeTelemetryIfNeeded()
        Task.detached {
            let result = Result { try facade.listRecentConnections(limit: 200) }
            await MainActor.run {
                switch result {
                case .success(let list):
                    self.connectionsError = nil
                    self.receiveConnections(list)
                case .failure(let error):
                    self.connectionsError = describeError(error)
                }
            }
        }
    }

    /// Returns the new rule's id so the caller can offer 撤销 (redesign
    /// step 5); nil when the core refused, with the reason in `lastError`.
    @discardableResult
    func createRuleFromConnection(connId: UInt64, matchKind: RuleMatchKind, action: RuleAction) -> String? {
        guard let facade else { return nil }
        do {
            let ruleId = try facade.createRuleFromConnection(connId: connId, matchKind: matchKind, action: action)
            self.lastError = nil
            return ruleId
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    func triggerHealthProbe(groupId: String? = nil) {
        guard let facade else { return }
        do {
            try facade.triggerHealthProbe(groupId: groupId)
        } catch {
            self.lastError = describeError(error)
        }
    }

    func exportDiagnostics() {
        guard let facade else { return }
        do {
            self.diagnosticsText = try facade.exportRedactedDiagnostics()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func exportEncryptedBackup(passphrase: String) -> String? {
        guard let facade else { return nil }
        do {
            let blob = try facade.exportEncryptedBackup(passphrase: passphrase)
            self.backupMessage = "Encrypted backup generated (\(blob.count) chars)"
            self.lastError = nil
            return blob
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    func importEncryptedBackup(passphrase: String, payload: String) {
        guard let facade else { return }
        do {
            let count = try facade.importEncryptedBackup(passphrase: passphrase, payload: payload)
            self.backupMessage = "Restored \(count) encrypted items"
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// TUN or system proxy (M4.9). Takes effect on the next connect; the
    /// facade turns the local inbound on for system proxy.
    func setTakeoverMode(_ mode: TakeoverMode) {
        guard let facade else { return }
        do {
            try facade.setTakeoverMode(mode: mode)
            self.takeoverMode = mode
            self.localProxyConfig = try facade.getLocalProxyConfig()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func updateLocalProxyConfig(enabled: Bool, port: UInt16, allowLan: Bool) {
        guard let facade else { return }
        let cfg = LocalProxyConfig(enabled: enabled, port: port, allowLan: allowLan)
        do {
            try facade.setLocalProxyConfig(config: cfg)
            self.localProxyConfig = cfg
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    // MARK: - M4.15 MITM and HTTP rules
    // Display and input only: validation, cleaning, matching and the tester
    // all run in the core.

    func refreshMitm() {
        guard let facade else { return }
        do {
            self.mitmSettings = try facade.getMitmSettings()
            self.mitmCaInfo = try facade.mitmCaInfo()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
        refreshMitmStatus()
    }

    /// Asks the tunnel over IPC; off the main thread because it can wait.
    func refreshMitmStatus() {
        guard let facade else { return }
        Task.detached {
            let status = try? facade.mitmStatus()
            await MainActor.run { self.mitmStatus = status }
        }
    }

    func setMitmEnabled(_ enabled: Bool) {
        guard var settings = mitmSettings else { return }
        settings.enabled = enabled
        saveMitmSettings(settings)
    }

    func setMitmSkipVerify(_ skip: Bool) {
        guard var settings = mitmSettings else { return }
        settings.skipServerCertVerify = skip
        saveMitmSettings(settings)
    }

    /// `raw` may hold several hosts separated by spaces or commas; the core
    /// splits, cleans and de-duplicates them.
    func addMitmHostnames(_ raw: String) {
        guard var settings = mitmSettings else { return }
        settings.hostnames.append(raw)
        saveMitmSettings(settings)
    }

    func removeMitmHostname(_ host: String) {
        guard var settings = mitmSettings else { return }
        settings.hostnames.removeAll { $0 == host }
        saveMitmSettings(settings)
    }

    private func saveMitmSettings(_ settings: MitmSettings) {
        guard let facade else { return }
        do {
            self.mitmSettings = try facade.setMitmSettings(settings: settings)
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func generateMitmCa() {
        guard let facade else { return }
        do {
            self.mitmCaInfo = try facade.generateMitmCa()
            self.mitmTrusted = nil
            self.mitmTrustDetail = nil
            self.lastError = nil
            self.toastMessage = "已生成新的 MITM 证书"
        } catch {
            self.lastError = describeError(error)
        }
    }

    func importMitmCa(p12: Data, passphrase: String) {
        guard let facade else { return }
        do {
            self.mitmCaInfo = try facade.importMitmCaP12(p12: p12, passphrase: passphrase)
            self.mitmTrusted = nil
            self.mitmTrustDetail = nil
            self.lastError = nil
            self.toastMessage = "已导入 MITM 证书"
        } catch {
            self.lastError = describeError(error)
        }
    }

    func deleteMitmCa() {
        guard let facade else { return }
        do {
            try facade.deleteMitmCa()
            self.mitmCaInfo = nil
            self.mitmTrusted = nil
            self.mitmTrustDetail = nil
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// The `.mobileconfig` bytes for the current CA.
    func mitmCaProfile() -> Data? {
        guard let facade else { return nil }
        do {
            let data = try facade.mitmCaProfile()
            self.lastError = nil
            return data
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    /// The core issues a test certificate signed by the CA; the system decides
    /// whether it is trusted (SecTrust query only, no business judgement).
    func checkMitmTrust() {
        guard let facade else { return }
        Task.detached {
            let result = Result { try facade.mitmTrustTestCertificate() }
                .map { MitmTrustEvaluator.evaluate($0) }
            await MainActor.run {
                switch result {
                case .success(let outcome):
                    self.mitmTrusted = outcome.trusted
                    self.mitmTrustDetail = outcome.detail
                    self.lastError = nil
                case .failure(let err):
                    self.mitmTrusted = nil
                    self.mitmTrustDetail = nil
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func clearMitmBypass(host: String?) {
        guard let facade else { return }
        Task.detached {
            let result = Result { try facade.clearMitmBypass(host: host) }
            let status = try? facade.mitmStatus()
            await MainActor.run {
                if case .failure(let err) = result {
                    self.lastError = describeError(err)
                } else {
                    self.lastError = nil
                }
                self.mitmStatus = status
            }
        }
    }

    func refreshHttpRules() {
        guard let facade else { return }
        do {
            self.httpRules = try facade.listHttpRules()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Saves a new rule (empty id) or an edited one. Returns true on success
    /// so the editor can close.
    @discardableResult
    func saveHttpRule(_ rule: HttpRuleView) -> Bool {
        guard let facade else { return false }
        do {
            _ = try facade.saveHttpRule(rule: rule)
            self.httpRules = try facade.listHttpRules()
            self.lastError = nil
            return true
        } catch {
            self.lastError = describeError(error)
            return false
        }
    }

    func setHttpRuleEnabled(_ rule: HttpRuleView, enabled: Bool) {
        var copy = rule
        copy.enabled = enabled
        saveHttpRule(copy)
    }

    func deleteHttpRule(ruleId: String) {
        guard let facade else { return }
        do {
            try facade.deleteHttpRule(ruleId: ruleId)
            self.httpRules = try facade.listHttpRules()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// `toIndex` is the rule's final position once it has been taken out.
    func moveHttpRule(ruleId: String, toIndex: Int) {
        guard let facade else { return }
        do {
            try facade.moveHttpRule(ruleId: ruleId, toIndex: UInt32(max(0, toIndex)))
            self.httpRules = try facade.listHttpRules()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func testHttpRules(_ input: HttpTestInput) {
        guard let facade else { return }
        do {
            self.httpTestResult = try facade.testHttpRules(input: input)
            self.lastError = nil
        } catch {
            self.httpTestResult = nil
            self.lastError = describeError(error)
        }
    }

    /// Recent requests that went through the HTTP engine, from the tunnel.
    func refreshHttpRecords() {
        guard let facade else { return }
        Task.detached {
            let result = Result { try facade.httpRecords(limit: 200) }
            await MainActor.run {
                switch result {
                case .success(let list):
                    self.httpRecords = list
                    self.httpRecordsAvailable = true
                case .failure:
                    self.httpRecordsAvailable = false
                }
            }
        }
    }

    func activateConfigFile(profileId: String) {
        guard let facade else { return }
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try facade.activateConfigFile(profileId: profileId)
            }
            let rawConf = (try? facade.getConfigRawContent(profileId: profileId)) ?? ""
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success:
                    if self.subscriptions.contains(where: { $0.profileId == profileId && $0.nodeCount > 0 }) {
                        self.activeProfileId = profileId
                    }
                    self.syncGeneralSettingsToAppGroup(rawConf: rawConf)
                    self.lastError = nil
                    self.refreshViews()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    private func syncGeneralSettingsToAppGroup(rawConf: String) {
        guard !rawConf.isEmpty,
              let defaults = UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier)
        else { return }
        let doc = ShadowrocketConfDocument(rawText: rawConf)
        let excluded = doc.generalList(for: "tun-excluded-routes")
        if !excluded.isEmpty {
            defaults.set(excluded, forKey: "conf_tun_excluded_routes")
        }
        if doc.generalValue(for: "ipv6") != nil {
            defaults.set(doc.generalBool(for: "ipv6", default: false), forKey: "tunnel_ipv6_enabled")
        }
    }

    func getConfigRawContent(profileId: String) -> String {
        guard let facade else { return "" }
        return (try? facade.getConfigRawContent(profileId: profileId)) ?? ""
    }

    @discardableResult
    func saveConfigRawContent(profileId: String, rawContent: String) -> CompileSummary? {
        guard let facade else { return nil }
        do {
            let summary = try facade.saveConfigRawContent(profileId: profileId, rawContent: rawContent)
            syncGeneralSettingsToAppGroup(rawConf: rawContent)
            self.lastError = nil
            refreshViews()
            return summary
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    func resetDefaultConfig() {
        guard let facade else { return }
        do {
            let def = try facade.resetDefaultConfig()
            self.activeProfileId = def.profileId
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func saveModule(name: String?, rawContent: String, sourceUrl: String? = nil) {
        guard let facade else { return }
        do {
            let _ = try facade.saveModule(name: name, rawContent: rawContent, sourceUrl: sourceUrl)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func fetchModuleUrl(url: String) {
        guard let facade else { return }
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try facade.fetchModuleUrl(url: url)
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success:
                    self.lastError = nil
                    self.refreshViews()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func setModuleEnabled(moduleId: String, enabled: Bool) {
        guard let facade else { return }
        do {
            try facade.setModuleEnabled(moduleId: moduleId, enabled: enabled)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func deleteModule(moduleId: String) {
        guard let facade else { return }
        do {
            try facade.deleteModule(moduleId: moduleId)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func startWifiUpload(port: UInt16 = 8080) {
        guard let facade else { return }
        do {
            self.wifiUploadUrl = try facade.startWifiUpload(port: port)
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func stopWifiUpload() {
        guard let facade else { return }
        let _ = try? facade.stopWifiUpload()
        self.wifiUploadUrl = nil
        refreshViews()
    }

    func exportAllNodesUris() -> String {
        guard let facade else { return "" }
        return (try? facade.exportAllNodesUris()) ?? ""
    }

    func importNodesBatch(rawContent: String, overwriteExisting: Bool, autoRename: Bool) {
        guard let facade else { return }
        do {
            let count = try facade.importNodesBatch(
                rawContent: rawContent,
                overwriteExisting: overwriteExisting,
                autoRename: autoRename
            )
            self.backupMessage = "成功导入 \(count) 个节点"
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func deleteAllNodes() {
        guard let facade else { return }
        do {
            try facade.deleteAllNodes()
            self.backupMessage = "已清空所有节点"
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func setProbeMethod(_ method: String) {
        guard let facade else { return }
        do {
            try facade.setProbeMethod(method: method)
            self.probeMethod = method
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    /// Updates subscriptions older than the auto-update interval (M4.11).
    /// Runs quietly: failures land in each subscription's report.
    func refreshDueSubscriptions(completion: ((Bool) -> Void)? = nil) {
        guard let facade else { completion?(false); return }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let reports = (try? facade.refreshDueSubscriptions()) ?? []
            DispatchQueue.main.async { [weak self] in
                if !reports.isEmpty { self?.refreshViews() }
                completion?(reports.allSatisfy { $0.error == nil })
            }
        }
    }

    func setSubscriptionAutoUpdateHours(_ hours: UInt32) {
        guard let facade else { return }
        do {
            try facade.setSubscriptionAutoUpdateHours(hours: hours)
            self.subscriptionAutoUpdateHours = hours
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func renameSubscription(profileId: String, name: String) {
        guard let facade else { return }
        do {
            _ = try facade.renameSubscription(profileId: profileId, name: name)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func loadSubscriptionReport(profileId: String) {
        guard let facade else { return }
        do {
            self.subscriptionReport = try facade.getSubscriptionReport(profileId: profileId)
            self.lastError = nil
        } catch {
            self.subscriptionReport = nil
            self.lastError = describeError(error)
        }
    }

    func refreshAllSubscriptions() {
        guard let facade else { return }
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try facade.refreshAllSubscriptions()
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success:
                    self.lastError = nil
                    self.refreshViews()
                    self.announceSubscriptionUpdates(
                        self.subscriptions.filter { $0.sourceUrl != nil }.map(\.profileId)
                    )
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func applyOnDemandRules(
        enabled: Bool,
        wifi: Bool,
        cellular: Bool,
        excludedSsidsRaw: String,
        disconnectOnSleep: Bool = false
    ) {
        Task {
            await loadTunnelManager()
            guard let mgr = tunnelManager else { return }
            if let proto = mgr.protocolConfiguration {
                proto.disconnectOnSleep = disconnectOnSleep
                mgr.protocolConfiguration = proto
            }
            var rules: [NEOnDemandRule] = []
            var ssids = excludedSsidsRaw
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            // M4.14 (Q26): "turn VPN off on this Wi-Fi" policies come from the core.
            for name in (try? facade?.vpnOffWifiNames()) ?? [] where !ssids.contains(name) {
                ssids.append(name)
            }
            if !ssids.isEmpty {
                let disconnectRule = NEOnDemandRuleDisconnect()
                disconnectRule.interfaceTypeMatch = .wiFi
                disconnectRule.ssidMatch = ssids
                rules.append(disconnectRule)
            }
            if wifi && cellular {
                let connectAll = NEOnDemandRuleConnect()
                connectAll.interfaceTypeMatch = .any
                rules.append(connectAll)
            } else {
                if wifi {
                    let r = NEOnDemandRuleConnect()
                    r.interfaceTypeMatch = .wiFi
                    rules.append(r)
                }
                #if os(iOS)
                if cellular {
                    let r = NEOnDemandRuleConnect()
                    r.interfaceTypeMatch = .cellular
                    rules.append(r)
                }
                #endif
            }
            mgr.onDemandRules = rules
            mgr.isOnDemandEnabled = enabled && !rules.isEmpty
            do {
                try await mgr.saveToPreferences()
                self.backupMessage = mgr.isOnDemandEnabled ? "按需求连接已启用" : "按需求连接已关闭"
                self.lastError = nil
            } catch {
                self.lastError = describeError(error)
            }
        }
    }

    func resetAllData() {
        deleteAllNodes()
        resetDefaultConfig()
        self.backupMessage = "已重置为默认配置"
    }

    func runUnlockCheck() {
        guard let facade, !isCheckingUnlock else { return }
        self.isCheckingUnlock = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try facade.runUnlockCheck() }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isCheckingUnlock = false
                switch result {
                case .success(let report):
                    self.unlockReport = report
                    self.lastError = nil
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func runThroughputSpeedtest() {
        guard let facade, !isRunningSpeedtest else { return }
        self.isRunningSpeedtest = true
        self.speedtestError = nil
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try facade.runThroughputSpeedtest() }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isRunningSpeedtest = false
                switch result {
                case .success(let res):
                    self.speedtestResult = res
                    self.speedtestError = nil
                case .failure(let err):
                    self.speedtestResult = nil
                    self.speedtestError = describeError(err)
                }
            }
        }
    }

    func simulateRule(urlOrDomain: String, ip: String?, port: UInt16?) {
        guard let facade else { return }
        let cleanIp = ip?.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            self.simulationReport = try facade.simulateRule(
                urlOrDomain: urlOrDomain,
                ip: (cleanIp?.isEmpty == false) ? cleanIp : nil,
                port: port
            )
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func runRuleAudit() {
        guard let facade else { return }
        do {
            self.auditReport = try facade.auditRules()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func exportConfigFormat(_ format: String) -> String? {
        guard let facade else { return nil }
        do {
            let out = try facade.exportConfigFormat(format: format)
            self.lastError = nil
            return out
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    // MARK: - M4.14 export

    func exportProfile(format: ExportFormat, includeSecrets: Bool) -> ExportResult? {
        guard let facade else { return nil }
        do {
            let out = try facade.exportProfile(format: format, includeSecrets: includeSecrets)
            self.lastError = nil
            return out
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    // MARK: - M4.14 per-network policies (rules live in the core, ADR-0019)

    func loadNetworkPolicies() {
        guard let facade else { return }
        do {
            self.networkPolicies = try facade.listNetworkPolicies()
        } catch {
            self.lastError = describeError(error)
        }
    }

    @discardableResult
    func saveNetworkPolicy(_ policy: NetworkPolicy) -> Bool {
        guard let facade else { return false }
        do {
            _ = try facade.saveNetworkPolicy(policy: policy)
            self.lastError = nil
            loadNetworkPolicies()
            reapplyOnDemandRules()
            return true
        } catch {
            self.lastError = describeError(error)
            return false
        }
    }

    func deleteNetworkPolicy(id: String) {
        guard let facade else { return }
        do {
            try facade.deleteNetworkPolicy(id: id)
            loadNetworkPolicies()
            reapplyOnDemandRules()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func moveNetworkPolicy(id: String, to index: Int) {
        guard let facade else { return }
        do {
            try facade.moveNetworkPolicy(id: id, toIndex: UInt32(max(index, 0)))
            loadNetworkPolicies()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func loadNetworkHistory() {
        guard let facade else { return }
        self.networkHistory = facade.networkHistory()
    }

    /// Reads the current Wi-Fi name. iOS allows it because this app installs
    /// a VPN configuration (Access Wi-Fi Information); nil on cellular.
    func fetchCurrentWifi() {
        #if os(iOS)
        NEHotspotNetwork.fetchCurrent { [weak self] network in
            DispatchQueue.main.async {
                let name = network?.ssid
                self?.currentWifiName = (name?.isEmpty ?? true) ? nil : name
            }
        }
        #endif
    }

    /// One-time move of the old Swift-only "scenes" into core policies.
    func migrateLegacyScenesIfNeeded() {
        guard let facade else { return }
        let defaults = UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier) ?? .standard
        let doneKey = "bombx_routing_scenes_migrated_v1"
        guard !defaults.bool(forKey: doneKey) else { return }
        let scenes = RoutingPreferencesStore.loadScenes()
        let firstGroup = groups.first?.name
        for scene in scenes {
            let matcher: NetworkMatch
            switch scene.networkKind {
            case .wifi:
                matcher = scene.ssid.isEmpty ? .anyWifi : .wifi(ssid: scene.ssid)
            case .cellular:
                matcher = .cellular
            case .default:
                continue
            }
            var mode: NetworkRouteMode?
            var selections: [NetworkSelection] = []
            switch scene.routeKind {
            case .config:
                mode = nil
            case .direct:
                mode = .direct
            case .proxy:
                if scene.targetType == .group,
                   let g = groups.first(where: { $0.id == scene.targetId })
                {
                    mode = .global(group: g.name)
                } else if let g = firstGroup {
                    mode = .global(group: g)
                    if scene.targetType == .node,
                       let n = nodes.first(where: { $0.id == scene.targetId })
                    {
                        selections = [NetworkSelection(group: g, target: n.name)]
                    }
                }
            }
            let policy = NetworkPolicy(
                id: "",
                name: scene.remark,
                enabled: true,
                matcher: matcher,
                mode: mode,
                selections: selections,
                disconnectVpn: false,
                issues: []
            )
            _ = try? facade.saveNetworkPolicy(policy: policy)
        }
        defaults.set(true, forKey: doneKey)
        loadNetworkPolicies()
    }

    /// Re-installs the system on-demand rules with the settings the user saved,
    /// so "turn VPN off on this Wi-Fi" policies from the core take effect.
    func reapplyOnDemandRules() {
        let d = UserDefaults.standard
        let alwaysOn = d.bool(forKey: "ondemand_always_on")
        let enabled = d.bool(forKey: "ondemand_enabled")
        let wifi = d.object(forKey: "ondemand_wifi") as? Bool ?? true
        let cellular = d.object(forKey: "ondemand_cellular") as? Bool ?? true
        let excluded = d.string(forKey: "ondemand_excluded_ssids") ?? ""
        let vpnOff = (try? facade?.vpnOffWifiNames()) ?? []
        // Nothing to install and nothing installed: leave the VPN profile alone.
        guard alwaysOn || enabled || !vpnOff.isEmpty else { return }
        applyOnDemandRules(
            enabled: alwaysOn || enabled || !vpnOff.isEmpty,
            wifi: alwaysOn ? true : wifi,
            cellular: alwaysOn ? true : cellular,
            excludedSsidsRaw: alwaysOn ? "" : excluded,
            disconnectOnSleep: d.bool(forKey: "ondemand_disconnect_sleep")
        )
    }

    // MARK: - M4.14 persistent log (ADR-0020)

    func loadLogs() {
        guard let facade else { return }
        self.logSettings = facade.getLogSettings()
        self.logDays = facade.listLogDays()
    }

    func updateLogSettings(_ change: (inout LogSettings) -> Void) {
        guard let facade else { return }
        var s = logSettings ?? facade.getLogSettings()
        change(&s)
        s.utcOffsetMinutes = Int32(TimeZone.current.secondsFromGMT() / 60)
        do {
            try facade.setLogSettings(settings: s)
            self.logSettings = s
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func readLog(day: String, kind: LogKind?, keyword: String?, offset: UInt32, limit: UInt32) -> LogPage? {
        guard let facade else { return nil }
        do {
            return try facade.readLog(day: day, kind: kind, keyword: keyword, offset: offset, limit: limit)
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    func exportLog(day: String?) -> String? {
        guard let facade else { return nil }
        do {
            return try facade.exportLog(day: day)
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    func deleteLogs() {
        guard let facade else { return }
        do {
            _ = try facade.deleteLogs()
            loadLogs()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func explainSmartRoute(domain: String) {
        guard let facade else { return }
        do {
            self.routeExplanation = try facade.explainSmartRoute(domain: domain)
            self.domainPins = (try? facade.listDomainPins()) ?? self.domainPins
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func pinDomainNode(domain: String, nodeName: String) {
        guard let facade else { return }
        do {
            _ = try facade.pinDomainNode(domain: domain, nodeName: nodeName)
            self.domainPins = (try? facade.listDomainPins()) ?? []
            self.routeExplanation = try? facade.explainSmartRoute(domain: domain)
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func unpinDomainNode(domain: String) {
        guard let facade else { return }
        do {
            _ = try facade.unpinDomainNode(domain: domain)
            self.domainPins = (try? facade.listDomainPins()) ?? []
            if self.routeExplanation?.domain == domain {
                self.routeExplanation = try? facade.explainSmartRoute(domain: domain)
            }
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func refreshDomainPins() {
        guard let facade else { return }
        self.domainPins = (try? facade.listDomainPins()) ?? []
    }

    func auditModuleContent(name: String, rawContent: String, moduleId: String?) -> ModuleAuditReport? {
        guard let facade else { return nil }
        do {
            let report = try facade.auditModuleContent(
                name: name,
                rawContent: rawContent,
                moduleId: moduleId
            )
            self.lastError = nil
            return report
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    func lockModuleHash(moduleId: String) {
        guard let facade else { return }
        do {
            _ = try facade.lockModuleHash(moduleId: moduleId)
            self.verifyAllModulesIntegrity()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func verifyAllModulesIntegrity() {
        guard let facade else { return }
        self.moduleAudits = (try? facade.verifyAllModulesIntegrity()) ?? []
    }

    func loadAiConfig() {
        guard let facade else { return }
        self.aiConfig = try? facade.getAiConfig()
    }

    func saveAiConfig(baseUrl: String, model: String, apiKey: String?, redactCredentials: Bool) {
        guard let facade else { return }
        do {
            self.aiConfig = try facade.saveAiConfig(
                baseUrl: baseUrl,
                model: model,
                apiKey: apiKey,
                redactCredentials: redactCredentials
            )
            self.aiStatusBanner = "AI 模型配置已保存"
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func testAiConnection(baseUrl: String, model: String, apiKey: String?) {
        guard let facade else { return }
        self.isTestingAiConnection = true
        self.aiConnectionTest = nil
        let keyArg: String? = apiKey.flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
        Task.detached(priority: .userInitiated) {
            let result = try? facade.testAiConnection(
                baseUrl: baseUrl,
                model: model,
                apiKey: keyArg
            )
            await MainActor.run {
                self.isTestingAiConnection = false
                if let result {
                    self.aiConnectionTest = result
                } else {
                    self.aiConnectionTest = AiConnectionTestResult(
                        ok: false,
                        latencyMs: 0,
                        message: "测试请求失败"
                    )
                }
            }
        }
    }

    func proposeAiRuleEdit(instruction: String) {
        guard let facade else { return }
        self.isAiWorking = true
        self.aiStatusBanner = nil
        Task.detached { [facade] in
            do {
                let proposal = try facade.aiProposeRuleEdit(instruction: instruction)
                await MainActor.run {
                    self.aiRuleProposal = proposal
                    self.isAiWorking = false
                    self.lastError = nil
                }
            } catch {
                await MainActor.run {
                    self.isAiWorking = false
                    self.lastError = describeError(error)
                }
            }
        }
    }

    func applyAiRuleProposal(rules: [String]) {
        guard let facade else { return }
        do {
            let res = try facade.applyAiRuleProposal(addedRules: rules)
            self.canRollbackAiEdit = res.canRollback
            self.aiStatusBanner = "已应用 \(res.appliedCount) 条规则并热重载（Generation #\(res.generation)）"
            self.lastError = nil
            self.refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func rollbackLastAiEdit() {
        guard let facade else { return }
        do {
            let summary = try facade.rollbackLastAiEdit()
            self.canRollbackAiEdit = false
            self.aiStatusBanner = "已回滚上次 AI 变更（Generation #\(summary.generation)）"
            self.lastError = nil
            self.refreshViews()
        } catch {
            self.lastError = describeError(error)
        }
    }

    func diagnoseIssueWithAi(symptom: String, targetHost: String?) {
        guard let facade else { return }
        self.isAiWorking = true
        self.aiStatusBanner = nil
        let cleanHost = targetHost?.trimmingCharacters(in: .whitespacesAndNewlines)
        let optHost = (cleanHost?.isEmpty == false) ? cleanHost : nil
        Task.detached { [facade] in
            do {
                let report = try facade.aiDiagnoseIssue(symptom: symptom, targetHost: optHost)
                await MainActor.run {
                    self.aiDiagnosis = report
                    self.isAiWorking = false
                    self.lastError = nil
                }
            } catch {
                await MainActor.run {
                    self.isAiWorking = false
                    self.lastError = describeError(error)
                }
            }
        }
    }

    /// Saves the Tailscale settings. A non-empty `authKey` replaces the key
    /// saved in the Keychain; an empty one keeps it. True when saved.
    @discardableResult
    func saveTailscaleConfig(
        enabled: Bool,
        authKey: String,
        controlUrl: String,
        exitNode: String,
        alwaysDerp: Bool,
        useSubnets: Bool,
        deviceId: String
    ) -> Bool {
        guard let facade else { return false }
        do {
            try facade.saveTailscaleConfig(
                enabled: enabled,
                authKey: authKey,
                controlUrl: controlUrl,
                exitNode: exitNode,
                alwaysDerp: alwaysDerp,
                useSubnets: useSubnets,
                deviceId: deviceId
            )
            self.lastError = nil
            return true
        } catch {
            self.lastError = describeError(error)
            return false
        }
    }

    /// Older builds also kept the Tailscale key in App Group `UserDefaults`.
    /// The core moves the copy in `tailscale.conf` to the Keychain at init;
    /// once the Keychain has a key the `UserDefaults` copy goes too (F3).
    /// Otherwise the Tailscale page hands it over when it opens.
    private func dropLegacyTailscaleKeyIfMoved() {
        let defaults = UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier)
        guard defaults?.object(forKey: "ts_auth_key") != nil, hasTailscaleAuthKey() else { return }
        defaults?.removeObject(forKey: "ts_auth_key")
    }

    /// Whether a Tailscale auth key is saved (the key itself never comes back).
    func hasTailscaleAuthKey() -> Bool {
        guard let facade else { return false }
        return (try? facade.hasTailscaleAuthKey()) ?? false
    }

    func deleteTailscaleAuthKey() {
        guard let facade else { return }
        do {
            try facade.deleteTailscaleAuthKey()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func refreshTailscaleStatus() {
        guard let facade else { return }
        self.tailscaleStatus = try? facade.getTailscaleStatus()
    }

    // MARK: - M4.16 Fuse（引信·设备互联）

    func refreshFuseState() {
        guard let facade else { return }
        self.fuseSettings = (try? facade.getFuseSettings()) ?? self.fuseSettings
        if let live = try? facade.getFuseStatus() {
            self.fusePeers = live
        } else if let stored = try? facade.listFusePeers() {
            self.fusePeers = stored
        }
        updateFuseAutoSync()
    }

    // MARK: Fuse CloudKit auto signaling (M4.16 T14, Q54)
    //
    // Shell glue only: the record (incl. this device's public endpoints from the
    // data plane) is built and verified in Rust. Here we decide when to move it.
    // Host (Mac): read peers every 15 s so a phone that switched to 5G is seen
    // quickly; Client (iPhone): every 60 s while the app is open. Both publish on
    // tunnel start, network change and at least every 10 minutes.

    private static let fuseHostPollSeconds: UInt64 = 15
    private static let fuseClientPollSeconds: UInt64 = 60
    private static let fuseRepublishSeconds: TimeInterval = 600

    private func updateFuseAutoSync() {
        let shouldRun = FuseCloudSync.isCloudKitEnabled && fuseSettings?.enabled == true
        if shouldRun {
            startFusePathMonitorIfNeeded()
            if fuseAutoSyncTask == nil {
                fuseAutoSyncTask = Task { @MainActor [weak self] in
                    while !Task.isCancelled {
                        guard let self else { return }
                        await self.fuseCloudRound()
                        let wait = self.fuseSettings?.role == .host
                            ? Self.fuseHostPollSeconds
                            : Self.fuseClientPollSeconds
                        try? await Task.sleep(nanoseconds: wait * 1_000_000_000)
                    }
                }
            }
        } else {
            fuseAutoSyncTask?.cancel()
            fuseAutoSyncTask = nil
            fusePathMonitor?.cancel()
            fusePathMonitor = nil
        }
    }

    private func startFusePathMonitorIfNeeded() {
        guard fusePathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        var first = true
        monitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor [weak self] in
                // The first callback reports the current path, not a change.
                if first { first = false; return }
                self?.kickFuseAutoSync(publish: true, after: 3)
            }
        }
        monitor.start(queue: DispatchQueue(label: "com.X7C6U5RBVY.bombx.fuse-path"))
        fusePathMonitor = monitor
    }

    /// Runs one signaling round soon, outside the regular poll cadence.
    private func kickFuseAutoSync(publish: Bool, after seconds: UInt64) {
        guard FuseCloudSync.isCloudKitEnabled, fuseSettings?.enabled == true else { return }
        if publish { fusePublishPending = true }
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            await self?.fuseCloudRound()
        }
    }

    private static func fuseRecordHasWanEndpoints(_ record: String) -> Bool {
        guard let data = record.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let wan = object["wan_endpoints"] as? [Any]
        else { return false }
        return !wan.isEmpty
    }

    private func fuseCloudRound() async {
        guard let facade, fuseSettings?.enabled == true, !isSyncingFuse else { return }
        let deviceId = fuseSettings?.deviceId ?? ""
        let due = fusePublishPending
            || fuseLastPublishAt.map { Date().timeIntervalSince($0) >= Self.fuseRepublishSeconds } ?? true
        if due, !deviceId.isEmpty {
            let port = fuseSettings?.listenPort ?? 51821
            let lan = FuseCloudSync.discoverLocalLanEndpoints(port: port == 0 ? 51821 : port)
            // Empty WAN list: Rust fills it from the tunnel's STUN endpoints.
            if let record = try? facade.exportFuseSignalingRecord(lanEndpoints: lan, wanEndpoints: []),
               case .success = await FuseCloudSync.publishRecord(deviceId: deviceId, payloadJson: record)
            {
                fuseLastPublishAt = Date()
                // No public address yet (tunnel just started, STUN still
                // running): publish again on the next poll instead of
                // waiting for the 10-minute republish.
                fusePublishPending = !Self.fuseRecordHasWanEndpoints(record)
            }
        }
        // Known peers by record ID (works without a CloudKit index), plus the
        // query for devices not paired yet (needs the recordName index).
        var records: [String] = []
        let peerIds = fusePeers.map(\.deviceId)
        if case .success(let byId) = await FuseCloudSync.fetchRecords(deviceIds: peerIds) {
            records.append(contentsOf: byId)
        }
        if case .success(let all) = await FuseCloudSync.fetchAllRecords() {
            records.append(contentsOf: all.filter { !records.contains($0) })
        }
        if !records.isEmpty,
           let merged = try? facade.importFuseSignalingRecords(recordsJson: records)
        {
            if let live = try? facade.getFuseStatus() {
                self.fusePeers = live
            } else {
                self.fusePeers = merged
            }
        }
    }

    @discardableResult
    func saveFuseSettings(
        enabled: Bool,
        displayName: String,
        role: FuseDeviceRole,
        listenPort: UInt16,
        allowLanAccess: Bool,
        allowExitNode: Bool,
        lanCidrs: [String],
        defaultRelayGroup: String?
    ) -> FuseSettingsInfo? {
        guard let facade else { return nil }
        do {
            let updated = try facade.saveFuseSettings(
                enabled: enabled,
                displayName: displayName,
                role: role,
                listenPort: listenPort,
                allowLanAccess: allowLanAccess,
                allowExitNode: allowExitNode,
                lanCidrs: lanCidrs,
                defaultRelayGroup: defaultRelayGroup
            )
            self.fuseSettings = updated
            self.lastError = nil
            return updated
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    @discardableResult
    func rotateFuseKeypair() -> FuseSettingsInfo? {
        guard let facade else { return nil }
        do {
            let updated = try facade.rotateFuseKeypair()
            self.fuseSettings = updated
            self.lastError = nil
            self.toastMessage = "已轮换本机引信密钥"
            return updated
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    @discardableResult
    func pingFusePeer(deviceId: String) -> FusePingResult? {
        guard let facade else { return nil }
        do {
            let res = try facade.pingFusePeer(deviceId: deviceId)
            self.refreshFuseState()
            self.lastError = nil
            return res
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    func setFusePeerRelayGroup(deviceId: String, relayGroup: String?) {
        guard let facade else { return }
        do {
            _ = try facade.setFusePeerRelayGroup(deviceId: deviceId, relayGroup: relayGroup)
            self.refreshFuseState()
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func removeFusePeer(deviceId: String) {
        guard let facade else { return }
        do {
            _ = try facade.removeFusePeer(deviceId: deviceId)
            self.refreshFuseState()
            self.lastError = nil
            self.toastMessage = "已移除并吊销设备授权"
        } catch {
            self.lastError = describeError(error)
        }
    }

    func exportFuseQrUri() -> String? {
        guard let facade else { return nil }
        let port = self.fuseSettings?.listenPort ?? 51821
        let endpoints = FuseCloudSync.discoverLocalLanEndpoints(port: port == 0 ? 51821 : port)
        do {
            let uri = try facade.exportFuseQrUri(endpoints: endpoints)
            self.lastError = nil
            return uri
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    @discardableResult
    func importFuseQrUri(_ uri: String) -> FusePeerInfo? {
        guard let facade else { return nil }
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        do {
            let peer = try facade.importFuseQrUri(uri: trimmed)
            self.refreshFuseState()
            self.lastError = nil
            self.toastMessage = "已配对引信设备「\(peer.displayName)」"
            return peer
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    @discardableResult
    func addFuseQuickRule(
        deviceId: String,
        matchKind: RuleMatchKind,
        pattern: String
    ) -> String? {
        guard let facade else { return nil }
        do {
            let id = try facade.addFuseQuickRule(
                deviceId: deviceId,
                matchKind: matchKind,
                pattern: pattern
            )
            self.refreshViews()
            self.lastError = nil
            self.toastMessage = "已添加引信分流规则：\(pattern)"
            return id
        } catch {
            self.lastError = describeError(error)
            return nil
        }
    }

    func syncFuseWithCloudKit() {
        guard let facade, !isSyncingFuse else { return }
        isSyncingFuse = true
        fuseSyncMessage = nil
        let port = self.fuseSettings?.listenPort ?? 51821
        let lanEndpoints = FuseCloudSync.discoverLocalLanEndpoints(port: port == 0 ? 51821 : port)
        let shouldPublish = self.fuseSettings?.enabled == true
        let deviceId = self.fuseSettings?.deviceId ?? ""
        let localRecord: String? = shouldPublish
            ? (try? facade.exportFuseSignalingRecord(lanEndpoints: lanEndpoints, wanEndpoints: []))
            : nil

        Task {
            defer {
                Task { @MainActor in
                    self.isSyncingFuse = false
                }
            }
            if let localRecord, !deviceId.isEmpty {
                if case .failure(let err) = await FuseCloudSync.publishRecord(
                    deviceId: deviceId,
                    payloadJson: localRecord
                ) {
                    await MainActor.run {
                        self.fuseSyncMessage = err.localizedDescriptionZh
                    }
                    return
                }
            }
            // Paired devices by record ID (needs no CloudKit index), plus the
            // query that finds unpaired devices once the recordName index exists.
            let peerIds = await MainActor.run { self.fusePeers.map(\.deviceId) }
            var records: [String] = []
            var byIdFailure: FuseCloudSyncError?
            switch await FuseCloudSync.fetchRecords(deviceIds: peerIds) {
            case .success(let byId): records.append(contentsOf: byId)
            case .failure(let err): byIdFailure = err
            }
            var queryFailed = false
            switch await FuseCloudSync.fetchAllRecords() {
            case .success(let all): records.append(contentsOf: all.filter { !records.contains($0) })
            case .failure: queryFailed = true
            }
            let failure = byIdFailure
            let onlyById = queryFailed && failure == nil
            let nothingWorked = queryFailed && (failure != nil || peerIds.isEmpty)
            await MainActor.run {
                if nothingWorked {
                    self.fuseSyncMessage = failure?.localizedDescriptionZh
                        ?? "还没有配对的设备：先扫码配对一次，之后会自动同步。"
                    return
                }
                do {
                    let merged = try facade.importFuseSignalingRecords(recordsJson: records)
                    self.fusePeers = (try? facade.getFuseStatus()) ?? merged
                    self.fuseSyncMessage = onlyById
                        ? "已同步已配对的 \(merged.count) 台设备（新设备请扫码配对）"
                        : "云同步完成（\(merged.count) 台设备）"
                    self.lastError = nil
                } catch {
                    self.fuseSyncMessage = "同步解析失败：\(describeError(error))"
                }
            }
        }
    }

    func toggleTunnel() {
        Task {
            await loadTunnelManager()
            guard let mgr = tunnelManager else { return }
            if isConnected {
                mgr.connection.stopVPNTunnel()
                self.isConnected = false
                self.statusText = "Disconnected"
            } else {
                // Ensure the latest merged nodes + active .conf rules + routing mode are
                // published to shared/current before starting PacketTunnel.
                let candidates: [String?] = [
                    self.activeProfileId,
                    self.subscriptions.first(where: { $0.nodeCount > 0 })?.profileId,
                    self.subscriptions.first?.profileId,
                    self.configFiles.first(where: { $0.isActive })?.profileId,
                    self.configFiles.first?.profileId,
                ]
                if let facade, let pid = candidates.compactMap({ $0 }).first {
                    let _ = try? facade.compileAndActivate(profileId: pid)
                }
                do {
                    // iOS disables BombX's VPN profile whenever another VPN app (e.g. Shadowrocket)
                    // is activated. Re-enable and reload preferences before starting to prevent
                    // NEVPNErrorDomain error 2 (configurationDisabled).
                    if !mgr.isEnabled {
                        mgr.isEnabled = true
                        try await mgr.saveToPreferences()
                        try await mgr.loadFromPreferences()
                    }
                    try mgr.connection.startVPNTunnel()
                    self.lastError = nil
                    self.isConnected = true
                    self.statusText = "Connected"
                    subscribeTelemetryIfNeeded()
                } catch {
                    self.isConnected = false
                    self.statusText = "Disconnected"
                    self.lastError = "Tunnel start failed: \(error.localizedDescription)"
                }
            }
        }
    }

    // MARK: - Widgets, Control Center and Live Activity

    private var lastWidgetConnected: Bool? = nil

    private var modeLabel: String {
        switch routingMode {
        case .global: return "全局代理"
        case .direct: return "全部直连"
        default: return "规则"
        }
    }

    private var activeNodeDisplayName: String {
        guard let id = activeNodeId else { return "未选择节点" }
        return nodes.first(where: { $0.id == id })?.name ?? "未选择节点"
    }

    /// Writes what the widgets show into the App Group and reloads them when
    /// it changed; starts, updates or ends the Live Activity.
    func publishWidgetState() {
        let today = dailyTraffic.max(by: { $0.dayKey < $1.dayKey })
        let snap = WidgetSnapshot(
            nodeName: activeNodeDisplayName,
            modeLabel: modeLabel,
            todayUploadBytes: today?.uploadBytes ?? 0,
            todayDownloadBytes: today?.downloadBytes ?? 0,
            updatedAt: Date()
        )
        let changed = snap.save() || lastWidgetConnected != isConnected
        lastWidgetConnected = isConnected
        #if canImport(WidgetKit)
        if changed {
            WidgetCenter.shared.reloadAllTimelines()
            #if os(iOS)
            if #available(iOS 18.0, *) { ControlCenter.shared.reloadAllControls() }
            #endif
        }
        #endif
        updateLiveActivity()
    }

    func setLiveActivityEnabled(_ on: Bool) {
        liveActivityEnabled = on
        UserDefaults.standard.set(on, forKey: "live_activity_enabled")
        updateLiveActivity()
    }

    private func updateLiveActivity() {
        #if canImport(ActivityKit) && os(iOS)
        guard #available(iOS 16.2, *) else { return }
        let running = Activity<BombXLiveActivityAttributes>.activities
        guard liveActivityEnabled, isConnected, statusText == "Connected" else {
            for a in running {
                Task { await a.end(nil, dismissalPolicy: .immediate) }
            }
            return
        }
        let state = BombXLiveActivityAttributes.ContentState(
            isConnected: true,
            nodeName: activeNodeDisplayName,
            modeLabel: modeLabel,
            connectedSince: connectedSince ?? Date()
        )
        if let a = running.first {
            if a.content.state != state {
                Task { await a.update(ActivityContent(state: state, staleDate: nil)) }
            }
        } else if ActivityAuthorizationInfo().areActivitiesEnabled {
            _ = try? Activity.request(
                attributes: BombXLiveActivityAttributes(profileName: AetherSharedConstants.appName),
                content: ActivityContent(state: state, staleDate: nil)
            )
        }
        #endif
    }

    private func syncTunnelStatus() {
        defer { publishWidgetState() }
        guard let mgr = tunnelManager else { return }
        switch mgr.connection.status {
        case .connected:
            self.isConnected = true
            self.statusText = "Connected"
            self.connectedSince = mgr.connection.connectedDate ?? self.connectedSince ?? Date()
        case .connecting, .reasserting:
            self.isConnected = true
            self.statusText = "Connecting"
        case .disconnecting:
            self.isConnected = false
            self.statusText = "Disconnecting"
        case .disconnected, .invalid:
            self.isConnected = false
            self.statusText = "Disconnected"
            self.connectedSince = nil
        @unknown default:
            break
        }
    }

    private func loadTunnelManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                self.tunnelManager = existing
                syncTunnelStatus()
            } else {
                let mgr = NETunnelProviderManager()
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = AetherSharedConstants.packetTunnelBundleIdentifier
                proto.serverAddress = "BombX Local Tunnel"
                mgr.protocolConfiguration = proto
                mgr.localizedDescription = AetherSharedConstants.appName
                mgr.isEnabled = true
                try await mgr.saveToPreferences()
                try await mgr.loadFromPreferences()
                self.tunnelManager = mgr
                syncTunnelStatus()
            }
        } catch {
            self.lastError = describeError(error)
        }
    }

    private func subscribeTelemetryIfNeeded() {
        guard telemetryToken == nil, let facade else { return }
        telemetryEpoch &+= 1
        let sink = SwiftTelemetrySink(viewModel: self, epoch: telemetryEpoch)
        if let token = try? facade.subscribeTelemetry(sink: sink) {
            self.telemetryToken = token
        }
    }

    /// The telemetry stream closed (often because the app subscribed before
    /// the tunnel's IPC was listening). That says nothing about the VPN, so the
    /// status comes from Network Extension; while the tunnel is up and the app
    /// is in front, subscribe again with a growing wait (2 s up to 30 s).
    fileprivate func telemetryDropped(epoch: UInt64) {
        guard epoch == telemetryEpoch else { return }
        if let token = telemetryToken, let facade {
            let _ = try? facade.unsubscribeTelemetry(token: token)
        }
        telemetryToken = nil
        syncTunnelStatus()
        guard !telemetryRetryScheduled else { return }
        telemetryRetryScheduled = true
        let delay = telemetryRetryDelay
        telemetryRetryDelay = min(telemetryRetryDelay * 2, 30)
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: delay * 1_000_000_000)
            guard let self else { return }
            self.telemetryRetryScheduled = false
            guard self.sceneIsActive,
                  self.tunnelManager?.connection.status == .connected else { return }
            self.subscribeTelemetryIfNeeded()
        }
    }

    private func unsubscribeTelemetryIfNeeded() {
        guard let token = telemetryToken, let facade else { return }
        let _ = try? facade.unsubscribeTelemetry(token: token)
        self.telemetryToken = nil
    }

    fileprivate func receiveTick(_ tick: TrafficTick) {
        self.telemetryRetryDelay = 2
        self.latestTick = tick
        if tick.memoryFootprintBytes > self.peakTunnelMemoryBytes {
            self.peakTunnelMemoryBytes = tick.memoryFootprintBytes
        }
        self.downloadHistory.append(tick.downloadBps)
        if self.downloadHistory.count > 30 {
            self.downloadHistory.removeFirst(self.downloadHistory.count - 30)
        }
    }

    fileprivate func receiveConnections(_ events: [ConnectionSummary]) {
        for ev in events {
            if let idx = self.recentConnections.firstIndex(where: { $0.connId == ev.connId }) {
                self.recentConnections[idx] = ev
            } else {
                self.recentConnections.insert(ev, at: 0)
            }
        }
        if self.recentConnections.count > 200 {
            self.recentConnections.removeLast(self.recentConnections.count - 200)
        }
    }

    fileprivate func receiveMemoryWarning(level: MemoryPressureLevel, bytes: UInt64) {
        let mib = Double(bytes) / (1024.0 * 1024.0)
        self.memoryWarning = String(format: "Tunnel memory %@ (%.1f MiB)", "\(level)", mib)
    }

    // MARK: - M4.15 T13 Scripts

    func loadScripts() {
        guard let facade else { return }
        if let list = try? facade.listScripts() {
            self.scripts = list
        }
    }

    func setScriptEnabled(name: String, enabled: Bool) {
        guard let facade else { return }
        do {
            _ = try facade.setScriptEnabled(scriptName: name, enabled: enabled)
            self.scripts = (try? facade.listScripts()) ?? self.scripts
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func setScriptArgument(name: String, argument: String) {
        guard let facade else { return }
        let trimmed = argument.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            _ = try facade.setScriptArgument(scriptName: name, argument: trimmed.isEmpty ? nil : trimmed)
            self.scripts = (try? facade.listScripts()) ?? self.scripts
            self.toastMessage = "已保存脚本参数"
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func refreshScripts() {
        guard let facade else { return }
        let f = facade
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.refreshScripts() }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let list):
                    self.scripts = list
                    self.toastMessage = "脚本已刷新（\(list.count) 个）"
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func testScript(input: ScriptTestInput) {
        guard let facade else { return }
        let f = facade
        nonisolated(unsafe) let req = input
        self.isRunningScript = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.testScript(input: req) }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isRunningScript = false
                switch result {
                case .success(let run):
                    self.lastScriptRun = run
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func runScriptNow(name: String) {
        guard let facade else { return }
        let f = facade
        self.isRunningScript = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.runScriptNow(scriptName: name) }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isRunningScript = false
                switch result {
                case .success(let run):
                    self.lastScriptRun = run
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func loadScriptStoreKeys() {
        guard let facade else { return }
        let f = facade
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.listScriptStoreKeys(scriptName: nil) }
            DispatchQueue.main.async {
                guard let self else { return }
                if case .success(let keys) = result {
                    self.scriptStoreKeys = keys
                }
            }
        }
    }

    func clearScriptStore(scriptName: String?) {
        guard let facade else { return }
        let f = facade
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.clearScriptStore(scriptName: scriptName) }
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .success:
                    self.toastMessage = scriptName.map { "已清空「\($0)」存储" } ?? "已清空全部脚本存储"
                    self.loadScriptStoreKeys()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    // MARK: - M4.15 T17 Modules & Embedded CA

    func installModuleText(name: String, content: String, sourceUrl: String?) {
        guard let facade else { return }
        let f = facade
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try f.installModuleText(name: name, content: content, sourceUrl: sourceUrl)
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let mod):
                    self.toastMessage = "已安装模块「\(mod.name)」"
                    self.refreshViews()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func installModuleFromUrl(url: String, name: String?) {
        guard let facade else { return }
        let f = facade
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try f.installModuleFromUrl(url: url, name: name)
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let mod):
                    self.toastMessage = "已安装远程模块「\(mod.name)」"
                    self.refreshViews()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func loadModuleDetail(id: String) {
        guard let facade else { return }
        let f = facade
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.moduleDetail(id: id) }
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .success(let detail):
                    self.selectedModuleDetail = detail
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func setModuleArguments(id: String, arguments: [ModuleArgumentValue]) {
        guard let facade else { return }
        let f = facade
        nonisolated(unsafe) let args = arguments
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.setModuleArguments(id: id, arguments: args) }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let detail):
                    self.selectedModuleDetail = detail
                    self.toastMessage = "已保存模块参数"
                    self.refreshViews()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func updateModule(id: String) {
        guard let facade else { return }
        let f = facade
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.updateModule(id: id) }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let out):
                    self.lastModuleUpdateOutcomes = [out]
                    self.toastMessage = "\(out.name)：\(out.detail)"
                    self.refreshViews()
                    self.loadModuleDetail(id: id)
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func updateAllModules() {
        guard let facade else { return }
        let f = facade
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.updateAllModules() }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let outs):
                    self.lastModuleUpdateOutcomes = outs
                    let pending = outs.filter { $0.status == "pending" }.count
                    self.toastMessage = pending > 0
                        ? "更新检查完成，\(pending) 个模块需安全确认"
                        : "已检查 \(outs.count) 个远程模块"
                    self.refreshViews()
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }

    func moveModule(id: String, toIndex: UInt32) {
        guard let facade else { return }
        do {
            self.modules = try facade.moveModule(id: id, toIndex: toIndex)
            self.lastError = nil
        } catch {
            self.lastError = describeError(error)
        }
    }

    func importConfigEmbeddedCa(profileId: String) {
        guard let facade else { return }
        let f = facade
        self.isBusy = true
        self.lastError = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try f.importConfigEmbeddedCa(profileId: profileId) }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .success(let ca):
                    self.toastMessage = "已导入 CA「\(ca.commonName)」到钥匙串并抹除配置私钥"
                    self.lastImportReport = nil
                case .failure(let err):
                    self.lastError = describeError(err)
                }
            }
        }
    }
}

private final class SwiftTelemetrySink: TelemetrySink, @unchecked Sendable {
    private weak var viewModel: AetherViewModel?
    private let epoch: UInt64

    init(viewModel: AetherViewModel, epoch: UInt64) {
        self.viewModel = viewModel
        self.epoch = epoch
    }

    func onTrafficTick(tick: TrafficTick) {
        Task { @MainActor [weak self] in
            self?.viewModel?.receiveTick(tick)
        }
    }

    func onConnections(events: [ConnectionSummary]) {
        Task { @MainActor [weak self] in
            self?.viewModel?.receiveConnections(events)
        }
    }

    func onMemoryWarning(level: MemoryPressureLevel, footprintBytes: UInt64) {
        Task { @MainActor [weak self] in
            self?.viewModel?.receiveMemoryWarning(level: level, bytes: footprintBytes)
        }
    }

    func onDisconnected(reason: String) {
        let epoch = self.epoch
        Task { @MainActor [weak self] in
            self?.viewModel?.telemetryDropped(epoch: epoch)
        }
    }
}

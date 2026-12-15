import Foundation
import NetworkExtension
import SwiftUI
import AetherKit

/// Thin SwiftUI view model delegating all business logic to Rust `ControlPlaneFacade`
/// (SPEC §3: Core-heavy, shell-thin).
@MainActor
final class AetherViewModel: ObservableObject {
    @Published var isConnected: Bool = false
    @Published var statusText: String = "Disconnected"
    @Published var activeProfileId: String? = nil
    @Published var groups: [GroupView] = []
    @Published var nodes: [NodeView] = []
    @Published var recentConnections: [ConnectionSummary] = []
    @Published var latestTick: TrafficTick? = nil
    @Published var downloadHistory: [UInt64] = []
    @Published var memoryWarning: String? = nil
    @Published var lastError: String? = nil
    @Published var diagnosticsText: String? = nil

    private var facade: ControlPlaneFacade?
    private var telemetryToken: UInt64?
    private var tunnelManager: NETunnelProviderManager?

    init() {
        initializeFacade()
        Task { await loadTunnelManager() }
    }

    private func initializeFacade() {
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.temporaryDirectory
        let dataDir = appSupport.appendingPathComponent("BombXData", isDirectory: true)
        let sharedDir = fm.containerURL(forSecurityApplicationGroupIdentifier: AetherSharedConstants.appGroupIdentifier)
            ?? appSupport.appendingPathComponent("BombXShared", isDirectory: true)
        let ipcPath = sharedDir.appendingPathComponent("ipc.sock").path

        do {
            try fm.createDirectory(at: dataDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: sharedDir, withIntermediateDirectories: true)
            self.facade = try ControlPlaneFacade.`init`(
                dataDir: dataDir.path,
                sharedDir: sharedDir.path,
                ipcEndpoint: ipcPath
            )
            refreshViews()
        } catch {
            self.lastError = "Init failed: \(error.localizedDescription)"
        }
    }

    func handleScenePhase(_ phase: ScenePhase) {
        switch phase {
        case .active:
            subscribeTelemetryIfNeeded()
            refreshViews()
        case .background:
            unsubscribeTelemetryIfNeeded()
        default:
            break
        }
    }

    func refreshViews() {
        guard let facade else { return }
        do {
            self.groups = try facade.listGroups()
            self.nodes = try facade.listNodes(groupId: nil)
        } catch {
            self.lastError = error.localizedDescription
        }
    }

    func importSubscription(rawContent: String, sourceUrl: String?) {
        guard let facade else { return }
        do {
            let report = try facade.importSubscription(rawContent: rawContent, sourceUrl: sourceUrl)
            self.activeProfileId = report.profileId
            let _ = try facade.compileAndActivate(profileId: report.profileId)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = error.localizedDescription
        }
    }

    func selectNode(groupId: String, nodeId: String) {
        guard let facade else { return }
        do {
            try facade.selectNode(groupId: groupId, nodeId: nodeId)
            self.lastError = nil
            refreshViews()
        } catch {
            self.lastError = error.localizedDescription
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
            self.lastError = error.localizedDescription
        }
    }

    func createRuleFromConnection(connId: UInt64, matchKind: RuleMatchKind, action: RuleAction) {
        guard let facade else { return }
        do {
            let _ = try facade.createRuleFromConnection(connId: connId, matchKind: matchKind, action: action)
            self.lastError = nil
        } catch {
            self.lastError = error.localizedDescription
        }
    }

    func triggerHealthProbe(groupId: String? = nil) {
        guard let facade else { return }
        do {
            try facade.triggerHealthProbe(groupId: groupId)
        } catch {
            self.lastError = error.localizedDescription
        }
    }

    func exportDiagnostics() {
        guard let facade else { return }
        do {
            self.diagnosticsText = try facade.exportRedactedDiagnostics()
            self.lastError = nil
        } catch {
            self.lastError = error.localizedDescription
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
                do {
                    try mgr.connection.startVPNTunnel()
                    self.isConnected = true
                    self.statusText = "Connected"
                    subscribeTelemetryIfNeeded()
                } catch {
                    self.lastError = "Tunnel start failed: \(error.localizedDescription)"
                }
            }
        }
    }

    private func loadTunnelManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                self.tunnelManager = existing
                self.isConnected = existing.connection.status == .connected
                self.statusText = isConnected ? "Connected" : "Disconnected"
            } else {
                let mgr = NETunnelProviderManager()
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = AetherSharedConstants.packetTunnelBundleIdentifier
                proto.serverAddress = "BombX Local Tunnel"
                mgr.protocolConfiguration = proto
                mgr.localizedDescription = AetherSharedConstants.appName
                mgr.isEnabled = true
                try await mgr.saveToPreferences()
                self.tunnelManager = mgr
            }
        } catch {
            self.lastError = error.localizedDescription
        }
    }

    private func subscribeTelemetryIfNeeded() {
        guard telemetryToken == nil, let facade else { return }
        let sink = SwiftTelemetrySink(viewModel: self)
        if let token = try? facade.subscribeTelemetry(sink: sink) {
            self.telemetryToken = token
        }
    }

    private func unsubscribeTelemetryIfNeeded() {
        guard let token = telemetryToken, let facade else { return }
        let _ = try? facade.unsubscribeTelemetry(token: token)
        self.telemetryToken = nil
    }

    fileprivate func receiveTick(_ tick: TrafficTick) {
        self.latestTick = tick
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
}

private final class SwiftTelemetrySink: TelemetrySink, @unchecked Sendable {
    private weak var viewModel: AetherViewModel?

    init(viewModel: AetherViewModel) {
        self.viewModel = viewModel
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
        Task { @MainActor [weak self] in
            self?.viewModel?.statusText = "Disconnected (\(reason))"
            self?.viewModel?.isConnected = false
        }
    }
}

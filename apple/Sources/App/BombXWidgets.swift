import Foundation
import AetherKit

#if canImport(ActivityKit) && os(iOS)
import ActivityKit

/// Live Activity / Dynamic Island attributes for real-time tunnel telemetry (iOS 16.1+).
@available(iOS 16.1, *)
public struct BombXLiveActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable {
        public var isConnected: Bool
        public var activeNodeName: String
        public var healthScore: UInt8
        public var downloadBps: UInt64
        public var uploadBps: UInt64

        public init(
            isConnected: Bool,
            activeNodeName: String,
            healthScore: UInt8,
            downloadBps: UInt64,
            uploadBps: UInt64
        ) {
            self.isConnected = isConnected
            self.activeNodeName = activeNodeName
            self.healthScore = healthScore
            self.downloadBps = downloadBps
            self.uploadBps = uploadBps
        }
    }

    public var profileName: String
    public init(profileName: String) {
        self.profileName = profileName
    }
}
#endif

#if canImport(AppIntents) && os(iOS)
import AppIntents
import NetworkExtension

/// Control Center toggle intent progressively enabled on iOS 18+ (OPEN_QUESTIONS Q11).
@available(iOS 18.0, *)
struct ToggleBombXTunnelIntent: SetValueIntent {
    static var title: LocalizedStringResource = "Toggle BombX Tunnel"

    @Parameter(title: "Connected")
    var value: Bool

    func perform() async throws -> some IntentResult {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        guard let mgr = managers.first else { return .result() }
        if value {
            try mgr.connection.startVPNTunnel()
        } else {
            mgr.connection.stopVPNTunnel()
        }
        return .result()
    }
}
#endif

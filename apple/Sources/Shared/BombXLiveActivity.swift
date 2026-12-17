import Foundation

#if canImport(ActivityKit) && os(iOS)
import ActivityKit

/// Live Activity / Dynamic Island state (shared by the app, which starts and
/// updates it, and the widget extension, which draws it). Off by default.
@available(iOS 16.1, *)
public struct BombXLiveActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable {
        public var isConnected: Bool
        public var nodeName: String
        public var modeLabel: String
        public var connectedSince: Date

        public init(isConnected: Bool, nodeName: String, modeLabel: String, connectedSince: Date) {
            self.isConnected = isConnected
            self.nodeName = nodeName
            self.modeLabel = modeLabel
            self.connectedSince = connectedSince
        }
    }

    public var profileName: String
    public init(profileName: String) {
        self.profileName = profileName
    }
}
#endif

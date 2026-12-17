import Foundation

/// What the widgets show, written by the app into the shared App Group and
/// read by the widget extension (which links no Rust core). Display only.
public struct WidgetSnapshot: Codable, Equatable {
    public var nodeName: String
    public var modeLabel: String
    public var todayUploadBytes: UInt64
    public var todayDownloadBytes: UInt64
    public var updatedAt: Date

    public init(nodeName: String, modeLabel: String, todayUploadBytes: UInt64, todayDownloadBytes: UInt64, updatedAt: Date) {
        self.nodeName = nodeName
        self.modeLabel = modeLabel
        self.todayUploadBytes = todayUploadBytes
        self.todayDownloadBytes = todayDownloadBytes
        self.updatedAt = updatedAt
    }

    public static let empty = WidgetSnapshot(nodeName: "未选择节点", modeLabel: "规则", todayUploadBytes: 0, todayDownloadBytes: 0, updatedAt: .distantPast)

    private static let key = "widget_snapshot_v1"
    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: "group.com.X7C6U5RBVY.bombx.shared")
    }

    public static func load() -> WidgetSnapshot {
        guard let data = defaults?.data(forKey: key),
              let snap = try? JSONDecoder().decode(WidgetSnapshot.self, from: data)
        else { return .empty }
        return snap
    }

    /// Saves and reports whether anything changed.
    @discardableResult
    public func save() -> Bool {
        var old = Self.load()
        old.updatedAt = updatedAt
        guard old != self || Self.defaults?.data(forKey: Self.key) == nil,
              let data = try? JSONEncoder().encode(self)
        else { return false }
        Self.defaults?.set(data, forKey: Self.key)
        return true
    }

    public static func formatBytes(_ b: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: b), countStyle: .binary)
    }
}

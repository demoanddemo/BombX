import Foundation

#if canImport(AppIntents) && os(iOS)
import AppIntents
import NetworkExtension
#if canImport(WidgetKit)
import WidgetKit
#endif

/// Starts / stops the tunnel with the configuration the app last compiled,
/// without opening the app. Shared by the app (Shortcuts, Siri) and the
/// widget extension (Control Center, widgets).
enum TunnelControl {
    static func manager() async throws -> NETunnelProviderManager? {
        try await NETunnelProviderManager.loadAllFromPreferences().first
    }

    static func isOn() async -> Bool {
        guard let mgr = try? await manager() else { return false }
        switch mgr.connection.status {
        case .connected, .connecting, .reasserting: return true
        default: return false
        }
    }

    static func set(_ on: Bool) async throws {
        guard let mgr = try await manager() else {
            throw TunnelIntentError.notSetUp
        }
        if on {
            if !mgr.isEnabled {
                mgr.isEnabled = true
                try await mgr.saveToPreferences()
                try await mgr.loadFromPreferences()
            }
            try mgr.connection.startVPNTunnel()
        } else {
            mgr.connection.stopVPNTunnel()
        }
        #if canImport(WidgetKit)
        WidgetCenter.shared.reloadAllTimelines()
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadAllControls()
        }
        #endif
    }
}

enum TunnelIntentError: Error, CustomLocalizedStringResourceConvertible {
    case notSetUp
    var localizedStringResource: LocalizedStringResource {
        switch self {
        case .notSetUp: return "请先打开 BombX 连接一次，允许添加 VPN 配置。"
        }
    }
}

/// Control Center / Lock Screen toggle (iOS 18+).
@available(iOS 18.0, *)
struct ToggleBombXTunnelIntent: SetValueIntent {
    static let title: LocalizedStringResource = "开关 BombX"

    @Parameter(title: "已连接")
    var value: Bool

    func perform() async throws -> some IntentResult {
        try await TunnelControl.set(value)
        return .result()
    }
}

@available(iOS 16.0, *)
struct ConnectBombXIntent: AppIntent {
    static let title: LocalizedStringResource = "连接 BombX"
    static let description = IntentDescription("用上次的配置连接 BombX，不打开 App。")

    func perform() async throws -> some IntentResult & ProvidesDialog {
        try await TunnelControl.set(true)
        return .result(dialog: "BombX 正在连接")
    }
}

@available(iOS 16.0, *)
struct DisconnectBombXIntent: AppIntent {
    static let title: LocalizedStringResource = "断开 BombX"

    func perform() async throws -> some IntentResult & ProvidesDialog {
        try await TunnelControl.set(false)
        return .result(dialog: "BombX 已断开")
    }
}

@available(iOS 16.0, *)
struct ToggleBombXIntent: AppIntent {
    static let title: LocalizedStringResource = "切换 BombX 连接"

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let on = await TunnelControl.isOn()
        try await TunnelControl.set(!on)
        return .result(dialog: on ? "BombX 已断开" : "BombX 正在连接")
    }
}
#endif

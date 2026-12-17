import Foundation

/// In-app deep links shared by the `bombx://` URL scheme and the App
/// Shortcuts that need the app (mode switch, smart select).
extension Notification.Name {
    static let bombxDeepLink = Notification.Name("bombx.deeplink")
}

#if canImport(AppIntents) && os(iOS)
import AppIntents

@available(iOS 16.0, *)
enum BombXRoutingModeEntity: String, AppEnum {
    case rule, global, direct

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "路由模式"
    static let caseDisplayRepresentations: [BombXRoutingModeEntity: DisplayRepresentation] = [
        .rule: "规则",
        .global: "全局代理",
        .direct: "全部直连",
    ]
}

@available(iOS 16.0, *)
struct SetBombXModeIntent: AppIntent {
    static let title: LocalizedStringResource = "切换 BombX 路由模式"
    static let openAppWhenRun = true

    @Parameter(title: "模式", default: .rule)
    var mode: BombXRoutingModeEntity

    @MainActor
    func perform() async throws -> some IntentResult {
        NotificationCenter.default.post(name: .bombxDeepLink, object: URL(string: "bombx://route?mode=\(mode.rawValue)"))
        return .result()
    }
}

@available(iOS 16.0, *)
struct SmartSelectBombXIntent: AppIntent {
    static let title: LocalizedStringResource = "BombX 智能选优"
    static let description = IntentDescription("测速后切到最快的节点。")
    static let openAppWhenRun = true

    @MainActor
    func perform() async throws -> some IntentResult {
        NotificationCenter.default.post(name: .bombxDeepLink, object: URL(string: "bombx://smart-select"))
        return .result()
    }
}

@available(iOS 16.0, *)
struct BombXShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ConnectBombXIntent(),
            phrases: ["连接 \(.applicationName)", "打开 \(.applicationName)", "Connect \(.applicationName)"],
            shortTitle: "连接",
            systemImageName: "power"
        )
        AppShortcut(
            intent: DisconnectBombXIntent(),
            phrases: ["断开 \(.applicationName)", "关闭 \(.applicationName)", "Disconnect \(.applicationName)"],
            shortTitle: "断开",
            systemImageName: "power.circle"
        )
        AppShortcut(
            intent: ToggleBombXIntent(),
            phrases: ["切换 \(.applicationName) 连接"],
            shortTitle: "切换连接",
            systemImageName: "arrow.triangle.2.circlepath"
        )
        AppShortcut(
            intent: SetBombXModeIntent(),
            phrases: ["\(.applicationName) 切换模式"],
            shortTitle: "切换模式",
            systemImageName: "arrow.triangle.branch"
        )
        AppShortcut(
            intent: SmartSelectBombXIntent(),
            phrases: ["\(.applicationName) 智能选优"],
            shortTitle: "智能选优",
            systemImageName: "bolt"
        )
    }
}
#endif

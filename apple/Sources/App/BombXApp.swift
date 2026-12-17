import SwiftUI
import AetherKit
#if os(iOS)
import BackgroundTasks
#endif

@main
struct BombXApp: App {
    @StateObject private var vm = AetherViewModel()
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("app_appearance") private var appearance: Int = 0
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true

    init() {
        InterfaceMode.migrateIfNeeded()
    }

    private var colorScheme: ColorScheme? {
        switch appearance {
        case 1: return .light
        case 2: return .dark
        default: return nil
        }
    }

    private func handleDeepLink(_ url: URL) {
        guard url.scheme?.lowercased() == "bombx" else { return }
        let host = (url.host ?? "").lowercased()
        switch host {
        case "connect":
            if !vm.isConnected { vm.toggleTunnel() }
        case "disconnect":
            if vm.isConnected { vm.toggleTunnel() }
        case "toggle":
            vm.toggleTunnel()
        case "smart-select":
            vm.smartSelectFastestNode()
        case "route":
            if let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
               let mode = comps.queryItems?.first(where: { $0.name == "mode" })?.value?.lowercased()
            {
                switch mode {
                case "global", "proxy": vm.setRoutingMode(.global)
                case "direct": vm.setRoutingMode(.direct)
                default: vm.setRoutingMode(.rule)
                }
            }
        default:
            break
        }
    }

    var body: some Scene {
        WindowGroup {
            TabView {
                HomeDashboardView(vm: vm)
                    .tabItem {
                        Label("首页", systemImage: "house")
                    }

                if !isBeginnerMode {
                    ConfigTabView(vm: vm)
                        .tabItem {
                            Label("配置", systemImage: "folder")
                        }

                    DataTabView(vm: vm)
                        .tabItem {
                            Label("数据", systemImage: "waveform.path.ecg")
                        }
                }

                SettingsTabView(vm: vm)
                    .tabItem {
                        Label("设置", systemImage: "gearshape")
                    }
            }
            .preferredColorScheme(colorScheme)
            .overlay(alignment: .top) { ErrorToast(vm: vm) }
            .overlay(alignment: .top) { InfoToast(vm: vm) }
            .onChange(of: scenePhase) { newPhase in
                vm.handleScenePhase(newPhase)
                #if os(iOS)
                if newPhase == .background { Self.scheduleSubscriptionRefresh() }
                #endif
            }
            .onOpenURL { url in handleDeepLink(url) }
            .onReceive(NotificationCenter.default.publisher(for: .bombxDeepLink)) { note in
                if let url = note.object as? URL { handleDeepLink(url) }
            }
        }
        #if os(iOS)
        .backgroundTask(.appRefresh(Self.subscriptionRefreshTaskId)) {
            // M4.11: automatic subscription updates while the app is away.
            Self.scheduleSubscriptionRefresh()
            await withCheckedContinuation { cont in
                Task { @MainActor in
                    vm.refreshDueSubscriptions { _ in cont.resume() }
                }
            }
        }
        #endif
    }

    #if os(iOS)
    static let subscriptionRefreshTaskId = "com.X7C6U5RBVY.bombx.subscription-refresh"

    /// Asks iOS for a background refresh in about an hour; the facade decides
    /// which subscriptions are actually due.
    static func scheduleSubscriptionRefresh() {
        let request = BGAppRefreshTaskRequest(identifier: subscriptionRefreshTaskId)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 3600)
        try? BGTaskScheduler.shared.submit(request)
    }
    #endif
}

/// Shows a new `lastError` as a banner on whatever page is open, so a failed
/// action on a sub-page is not silent (the full text also stays on Home).
private struct ErrorToast: View {
    @ObservedObject var vm: AetherViewModel
    @State private var shown: String? = nil
    @State private var hideTask: DispatchWorkItem? = nil

    var body: some View {
        Group {
            if let msg = shown {
                Label(msg, systemImage: "xmark.octagon.fill")
                    .font(.footnote)
                    .lineLimit(3)
                    .foregroundStyle(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(Color.red.opacity(0.92), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .padding(.horizontal, 16)
                    .padding(.top, 4)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .onTapGesture { withAnimation { shown = nil } }
                    .accessibilityAddTraits(.isButton)
                    .accessibilityHint("轻点关闭")
            }
        }
        .onChange(of: vm.lastError) { newValue in
            hideTask?.cancel()
            guard let newValue, !newValue.isEmpty else { return }
            withAnimation { shown = newValue }
            let task = DispatchWorkItem { withAnimation { shown = nil } }
            hideTask = task
            DispatchQueue.main.asyncAfter(deadline: .now() + 5, execute: task)
        }
    }
}

/// Shows `toastMessage` (a finished action, such as a subscription update)
/// as a green banner for a few seconds.
private struct InfoToast: View {
    @ObservedObject var vm: AetherViewModel
    @State private var hideTask: DispatchWorkItem? = nil

    var body: some View {
        Group {
            if let msg = vm.toastMessage {
                Label(msg, systemImage: "checkmark.circle.fill")
                    .font(.footnote)
                    .lineLimit(3)
                    .foregroundStyle(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(Color.green.opacity(0.92), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .padding(.horizontal, 16)
                    .padding(.top, 4)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .onTapGesture { withAnimation { vm.toastMessage = nil } }
                    .accessibilityAddTraits(.isButton)
                    .accessibilityHint("轻点关闭")
            }
        }
        .animation(.default, value: vm.toastMessage)
        .onChange(of: vm.toastMessage) { newValue in
            hideTask?.cancel()
            guard newValue != nil else { return }
            let task = DispatchWorkItem { withAnimation { vm.toastMessage = nil } }
            hideTask = task
            DispatchQueue.main.asyncAfter(deadline: .now() + 4, execute: task)
        }
    }
}

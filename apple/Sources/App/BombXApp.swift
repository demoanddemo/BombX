import SwiftUI
import AetherKit

@main
struct BombXApp: App {
    @StateObject private var vm = AetherViewModel()
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("app_appearance") private var appearance: Int = 0
    @AppStorage("app_beginner_mode") private var isBeginnerMode: Bool = false

    private var colorScheme: ColorScheme? {
        switch appearance {
        case 1: return .light
        case 2: return .dark
        default: return nil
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
            .onChange(of: scenePhase) { newPhase in
                vm.handleScenePhase(newPhase)
            }
            .onOpenURL { url in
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
        }
    }
}

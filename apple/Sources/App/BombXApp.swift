import SwiftUI
import AetherKit

@main
struct BombXApp: App {
    @StateObject private var vm = AetherViewModel()
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("app_appearance") private var appearance: Int = 0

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

                ConfigTabView(vm: vm)
                    .tabItem {
                        Label("配置", systemImage: "folder")
                    }

                InspectorView(vm: vm)
                    .tabItem {
                        Label("数据", systemImage: "waveform.path.ecg")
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
        }
    }
}

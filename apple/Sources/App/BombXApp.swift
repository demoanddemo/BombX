import SwiftUI
import AetherKit

@main
struct BombXApp: App {
    @StateObject private var vm = AetherViewModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            TabView {
                HomeDashboardView(vm: vm)
                    .tabItem {
                        Label("Dashboard", systemImage: "bolt.shield")
                    }

                RulesAndToolsView(vm: vm)
                    .tabItem {
                        Label("Rules", systemImage: "line.3.horizontal.decrease.circle")
                    }

                InspectorView(vm: vm)
                    .tabItem {
                        Label("Inspector", systemImage: "list.bullet.rectangle.portrait")
                    }

                DetourAndDiagnosticsView(vm: vm)
                    .tabItem {
                        Label("Routing", systemImage: "arrow.triangle.branch")
                    }
            }
            .onChange(of: scenePhase) { newPhase in
                vm.handleScenePhase(newPhase)
            }
        }
    }
}

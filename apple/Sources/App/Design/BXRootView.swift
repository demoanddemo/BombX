import SwiftUI
#if os(iOS)
import UIKit
#endif

/// Opens the settings panel from any page of the new layout (redesign step 2).
/// Nil outside the new layout, so old pages show no extra button there.
private struct BXOpenSettingsKey: EnvironmentKey {
    static let defaultValue: (() -> Void)? = nil
}

extension EnvironmentValues {
    var bxOpenSettings: (() -> Void)? {
        get { self[BXOpenSettingsKey.self] }
        set { self[BXOpenSettingsKey.self] = newValue }
    }
}

/// Top-level layout of the 「航线」 redesign: four places in a floating bar,
/// settings in a panel. Step 2 mounts the existing pages in their new places;
/// steps 3–7 replace them one by one. Nothing is removed.
struct BXRootView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true
    @State private var tab: BXTab = .now
    @State private var showSettings = false

    init(vm: AetherViewModel) {
        self.vm = vm
        #if os(iOS)
        // The floating bar replaces the system tab bar; TabView stays for
        // per-page state and navigation stacks.
        UITabBar.appearance().isHidden = true
        #endif
    }

    /// Beginner mode keeps the old two-place layout: the pages that used to
    /// be 配置 and 数据 (now 策略 and 流向) stay hidden.
    private var visibleTabs: [BXTab] {
        isBeginnerMode ? [.now, .exits] : BXTab.allCases
    }

    var body: some View {
        #if os(iOS)
        TabView(selection: $tab) {
            page(HomeDashboardView(vm: vm)).tag(BXTab.now)
            page(BXExitsHubView(vm: vm)).tag(BXTab.exits)
            if !isBeginnerMode {
                page(DataTabView(vm: vm)).tag(BXTab.flow)
                page(ConfigTabView(vm: vm)).tag(BXTab.playbook)
            }
        }
        .overlay(alignment: .bottom) {
            BXTabBar(selection: $tab, tabs: visibleTabs)
                .padding(.bottom, 4)
                .ignoresSafeArea(.keyboard, edges: .bottom)
        }
        .environment(\.bxOpenSettings, { showSettings = true })
        .sheet(isPresented: $showSettings) {
            SettingsTabView(vm: vm)
        }
        .onChange(of: isBeginnerMode) { _ in
            if !visibleTabs.contains(tab) { tab = .now }
        }
        #else
        // macOS keeps the old layout for now (owner: iOS first).
        TabView {
            HomeDashboardView(vm: vm)
                .tabItem { Label("首页", systemImage: "house") }
            if !isBeginnerMode {
                ConfigTabView(vm: vm)
                    .tabItem { Label("配置", systemImage: "folder") }
                DataTabView(vm: vm)
                    .tabItem { Label("数据", systemImage: "waveform.path.ecg") }
            }
            SettingsTabView(vm: vm)
                .tabItem { Label("设置", systemImage: "gearshape") }
        }
        #endif
    }

    /// Leaves room under each page for the floating bar so the last rows can
    /// scroll clear of it.
    private func page<Content: View>(_ content: Content) -> some View {
        content
            .safeAreaInset(edge: .bottom, spacing: 0) {
                Color.clear.frame(height: BX.Metric.tabBarHeight + 8)
            }
            #if os(iOS)
            .toolbar(.hidden, for: .tabBar)
            #endif
    }
}

/// 出口 for step 2: a hub that opens the existing lines, smart routing and
/// add-exit pages. The full exits page (grouped exits with letter badges)
/// replaces it in step 4; until then the exit list itself stays on 此刻.
struct BXExitsHubView: View {
    @ObservedObject var vm: AetherViewModel

    var body: some View {
        NavigationStack {
            List {
                Section {
                    NavigationLink {
                        GroupsSettingsView(vm: vm)
                    } label: {
                        Label("线路", systemImage: "point.topleft.down.curvedto.point.bottomright.up")
                    }
                    NavigationLink {
                        SmartGroupsView(vm: vm)
                    } label: {
                        Label("智能选路", systemImage: "sparkles")
                    }
                    NavigationLink {
                        GlobalRoutingView(vm: vm)
                    } label: {
                        Label("分流方式与回退", systemImage: "arrow.triangle.branch")
                    }
                } footer: {
                    Text("每条线路选哪个出口、智能选路怎么挑，都在这里。")
                }

                Section {
                    NavigationLink {
                        AddNodeView(vm: vm)
                    } label: {
                        Label("添加出口", systemImage: "plus")
                    }
                } footer: {
                    Text("出口列表暂时还在「此刻」页，新的出口页做好后会搬到这里。")
                }
            }
            .navigationTitle("出口")
        }
    }
}

/// The settings button for a page's toolbar in the new layout; shows nothing
/// where no settings panel can be opened (macOS, old layout).
struct BXSettingsToolbarButton: View {
    @Environment(\.bxOpenSettings) private var openSettings

    var body: some View {
        if let openSettings {
            Button {
                BXHaptics.tap()
                openSettings()
            } label: {
                BXIcon(kind: .settings, size: 20)
            }
            .accessibilityLabel("设置")
        }
    }
}

import SwiftUI
#if os(iOS)
import UIKit
#endif

/// Opens the settings panel from any page of the new layout (redesign step 2).
/// Nil outside the new layout, so old pages show no extra button there.
private struct BXOpenSettingsKey: EnvironmentKey {
    static let defaultValue: (() -> Void)? = nil
}

/// Moves to another place of the new layout (redesign step 3: 换出口 and
/// 全部流向 on 此刻). Nil outside the new layout.
private struct BXSelectTabKey: EnvironmentKey {
    static let defaultValue: ((BXTab) -> Void)? = nil
}

extension EnvironmentValues {
    var bxOpenSettings: (() -> Void)? {
        get { self[BXOpenSettingsKey.self] }
        set { self[BXOpenSettingsKey.self] = newValue }
    }

    var bxSelectTab: ((BXTab) -> Void)? {
        get { self[BXSelectTabKey.self] }
        set { self[BXSelectTabKey.self] = newValue }
    }
}

/// Top-level layout of the 「航线」 redesign: four places in a floating bar,
/// settings in a panel. Step 2 mounts the existing pages in their new places;
/// steps 3–7 replace them one by one. Nothing is removed. Step 3: 此刻 is
/// the new BXNowView.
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
            page(BXNowView(vm: vm)).tag(BXTab.now)
            // Until the new exits page (step 4), 出口 shows the full exit
            // list, quick dock and links that used to sit on the home page.
            page(HomeDashboardView(vm: vm, title: "出口", autoOnboarding: false)).tag(BXTab.exits)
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
        .environment(\.bxSelectTab, { target in
            if visibleTabs.contains(target) { tab = target }
        })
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

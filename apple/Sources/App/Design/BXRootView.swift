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
/// the new BXNowView; step 4: 出口 is the new BXExitsView; step 5: 流向 is
/// the new BXFlowView (the old 数据 page opens from its 更多 menu until
/// step 7 moves it into settings); step 6: 策略 is the new BXStrategyView.
struct BXRootView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true
    @State private var tab: BXTab = .now
    @State private var showSettings = false
    /// Hides the bar while typing so it does not ride up on the keyboard.
    @State private var keyboardVisible = false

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
        // The bar sits under the pages, not on top of them: a safe-area
        // inset added outside a page's NavigationStack does not reach the
        // page or the pages pushed inside it, so an overlay covered the
        // last rows and the pinned buttons on 出口 (step 4 phone check).
        VStack(spacing: 0) {
            TabView(selection: $tab) {
                page(BXNowView(vm: vm)).tag(BXTab.now)
                page(BXExitsView(vm: vm)).tag(BXTab.exits)
                if !isBeginnerMode {
                    page(BXFlowView(vm: vm)).tag(BXTab.flow)
                    page(BXStrategyView(vm: vm)).tag(BXTab.playbook)
                }
            }
            if !keyboardVisible {
                BXTabBar(selection: $tab, tabs: visibleTabs)
                    .padding(.top, 6)
                    .padding(.bottom, 4)
                    .frame(maxWidth: .infinity)
                    .background(BX.Palette.ink.ignoresSafeArea(edges: .bottom))
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillShowNotification)) { _ in
            keyboardVisible = true
        }
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { _ in
            keyboardVisible = false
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

    /// Hides the system tab bar under each page; the floating bar below
    /// the TabView replaces it.
    private func page<Content: View>(_ content: Content) -> some View {
        content
            #if os(iOS)
            .toolbar(.hidden, for: .tabBar)
            #endif
    }
}

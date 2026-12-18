import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#endif

/// Shadowrocket-style "设置" tab (matching Screenshots 6, 8, and 9):
/// Language, Latency Test Method (TCP / HTTP 204), Widgets/Shortcuts, Diagnostics, Appearance,
/// On Demand (NEOnDemandRule), Tunnel (IPv6 / MTU / Routes), Proxy (LAN Share), TCP/UDP,
/// Clipboard Auto-Detect, Update All, Misc toggles, Reset, and About.
struct SettingsTabView: View {
    @ObservedObject var vm: AetherViewModel

    @AppStorage("app_language") private var language: String = "zh-Hans"
    @AppStorage("app_appearance") private var appearance: Int = 0 // 0=System, 1=Light, 2=Dark
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true
    @AppStorage("app_haptics") private var hapticsEnabled: Bool = true
    @AppStorage("clipboard_auto_detect") private var clipboardAutoDetect: Bool = true
    @AppStorage("vpn_alert_enabled") private var vpnAlertEnabled: Bool = false
    @AppStorage("mild_policy_enabled") private var mildPolicyEnabled: Bool = true
    @AppStorage("auto_rotate_enabled") private var autoRotateEnabled: Bool = false

    @AppStorage("tunnel_ipv6_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var ipv6Enabled: Bool = false
    @AppStorage("tunnel_udp_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var udpEnabled: Bool = true
    @AppStorage("tunnel_exclude_0_0_0_0_31", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var excludeRoute031: Bool = false
    @AppStorage("tunnel_include_10_7_0_1_32", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var includeRoute107: Bool = false
    @AppStorage("tunnel_mtu", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var customMtu: Int = 0

    @State private var showResetConfirm = false
    @Environment(\.dismiss) private var dismissPanel

    var body: some View {
        NavigationStack {
            List {
                // 1. Language & Experience Mode (Beginner vs Expert)
                Section {
                    Picker(selection: $isBeginnerMode) {
                        Text("专家模式").tag(false)
                        Text("新手模式").tag(true)
                    } label: {
                        Label("界面模式", systemImage: "sparkles.rectangle.stack")
                    }

                    Picker(selection: $language) {
                        Text("中文简体").tag("zh-Hans")
                        Text("English").tag("en")
                    } label: {
                        Label("语言", systemImage: "globe")
                    }
                } footer: {
                    Text(isBeginnerMode ? "新手模式只留下总开关、节点与订阅、智能选路和常用设置。规则、配置文件、DNS、Tailscale、日志、网络实验室和模块在专家模式里。" : "专家模式显示全部页面：配置文件与规则、调试器、DNS、Tailscale、日志、Wi-Fi 规则、模块与流量统计。")
                }

                // 2. Advanced
                Section(isBeginnerMode ? "外观" : "高级") {
                    if !isBeginnerMode {
                    NavigationLink {
                        LatencyMethodSubView(vm: vm)
                    } label: {
                        HStack {
                            Label("延迟测试方法", systemImage: "signpost.right")
                            Spacer()
                            Text(vm.probeMethod == "http204" ? "CONNECT" : "TCP")
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink {
                        ShortcutsSettingsSubView(vm: vm)
                    } label: {
                        Label("捷径", systemImage: "wand.and.rays")
                    }

                    NavigationLink {
                        DiagnosticsSettingsSubView(vm: vm)
                    } label: {
                        Label("诊断", systemImage: "ladybug")
                    }

                    NavigationLink {
                        PersistentLogView(vm: vm)
                    } label: {
                        Label("日志", systemImage: "doc.text.magnifyingglass")
                    }
                    }

                    Picker(selection: $appearance) {
                        Text("跟随系统").tag(0)
                        Text("浅色").tag(1)
                        Text("深色").tag(2)
                    } label: {
                        Label("外观", systemImage: "square.grid.2x2")
                    }
                }

                // Update guardrails (M4.13)
                Section {
                    if !isBeginnerMode {
                        NavigationLink {
                            ProtectedServicesView(vm: vm)
                        } label: {
                            Label("保护清单", systemImage: "lock.shield")
                        }
                    }
                    NavigationLink {
                        PendingUpdatesView(vm: vm)
                    } label: {
                        HStack {
                            Label("待处理更新", systemImage: "tray.full")
                            Spacer()
                            if !vm.pendingUpdates.isEmpty {
                                Text("\(vm.pendingUpdates.count) 个")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    NavigationLink {
                        ConfigHistoryView(vm: vm)
                    } label: {
                        Label("配置历史与回退", systemImage: "clock.arrow.circlepath")
                    }
                } header: {
                    Text("更新护栏")
                } footer: {
                    Text("订阅更新、改配置或 AI 改规则前，先检查保护清单里的服务会不会换线路；有问题就暂缓，由你决定。")
                }

                // 3. Tunnel
                if !isBeginnerMode {
                Section("隧道") {
                    NavigationLink {
                        OnDemandSettingsSubView(vm: vm)
                    } label: {
                        Label("按需求连接", systemImage: "antenna.radiowaves.left.and.right")
                    }

                    NavigationLink {
                        TunnelAdvancedSubView(
                            ipv6Enabled: $ipv6Enabled,
                            udpEnabled: $udpEnabled,
                            customMtu: $customMtu
                        )
                    } label: {
                        Label("隧道 (IPv6 / MTU / UDP)", systemImage: "circle.lefthalf.filled")
                    }

                    NavigationLink {
                        DetourAndDiagnosticsView(vm: vm)
                    } label: {
                        HStack {
                            Label("代理 (HTTP / SOCKS5 局域网共享)", systemImage: "square.stack.3d.up")
                            Spacer()
                            Text(vm.localProxyConfig.enabled ? "开启" : "关闭")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink {
                        BXFuseView(vm: vm)
                    } label: {
                        HStack {
                            Label("引信 · Fuse", systemImage: "bolt.horizontal.circle")
                            Spacer()
                            Text(vm.fuseSettings?.enabled == true ? "\(vm.fusePeers.count) 台" : "关闭")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink {
                        TailscaleSettingsSubView(vm: vm)
                    } label: {
                        Label("Tailscale", systemImage: "point.3.connected.trianglepath.dotted")
                    }

                    NavigationLink {
                        GeoDataSettingsSubView(vm: vm)
                    } label: {
                        Label("GEO 数据（GEOIP / GEOSITE / ASN）", systemImage: "globe.asia.australia")
                    }
                }
                }

                // 4. Permissions
                Section("权限") {
                    Toggle(isOn: $clipboardAutoDetect) {
                        Label("剪贴板", systemImage: "doc.on.clipboard")
                    }
                }

                // 5. Updates
                Section("更新") {
                    Button {
                        vm.refreshAllSubscriptions()
                    } label: {
                        HStack {
                            Label("更新全部订阅", systemImage: "link")
                                .foregroundStyle(.primary)
                            Spacer()
                            if vm.isBusy {
                                ProgressView().controlSize(.small)
                            }
                        }
                    }
                    .disabled(vm.isBusy)

                    Picker(
                        selection: Binding(
                            get: { vm.subscriptionAutoUpdateHours },
                            set: { vm.setSubscriptionAutoUpdateHours($0) }
                        )
                    ) {
                        Text("关闭").tag(UInt32(0))
                        Text("每 1 小时").tag(UInt32(1))
                        Text("每 6 小时").tag(UInt32(6))
                        Text("每 12 小时").tag(UInt32(12))
                        Text("每天").tag(UInt32(24))
                        Text("每 3 天").tag(UInt32(72))
                        Text("每周").tag(UInt32(168))
                    } label: {
                        Label("自动更新订阅", systemImage: "clock.arrow.circlepath")
                    }

                    if !isBeginnerMode {
                        NavigationLink {
                            ModulesSubView(vm: vm)
                        } label: {
                            Label("模块", systemImage: "chevron.left.forwardslash.chevron.right")
                        }
                    }
                }

                // 6. Misc (matching Screenshot 9)
                if !isBeginnerMode {
                Section("其它") {
                    Toggle(isOn: $vpnAlertEnabled) {
                        Label("VPN 提醒", systemImage: "arrow.right.square")
                    }
                    Toggle(isOn: $mildPolicyEnabled) {
                        Label("温和策略机制", systemImage: "shuffle")
                    }
                    Toggle(isOn: $autoRotateEnabled) {
                        Label("自动旋转", systemImage: "link")
                    }
                    Toggle(isOn: $excludeRoute031) {
                        Label("排除路由 0.0.0.0/31", systemImage: "arrow.triangle.turn.up.right.diamond")
                    }
                    Toggle(isOn: $includeRoute107) {
                        Label("包含路由 10.7.0.1/32", systemImage: "arrow.triangle.branch")
                    }
                    Toggle(isOn: $hapticsEnabled) {
                        Label("触感反馈", systemImage: "hand.tap")
                    }
                    #if os(iOS)
                    Toggle(isOn: Binding(
                        get: { vm.liveActivityEnabled },
                        set: { vm.setLiveActivityEnabled($0) }
                    )) {
                        Label("灵动岛与锁屏实时活动", systemImage: "capsule.portrait")
                    }
                    #endif
                }
                }

                // 7. Reset
                Section("重置") {
                    Button(role: .destructive) {
                        showResetConfirm = true
                    } label: {
                        Label("重置", systemImage: "arrow.counterclockwise")
                    }
                }

                // 8. About
                Section("关于") {
                    let shortVer = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.0"
                    let buildVer = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "23"
                    LabeledContent("应用名称", value: AetherSharedConstants.appName)
                    LabeledContent("版本", value: "\(shortVer) (Build \(buildVer))")
                    LabeledContent("内核引擎", value: "Project Aether Pure-Rust")
                    LabeledContent("全量协议", value: "VLESS / Trojan / SS / VMess / Hy2 / TUIC / WG / AnyTLS / S5 / HTTP")
                }

                if let msg = vm.backupMessage {
                    Section {
                        Text(msg).font(.caption).foregroundStyle(.green)
                    }
                }
            }
            .navigationTitle("设置")
            #if os(iOS)
            .toolbar {
                // Redesign step 2: settings open as a panel from 此刻.
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismissPanel() }
                }
            }
            #endif
            .alert("重置应用配置", isPresented: $showResetConfirm) {
                Button("取消", role: .cancel) {}
                Button("确认重置", role: .destructive) {
                    vm.resetAllData()
                }
            } message: {
                Text("将清空当前所有节点并恢复为干净的 default.conf 规则模板。")
            }
        }
    }
}

struct OnDemandSettingsSubView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("ondemand_always_on") private var alwaysOn: Bool = false
    @AppStorage("ondemand_enabled") private var enabled: Bool = false
    @AppStorage("ondemand_disconnect_sleep") private var disconnectOnSleep: Bool = false
    @AppStorage("ondemand_show_disconnect_msg") private var showDisconnectInfo: Bool = false
    @AppStorage("ondemand_wifi") private var wifi: Bool = true
    @AppStorage("ondemand_cellular") private var cellular: Bool = true
    @AppStorage("ondemand_excluded_ssids") private var excludedSsids: String = ""

    @State private var showRuleEditor = false

    private var ruleScopeSummary: String {
        if wifi && cellular { return "任意" }
        if wifi { return "无线局域网" }
        if cellular { return "蜂窝数据" }
        return "无"
    }

    var body: some View {
        Form {
            Section {
                Toggle("始终开启", isOn: $alwaysOn)
                    .onChange(of: alwaysOn) { newVal in
                        if newVal { enabled = true }
                        applyNow()
                    }
            } header: {
                Text("始终开启")
            } footer: {
                Text("如果是，VPN 连接将始终开启，默认值是否。")
            }

            Section {
                Toggle("按需求连接", isOn: $enabled)
                    .onChange(of: enabled) { _ in applyNow() }
            } header: {
                Text("按需求连接")
            } footer: {
                Text("开启按需切换 VPN。")
            }

            Section {
                Toggle("睡眠时断开", isOn: $disconnectOnSleep)
                    .onChange(of: disconnectOnSleep) { _ in applyNow() }
                Toggle("显示断开信息", isOn: $showDisconnectInfo)
            } header: {
                Text("其它")
            } footer: {
                Text("如果是，VPN 连接将在设备进入睡眠状态时断开。默认值是否。")
            }

            Section {
                Button {
                    showRuleEditor = true
                } label: {
                    HStack {
                        Text("连接")
                            .foregroundStyle(.primary)
                        Spacer()
                        Text(ruleScopeSummary)
                            .foregroundStyle(.secondary)
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)
            } header: {
                HStack {
                    Text("按需求规则")
                    Spacer()
                    Button {
                        showRuleEditor = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
        }
        .navigationTitle("按需求连接")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button { showRuleEditor = true } label: { Image(systemName: "plus") }
            }
        }
        .sheet(isPresented: $showRuleEditor) {
            NavigationStack {
                Form {
                    Section("触发网络") {
                        Toggle("Wi-Fi 自动连接", isOn: $wifi)
                        Toggle("蜂窝网络自动连接", isOn: $cellular)
                    }
                    Section("排除的 Wi-Fi SSID（逗号分隔）") {
                        TextField("例如: HomeWiFi, Office-5G", text: $excludedSsids)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                    }
                }
                .navigationTitle("按需求规则")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showRuleEditor = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("保存") {
                            applyNow()
                            showRuleEditor = false
                        }
                    }
                }
            }
        }
    }

    private func applyNow() {
        vm.applyOnDemandRules(
            enabled: alwaysOn || enabled,
            wifi: alwaysOn ? true : wifi,
            cellular: alwaysOn ? true : cellular,
            excludedSsidsRaw: alwaysOn ? "" : excludedSsids,
            disconnectOnSleep: disconnectOnSleep
        )
    }
}

struct LatencyMethodSubView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("url_test_endpoint") private var testUrl: String = "http://www.gstatic.com/generate_204"
    @AppStorage("url_test_timeout_ms") private var timeoutMs: Int = 2500

    var body: some View {
        List {
            Section {
                methodRow(id: "tcp", title: "TCP", subtitle: nil)
                methodRow(id: "icmp", title: "ICMP", subtitle: nil)
                methodRow(id: "http204", title: "CONNECT", subtitle: "通过代理服务器测试 URL 请求。")
            }

            Section {
                NavigationLink {
                    Form {
                        Section("URL 测试端点") {
                            TextField("http://www.gstatic.com/generate_204", text: $testUrl)
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                .keyboardType(.URL)
                                #endif
                                .autocorrectionDisabled()
                        }
                        Section("超时设置") {
                            Stepper("超时：\(timeoutMs) ms", value: $timeoutMs, in: 500...10000, step: 500)
                        }
                    }
                    .navigationTitle("URL 测试设置")
                } label: {
                    Text("URL 测试设置")
                }
            }
        }
        .navigationTitle("延迟测试方法")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private func methodRow(id: String, title: String, subtitle: String?) -> some View {
        let effective = (id == "icmp") ? "tcp" : id
        let isSelected = (vm.probeMethod == id) || (id == "tcp" && vm.probeMethod != "http204")
        return Button {
            vm.setProbeMethod(effective)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(.primary)
                    if let subtitle {
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if isSelected && id != "icmp" {
                    Image(systemName: "checkmark")
                        .foregroundStyle(Color.accentColor)
                        .fontWeight(.semibold)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

struct ShortcutsSettingsSubView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("shortcut_exit_after_connect") private var exitAfterConnect: Bool = false
    @State private var copiedHint: String? = nil

    var body: some View {
        List {
            Section {
                Toggle("连接后退出主程序", isOn: $exitAfterConnect)
            } footer: {
                Text("通过快捷指令连接 VPN 后自动返回桌面。")
            }

            shortcutCard(section: "启动 BombX", title: "启动 BombX", url: "bombx://connect")
            shortcutCard(section: "停止 BombX", title: "停止 BombX", url: "bombx://disconnect")
            shortcutCard(section: "切换 BombX", title: "切换 BombX", url: "bombx://toggle")
            shortcutCard(section: "全局路由", title: "全局路由（规则 / 代理 / 直连）", url: "bombx://route?mode=rule")
            shortcutCard(section: "智能选优", title: "一键测速并切换最快节点", url: "bombx://smart-select")

            if let hint = copiedHint {
                Section {
                    Label(hint, systemImage: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }
        }
        .navigationTitle("捷径")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private func shortcutCard(section: String, title: String, url: String) -> some View {
        Section(section) {
            Button {
                #if os(iOS)
                UIPasteboard.general.string = url
                #endif
                copiedHint = "已复制快捷指令 URL：\(url)（可在 iOS「快捷指令」App 的「打开 URL」中直接使用）"
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(title).foregroundStyle(.primary)
                        Text(url)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }
}

struct DiagnosticsSettingsSubView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("diag_memory_monitor", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var memoryMonitorEnabled: Bool = true

    var body: some View {
        List {
            Section {
                NavigationLink {
                    PersistentLogView(vm: vm)
                } label: {
                    Text("日志")
                }
            } footer: {
                Text("隧道把事件（和你打开的连接日志）存在本机，可以按天查看、搜索和导出。")
            }

            Section("诊断") {
                NavigationLink {
                    NetworkLabView(vm: vm)
                } label: {
                    Text("网络")
                }

                NavigationLink {
                    List {
                        LabeledContent("默认路由", value: "0.0.0.0/0 → 172.19.0.1 (TUN)")
                        LabeledContent("内置 DNS", value: "172.19.0.2 (Fake-IP 198.18.0.0/15)")
                        LabeledContent("当前模式", value: "\(vm.routingMode)")
                        LabeledContent("已加载节点", value: "\(vm.nodes.count)")
                    }
                    .navigationTitle("路由表")
                } label: {
                    Text("路由表")
                }

                NavigationLink {
                    DetourAndDiagnosticsView(vm: vm)
                } label: {
                    HStack {
                        Text("系统代理设置")
                        Spacer()
                        Text(vm.localProxyConfig.enabled ? ":\(vm.localProxyConfig.port)" : "关闭")
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Section {
                Toggle("内存压力监测", isOn: $memoryMonitorEnabled)
            } header: {
                Text("内存压力监测")
            } footer: {
                Text("启用后，BombX 会自动监控内存使用情况，当收到关键和警告信息时，BombX 会主动回收连接与缓冲，避免被系统杀死。")
            }
        }
        .navigationTitle("诊断")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

struct TunnelAdvancedSubView: View {
    @Binding var ipv6Enabled: Bool
    @Binding var udpEnabled: Bool
    @Binding var customMtu: Int

    var body: some View {
        Form {
            Section("协议栈") {
                Toggle("启用 IPv6 隧道", isOn: $ipv6Enabled)
                Toggle("启用 UDP 转发", isOn: $udpEnabled)
            }
            Section("MTU") {
                Picker("MTU 大小", selection: $customMtu) {
                    Text("自动 (Wi-Fi 1500 / 蜂窝 1400)").tag(0)
                    Text("1280").tag(1280)
                    Text("1400").tag(1400)
                    Text("1500").tag(1500)
                }
            }
            Section {
                Text("修改后重新开关 VPN 隧道即刻生效。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("隧道设置")
    }
}

/// User-supplied GEO databases (M4.6, OPEN_QUESTIONS Q1 (a)). Nothing is bundled;
/// GEOIP / GEOSITE / IP-ASN rules are skipped with a warning until data is downloaded.
struct GeoDataSettingsSubView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var geoipUrl: String = ""
    @State private var geositeUrl: String = ""
    @State private var asnUrl: String = ""
    @State private var loaded = false

    private func fileRow(_ title: String, _ st: GeoFileStatus?) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(title).font(.subheadline.weight(.medium))
                Spacer()
                if let st, st.present {
                    Text("\(st.format) · \(ByteCountFormatter.string(fromByteCount: Int64(st.sizeBytes), countStyle: .file))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("未下载").font(.caption).foregroundStyle(.secondary)
                }
            }
            if let st, st.updatedAtMs > 0 {
                Text("更新于 \(Date(timeIntervalSince1970: TimeInterval(st.updatedAtMs) / 1000).formatted(date: .abbreviated, time: .shortened))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            if let err = st?.lastError, !err.isEmpty {
                Text("上次下载失败：\(err)")
                    .font(.caption2)
                    .foregroundStyle(Color.red)
            }
        }
    }

    var body: some View {
        Form {
            Section {
                Button {
                    geoipUrl = "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb"
                } label: {
                    Label("Loyalsoldier GEOIP（jsDelivr 加速，推荐）", systemImage: "bolt.fill")
                }
                Button {
                    geoipUrl = "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb"
                    geositeUrl = "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"
                } label: {
                    Label("Loyalsoldier GEOIP + GEOSITE（jsDelivr）", systemImage: "globe.asia.australia")
                }
                Button {
                    geoipUrl = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb"
                } label: {
                    Label("Loyalsoldier GEOIP（GitHub 原源）", systemImage: "link")
                }
            } header: {
                Text("常用开源数据源（一键填入）")
            } footer: {
                Text("下载 GEOIP 后，系统会自动按服务器 IP 反查无地区名称的出口并补齐国家/地区标识。")
            }

            Section {
                TextField("GEOIP：Country.mmdb 或 geoip.dat 的 URL", text: $geoipUrl)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()
                TextField("GEOSITE：geosite.dat 的 URL", text: $geositeUrl)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()
                TextField("IP-ASN：GeoLite2-ASN.mmdb 的 URL", text: $asnUrl)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()
            } header: {
                Text("数据源")
            } footer: {
                Text("BombX 不内置任何 GEO 数据。填写你信任的数据源后点击下载；留空表示不使用。下载完成后会自动重新编译当前规则。")
            }

            Section {
                Button {
                    vm.saveAndRefreshGeoData(geoipUrl: geoipUrl, geositeUrl: geositeUrl, asnUrl: asnUrl)
                } label: {
                    HStack {
                        Label("保存并下载", systemImage: "arrow.down.circle")
                        if vm.isRefreshingGeoData {
                            Spacer()
                            ProgressView()
                        }
                    }
                }
                .disabled(vm.isRefreshingGeoData)
            }

            Section("本地数据") {
                fileRow("GEOIP", vm.geoDataStatus?.geoip)
                fileRow("GEOSITE", vm.geoDataStatus?.geosite)
                fileRow("IP-ASN", vm.geoDataStatus?.asn)
            }
        }
        .navigationTitle("GEO 数据")
        .onAppear {
            vm.loadGeoDataStatus()
            if !loaded, let st = vm.geoDataStatus {
                geoipUrl = st.geoip.url
                geositeUrl = st.geosite.url
                asnUrl = st.asn.url
                loaded = true
            }
        }
    }
}

struct TailscaleSettingsSubView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("ts_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var enabled: Bool = false
    @AppStorage("ts_low_power", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var lowPowerMode: Bool = true
    /// A new key being typed; saved keys live in the Keychain (F3) and never
    /// come back to the UI.
    @State private var authKey: String = ""
    @State private var hasSavedKey = false
    @State private var showDeleteKeyAlert = false
    @AppStorage("ts_control_url", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var controlUrl: String = ""
    @AppStorage("ts_exit_node", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var exitNode: String = ""
    @AppStorage("ts_always_derp", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var alwaysDerp: Bool = false
    @AppStorage("ts_use_subnets", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var useSubnets: Bool = true
    @AppStorage("ts_device_id", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var deviceId: String = ""

    @State private var showKey = false
    @State private var showResetAlert = false
    @State private var savedNotice = false

    static func pathLine(_ peer: TailscalePeerView) -> String {
        var line = peer.path == "direct" ? "直连 \(peer.endpoint ?? "")" : "DERP 中继"
        if let rtt = peer.rttMs { line += " · \(rtt) ms" }
        let reason: String
        switch peer.lastChangeReason {
        case "pong", "inbound": reason = "打洞成功"
        case "faster": reason = "换到更快的路径"
        case "missed-pings": reason = "直连没有回应"
        case "idle": reason = "直连空闲"
        case "network-change": reason = "网络切换，重新打洞"
        default: reason = ""
        }
        if !reason.isEmpty { line += " · \(reason)" }
        return line
    }

    /// Where older builds kept the key (App Group `UserDefaults`).
    private static let legacyKeyName = "ts_auth_key"

    /// Older builds kept the key in `UserDefaults`: hand it to the Keychain
    /// once and remove it from there.
    private func moveLegacyKey() {
        let defaults = UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier)
        guard let legacy = defaults?.string(forKey: Self.legacyKeyName) else { return }
        if legacy.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || vm.saveTailscaleConfig(
                enabled: enabled,
                authKey: legacy,
                controlUrl: controlUrl,
                exitNode: exitNode,
                alwaysDerp: alwaysDerp,
                useSubnets: useSubnets,
                deviceId: deviceId
            )
        {
            defaults?.removeObject(forKey: Self.legacyKeyName)
        }
    }

    private func syncToEngine() {
        let saved = vm.saveTailscaleConfig(
            enabled: enabled,
            authKey: authKey,
            controlUrl: controlUrl,
            exitNode: exitNode,
            alwaysDerp: alwaysDerp,
            useSubnets: useSubnets,
            deviceId: deviceId
        )
        if saved && !authKey.isEmpty {
            authKey = ""
            showKey = false
        }
        hasSavedKey = vm.hasTailscaleAuthKey()
        savedNotice = saved
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            vm.refreshTailscaleStatus()
        }
    }

    var body: some View {
        Form {
            Section {
                HStack {
                    Text("运行状态")
                    Spacer()
                    if let st = vm.tailscaleStatus {
                        Text(st.connected ? "已连接" : (st.state == "connecting" ? "连接中..." : (st.state == "error" ? "连接异常" : "未连接")))
                            .font(.caption.bold())
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background((st.connected ? Color.green : (st.state == "error" ? Color.red : Color.secondary)).opacity(0.15))
                            .foregroundStyle(st.connected ? Color.green : (st.state == "error" ? Color.red : Color.secondary))
                            .clipShape(Capsule())
                    } else {
                        Text("未启用")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if let st = vm.tailscaleStatus {
                    if !st.selfIp.isEmpty {
                        LabeledContent("本机 Tailnet IP", value: st.selfIp)
                    }
                    if st.derpRegion > 0 {
                        LabeledContent("DERP 中继区", value: "Region \(st.derpRegion)")
                    }
                    if !st.advertisedSubnets.isEmpty {
                        LabeledContent("可用内网子网", value: st.advertisedSubnets.joined(separator: ", "))
                    }
                    if let err = st.lastError, !err.isEmpty {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(Color.red)
                    }
                }
                HStack {
                    Button {
                        syncToEngine()
                    } label: {
                        Label(savedNotice ? "已同步到隧道引擎" : "保存并同步到隧道", systemImage: "checkmark.circle")
                    }
                    Spacer()
                    Button("刷新状态") {
                        vm.refreshTailscaleStatus()
                    }
                    .font(.caption)
                }
            } header: {
                Text("Tailnet 实时状态")
            }

            if let st = vm.tailscaleStatus, !st.peers.isEmpty {
                Section("在线设备与软路由（\(st.peers.count)）") {
                    ForEach(st.peers, id: \.name) { peer in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text(peer.name).font(.subheadline.weight(.medium))
                                Spacer()
                                Text(peer.tailscaleIp)
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            if !peer.path.isEmpty {
                                Text(Self.pathLine(peer))
                                    .font(.caption2)
                                    .foregroundStyle(peer.path == "direct" ? Color.green : Color.secondary)
                            }
                            if !peer.subnets.isEmpty {
                                Text("子网：\(peer.subnets.joined(separator: ", "))")
                                    .font(.caption2)
                                    .foregroundStyle(Color.accentColor)
                            }
                            if peer.isExitNode {
                                Button("设为出口节点") {
                                    exitNode = peer.tailscaleIp
                                    syncToEngine()
                                }
                                .font(.caption2)
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }

            Section {
                Toggle("启用", isOn: $enabled)
                    .onChange(of: enabled) { _ in syncToEngine() }
            } footer: {
                Text("启用 Tailscale 作为处理 tailnet 流量与家庭软路由子网的原生模块。开启主 VPN 开关后自动连接。")
            }

            Section {
                Toggle("低电量模式", isOn: $lowPowerMode)
            } footer: {
                Text("首次网络同步后，在空闲时释放 Tailscale 网络资源并根据需要重新连接。空闲期间不会刷新网络变更。")
            }

            Section {
                HStack {
                    Text("认证密钥")
                    if showKey {
                        TextField("tskey-auth-", text: $authKey)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                    } else {
                        SecureField("tskey-auth-", text: $authKey)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                    }
                    Button {
                        showKey.toggle()
                    } label: {
                        Image(systemName: showKey ? "eye.slash" : "eye")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
                if hasSavedKey {
                    HStack {
                        Label("已保存在钥匙串", systemImage: "lock.fill")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("删除密钥", role: .destructive) {
                            showDeleteKeyAlert = true
                        }
                        .font(.caption)
                    }
                }
            } footer: {
                Text(hasSavedKey
                     ? "密钥保存在本机钥匙串里，不会显示出来。要换密钥，输入新的再点「保存并同步到隧道」。"
                     : "使用来自 Tailscale 管理控制台的可复用或临时认证密钥。输入后点「保存并同步到隧道」，密钥会存进本机钥匙串。")
            }

            Section {
                HStack {
                    Text("控制服务器 URL")
                    TextField("https://controlplane.tailscale.com", text: $controlUrl)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                }
            } footer: {
                Text("留空则使用默认的 Tailscale 控制服务器。")
            }

            Section {
                HStack {
                    Text("出口节点")
                    TextField("可选的", text: $exitNode)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                }
            } footer: {
                Text("留空则仅处理 tailnet 流量，不使用出口节点。")
            }

            Section {
                Toggle("始终使用 DERP", isOn: $alwaysDerp)
            } footer: {
                Text("强制通过 DERP 中继服务器转发 Tailscale 流量，并禁用直接 UDP 通道。")
            }

            Section {
                Toggle("使用 Tailscale 子网", isOn: $useSubnets)
            } footer: {
                Text("根据您的网络规则路由流量。某些网络需要启用此项才能访问不以 100.x.y.z 开头的 IP 地址。")
            }

            Section {
                Button {
                    showResetAlert = true
                } label: {
                    HStack {
                        Text("重置 Tailscale 标识")
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
            } footer: {
                VStack(alignment: .leading, spacing: 10) {
                    Text("为当前 Auth Key 创建新的 Tailscale 设备标识。如果在切换账号后仍显示先前的 tailnet，请使用此选项。")
                    Text("Tailscale 是 Tailscale, Inc. 的注册商标。本项目为独立实现，与 Tailscale, Inc. 无任何关联、赞助或认可关系。")
                        .frame(maxWidth: .infinity, alignment: .center)
                        .multilineTextAlignment(.center)
                }
            }
        }
        .navigationTitle("Tailscale")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .alert("重置 Tailscale 标识", isPresented: $showResetAlert) {
            Button("取消", role: .cancel) {}
            Button("重置", role: .destructive) {
                deviceId = UUID().uuidString
                syncToEngine()
            }
        } message: {
            Text("已为当前设备生成新的 Tailscale 标识（\(deviceId.prefix(8))...）。")
        }
        .alert("删除 Tailscale 密钥", isPresented: $showDeleteKeyAlert) {
            Button("取消", role: .cancel) {}
            Button("删除", role: .destructive) {
                vm.deleteTailscaleAuthKey()
                hasSavedKey = vm.hasTailscaleAuthKey()
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                    vm.refreshTailscaleStatus()
                }
            }
        } message: {
            Text("删除后 Tailscale 会断开，要再用需要重新输入密钥。")
        }
        .onAppear {
            if deviceId.isEmpty {
                deviceId = UUID().uuidString
            }
            moveLegacyKey()
            hasSavedKey = vm.hasTailscaleAuthKey()
            vm.refreshTailscaleStatus()
        }
        .onChange(of: alwaysDerp) { _ in syncToEngine() }
        .onChange(of: useSubnets) { _ in syncToEngine() }
    }
}

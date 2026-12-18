import SwiftUI
import UniformTypeIdentifiers
import AetherKit
#if os(iOS)
import UIKit
#endif

// 设置 (redesign step 7): reorganized settings panel in the 「航线」 visual
// language. Brings in the old 数据 page entries (iCloud, Apple TV, logs, stats,
// node batch import/export), rewrites copied wording into plain BombX copy,
// and drops the temporary DesignPreviewView entry. Presentation only.

struct BXSettingsView: View {
    @ObservedObject var vm: AetherViewModel

    @AppStorage("app_language") private var language: String = "zh-Hans"
    @AppStorage("app_appearance") private var appearance: Int = 0
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true
    @AppStorage("app_haptics") private var hapticsEnabled: Bool = true
    @AppStorage(BXSeasonalKeys.enabled) private var seasonalTouchesEnabled: Bool = true
    @AppStorage(BXSeasonalKeys.overrideTheme) private var seasonalThemeOverride: String = BXSeasonTheme.auto.rawValue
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
            ScrollView {
                VStack(alignment: .leading, spacing: BX.Metric.gap) {
                    if let msg = vm.backupMessage {
                        BXCard(padding: 14) {
                            Text(msg)
                                .font(BX.Typo.note)
                                .foregroundStyle(BX.Palette.ember)
                        }
                    }

                    experienceSection
                    updatesSection
                    if !isBeginnerMode {
                        networkSection
                    }
                    dataAndSyncSection
                    if !isBeginnerMode {
                        advancedSection
                    }
                    aboutAndResetSection
                }
                .padding(.horizontal, BX.Metric.pagePadding)
                .padding(.top, 12)
                .padding(.bottom, 24)
            }
            .background(BX.Palette.ink.ignoresSafeArea())
            .navigationTitle("设置")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismissPanel() }
                }
            }
            #endif
            .alert("重置全部配置与数据", isPresented: $showResetConfirm) {
                Button("取消", role: .cancel) {}
                Button("确认重置", role: .destructive) {
                    vm.resetAllData()
                }
            } message: {
                Text("将清空当前所有出口与配置，并恢复为干净的 default.conf 规则模板。")
            }
        }
    }

    // MARK: - 1. Experience & Appearance

    private var experienceSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionTitle("界面与体验")
            BXCard(padding: 16) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("使用模式")
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                    BXSegmented(
                        options: [(true, "新手模式"), (false, "专家模式")],
                        selection: $isBeginnerMode,
                        accessibilityTitle: "使用模式"
                    )
                    Text(isBeginnerMode
                         ? "只保留此刻与出口两页，隐藏规则、策略与底层参数，日常使用更清爽。"
                         : "显示此刻、出口、流向、策略全部四页，以及隧道、日志、模块与诊断工具。")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                }

                Divider().overlay(BX.Palette.divider)

                VStack(alignment: .leading, spacing: 8) {
                    Text("外观")
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                    BXSegmented(
                        options: [(0, "跟随系统"), (1, "浅色"), (2, "深色")],
                        selection: $appearance,
                        accessibilityTitle: "外观"
                    )
                }
            }

            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    HStack(spacing: 12) {
                        rowIcon("globe")
                        Text("语言")
                            .font(BX.Typo.rowTitle)
                            .foregroundStyle(BX.Palette.text)
                        Spacer(minLength: 8)
                        Picker("语言", selection: $language) {
                            Text("中文简体").tag("zh-Hans")
                            Text("English").tag("en")
                        }
                        .labelsHidden()
                        .tint(BX.Palette.text2)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .frame(minHeight: BX.Metric.minTap)

                    rowDivider
                    toggleRow(
                        symbol: "hand.tap",
                        title: "触感反馈",
                        subtitle: "切换连接、线路与选项时轻震提示",
                        isOn: $hapticsEnabled
                    )
                    rowDivider
                    toggleRow(
                        symbol: "sparkles",
                        title: "节气与节日微动效",
                        subtitle: "在「此刻」页展示克制的季节氛围与极客寄语",
                        isOn: $seasonalTouchesEnabled
                    )
                    if seasonalTouchesEnabled {
                        rowDivider
                        HStack(spacing: 12) {
                            rowIcon("wand.and.stars")
                            Text("氛围主题")
                                .font(BX.Typo.rowTitle)
                                .foregroundStyle(BX.Palette.text)
                            Spacer(minLength: 8)
                            Picker("氛围主题", selection: $seasonalThemeOverride) {
                                ForEach(BXSeasonTheme.allCases) { theme in
                                    Text(theme.menuLabel).tag(theme.rawValue)
                                }
                            }
                            .labelsHidden()
                            .tint(BX.Palette.text2)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 8)
                        .frame(minHeight: BX.Metric.minTap)
                    }
                    rowDivider
                    toggleRow(
                        symbol: "doc.on.clipboard",
                        title: "剪贴板链接识别",
                        subtitle: "打开时检测剪贴板里的订阅或出口链接",
                        isOn: $clipboardAutoDetect
                    )
                    #if os(iOS)
                    rowDivider
                    toggleRow(
                        symbol: "capsule.portrait",
                        title: "灵动岛与锁屏实时活动",
                        subtitle: "在锁屏和灵动岛显示当前出口与网速",
                        isOn: Binding(
                            get: { vm.liveActivityEnabled },
                            set: { vm.setLiveActivityEnabled($0) }
                        )
                    )
                    #endif
                }
            }
        }
    }

    // MARK: - 2. Updates & Guardrails

    private var updatesSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionTitle("订阅更新与安全护栏")
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    Button {
                        BXHaptics.tap()
                        vm.refreshAllSubscriptions()
                    } label: {
                        HStack(spacing: 12) {
                            rowIcon("arrow.clockwise")
                            VStack(alignment: .leading, spacing: 2) {
                                Text("立即更新全部订阅")
                                    .font(BX.Typo.rowTitle)
                                    .foregroundStyle(BX.Palette.text)
                                Text("拉取所有远程来源的最新出口列表")
                                    .font(BX.Typo.note)
                                    .foregroundStyle(BX.Palette.text2)
                            }
                            Spacer(minLength: 8)
                            if vm.isBusy {
                                ProgressView().controlSize(.small)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                        .frame(minHeight: BX.Metric.minTap)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(vm.isBusy)

                    rowDivider
                    HStack(spacing: 12) {
                        rowIcon("clock.arrow.circlepath")
                        Text("自动更新周期")
                            .font(BX.Typo.rowTitle)
                            .foregroundStyle(BX.Palette.text)
                        Spacer(minLength: 8)
                        Picker(
                            "自动更新周期",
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
                        }
                        .labelsHidden()
                        .tint(BX.Palette.text2)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .frame(minHeight: BX.Metric.minTap)

                    if !isBeginnerMode {
                        rowDivider
                        navRow(
                            symbol: "lock.shield",
                            title: "保护清单",
                            subtitle: "变更前检查关键服务会不会误切线路",
                            trailing: vm.protectedServices.isEmpty ? nil : "\(vm.protectedServices.count) 项"
                        ) {
                            ProtectedServicesView(vm: vm)
                        }
                    }
                    rowDivider
                    navRow(
                        symbol: "tray.full",
                        title: "待确认更新",
                        subtitle: "触及保护清单的变更会暂缓到这里",
                        trailing: vm.pendingUpdates.isEmpty ? nil : "\(vm.pendingUpdates.count) 项",
                        trailingTint: vm.pendingUpdates.isEmpty ? BX.Palette.text2 : BX.Palette.amber
                    ) {
                        PendingUpdatesView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "clock.badge.checkmark",
                        title: "配置历史与回退",
                        subtitle: "随时恢复到之前的任意版本",
                        trailing: vm.configVersions.isEmpty ? nil : "\(vm.configVersions.count) 版"
                    ) {
                        ConfigHistoryView(vm: vm)
                    }
                }
            }
        }
    }

    // MARK: - 3. Connection & Network (Expert)

    private var networkSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionTitle("连接与网络")
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    navRow(
                        symbol: "antenna.radiowaves.left.and.right",
                        title: "按需求自动连接",
                        subtitle: "按 Wi-Fi、蜂窝网络或睡眠状态自动开关",
                        trailing: nil
                    ) {
                        OnDemandSettingsSubView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "circle.lefthalf.filled",
                        title: "隧道参数（IPv6 / MTU / UDP）",
                        subtitle: "调整底层网卡与转发参数",
                        trailing: nil
                    ) {
                        TunnelAdvancedSubView(
                            ipv6Enabled: $ipv6Enabled,
                            udpEnabled: $udpEnabled,
                            customMtu: $customMtu
                        )
                    }
                    rowDivider
                    navRow(
                        symbol: "square.stack.3d.up",
                        title: "局域网共享代理",
                        subtitle: "允许同局域网设备通过 HTTP / SOCKS5 接入",
                        trailing: vm.localProxyConfig.enabled ? "已开启" : "已关闭",
                        trailingTint: vm.localProxyConfig.enabled ? BX.Palette.ember : BX.Palette.text3
                    ) {
                        DetourAndDiagnosticsView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "bolt.horizontal.circle",
                        title: "引信 · 设备互联",
                        subtitle: "零服务器加密直连家里的 Mac 与局域网",
                        trailing: vm.fuseSettings?.enabled == true
                            ? (vm.fusePeers.isEmpty ? "已开启" : "\(vm.fusePeers.count) 台")
                            : "未开启",
                        trailingTint: vm.fuseSettings?.enabled == true ? BX.Palette.ember : BX.Palette.text3
                    ) {
                        BXFuseView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "point.3.connected.trianglepath.dotted",
                        title: "Tailscale 内网互联",
                        subtitle: "纯 Rust 原生接入 Tailscale / Headscale",
                        trailing: nil
                    ) {
                        TailscaleSettingsSubView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "globe.asia.australia",
                        title: "GEO 规则数据库",
                        subtitle: "管理 GEOIP、GEOSITE 与 ASN 数据",
                        trailing: nil
                    ) {
                        GeoDataSettingsSubView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "signpost.right",
                        title: "测速方式",
                        subtitle: "选择延迟测试协议",
                        trailing: vm.probeMethod == "http204" ? "CONNECT" : "TCP"
                    ) {
                        LatencyMethodSubView(vm: vm)
                    }
                }
            }
        }
    }

    // MARK: - 4. Data, Sync & Logs (formerly DataTabView)

    private var dataAndSyncSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionTitle("数据、同步与日志")
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    navRow(
                        symbol: "icloud",
                        title: "iCloud 与加密备份",
                        subtitle: "零知识端到端加密备份与多设备同步",
                        trailing: nil
                    ) {
                        ICloudBackupSubView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "appletv",
                        title: "Apple TV 局域网同步",
                        subtitle: "向同局域网 Apple TV 发送配置与出口",
                        trailing: nil
                    ) {
                        AppleTvSyncSubView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "waveform.path.ecg",
                        title: "流量统计",
                        subtitle: "本次会话与近 7 天流量记录",
                        trailing: nil
                    ) {
                        TrafficStatsSubView(vm: vm)
                    }
                    if !isBeginnerMode {
                        rowDivider
                        navRow(
                            symbol: "doc.text.magnifyingglass",
                            title: "运行日志",
                            subtitle: "按天查看、导出或清理隧道日志",
                            trailing: nil
                        ) {
                            PersistentLogView(vm: vm)
                        }
                        rowDivider
                        navRow(
                            symbol: "flag",
                            title: "DNS 查询与记录",
                            subtitle: "排查域名解析结果与延迟",
                            trailing: nil
                        ) {
                            DnsLogSubView(vm: vm)
                        }
                        rowDivider
                        navRow(
                            symbol: "arrow.up.arrow.down.circle",
                            title: "出口批量导入与导出",
                            subtitle: "批量导入 URI、导出或清空当前出口",
                            trailing: "\(vm.nodes.count) 个"
                        ) {
                            BXNodesBatchSubView(vm: vm)
                        }
                        rowDivider
                        navRow(
                            symbol: "wand.and.rays",
                            title: "捷径与小组件",
                            subtitle: "Siri 快捷指令与桌面小组件设置",
                            trailing: nil
                        ) {
                            ShortcutsSettingsSubView(vm: vm)
                        }
                        rowDivider
                        navRow(
                            symbol: "ladybug",
                            title: "诊断与排错",
                            subtitle: "导出运行状态与排错报告",
                            trailing: nil
                        ) {
                            DiagnosticsSettingsSubView(vm: vm)
                        }
                    }
                }
            }
        }
    }

    // MARK: - 5. Advanced Toggles (Plain BombX Wording)

    private var advancedSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionTitle("高级选项")
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    toggleRow(
                        symbol: "bell.badge",
                        title: "连接状态提醒",
                        subtitle: "隧道连接或断开时给出提示",
                        isOn: $vpnAlertEnabled
                    )
                    rowDivider
                    toggleRow(
                        symbol: "shuffle",
                        title: "切换线路时保留现有连接",
                        subtitle: "只对新建连接生效，不强制断开正在进行的传输",
                        isOn: $mildPolicyEnabled
                    )
                    rowDivider
                    toggleRow(
                        symbol: "arrow.triangle.2.circlepath",
                        title: "自动轮换出口",
                        subtitle: "在可用出口之间按需轮换",
                        isOn: $autoRotateEnabled
                    )
                    rowDivider
                    toggleRow(
                        symbol: "arrow.triangle.turn.up.right.diamond",
                        title: "兼容默认路由排除（0.0.0.0/31）",
                        subtitle: "与部分系统服务冲突时可开启此兼容项",
                        isOn: $excludeRoute031
                    )
                    rowDivider
                    toggleRow(
                        symbol: "arrow.triangle.branch",
                        title: "包含本地测试路由（10.7.0.1/32）",
                        subtitle: "仅在需要特殊路由探测时开启",
                        isOn: $includeRoute107
                    )
                }
            }
        }
    }

    // MARK: - 6. About & Reset

    private var aboutAndResetSection: some View {
        let shortVer = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.0"
        let buildVer = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"

        return VStack(alignment: .leading, spacing: 8) {
            sectionTitle("关于")
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    infoRow("应用名称", value: AetherSharedConstants.appName)
                    Divider().overlay(BX.Palette.divider).padding(.leading, 16)
                    infoRow("版本", value: "\(shortVer) (Build \(buildVer))")
                    Divider().overlay(BX.Palette.divider).padding(.leading, 16)
                    infoRow("内核引擎", value: "Project Aether Pure-Rust")
                    Divider().overlay(BX.Palette.divider).padding(.leading, 16)
                    infoRow("支持协议", value: "VLESS / Trojan / SS / VMess / Hy2 / TUIC / WG / AnyTLS / S5 / HTTP")
                }
            }

            BXCard(padding: 0) {
                Button(role: .destructive) {
                    BXHaptics.tap()
                    showResetConfirm = true
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "arrow.counterclockwise")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(BX.Palette.amber)
                            .frame(width: 24)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("重置全部配置与数据")
                                .font(BX.Typo.rowTitle)
                                .foregroundStyle(BX.Palette.amber)
                            Text("清空所有出口与配置，恢复为默认规则模板")
                                .font(BX.Typo.note)
                                .foregroundStyle(BX.Palette.text2)
                        }
                        Spacer(minLength: 8)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    .frame(minHeight: BX.Metric.minTap)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - Row helpers

    private func sectionTitle(_ text: String) -> some View {
        Text(text)
            .font(BX.Typo.section)
            .foregroundStyle(BX.Palette.text2)
            .padding(.leading, 4)
            .accessibilityAddTraits(.isHeader)
    }

    private func rowIcon(_ symbol: String) -> some View {
        Image(systemName: symbol)
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(BX.Palette.soft)
            .frame(width: 24)
            .accessibilityHidden(true)
    }

    private var rowDivider: some View {
        Divider()
            .overlay(BX.Palette.divider)
            .padding(.leading, 52)
    }

    private func toggleRow(symbol: String, title: String, subtitle: String, isOn: Binding<Bool>) -> some View {
        Toggle(isOn: isOn) {
            HStack(spacing: 12) {
                rowIcon(symbol)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                    Text(subtitle)
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                }
            }
        }
        .tint(BX.Palette.ember)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(minHeight: BX.Metric.minTap)
    }

    private func navRow<Destination: View>(
        symbol: String,
        title: String,
        subtitle: String,
        trailing: String?,
        trailingTint: Color = BX.Palette.text2,
        @ViewBuilder destination: () -> Destination
    ) -> some View {
        NavigationLink(destination: destination) {
            HStack(spacing: 12) {
                rowIcon(symbol)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                    Text(subtitle)
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                if let trailing, !trailing.isEmpty {
                    Text(trailing)
                        .font(BX.Typo.figureNote)
                        .foregroundStyle(trailingTint)
                }
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BX.Palette.text3)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .frame(minHeight: BX.Metric.minTap)
            .contentShape(Rectangle())
            .accessibilityElement(children: .combine)
        }
        .buttonStyle(.plain)
    }

    private func infoRow(_ title: String, value: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(title)
                .font(BX.Typo.rowTitle)
                .foregroundStyle(BX.Palette.text)
            Spacer(minLength: 12)
            Text(value)
                .font(BX.Typo.note)
                .foregroundStyle(BX.Palette.text2)
                .multilineTextAlignment(.trailing)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Batch Node Import / Export (moved from DataTabView)

struct BXNodesBatchSubView: View {
    @ObservedObject var vm: AetherViewModel

    @AppStorage("import_overwrite_existing") private var overwriteExisting: Bool = false
    @AppStorage("import_auto_rename") private var autoRename: Bool = false

    @State private var showImportNodesSheet = false
    @State private var importNodesText = ""
    @State private var showExportSheet = false
    @State private var exportedUris = ""
    @State private var showDeleteAllConfirm = false
    @State private var showFileImporter = false

    var body: some View {
        List {
            Section("导入选项") {
                Toggle(isOn: $overwriteExisting) {
                    Label("覆盖同名出口", systemImage: "square.on.square")
                }
                Toggle(isOn: $autoRename) {
                    Label("重名时自动编号", systemImage: "doc.badge.plus")
                }
            }

            Section("批量操作") {
                Button {
                    showImportNodesSheet = true
                } label: {
                    Label("粘贴出口 URI 列表", systemImage: "doc.on.clipboard")
                }

                Button {
                    showFileImporter = true
                } label: {
                    Label("从文件导入出口", systemImage: "folder")
                }

                Button {
                    exportedUris = vm.exportAllNodesUris()
                    #if os(iOS)
                    if !exportedUris.isEmpty {
                        UIPasteboard.general.string = exportedUris
                    }
                    #endif
                    showExportSheet = true
                } label: {
                    Label("导出全部出口（\(vm.nodes.count)）", systemImage: "arrowshape.turn.up.right")
                }

                Button(role: .destructive) {
                    showDeleteAllConfirm = true
                } label: {
                    Label("删除全部出口", systemImage: "trash")
                }
            }
        }
        .navigationTitle("出口批量管理")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .alert("删除全部出口", isPresented: $showDeleteAllConfirm) {
            Button("取消", role: .cancel) {}
            Button("全部删除", role: .destructive) {
                vm.deleteAllNodes()
            }
        } message: {
            Text("将清空当前配置中的所有出口，此操作不可撤销。")
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.plainText, .yaml, .json, .data],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let url = urls.first {
                let granted = url.startAccessingSecurityScopedResource()
                defer { if granted { url.stopAccessingSecurityScopedResource() } }
                if let text = try? String(contentsOf: url, encoding: .utf8) {
                    vm.importNodesBatch(
                        rawContent: text,
                        overwriteExisting: overwriteExisting,
                        autoRename: autoRename
                    )
                }
            }
        }
        .sheet(isPresented: $showImportNodesSheet) {
            NavigationStack {
                VStack(spacing: 8) {
                    TextEditor(text: $importNodesText)
                        .font(.system(.footnote, design: .monospaced))
                        .border(.secondary.opacity(0.3))
                        .padding()
                }
                .navigationTitle("导入出口")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showImportNodesSheet = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("导入") {
                            vm.importNodesBatch(
                                rawContent: importNodesText,
                                overwriteExisting: overwriteExisting,
                                autoRename: autoRename
                            )
                            importNodesText = ""
                            showImportNodesSheet = false
                        }
                        .disabled(importNodesText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
        }
        .sheet(isPresented: $showExportSheet) {
            NavigationStack {
                ScrollView {
                    Text(exportedUris.isEmpty ? "当前没有可导出的出口。" : exportedUris)
                        .font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .textSelection(.enabled)
                }
                .navigationTitle("导出出口")
                .toolbar {
                    #if os(iOS)
                    ToolbarItem(placement: .automatic) {
                        Button("复制全部") {
                            UIPasteboard.general.string = exportedUris
                        }
                        .disabled(exportedUris.isEmpty)
                    }
                    #endif
                    ToolbarItem(placement: .confirmationAction) {
                        Button("完成") { showExportSheet = false }
                    }
                }
            }
        }
    }
}

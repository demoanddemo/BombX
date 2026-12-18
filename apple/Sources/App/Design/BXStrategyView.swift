import SwiftUI
import UniformTypeIdentifiers
import AetherKit

// 策略 (redesign step 6): rules, HTTP rewrites, HTTPS decryption, modules,
// network policies, debugging tools, and grouped / foldable local config files.
// Presentation only: every action calls an existing view-model method.

// MARK: - Local config grouping

private enum BXConfigGroupKind: String, CaseIterable, Identifiable {
    case active
    case remote
    case local
    case builtin

    var id: String { rawValue }

    var title: String {
        switch self {
        case .active: return "正在使用"
        case .remote: return "远程订阅"
        case .local: return "本地导入"
        case .builtin: return "默认模板"
        }
    }
}

private struct BXConfigGroup: Identifiable {
    let kind: BXConfigGroupKind
    let files: [ConfigFileView]

    var id: BXConfigGroupKind { kind }
}

// MARK: - 策略

struct BXStrategyView: View {
    @ObservedObject var vm: AetherViewModel

    @Environment(\.bxOpenSettings) private var openSettings
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var showResetConfirm = false
    @State private var showFileImporter = false
    @State private var showUrlImportSheet = false
    @State private var showQRScanner = false
    @State private var importUrlText = ""
    @State private var importNameText = ""
    @State private var detailConfig: ConfigFileView? = nil
    @State private var deleteTarget: ConfigFileView? = nil

    @State private var showWifiUpload = false
    @State private var showExport = false
    @State private var showConfigPresets = false

    @State private var searchingFiles = false
    @State private var fileQuery = ""
    @FocusState private var fileSearchFocused: Bool

    /// Collapsed group keys; non-active groups start collapsed when there are
    /// more than 4 local files so a long list stays manageable.
    @State private var collapsedGroups: Set<BXConfigGroupKind> = []
    @State private var initializedFoldState = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BX.Metric.gap) {
                    header
                    importReportNotice
                    pendingUpdatesNotice
                    coreStrategySection
                    toolsSection
                    transferSection
                    localFilesSection
                }
                .padding(.horizontal, BX.Metric.pagePadding)
                .padding(.top, 8)
                .padding(.bottom, 12)
            }
            .background(BX.Palette.ink.ignoresSafeArea())
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
            .navigationTitle("策略")
            .onAppear { initFoldStateIfNeeded() }
            .onChange(of: vm.configFiles.count) { _ in
                if !initializedFoldState { initFoldStateIfNeeded() }
            }
            .navigationDestination(isPresented: Binding(
                get: { detailConfig != nil },
                set: { if !$0 { detailConfig = nil } }
            )) {
                if let cfg = detailConfig {
                    ConfigFileDetailView(vm: vm, config: cfg)
                }
            }
            .navigationDestination(isPresented: $showWifiUpload) {
                WifiUploadSubView(vm: vm)
            }
            .navigationDestination(isPresented: $showExport) {
                ExportProfileView(vm: vm)
            }
            .alert("恢复默认配置", isPresented: $showResetConfirm) {
                Button("取消", role: .cancel) {}
                Button("恢复", role: .destructive) {
                    vm.resetDefaultConfig()
                }
            } message: {
                Text("将生成并启用干净的 default.conf 规则模板（不包含任何内置节点）。")
            }
            .confirmationDialog(
                "删除配置「\(deleteTarget?.name ?? "")」？",
                isPresented: Binding(
                    get: { deleteTarget != nil },
                    set: { if !$0 { deleteTarget = nil } }
                ),
                titleVisibility: .visible
            ) {
                Button("删除", role: .destructive) {
                    if let target = deleteTarget {
                        vm.deleteSubscription(profileId: target.profileId)
                    }
                    deleteTarget = nil
                }
                Button("取消", role: .cancel) { deleteTarget = nil }
            } message: {
                Text("删除后本地不再保留这份配置文件。")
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
                        vm.importSubscription(rawContent: text, sourceUrl: url.lastPathComponent)
                    }
                }
            }
            .sheet(isPresented: $showUrlImportSheet) {
                urlImportSheet
            }
            .sheet(isPresented: $showConfigPresets) {
                BXConfigPresetsSheet(vm: vm)
            }
            #if os(iOS)
            .sheet(isPresented: $showQRScanner) {
                QRCodeScannerView { payload in
                    vm.handleScannedPayload(payload)
                }
            }
            #endif
        }
    }

    // MARK: - Header

    private var header: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("策略")
                    .font(BX.Typo.pageTitle)
                    .foregroundStyle(BX.Palette.text)
                    .accessibilityAddTraits(.isHeader)
                Text(headerSubtitle)
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            addMenu
            if let openSettings {
                BXRoundIconButton(kind: .settings, label: "设置") { openSettings() }
            }
        }
        .padding(.top, 4)
    }

    private var headerSubtitle: String {
        let enabledModules = vm.modules.filter(\.enabled).count
        var parts: [String] = []
        if let active = vm.configFiles.first(where: \.isActive) {
            parts.append(active.name)
        }
        parts.append("\(vm.rules.count) 规则")
        if !vm.httpRules.isEmpty {
            parts.append("\(vm.httpRules.count) HTTP")
        }
        if enabledModules > 0 {
            parts.append("\(enabledModules) 模块")
        }
        return parts.joined(separator: " · ")
    }

    private var addMenu: some View {
        Menu {
            Button {
                showConfigPresets = true
            } label: {
                Label("热门规则配置模板", systemImage: "sparkles")
            }
            Divider()
            Button {
                showFileImporter = true
            } label: {
                Label("从文件 / iCloud 导入", systemImage: "folder")
            }
            Button {
                showUrlImportSheet = true
            } label: {
                Label("从 URL 下载配置", systemImage: "link")
            }
            #if os(iOS)
            Button {
                showQRScanner = true
            } label: {
                Label("扫描二维码", systemImage: "qrcode.viewfinder")
            }
            #endif
            Divider()
            Button {
                showWifiUpload = true
            } label: {
                Label("家庭控制台 & Wi-Fi 上传", systemImage: "wifi.router")
            }
            Button {
                showExport = true
            } label: {
                Label("导出配置", systemImage: "square.and.arrow.up")
            }
            Divider()
            Button(role: .destructive) {
                showResetConfirm = true
            } label: {
                Label("恢复默认配置", systemImage: "arrow.uturn.backward")
            }
        } label: {
            Image(systemName: "plus")
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(BX.Palette.soft)
                .frame(width: BX.Metric.minTap, height: BX.Metric.minTap)
                .background(Circle().fill(BX.Palette.surface))
                .overlay(Circle().strokeBorder(BX.Palette.stroke, lineWidth: 1))
        }
        .accessibilityLabel("导入与管理配置")
    }

    // MARK: - Notices

    @ViewBuilder
    private var importReportNotice: some View {
        if let report = vm.lastImportReport,
           !report.skippedSections.isEmpty || report.remoteListsTotal > 0 || report.networkPoliciesAdded > 0
        {
            BXCard(padding: 16) {
                HStack {
                    Text("上次导入")
                        .font(BX.Typo.section)
                        .foregroundStyle(BX.Palette.text)
                    Spacer()
                    Button("知道了") {
                        BXHaptics.tap()
                        vm.lastImportReport = nil
                    }
                    .font(BX.Typo.note.weight(.semibold))
                    .foregroundStyle(BX.Palette.ember)
                    .buttonStyle(.plain)
                }
                ImportReportSummary(report: report) {
                    vm.importConfigEmbeddedCa(profileId: report.profileId)
                }
            }
        }
    }

    @ViewBuilder
    private var pendingUpdatesNotice: some View {
        if !vm.pendingUpdates.isEmpty {
            NavigationLink {
                PendingUpdatesView(vm: vm)
            } label: {
                BXCard(padding: 16) {
                    HStack(spacing: 10) {
                        BXRouteGlyph(destination: .attention, size: 12)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("有 \(vm.pendingUpdates.count) 项待确认的配置更新")
                                .font(BX.Typo.rowTitle)
                                .foregroundStyle(BX.Palette.text)
                            Text("查看变化后再决定是否应用")
                                .font(BX.Typo.note)
                                .foregroundStyle(BX.Palette.text2)
                        }
                        Spacer(minLength: 8)
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(BX.Palette.text3)
                            .accessibilityHidden(true)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: - Core Strategy

    private var coreStrategySection: some View {
        let enabledModules = vm.modules.filter(\.enabled).count
        let mitmOn = vm.mitmSettings?.enabled ?? false
        let mitmHosts = vm.mitmSettings?.hostnames.count ?? 0
        let mitmBadge = mitmOn ? (mitmHosts > 0 ? "已开启 · \(mitmHosts)" : "已开启") : "未开启"

        return VStack(alignment: .leading, spacing: 8) {
            sectionTitle("规则与改写")
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    navRow(
                        symbol: "slider.horizontal.3",
                        title: "分流规则与 DNS",
                        subtitle: "自定义规则、RULE-SET、Host 与 Fake-IP",
                        trailing: "\(vm.rules.count) 条"
                    ) {
                        RulesAndToolsView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "arrow.triangle.swap",
                        title: "HTTP 改写规则",
                        subtitle: "拦截、重定向、请求头与正文改写",
                        trailing: "\(vm.httpRules.count) 条"
                    ) {
                        HttpRulesView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "lock.open",
                        title: "HTTPS 解密",
                        subtitle: "证书安装、解密域名与临时放行",
                        trailing: mitmBadge,
                        trailingTint: mitmOn ? BX.Palette.ember : BX.Palette.text3
                    ) {
                        MitmView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "terminal",
                        title: "脚本",
                        subtitle: "请求/响应/定时脚本开关、参数、试运行与存储",
                        trailing: vm.scripts.isEmpty ? nil : "\(vm.scripts.filter(\.enabled).count)/\(vm.scripts.count)"
                    ) {
                        ScriptsView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "chevron.left.forwardslash.chevron.right",
                        title: "模块与插件",
                        subtitle: "安装、排序、参数、更新确认与权限审计",
                        trailing: vm.modules.isEmpty ? "0" : "\(enabledModules)/\(vm.modules.count)"
                    ) {
                        M415ModulesView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "bolt.horizontal.circle",
                        title: "引信 · 设备互联",
                        subtitle: "加密直连家里的 Mac、NAS 与局域网服务",
                        trailing: vm.fuseSettings?.enabled == true
                            ? (vm.fusePeers.isEmpty ? "已开启" : "\(vm.fusePeers.count) 台")
                            : nil,
                        trailingTint: vm.fuseSettings?.enabled == true ? BX.Palette.ember : BX.Palette.text3
                    ) {
                        BXFuseView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "wifi",
                        title: "Wi-Fi 与网络策略",
                        subtitle: "按 Wi-Fi 或蜂窝网络自动切换分流",
                        trailing: vm.networkPolicies.isEmpty ? nil : "\(vm.networkPolicies.count) 条"
                    ) {
                        NetworkPoliciesView(vm: vm)
                    }
                }
            }
        }
    }

    // MARK: - Tools & Assistant

    private var toolsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionTitle("调试与助手")
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    navRow(
                        symbol: "wand.and.stars",
                        title: "问 BombX（AI 配置助手）",
                        subtitle: "自然语言写规则、诊断与回滚",
                        trailing: nil
                    ) {
                        AiAssistantView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "flask",
                        title: "规则调试与体检",
                        subtitle: "模拟域名命中、规则体检与导出",
                        trailing: nil
                    ) {
                        RuleDebuggerView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "sparkles.rectangle.stack",
                        title: "智能选路解释与固定",
                        subtitle: "查看域名选路原因与站点固定",
                        trailing: vm.domainPins.isEmpty ? nil : "\(vm.domainPins.count) 个固定"
                    ) {
                        SmartRoutingExplainView(vm: vm)
                    }
                }
            }
        }
    }

    // MARK: - Transfer & Backup

    private var transferSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionTitle("导入、导出与遥控")
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    Button {
                        BXHaptics.tap()
                        showConfigPresets = true
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "sparkles")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(BX.Palette.ember)
                                .frame(width: 24)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("热门规则配置模板")
                                    .font(BX.Typo.rowTitle)
                                    .foregroundStyle(BX.Palette.text)
                                Text("内置国内直连、白名单、AI 分流与社区热门去广告规则")
                                    .font(BX.Typo.note)
                                    .foregroundStyle(BX.Palette.text2)
                                    .lineLimit(1)
                            }
                            Spacer(minLength: 8)
                            Text("纯规则")
                                .font(BX.Typo.figureNote)
                                .foregroundStyle(BX.Palette.ember)
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(BX.Palette.text3)
                                .accessibilityHidden(true)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                        .frame(minHeight: BX.Metric.minTap)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    rowDivider
                    navRow(
                        symbol: "wifi.router",
                        title: "家庭控制台 & Wi-Fi 上传",
                        subtitle: "局域网浏览器遥控与拖拽上传配置",
                        trailing: "Web"
                    ) {
                        WifiUploadSubView(vm: vm)
                    }
                    rowDivider
                    navRow(
                        symbol: "square.and.arrow.up",
                        title: "导出配置",
                        subtitle: "导出为 Clash、Surge、Shadowrocket 等格式",
                        trailing: nil
                    ) {
                        ExportProfileView(vm: vm)
                    }
                    rowDivider
                    Button {
                        BXHaptics.tap()
                        showResetConfirm = true
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "arrow.uturn.backward")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(BX.Palette.soft)
                                .frame(width: 24)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("恢复默认配置")
                                    .font(BX.Typo.rowTitle)
                                    .foregroundStyle(BX.Palette.text)
                                Text("生成并启用干净的 default.conf 规则模板")
                                    .font(BX.Typo.note)
                                    .foregroundStyle(BX.Palette.text2)
                                    .lineLimit(1)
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
    }

    // MARK: - Local Config Files (Grouped & Foldable)

    private var subscriptionById: [String: SubscriptionView] {
        Dictionary(uniqueKeysWithValues: vm.subscriptions.map { ($0.profileId, $0) })
    }

    private var filteredConfigFiles: [ConfigFileView] {
        let q = fileQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return vm.configFiles }
        return vm.configFiles.filter { $0.name.localizedCaseInsensitiveContains(q) }
    }

    private var configGroups: [BXConfigGroup] {
        let subs = subscriptionById
        let files = filteredConfigFiles

        var active: [ConfigFileView] = []
        var remote: [ConfigFileView] = []
        var local: [ConfigFileView] = []
        var builtin: [ConfigFileView] = []

        for cfg in files {
            if cfg.isActive {
                active.append(cfg)
            } else if let sub = subs[cfg.profileId],
                      let url = sub.sourceUrl?.trimmingCharacters(in: .whitespacesAndNewlines),
                      url.hasPrefix("http://") || url.hasPrefix("https://")
            {
                remote.append(cfg)
            } else if cfg.isDefault {
                builtin.append(cfg)
            } else {
                local.append(cfg)
            }
        }

        let ordered: [(BXConfigGroupKind, [ConfigFileView])] = [
            (.active, active),
            (.remote, remote),
            (.local, local),
            (.builtin, builtin),
        ]
        return ordered.compactMap { kind, items in
            items.isEmpty ? nil : BXConfigGroup(kind: kind, files: items)
        }
    }

    private var allNonActiveGroupsCollapsed: Bool {
        let nonActive = configGroups.map(\.kind).filter { $0 != .active }
        guard !nonActive.isEmpty else { return false }
        return nonActive.allSatisfy { collapsedGroups.contains($0) }
    }

    private func isGroupExpanded(_ kind: BXConfigGroupKind) -> Bool {
        if !fileQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        return !collapsedGroups.contains(kind)
    }

    private func initFoldStateIfNeeded() {
        guard !initializedFoldState, !vm.configFiles.isEmpty else { return }
        initializedFoldState = true
        // When there are many local files, keep only the active config open by
        // default so the Strategy page stays compact.
        if vm.configFiles.count > 4 {
            collapsedGroups = [.remote, .local, .builtin]
        } else {
            collapsedGroups = []
        }
    }

    private var localFilesSection: some View {
        let groups = configGroups
        let subs = subscriptionById

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                sectionTitle("本地配置")
                if !vm.configFiles.isEmpty {
                    Text("\(vm.configFiles.count)")
                        .font(BX.Typo.figureNote)
                        .foregroundStyle(BX.Palette.text3)
                }
                Spacer(minLength: 8)
                if vm.configFiles.count >= 5 {
                    Button {
                        BXHaptics.tap()
                        BXMotion.run(reduceMotion: reduceMotion, .easeOut(duration: 0.2)) {
                            searchingFiles.toggle()
                            if !searchingFiles { fileQuery = "" }
                        }
                        fileSearchFocused = searchingFiles
                    } label: {
                        Image(systemName: searchingFiles ? "xmark.circle.fill" : "magnifyingglass")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(BX.Palette.text2)
                            .frame(minWidth: 32, minHeight: 32)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(searchingFiles ? "收起配置搜索" : "搜索本地配置")
                }
                if groups.count > 1 && fileQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Button {
                        BXHaptics.tap()
                        BXMotion.run(reduceMotion: reduceMotion) {
                            if allNonActiveGroupsCollapsed {
                                collapsedGroups.removeAll()
                            } else {
                                collapsedGroups = Set(groups.map(\.kind).filter { $0 != .active })
                            }
                        }
                    } label: {
                        Text(allNonActiveGroupsCollapsed ? "展开全部" : "折叠其他")
                            .font(BX.Typo.note.weight(.semibold))
                            .foregroundStyle(BX.Palette.ember)
                            .padding(.vertical, 4)
                    }
                    .buttonStyle(.plain)
                }
            }

            if searchingFiles {
                fileSearchField
            }

            if vm.configFiles.isEmpty {
                BXCard {
                    Text("还没有本地配置文件。你可以直接添加热门规则模板，或从文件、URL、二维码导入。")
                        .font(BX.Typo.body)
                        .foregroundStyle(BX.Palette.text2)
                    HStack(spacing: 10) {
                        Button("热门规则模板") {
                            BXHaptics.tap()
                            showConfigPresets = true
                        }
                        .buttonStyle(BXCapsuleButtonStyle(tone: .primary))

                        Button("从文件导入") {
                            BXHaptics.tap()
                            showFileImporter = true
                        }
                        .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))
                    }
                }
            } else if groups.isEmpty {
                BXCard {
                    Text("没有找到名称包含「\(fileQuery)」的配置文件。")
                        .font(BX.Typo.body)
                        .foregroundStyle(BX.Palette.text2)
                }
            } else {
                VStack(spacing: 10) {
                    ForEach(groups) { group in
                        configGroupCard(group, subs: subs)
                    }
                }
            }
        }
    }

    private var fileSearchField: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(BX.Palette.text3)
                .accessibilityHidden(true)
            TextField("搜索配置文件名称", text: $fileQuery)
                .font(BX.Typo.body)
                .foregroundStyle(BX.Palette.text)
                .focused($fileSearchFocused)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
        }
        .padding(.horizontal, 14)
        .frame(minHeight: BX.Metric.minTap)
        .background(
            RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                .fill(BX.Palette.surface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                .strokeBorder(BX.Palette.stroke, lineWidth: 1)
        )
    }

    private func configGroupCard(_ group: BXConfigGroup, subs: [String: SubscriptionView]) -> some View {
        let expanded = isGroupExpanded(group.kind)

        return BXCard(padding: 0) {
            VStack(spacing: 0) {
                Button {
                    BXHaptics.tap()
                    BXMotion.run(reduceMotion: reduceMotion) {
                        if collapsedGroups.contains(group.kind) {
                            collapsedGroups.remove(group.kind)
                        } else {
                            collapsedGroups.insert(group.kind)
                        }
                    }
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: expanded ? "chevron.down" : "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(BX.Palette.text3)
                            .frame(width: 14)
                        Text(group.kind.title)
                            .font(BX.Typo.rowTitle)
                            .foregroundStyle(group.kind == .active ? BX.Palette.ember : BX.Palette.text)
                        Text("\(group.files.count)")
                            .font(BX.Typo.figureNote)
                            .foregroundStyle(BX.Palette.text3)
                        Spacer(minLength: 8)
                        if !expanded, let first = group.files.first {
                            Text(group.files.count == 1 ? first.name : "\(first.name) 等")
                                .font(BX.Typo.note)
                                .foregroundStyle(BX.Palette.text3)
                                .lineLimit(1)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    .frame(minHeight: BX.Metric.minTap)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(group.kind.title)，\(group.files.count) 份配置，\(expanded ? "已展开" : "已折叠")")

                if expanded {
                    ForEach(Array(group.files.enumerated()), id: \.element.profileId) { _, cfg in
                        Divider().overlay(BX.Palette.divider).padding(.leading, 16)
                        configFileRow(cfg, sub: subs[cfg.profileId])
                    }
                }
            }
        }
    }

    private func configFileRow(_ cfg: ConfigFileView, sub: SubscriptionView?) -> some View {
        HStack(spacing: 10) {
            Button {
                BXHaptics.tap()
                vm.activateConfigFile(profileId: cfg.profileId)
            } label: {
                HStack(spacing: 10) {
                    Circle()
                        .fill(cfg.isActive ? BX.Palette.ember : (cfg.isDefault ? BX.Palette.tide : BX.Palette.line))
                        .frame(width: 8, height: 8)
                        .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(cfg.name)
                                .font(BX.Typo.rowTitle)
                                .foregroundStyle(BX.Palette.text)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            if cfg.isActive {
                                badgePill("使用中", foreground: BX.Palette.ember, background: BX.Palette.emberSoft)
                            }
                            if cfg.isDefault {
                                badgePill("默认", foreground: BX.Palette.text2, background: BX.Palette.badge)
                            }
                        }
                        Text(fileMetadata(cfg, sub: sub))
                            .font(BX.Typo.figureNote)
                            .foregroundStyle(BX.Palette.text2)
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
            }
            .buttonStyle(.plain)
            .accessibilityElement(children: .combine)
            .accessibilityHint(cfg.isActive ? "当前正在使用" : "轻点启用这份配置")

            Button {
                BXHaptics.tap()
                detailConfig = cfg
            } label: {
                Image(systemName: "info.circle")
                    .font(.system(size: 17))
                    .foregroundStyle(BX.Palette.text2)
                    .frame(width: 36, height: BX.Metric.minTap)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("查看或编辑 \(cfg.name)")

            Menu {
                if !cfg.isActive {
                    Button {
                        vm.activateConfigFile(profileId: cfg.profileId)
                    } label: {
                        Label("设为当前配置", systemImage: "checkmark.circle")
                    }
                }
                Button {
                    detailConfig = cfg
                } label: {
                    Label("查看与编辑", systemImage: "doc.text")
                }
                if let sub,
                   let url = sub.sourceUrl?.trimmingCharacters(in: .whitespacesAndNewlines),
                   url.hasPrefix("http://") || url.hasPrefix("https://")
                {
                    Button {
                        vm.refreshSubscription(profileId: cfg.profileId)
                    } label: {
                        Label("从原地址更新", systemImage: "arrow.clockwise")
                    }
                }
                Button {
                    importUrlText = sub?.sourceUrl ?? ""
                    importNameText = cfg.name
                    showUrlImportSheet = true
                } label: {
                    Label("填入地址更新", systemImage: "link")
                }
                Divider()
                Button(role: .destructive) {
                    deleteTarget = cfg
                } label: {
                    Label("删除", systemImage: "trash")
                }
            } label: {
                Image(systemName: "ellipsis")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(BX.Palette.text3)
                    .frame(width: 32, height: BX.Metric.minTap)
                    .contentShape(Rectangle())
            }
            .accessibilityLabel("更多操作：\(cfg.name)")
        }
        .padding(.leading, 16)
        .padding(.trailing, 10)
        .padding(.vertical, 6)
        .frame(minHeight: BX.Metric.minTap)
        .contextMenu {
            if !cfg.isActive {
                Button {
                    vm.activateConfigFile(profileId: cfg.profileId)
                } label: {
                    Label("设为当前配置", systemImage: "checkmark.circle")
                }
            }
            Button {
                detailConfig = cfg
            } label: {
                Label("查看与编辑", systemImage: "doc.text")
            }
            Button(role: .destructive) {
                deleteTarget = cfg
            } label: {
                Label("删除", systemImage: "trash")
            }
        }
    }

    private func fileMetadata(_ cfg: ConfigFileView, sub: SubscriptionView?) -> String {
        var parts = [formatDate(cfg.updatedAtMs), BXFormat.bytes(cfg.sizeBytes)]
        if let sub, sub.nodeCount > 0 {
            parts.append("\(sub.nodeCount) 出口")
        }
        return parts.joined(separator: " · ")
    }

    private func badgePill(_ text: String, foreground: Color, background: Color) -> some View {
        Text(text)
            .font(BX.Typo.note.weight(.semibold))
            .foregroundStyle(foreground)
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(Capsule(style: .continuous).fill(background))
            .fixedSize()
    }

    // MARK: - Reusable row & section helpers

    private func sectionTitle(_ text: String) -> some View {
        Text(text)
            .font(BX.Typo.section)
            .foregroundStyle(BX.Palette.text2)
            .padding(.leading, 4)
            .accessibilityAddTraits(.isHeader)
    }

    private var rowDivider: some View {
        Divider()
            .overlay(BX.Palette.divider)
            .padding(.leading, 52)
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
                Image(systemName: symbol)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(BX.Palette.soft)
                    .frame(width: 24)
                    .accessibilityHidden(true)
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

    // MARK: - URL Import Sheet

    private var urlImportSheet: some View {
        NavigationStack {
            Form {
                Section("从 URL 下载或更新配置") {
                    TextField("https://example.com/config.conf", text: $importUrlText)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                    TextField("名称（可选）", text: $importNameText)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                }
            }
            .navigationTitle("按地址下载配置")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        importUrlText = ""
                        importNameText = ""
                        showUrlImportSheet = false
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("下载") {
                        let name = importNameText.trimmingCharacters(in: .whitespacesAndNewlines)
                        vm.addSubscriptionUrl(
                            url: importUrlText,
                            name: name.isEmpty ? nil : name,
                            userAgent: nil
                        )
                        importUrlText = ""
                        importNameText = ""
                        showUrlImportSheet = false
                    }
                    .disabled(importUrlText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }

    private func formatDate(_ ms: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000.0)
        return Self.dateFormatter.string(from: date)
    }

    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f
    }()
}

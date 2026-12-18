import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#endif

/// BombX Flagship Home Dashboard:
/// - Modern Hero Connection Card with live throughput gradient sparkline & active node badge
/// - Signature "智能选优" (1-tap probe & auto-switch to fastest healthy node)
/// - Global Routing entry, Connectivity Test & Latency Sort Quick Dock
/// - Collapsible Subscription & Local Node cards with country flags, signal bars & RTT pills
struct HomeDashboardView: View {
    @ObservedObject var vm: AetherViewModel
    /// macOS still uses this page as 首页; the iOS layout replaced it with
    /// 此刻 and 出口 (redesign steps 3 and 4).
    var title: String = "首页"
    /// Off where another page already opens onboarding.
    var autoOnboarding: Bool = true

    @AppStorage("routing_scene_mode_active", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var sceneModeActive: Bool = false
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true
    // Same key as the 触感反馈 switch in settings.
    @AppStorage("app_haptics")
    private var hapticEnabled: Bool = true

    @State private var showOnboarding = false
    @State private var showQRScanner = false
    @State private var showAddNode = false
    @State private var sortNodesByRtt = false
    @State private var expandedSubIds: Set<String> = []
    @State private var renameTargetId: String?
    @State private var renameDraft = ""
    @State private var showReport = false
    @State private var reportTargetName = ""
    @State private var localSectionExpanded = true

    private var routingModeLabel: String {
        if sceneModeActive { return "场景" }
        switch vm.routingMode {
        case .rule: return "配置"
        case .global: return "代理"
        case .direct: return "直连"
        }
    }

    private var activeNode: NodeView? {
        guard let activeId = vm.activeNodeId else { return nil }
        return vm.nodes.first(where: { $0.id == activeId })
    }

    private var displayedNodes: [NodeView] {
        if sortNodesByRtt {
            return vm.nodes.sorted { a, b in
                let ra = a.rttMs ?? UInt32.max
                let rb = b.rttMs ?? UInt32.max
                if ra != rb { return ra < rb }
                return a.name < b.name
            }
        }
        return vm.nodes
    }

    var body: some View {
        NavigationStack {
            List {
                // Hero Connection & Smart Optimization Card
                Section {
                    VStack(spacing: 14) {
                        HStack(spacing: 14) {
                            ZStack {
                                Circle()
                                    .fill(
                                        vm.isConnected
                                            ? LinearGradient(
                                                colors: [.green.opacity(0.22), .mint.opacity(0.10)],
                                                startPoint: .topLeading,
                                                endPoint: .bottomTrailing
                                            )
                                            : LinearGradient(
                                                colors: [Color.secondary.opacity(0.14), Color.secondary.opacity(0.06)],
                                                startPoint: .topLeading,
                                                endPoint: .bottomTrailing
                                            )
                                    )
                                    .frame(width: 48, height: 48)

                                Image(systemName: vm.isConnected ? "bolt.shield.fill" : "shield")
                                    .font(.system(size: 22, weight: .semibold))
                                    .foregroundStyle(vm.isConnected ? .green : .secondary)
                            }

                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(vm.isConnected ? "已加密连接" : "未连接")
                                        .font(.headline)
                                    if vm.isConnected {
                                        Circle()
                                            .fill(.green)
                                            .frame(width: 7, height: 7)
                                    }
                                }

                                if let node = activeNode {
                                    HStack(spacing: 4) {
                                        Text(NodeDisplayHelper.flagEmoji(for: node))
                                            .font(.caption)
                                        Text(node.name)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                } else {
                                    Text(vm.nodes.isEmpty ? "尚未添加节点" : "共 \(vm.nodes.count) 个节点就绪")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }

                            Spacer()

                            Toggle(
                                "",
                                isOn: Binding(
                                    get: { vm.isConnected },
                                    set: { _ in
                                        triggerHaptic(.medium)
                                        vm.toggleTunnel()
                                    }
                                )
                            )
                            .labelsHidden()
                            .tint(.green)
                        }

                        // Live throughput pills + area sparkline when connected
                        if vm.isConnected {
                            HStack(spacing: 10) {
                                speedPill(
                                    icon: "arrow.down",
                                    color: .green,
                                    text: formatBps(vm.latestTick?.downloadBps ?? 0)
                                )
                                speedPill(
                                    icon: "arrow.up",
                                    color: .blue,
                                    text: formatBps(vm.latestTick?.uploadBps ?? 0)
                                )
                                Spacer()
                                if let activeRtt = activeNode?.rttMs {
                                    RttBadge(rttMs: activeRtt)
                                }
                            }

                            if !vm.downloadHistory.isEmpty {
                                GradientSpeedSparkline(samples: vm.downloadHistory)
                                    .frame(height: 38)
                            }
                        }

                        // 3-Action Smart Quick Dock (BombX Signature UX)
                        HStack(spacing: 8) {
                            quickActionButton(
                                title: "智能选优",
                                icon: "wand.and.stars",
                                tint: .accentColor,
                                isBusy: vm.isProbing,
                                disabled: vm.isProbing || vm.nodes.isEmpty
                            ) {
                                triggerHaptic(.light)
                                vm.smartSelectFastestNode()
                            }

                            quickActionButton(
                                title: "延迟测速",
                                icon: "speedometer",
                                tint: .primary,
                                isBusy: false,
                                disabled: vm.isProbing || vm.nodes.isEmpty
                            ) {
                                triggerHaptic(.light)
                                vm.probeAllNodes()
                            }

                            quickActionButton(
                                title: sortNodesByRtt ? "已排序" : "延迟排序",
                                icon: "arrow.up.arrow.down",
                                tint: sortNodesByRtt ? .accentColor : .primary,
                                isBusy: false,
                                disabled: vm.nodes.isEmpty
                            ) {
                                triggerHaptic(.light)
                                withAnimation(.snappy) { sortNodesByRtt.toggle() }
                            }
                        }
                    }
                    .padding(.vertical, 4)

                    NavigationLink {
                        GlobalRoutingView(vm: vm)
                    } label: {
                        HStack {
                            Label("全局路由", systemImage: "arrow.triangle.branch")
                                .foregroundStyle(.primary)
                            Spacer()
                            Text(routingModeLabel)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(Color.accentColor)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.accentColor.opacity(0.12))
                                .clipShape(Capsule())
                        }
                    }

                    NavigationLink {
                        SmartGroupsView(vm: vm)
                    } label: {
                        HStack {
                            Label("智能选路", systemImage: "point.3.filled.connected.trianglepath.dotted")
                                .foregroundStyle(.primary)
                            Spacer()
                            if !vm.smartUpgradeCandidates.isEmpty {
                                Text("\(vm.smartUpgradeCandidates.count) 个组可升级")
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(.orange)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Color.orange.opacity(0.12))
                                    .clipShape(Capsule())
                            }
                        }
                    }

                    NavigationLink {
                        SiteDiagnosisView(vm: vm)
                    } label: {
                        Label("网站诊断", systemImage: "stethoscope")
                            .foregroundStyle(.primary)
                    }

                    if !isBeginnerMode {
                    NavigationLink {
                        NetworkLabView(vm: vm)
                    } label: {
                        HStack {
                            Label("网络实验室", systemImage: "flask.fill")
                                .foregroundStyle(.primary)
                            Spacer()
                            Text("解锁检测 • 真测速")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.purple)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.purple.opacity(0.12))
                                .clipShape(Capsule())
                        }
                    }
                    }
                }

                // Smart Auto-Select result banner
                if let banner = vm.smartBanner {
                    Section {
                        HStack(spacing: 10) {
                            Image(systemName: "sparkles")
                                .foregroundStyle(Color.accentColor)
                            Text(banner)
                                .font(.footnote)
                                .foregroundStyle(.primary)
                            Spacer()
                            Button {
                                withAnimation { vm.smartBanner = nil }
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                // Empty-state compliant onboarding (SPEC §6.1: zero bundled nodes)
                if vm.nodes.isEmpty && vm.subscriptions.isEmpty {
                    Section("开始使用") {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("点击右上角 + 添加订阅链接或手动节点，或扫描二维码快速导入（支持 URI 列表、Clash YAML、sing-box JSON、SIP008、Shadowrocket .conf）。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Button {
                                showOnboarding = true
                            } label: {
                                Label("三步上手", systemImage: "sparkles")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            HStack(spacing: 10) {
                                Button {
                                    showAddNode = true
                                } label: {
                                    Label("添加节点 / 订阅", systemImage: "plus.circle.fill")
                                }
                                .buttonStyle(.bordered)

                                #if os(iOS)
                                Button {
                                    showQRScanner = true
                                } label: {
                                    Label("扫描二维码", systemImage: "qrcode.viewfinder")
                                }
                                .buttonStyle(.bordered)
                                #endif
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                // Policy Groups quick switcher (when multi-group Clash/Shadowrocket config is active)
                if vm.groups.count > 1 {
                    Section("应用分流策略组") {
                        ForEach(vm.groups, id: \.id) { group in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(group.name).font(.subheadline.weight(.semibold))
                                    Spacer()
                                    Text(String(describing: group.strategy))
                                        .font(.caption2)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(.thinMaterial)
                                        .clipShape(Capsule())
                                }
                                if group.strategy == .smart {
                                    Text(smartSummary(group))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                ScrollView(.horizontal, showsIndicators: false) {
                                    HStack(spacing: 8) {
                                        ForEach(group.memberIds, id: \.self) { member in
                                            let selected = group.activeNodeId == member
                                            Button(member) {
                                                triggerHaptic(.light)
                                                vm.selectNode(groupId: group.id, nodeId: member)
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                            .tint(selected ? .accentColor : .secondary)
                                        }
                                    }
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                // Collapsible Subscription Cards
                if !vm.subscriptions.isEmpty {
                    ForEach(vm.subscriptions, id: \.profileId) { sub in
                        let isActiveProfile = vm.activeProfileId == sub.profileId
                        let isExpanded = expandedSubIds.contains(sub.profileId)
                        Section {
                            SubscriptionHeaderRow(
                                sub: sub,
                                hasPending: vm.pendingUpdates.contains {
                                    $0.sourceKind == "subscription" && $0.sourceName == sub.name
                                },
                                isActive: isActiveProfile,
                                isExpanded: isExpanded,
                                isBusy: vm.isBusy,
                                onToggleExpand: {
                                    withAnimation(.snappy) {
                                        if isExpanded {
                                            expandedSubIds.remove(sub.profileId)
                                        } else {
                                            expandedSubIds.insert(sub.profileId)
                                            if !isActiveProfile {
                                                vm.activateConfigFile(profileId: sub.profileId)
                                            }
                                        }
                                    }
                                },
                                onRefresh: {
                                    triggerHaptic(.light)
                                    vm.refreshSubscription(profileId: sub.profileId)
                                }
                            )
                            .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                Button(role: .destructive) {
                                    vm.deleteSubscription(profileId: sub.profileId)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                            .contextMenu {
                                Button {
                                    renameDraft = sub.name
                                    renameTargetId = sub.profileId
                                } label: {
                                    Label("重命名", systemImage: "pencil")
                                }
                                Button {
                                    vm.loadSubscriptionReport(profileId: sub.profileId)
                                    reportTargetName = sub.name
                                    showReport = true
                                } label: {
                                    Label("更新报告", systemImage: "doc.text.magnifyingglass")
                                }
                                Button {
                                    vm.refreshSubscription(profileId: sub.profileId)
                                } label: {
                                    Label("立即更新", systemImage: "arrow.clockwise")
                                }
                            }

                            if isExpanded && isActiveProfile {
                                ForEach(displayedNodes, id: \.id) { node in
                                    nodeRow(node)
                                }
                            }
                        }
                    }
                } else if !vm.nodes.isEmpty {
                    // Local Nodes Card when there are manual nodes without remote subscriptions
                    Section {
                        Button {
                            withAnimation(.snappy) { localSectionExpanded.toggle() }
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: localSectionExpanded ? "chevron.down" : "chevron.right")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .frame(width: 16)
                                Text("本地节点")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Spacer()
                                Text("\(vm.nodes.count)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        if localSectionExpanded {
                            ForEach(displayedNodes, id: \.id) { node in
                                nodeRow(node)
                            }
                        }
                    }
                }

                if !vm.pendingUpdates.isEmpty {
                    Section {
                        NavigationLink {
                            PendingUpdatesView(vm: vm)
                        } label: {
                            Label(
                                "有 \(vm.pendingUpdates.count) 个更新被暂缓，等你确认",
                                systemImage: "exclamationmark.shield"
                            )
                            .foregroundStyle(.orange)
                        }
                    }
                }

                if let warning = vm.memoryWarning {
                    Section {
                        Label(warning, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                    }
                }

                if let err = vm.lastError {
                    Section {
                        Label(err, systemImage: "xmark.octagon.fill")
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle(title)
            .alert(
                "重命名订阅",
                isPresented: Binding(
                    get: { renameTargetId != nil },
                    set: { if !$0 { renameTargetId = nil } }
                )
            ) {
                TextField("名称", text: $renameDraft)
                Button("取消", role: .cancel) { renameTargetId = nil }
                Button("保存") {
                    if let id = renameTargetId {
                        vm.renameSubscription(profileId: id, name: renameDraft)
                    }
                    renameTargetId = nil
                }
            } message: {
                Text("以后更新订阅也会保留这个名字。")
            }
            .sheet(isPresented: $showReport) {
                SubscriptionReportView(report: vm.subscriptionReport, fallbackName: reportTargetName)
            }
            .toolbar {
                #if os(iOS)
                ToolbarItem(placement: .navigationBarLeading) {
                    Button {
                        showQRScanner = true
                    } label: {
                        Image(systemName: "qrcode.viewfinder")
                    }
                }
                #endif
                ToolbarItem(placement: .automatic) {
                    Button {
                        showAddNode = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .navigationDestination(isPresented: $showAddNode) {
                AddNodeView(vm: vm)
            }
            .sheet(isPresented: $showQRScanner) {
                QRCodeScannerView { payload in
                    vm.handleScannedPayload(payload)
                }
            }
            .sheet(isPresented: $showOnboarding) {
                OnboardingView(vm: vm)
            }
            .onAppear {
                if vm.isConnected && vm.groups.contains(where: { $0.strategy == .smart }) {
                    vm.refreshSmartRouting()
                }
                if autoOnboarding && vm.nodes.isEmpty && vm.subscriptions.isEmpty
                    && !UserDefaults.standard.bool(forKey: "onboarding_done")
                {
                    showOnboarding = true
                }
                if expandedSubIds.isEmpty, let activeId = vm.activeProfileId {
                    expandedSubIds.insert(activeId)
                }
            }
            .onChange(of: vm.activeProfileId) { newActive in
                if let id = newActive {
                    expandedSubIds.insert(id)
                }
            }
        }
    }

    private func speedPill(icon: String, color: Color, text: String) -> some View {
        HStack(spacing: 4) {
            Image(systemName: icon)
                .font(.caption2.weight(.bold))
                .foregroundStyle(color)
            Text(text)
                .font(.caption.monospacedDigit().weight(.medium))
                .foregroundStyle(.primary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(color.opacity(0.10))
        .clipShape(Capsule())
    }

    private func quickActionButton(
        title: String,
        icon: String,
        tint: Color,
        isBusy: Bool,
        disabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if isBusy {
                    ProgressView().controlSize(.mini)
                } else {
                    Image(systemName: icon)
                        .font(.caption.weight(.semibold))
                }
                Text(title)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
            }
            .foregroundStyle(disabled ? Color.secondary : tint)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            .background(Color.secondary.opacity(0.10))
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(disabled)
    }

    private func nodeRow(_ node: NodeView) -> some View {
        let isSelected = vm.activeNodeId == node.id
        return Button {
            triggerHaptic(.light)
            vm.selectNode(groupId: vm.defaultGroupId, nodeId: node.id)
        } label: {
            HStack(spacing: 10) {
                Circle()
                    .fill(isSelected ? Color.accentColor : Color.clear)
                    .frame(width: 8, height: 8)

                Text(NodeDisplayHelper.flagEmoji(for: node))
                    .font(.title2)

                VStack(alignment: .leading, spacing: 2) {
                    Text(node.name)
                        .font(.subheadline.weight(isSelected ? .semibold : .regular))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(NodeDisplayHelper.protocolSubtitle(for: node))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer()

                RttBadge(rttMs: node.rttMs)
            }
            .contentShape(Rectangle())
            .padding(.vertical, 2)
        }
        .buttonStyle(.plain)
    }

    private func triggerHaptic(_ style: UIImpactFeedbackGenerator.FeedbackStyle) {
        #if os(iOS)
        guard hapticEnabled else { return }
        UIImpactFeedbackGenerator(style: style).impactOccurred()
        #endif
    }

    private func formatBps(_ bps: UInt64) -> String {
        if bps >= 1_000_000 {
            return String(format: "%.1f MB/s", Double(bps) / 1_000_000.0)
        } else if bps >= 1_000 {
            return String(format: "%.1f KB/s", Double(bps) / 1_000.0)
        }
        return "\(bps) B/s"
    }
}

private struct SubscriptionHeaderRow: View {
    let sub: SubscriptionView
    var hasPending: Bool = false
    let isActive: Bool
    let isExpanded: Bool
    let isBusy: Bool
    let onToggleExpand: () -> Void
    let onRefresh: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Button(action: onToggleExpand) {
                    HStack(spacing: 10) {
                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 16)

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(sub.name)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                if hasPending {
                                    Label("更新待确认", systemImage: "exclamationmark.shield")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.orange)
                                }
                                if isActive {
                                    Text("\(sub.nodeCount)")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.secondary.opacity(0.12))
                                        .clipShape(Capsule())
                                }
                            }
                            let ts = NodeDisplayHelper.formatTimestampMs(sub.updatedAtMs)
                            if !ts.isEmpty {
                                Text(ts)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if sub.sourceUrl != nil {
                    Button(action: onRefresh) {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy)
                }
            }

            if let total = sub.totalBytes, total > 0 {
                let used = (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0)
                let fraction = min(Double(used) / Double(total), 1.0)
                ProgressView(value: fraction)
                    .tint(fraction > 0.9 ? .red : .accentColor)
                HStack {
                    Text("\(formatBytes(used)) / \(formatBytes(total))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if let exp = sub.expireUnix, exp > 0 {
                        let date = Date(timeIntervalSince1970: TimeInterval(exp))
                        Text("到期 \(date, style: .date)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .padding(.vertical, 2)
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        let gb = Double(bytes) / 1_073_741_824.0
        if gb >= 1.0 {
            return String(format: "%.2f GB", gb)
        }
        let mb = Double(bytes) / 1_048_576.0
        return String(format: "%.1f MB", mb)
    }
}

private struct RttBadge: View {
    let rttMs: UInt32?

    var body: some View {
        if let ms = rttMs {
            let color: Color = ms < 150 ? .green : (ms < 400 ? .orange : .red)
            HStack(spacing: 4) {
                Circle()
                    .fill(color)
                    .frame(width: 6, height: 6)
                Text("\(ms) ms")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(color)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.13))
            .clipShape(Capsule())
        } else {
            Text("--")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(.secondary.opacity(0.1))
                .clipShape(Capsule())
        }
    }
}

private struct GradientSpeedSparkline: View {
    let samples: [UInt64]

    var body: some View {
        GeometryReader { geo in
            let maxVal = max(Double(samples.max() ?? 1), 1.0)
            let count = max(samples.count - 1, 1)
            ZStack {
                Path { path in
                    path.move(to: CGPoint(x: 0, y: geo.size.height))
                    for (idx, val) in samples.enumerated() {
                        let x = geo.size.width * CGFloat(idx) / CGFloat(count)
                        let y = geo.size.height * (1.0 - CGFloat(Double(val) / maxVal))
                        path.addLine(to: CGPoint(x: x, y: y))
                    }
                    path.addLine(to: CGPoint(x: geo.size.width, y: geo.size.height))
                    path.closeSubpath()
                }
                .fill(
                    LinearGradient(
                        colors: [Color.green.opacity(0.28), Color.green.opacity(0.02)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )

                Path { path in
                    for (idx, val) in samples.enumerated() {
                        let x = geo.size.width * CGFloat(idx) / CGFloat(count)
                        let y = geo.size.height * (1.0 - CGFloat(Double(val) / maxVal))
                        if idx == 0 {
                            path.move(to: CGPoint(x: x, y: y))
                        } else {
                            path.addLine(to: CGPoint(x: x, y: y))
                        }
                    }
                }
                .stroke(Color.green, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
            }
        }
    }
}

extension HomeDashboardView {
    /// One line on what the smart group is doing (from the tunnel's live state).
    func smartSummary(_ group: GroupView) -> String {
        guard vm.isConnected else { return "智能选路：连接后按真实连接为每个站点选节点。" }
        guard let st = vm.smartGroups.first(where: { $0.groupId == group.id || $0.groupName == group.name }) else {
            return "智能选路：正在读取状态…"
        }
        let sites = st.choices.filter { $0.site != "*" }
        let healthy = st.nodes.filter { $0.health == "healthy" }.count
        guard !sites.isEmpty else {
            return "智能选路：还没有记住任何站点，\(healthy)/\(st.nodes.count) 个节点健康。"
        }
        var counts: [String: Int] = [:]
        for c in sites { counts[c.nodeName, default: 0] += 1 }
        let top = counts.max { $0.value < $1.value }
        var text = "智能选路：已为 \(sites.count) 个站点记住节点"
        if let top { text += "，最常用 \(top.key)（\(top.value) 个站点）" }
        text += "；\(healthy)/\(st.nodes.count) 个节点健康。"
        if let best = st.nodes.filter({ $0.health == "healthy" && $0.samples > 0 }).min(by: { ($0.costMs ?? .max) < ($1.costMs ?? .max) }),
           let ttfb = best.ttfbMs {
            text += "眼下综合最好的是 \(best.nodeName)（首字节约 \(ttfb) ms）。"
        }
        return text
    }
}

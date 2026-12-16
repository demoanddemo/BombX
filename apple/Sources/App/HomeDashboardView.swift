import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#endif

/// Shadowrocket-style Home tab: connection switch, Global Routing entry,
/// connectivity test, collapsible subscription & local node cards with
/// country flags, protocol/UDP subtitles, and color-coded RTT badges.
struct HomeDashboardView: View {
    @ObservedObject var vm: AetherViewModel

    @AppStorage("routing_scene_mode_active", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var sceneModeActive: Bool = false

    @State private var showQRScanner = false
    @State private var showAddNode = false
    @State private var sortNodesByRtt = false
    @State private var expandedSubIds: Set<String> = []
    @State private var localSectionExpanded = true

    private var routingModeLabel: String {
        if sceneModeActive { return "场景" }
        switch vm.routingMode {
        case .rule: return "配置"
        case .global: return "代理"
        case .direct: return "直连"
        }
    }

    private var activeNodeName: String? {
        guard let activeId = vm.activeNodeId else { return nil }
        return vm.nodes.first(where: { $0.id == activeId })?.name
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
                // Card 1: Connection Switch + Global Routing + Connectivity Test
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: vm.isConnected ? "paperplane.circle.fill" : "paperplane.circle")
                            .font(.system(size: 32))
                            .foregroundStyle(vm.isConnected ? Color.accentColor : Color.secondary)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(vm.isConnected ? "已连接" : "未连接")
                                .font(.headline)
                            if let tick = vm.latestTick, vm.isConnected {
                                Text("↓ \(formatBps(tick.downloadBps))  ↑ \(formatBps(tick.uploadBps))")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            } else if let activeName = activeNodeName {
                                Text(activeName)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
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
                                set: { _ in vm.toggleTunnel() }
                            )
                        )
                        .labelsHidden()
                    }
                    .padding(.vertical, 2)

                    NavigationLink {
                        GlobalRoutingView(vm: vm)
                    } label: {
                        HStack {
                            Label("全局路由", systemImage: "arrow.triangle.branch")
                                .foregroundStyle(.primary)
                            Spacer()
                            Text(routingModeLabel)
                                .foregroundStyle(.secondary)
                        }
                    }

                    HStack {
                        Button {
                            vm.probeAllNodes()
                        } label: {
                            HStack(spacing: 8) {
                                Label("连通性测试", systemImage: "speedometer")
                                    .foregroundStyle(.primary)
                                if vm.isProbing {
                                    ProgressView()
                                        .controlSize(.small)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .disabled(vm.isProbing || vm.nodes.isEmpty)

                        Spacer()

                        if !vm.nodes.isEmpty {
                            Button {
                                withAnimation { sortNodesByRtt.toggle() }
                            } label: {
                                Label(
                                    sortNodesByRtt ? "已按延迟排序" : "按延迟排序",
                                    systemImage: "arrow.up.arrow.down"
                                )
                                .font(.caption)
                                .foregroundStyle(sortNodesByRtt ? Color.accentColor : Color.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }

                    if !vm.downloadHistory.isEmpty && vm.isConnected {
                        SpeedSparkline(samples: vm.downloadHistory)
                            .frame(height: 36)
                    }
                }

                // Empty-state compliant onboarding (SPEC §6.1: zero bundled nodes)
                if vm.nodes.isEmpty && vm.subscriptions.isEmpty {
                    Section("开始使用") {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("点击右上角 + 添加订阅链接或手动节点，或扫描二维码快速导入（支持 URI 列表、Clash YAML、sing-box JSON、SIP008、Shadowrocket .conf）。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 10) {
                                Button {
                                    showAddNode = true
                                } label: {
                                    Label("添加节点 / 订阅", systemImage: "plus.circle.fill")
                                }
                                .buttonStyle(.borderedProminent)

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

                // Policy Groups quick switcher (when multi-group Clash/Surge config is active)
                if vm.groups.count > 1 {
                    Section("策略组") {
                        ForEach(vm.groups, id: \.id) { group in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(group.name).font(.subheadline.weight(.semibold))
                                    Spacer()
                                    Text("\(group.strategy)")
                                        .font(.caption2)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(.thinMaterial)
                                        .clipShape(Capsule())
                                }
                                ScrollView(.horizontal, showsIndicators: false) {
                                    HStack(spacing: 8) {
                                        ForEach(group.memberIds, id: \.self) { member in
                                            let selected = group.activeNodeId == member
                                            Button(member) {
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

                // Collapsible Subscription Cards (matching Shadowrocket Screenshot 5)
                if !vm.subscriptions.isEmpty {
                    ForEach(vm.subscriptions, id: \.profileId) { sub in
                        let isActiveProfile = vm.activeProfileId == sub.profileId
                        let isExpanded = expandedSubIds.contains(sub.profileId)
                        Section {
                            SubscriptionHeaderRow(
                                sub: sub,
                                isActive: isActiveProfile,
                                isExpanded: isExpanded,
                                isBusy: vm.isBusy,
                                onToggleExpand: {
                                    withAnimation {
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
                            withAnimation { localSectionExpanded.toggle() }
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
            .navigationTitle(AetherSharedConstants.appName)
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
            .onAppear {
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

    private func nodeRow(_ node: NodeView) -> some View {
        let isSelected = vm.activeNodeId == node.id
        return Button {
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
            Text("\(ms) ms")
                .font(.caption2.monospacedDigit().weight(.semibold))
                .foregroundStyle(color)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(color.opacity(0.14))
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

private struct SpeedSparkline: View {
    let samples: [UInt64]

    var body: some View {
        GeometryReader { geo in
            let maxVal = max(Double(samples.max() ?? 1), 1.0)
            Path { path in
                for (idx, val) in samples.enumerated() {
                    let x = geo.size.width * CGFloat(idx) / CGFloat(max(samples.count - 1, 1))
                    let y = geo.size.height * (1.0 - CGFloat(Double(val) / maxVal))
                    if idx == 0 {
                        path.move(to: CGPoint(x: x, y: y))
                    } else {
                        path.addLine(to: CGPoint(x: x, y: y))
                    }
                }
            }
            .stroke(Color.accentColor, lineWidth: 2)
        }
    }
}

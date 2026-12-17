import SwiftUI

/// M4.12 smart routing (spec S10): live state of each smart group (the node
/// chosen per site, each node's health and statistics), one-tap upgrade of
/// imported url-test / fallback groups, and per-site pins.
/// Display only: every decision is made by the Rust core.
struct SmartGroupsView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var showAddPin = false
    @State private var expandedGroup: String? = nil

    private var smartGroupViews: [GroupView] {
        vm.groups.filter { $0.strategy == .smart }
    }

    var body: some View {
        List {
            if !vm.smartUpgradeCandidates.isEmpty {
                Section {
                    ForEach(vm.smartUpgradeCandidates, id: \.self) { name in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(name).font(.body.weight(.medium))
                                Text("传统测速组，只按定时测速选节点")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("升级") { vm.upgradeGroupToSmart(name) }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                        }
                    }
                } header: {
                    Text("可升级为智能组")
                } footer: {
                    Text("智能组按真实连接记住每个站点用哪个节点更好，节点失败时当场换下一个。升级不改订阅内容，更新订阅后仍然有效，随时可以撤销。")
                }
            }

            if smartGroupViews.isEmpty && vm.smartUpgradeCandidates.isEmpty {
                Section {
                    Text("当前配置里没有智能组，也没有可升级的测速组。")
                        .foregroundStyle(.secondary)
                }
            }

            if let err = vm.smartStatusError, !smartGroupViews.isEmpty {
                Section {
                    Label(err, systemImage: "bolt.slash")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            ForEach(smartGroupViews, id: \.id) { group in
                groupSection(group)
            }

            Section {
                ForEach(vm.smartPins, id: \.self) { pin in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(pin.site).font(.body.monospaced())
                            Text("\(pin.group) → \(pin.nodeName)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(pin.strict ? "严格" : "优先")
                            .font(.caption2.weight(.medium))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background((pin.strict ? Color.orange : Color.accentColor).opacity(0.15))
                            .clipShape(Capsule())
                    }
                    .swipeActions {
                        Button("删除", role: .destructive) {
                            vm.unpinSmartSite(group: pin.group, site: pin.site)
                        }
                    }
                }
                Button {
                    showAddPin = true
                } label: {
                    Label("固定站点到节点…", systemImage: "pin")
                }
                .disabled(smartGroupViews.isEmpty)
            } header: {
                Text("站点固定")
            } footer: {
                Text("严格：这个站点只走所选节点，节点不可用时连接失败。优先：节点健康时优先使用，不可用时自动换别的节点。")
            }
        }
        .navigationTitle("智能选路")
        .refreshable { vm.refreshSmartRouting() }
        .onAppear { vm.refreshSmartRouting() }
        .sheet(isPresented: $showAddPin) {
            AddSmartPinSheet(vm: vm, groups: smartGroupViews)
        }
    }

    @ViewBuilder
    private func groupSection(_ group: GroupView) -> some View {
        let status = vm.smartGroups.first { $0.groupId == group.id || $0.groupName == group.name }
        Section {
            if let status {
                if status.choices.isEmpty {
                    Text("还没有连接经过这个组，统计会随使用自动积累。")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                } else {
                    let shown = expandedGroup == group.id ? status.choices : Array(status.choices.prefix(5))
                    ForEach(shown, id: \.site) { choice in
                        HStack {
                            Text(siteLabel(choice.site)).font(.callout.monospaced())
                            Spacer()
                            Text(choice.nodeName).font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    if status.choices.count > 5 {
                        Button(expandedGroup == group.id ? "收起" : "全部 \(status.choices.count) 个站点") {
                            withAnimation { expandedGroup = expandedGroup == group.id ? nil : group.id }
                        }
                        .font(.caption)
                    }
                }
                ForEach(status.nodes.sorted(by: nodeOrder), id: \.nodeId) { node in
                    nodeRow(node)
                }
            } else if vm.isLoadingSmartStatus {
                HStack { ProgressView(); Text("正在读取…").foregroundStyle(.secondary) }
            } else {
                Text("连接后显示每个站点选中的节点和各节点的健康状态。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        } header: {
            HStack {
                Text(group.name)
                Spacer()
                Menu {
                    Button("撤销升级（恢复为测速组）", role: .destructive) {
                        vm.revertSmartGroup(group.name)
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
            }
        }
    }

    private func nodeRow(_ node: SmartNodeStats) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Circle().fill(healthColor(node.health)).frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 3) {
                Text(node.nodeName).font(.body)
                Text(nodeDetail(node))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let probe = vm.smartProbeResults[node.nodeId] {
                    Text(probeText(probe))
                        .font(.caption2)
                        .foregroundStyle(probe.fullMs == nil ? .red : .green)
                }
            }
            Spacer()
            Button {
                vm.probeSmartNode(nodeId: node.nodeId)
            } label: {
                Image(systemName: "stopwatch")
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("测速 \(node.nodeName)")
        }
    }

    private func nodeOrder(_ a: SmartNodeStats, _ b: SmartNodeStats) -> Bool {
        (a.costMs ?? .max) < (b.costMs ?? .max)
    }

    private func siteLabel(_ site: String) -> String {
        site == "*" ? "所有站点" : site
    }

    private func healthColor(_ health: String) -> Color {
        switch health {
        case "healthy": return .green
        case "suspect": return .orange
        case "dead": return .red
        default: return .blue
        }
    }

    private func healthLabel(_ health: String) -> String {
        switch health {
        case "healthy": return "健康"
        case "suspect": return "可疑"
        case "dead": return "不可用"
        case "probing": return "探测中"
        default: return health
        }
    }

    private func nodeDetail(_ n: SmartNodeStats) -> String {
        var parts = [healthLabel(n.health)]
        if let c = n.connectMs { parts.append("连接 \(c) ms") }
        if let t = n.ttfbMs { parts.append("首字节 \(t) ms") }
        if n.samples > 0 {
            parts.append(String(format: "成功率 %.1f%%", n.successRate * 100))
            parts.append("\(n.samples) 次样本")
        } else {
            parts.append("暂无样本")
        }
        if n.lastSampleMs > 0 {
            let date = Date(timeIntervalSince1970: TimeInterval(n.lastSampleMs) / 1000)
            parts.append(Self.relative.localizedString(for: date, relativeTo: Date()))
        }
        return parts.joined(separator: " · ")
    }

    private func probeText(_ p: SmartProbeResult) -> String {
        let hs = p.handshakeMs.map { "握手 \($0) ms" } ?? "握手失败"
        let full = p.fullMs.map { "完整请求 \($0) ms" } ?? "完整请求失败"
        return "刚刚测速：\(hs)，\(full)"
    }

    private static let relative: RelativeDateTimeFormatter = {
        let f = RelativeDateTimeFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.unitsStyle = .short
        return f
    }()
}

/// Pins a site to a node of a smart group (spec S5).
private struct AddSmartPinSheet: View {
    @ObservedObject var vm: AetherViewModel
    let groups: [GroupView]
    @Environment(\.dismiss) private var dismiss
    @State private var groupId: String = ""
    @State private var site: String = ""
    @State private var nodeId: String = ""
    @State private var strict = false

    private var selectedGroup: GroupView? {
        groups.first { $0.id == groupId } ?? groups.first
    }

    private var memberNodes: [NodeView] {
        guard let g = selectedGroup else { return [] }
        return vm.nodes.filter { g.memberIds.contains($0.id) }
    }

    var body: some View {
        NavigationStack {
            Form {
                Picker("智能组", selection: $groupId) {
                    ForEach(groups, id: \.id) { g in Text(g.name).tag(g.id) }
                }
                TextField("站点，如 netflix.com 或 @youtube", text: $site)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()
                Picker("节点", selection: $nodeId) {
                    ForEach(memberNodes, id: \.id) { n in Text(n.name).tag(n.id) }
                }
                Toggle("严格（节点不可用时不换）", isOn: $strict)
            }
            .navigationTitle("固定站点")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        guard let g = selectedGroup,
                              let node = memberNodes.first(where: { $0.id == nodeId }) ?? memberNodes.first
                        else { return }
                        vm.pinSmartSite(group: g.name, site: site, nodeName: node.name, strict: strict)
                        dismiss()
                    }
                    .disabled(site.trimmingCharacters(in: .whitespaces).isEmpty || memberNodes.isEmpty)
                }
            }
            .onAppear {
                if groupId.isEmpty { groupId = groups.first?.id ?? "" }
                if nodeId.isEmpty { nodeId = memberNodes.first?.id ?? "" }
            }
            .onChange(of: groupId) { _ in nodeId = memberNodes.first?.id ?? "" }
        }
    }
}

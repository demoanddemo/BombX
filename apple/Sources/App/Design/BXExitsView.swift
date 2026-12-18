import SwiftUI
import AetherKit

/// 出口 (redesign step 4): every line (policy group) with its members on top,
/// then the exit pool as a list or cards
/// grouped by region, sources as a filter, and one button that tests them
/// all. Presentation only: every action calls an existing view-model method.
struct BXExitsView: View {
    @ObservedObject var vm: AetherViewModel

    enum Arrangement: String, CaseIterable {
        case recommended, region, source, latency

        var title: String {
            switch self {
            case .recommended: return "推荐"
            case .region: return "地区"
            case .source: return "来源"
            case .latency: return "延迟"
            }
        }

        var note: String {
            switch self {
            case .recommended: return "推荐的排在前面"
            case .region: return "按地区排列"
            case .source: return "按来源查看"
            case .latency: return "最快的排在前面"
            }
        }
    }

    @AppStorage("bx_exits_arrangement") private var arrangementRaw: String = Arrangement.recommended.rawValue
    @State private var showAddNode = false
    @State private var showQRScanner = false
    @State private var probedThisSession = false
    @State private var renameTargetId: String?
    @State private var renameDraft = ""
    @State private var deleteTarget: SubscriptionView?
    @State private var showReport = false
    @State private var reportTargetName = ""
    /// The policy group the exit pool follows: tapping an exit switches this
    /// group, and its current exit is the highlighted card.
    @State private var focusedGroupId: String?
    @AppStorage(BXLayoutStyle.exitsKey) private var poolStyleRaw: String = BXLayoutStyle.cardCompact.rawValue
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private var arrangement: Arrangement {
        Arrangement(rawValue: arrangementRaw) ?? .recommended
    }

    private var poolStyle: BXLayoutStyle {
        BXLayoutStyle(rawValue: poolStyleRaw) ?? .cardCompact
    }

    private var poolStyleBinding: Binding<BXLayoutStyle> {
        Binding(get: { poolStyle }, set: { newValue in
            BXMotion.run(reduceMotion: reduceMotion) { poolStyleRaw = newValue.rawValue }
        })
    }

    /// The group the pool follows, falling back to the first group. A group
    /// whose members are only other groups or built-in targets is not
    /// followed, since an exit can't be put into it.
    private var poolGroup: GroupView? {
        if let id = focusedGroupId,
           let group = vm.groups.first(where: { $0.id == id }),
           group.memberIds.contains(where: { member in vm.nodes.contains { $0.id == member } }) {
            return group
        }
        return vm.groups.first
    }

    private var poolActiveId: String? {
        poolGroup?.activeNodeId ?? vm.activeNodeId
    }

    private var poolGroupId: String {
        poolGroup?.id ?? vm.defaultGroupId
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BX.Metric.gap) {
                    header
                    if !vm.groups.isEmpty {
                        BXPolicyGroupsSection(
                            vm: vm,
                            probedThisSession: probedThisSession,
                            focusedGroupId: $focusedGroupId
                        )
                    }
                    poolHeader
                    arrangementChips
                    if arrangement == .source {
                        sourcesList
                    }
                    if vm.nodes.isEmpty {
                        emptyCard
                    } else {
                        exitSections
                    }
                }
                .padding(.horizontal, BX.Metric.pagePadding)
                .padding(.top, 8)
                .padding(.bottom, 12)
            }
            .background(BX.Palette.ink.ignoresSafeArea())
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if !vm.nodes.isEmpty {
                    testBar
                }
            }
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
            .navigationTitle("出口")
            .onAppear {
                if vm.geoDataStatus == nil {
                    vm.loadGeoDataStatus()
                }
            }
            .navigationDestination(isPresented: $showAddNode) { AddNodeView(vm: vm) }
            .sheet(isPresented: $showQRScanner) {
                QRCodeScannerView { payload in
                    vm.handleScannedPayload(payload)
                }
            }
            .sheet(isPresented: $showReport) {
                SubscriptionReportView(report: vm.subscriptionReport, fallbackName: reportTargetName)
            }
            .alert(
                "重命名来源",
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
                Text("以后更新也会保留这个名字。")
            }
            .confirmationDialog(
                "删除来源「\(deleteTarget?.name ?? "")」？",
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
                Text("这个来源里的出口会一起删除。")
            }
            .onChange(of: vm.isProbing) { probing in
                if !probing { probedThisSession = true }
            }
        }
    }

    // MARK: - Header

    private var header: some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text("出口")
                    .font(BX.Typo.pageTitle)
                    .foregroundStyle(BX.Palette.text)
                    .accessibilityAddTraits(.isHeader)
                Text(headerNote)
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
            }
            Spacer(minLength: 8)
            addMenu
        }
        .padding(.top, 4)
    }

    private var headerNote: String {
        var parts = ["\(vm.nodes.count) 个出口"]
        if !vm.subscriptions.isEmpty {
            parts.append("\(vm.subscriptions.count) 个来源")
        }
        parts.append(arrangement.note)
        return parts.joined(separator: " · ")
    }

    private var addMenu: some View {
        Menu {
            Button {
                showAddNode = true
            } label: {
                Label("添加订阅或出口", systemImage: "plus")
            }
            #if os(iOS)
            Button {
                showQRScanner = true
            } label: {
                Label("扫码导入", systemImage: "qrcode.viewfinder")
            }
            #endif
        } label: {
            Image(systemName: "plus")
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(BX.Palette.soft)
                .frame(width: BX.Metric.minTap, height: BX.Metric.minTap)
                .background(Circle().fill(BX.Palette.surface))
                .overlay(Circle().strokeBorder(BX.Palette.stroke, lineWidth: 1))
        }
        .accessibilityLabel("添加出口")
    }

    // MARK: - Exit pool

    private var poolHeader: some View {
        HStack(alignment: .center, spacing: 6) {
            VStack(alignment: .leading, spacing: 2) {
                Text("出口池")
                    .font(BX.Typo.section)
                    .foregroundStyle(BX.Palette.text)
                    .accessibilityAddTraits(.isHeader)
                if vm.groups.count > 1, let group = poolGroup {
                    Text("点出口会换到「\(group.name)」")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            BXLayoutMenu(style: poolStyleBinding, sectionName: "出口池")
        }
        .padding(.leading, 4)
        .padding(.top, 6)
    }

    // MARK: - Arrangement

    private var arrangementChips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(Arrangement.allCases, id: \.self) { option in
                    BXChip(title: option.title, isSelected: option == arrangement) {
                        BXMotion.run(reduceMotion: reduceMotion) { arrangementRaw = option.rawValue }
                    }
                }
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("排列方式")
    }

    // MARK: - Exit cards

    private struct ExitSection: Identifiable {
        let id: String
        let title: String
        let note: String
        let nodes: [NodeView]
    }

    private var sections: [ExitSection] {
        let activeId = poolActiveId
        let byLatency: (NodeView, NodeView) -> Bool = { a, b in
            let ra = a.rttMs ?? UInt32.max
            let rb = b.rttMs ?? UInt32.max
            if ra != rb { return ra < rb }
            return a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
        switch arrangement {
        case .latency:
            let sorted = vm.nodes.sorted(by: byLatency)
            return [ExitSection(id: "latency", title: "按延迟", note: fastestNote(sorted), nodes: sorted)]
        case .source:
            let sorted = vm.nodes.sorted(by: byLatency)
            let name = vm.subscriptions.first(where: { $0.profileId == vm.activeProfileId })?.name
                ?? (vm.subscriptions.isEmpty ? "本地出口" : "当前来源")
            return [ExitSection(id: "source", title: name, note: fastestNote(sorted), nodes: sorted)]
        case .recommended, .region:
            var buckets: [String: [NodeView]] = [:]
            for node in vm.nodes {
                buckets[NodeDisplayHelper.regionCode(for: node) ?? "", default: []].append(node)
            }
            var result: [ExitSection] = buckets.map { code, nodes in
                let ordered: [NodeView]
                if arrangement == .recommended {
                    ordered = nodes.sorted { a, b in
                        if a.id == activeId { return true }
                        if b.id == activeId { return false }
                        return byLatency(a, b)
                    }
                } else {
                    ordered = nodes.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
                }
                return ExitSection(
                    id: code.isEmpty ? "other" : code,
                    title: "\(BXExitsView.regionName(code)) \(nodes.count)",
                    note: fastestNote(nodes),
                    nodes: ordered
                )
            }
            if arrangement == .recommended {
                result.sort { a, b in
                    let aActive = a.nodes.contains { $0.id == activeId }
                    let bActive = b.nodes.contains { $0.id == activeId }
                    if aActive != bActive { return aActive }
                    let fa = a.nodes.compactMap(\.rttMs).min() ?? UInt32.max
                    let fb = b.nodes.compactMap(\.rttMs).min() ?? UInt32.max
                    if fa != fb { return fa < fb }
                    return a.nodes.count > b.nodes.count
                }
            } else {
                result.sort { a, b in
                    if a.id == "other" { return false }
                    if b.id == "other" { return true }
                    return a.title.localizedStandardCompare(b.title) == .orderedAscending
                }
            }
            return result
        }
    }

    private func fastestNote(_ nodes: [NodeView]) -> String {
        if let ms = nodes.compactMap(\.rttMs).min() { return "最快 \(ms) ms" }
        return probedThisSession ? "都没测通" : "还没测速"
    }

    private var exitSections: some View {
        VStack(alignment: .leading, spacing: 18) {
            ForEach(sections) { section in
                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(section.title)
                            .font(BX.Typo.section)
                            .foregroundStyle(BX.Palette.text)
                            .accessibilityAddTraits(.isHeader)
                        Spacer(minLength: 8)
                        Text(section.note)
                            .font(BX.Typo.figureNote)
                            .foregroundStyle(BX.Palette.text2)
                    }
                    .padding(.horizontal, 4)
                    if section.id == "other", vm.geoDataStatus?.geoip.present != true {
                        NavigationLink {
                            GeoDataSettingsSubView(vm: vm)
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "globe.asia.australia")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(BX.Palette.ember)
                                Text("节点名未含地区 · 下载 GeoIP 数据后自动识别")
                                    .font(BX.Typo.note)
                                    .foregroundStyle(BX.Palette.text2)
                                Spacer(minLength: 4)
                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(BX.Palette.text3)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(BX.Palette.surface)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(BX.Palette.stroke, lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                    exitGroup(section.nodes)
                }
            }
        }
    }

    @ViewBuilder
    private func exitGroup(_ nodes: [NodeView]) -> some View {
        switch poolStyle {
        case .list:
            BXCard(padding: 6) {
                VStack(spacing: 0) {
                    ForEach(nodes, id: \.id) { node in
                        exitRow(node)
                    }
                }
            }
        case .cardFull:
            LazyVGrid(
                columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: dynamicTypeSize.isAccessibilitySize ? 1 : 2),
                spacing: 10
            ) {
                ForEach(nodes, id: \.id) { node in
                    exitCard(node, compact: false)
                }
            }
        case .cardCompact:
            LazyVGrid(
                columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: dynamicTypeSize.isAccessibilitySize ? 2 : 3),
                spacing: 8
            ) {
                ForEach(nodes, id: \.id) { node in
                    exitCard(node, compact: true)
                }
            }
        }
    }

    private struct ExitFacts {
        let isCurrent: Bool
        let timedOut: Bool
        let latencyText: String
    }

    private func facts(_ node: NodeView) -> ExitFacts {
        let isCurrent = poolActiveId == node.id
        let timedOut = node.rttMs == nil && probedThisSession
        let latencyText: String
        if let ms = node.rttMs {
            latencyText = "\(ms)"
        } else {
            latencyText = timedOut ? "超时" : "—"
        }
        return ExitFacts(isCurrent: isCurrent, timedOut: timedOut, latencyText: latencyText)
    }

    private func pick(_ node: NodeView) {
        BXHaptics.tap()
        vm.selectNode(groupId: poolGroupId, nodeId: node.id)
    }

    /// Region name and protocol, for the full card and the list row.
    private func regionDetail(_ node: NodeView) -> String {
        let region = NodeDisplayHelper.regionCode(for: node).map { BXExitsView.regionName($0) }
        let proto = NodeDisplayHelper.protocolSubtitle(for: node)
        return [region, proto].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
    }

    private func exitCard(_ node: NodeView, compact: Bool) -> some View {
        let f = facts(node)
        return Button {
            pick(node)
        } label: {
            Group {
                if compact {
                    compactCardBody(node, f)
                } else {
                    fullCardBody(node, f)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: compact ? 12 : BX.Metric.tileRadius, style: .continuous)
                    .fill(f.isCurrent ? BX.Palette.emberSoft : BX.Palette.surface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: compact ? 12 : BX.Metric.tileRadius, style: .continuous)
                    .strokeBorder(f.isCurrent ? BX.Palette.ember : BX.Palette.stroke, lineWidth: f.isCurrent ? 1.5 : 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(exitSpokenLabel(node, isCurrent: f.isCurrent, timedOut: f.timedOut))
        .accessibilityHint(f.isCurrent ? "" : "设为当前出口")
        .accessibilityAddTraits(.isButton)
        .accessibilityAddTraits(f.isCurrent ? .isSelected : [])
    }

    private func fullCardBody(_ node: NodeView, _ f: ExitFacts) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                BXRegionBadge(code: NodeDisplayHelper.regionCode(for: node), isCurrent: f.isCurrent, size: 30)
                Text(node.name)
                    .font(BX.Typo.rowTitle)
                    .foregroundStyle(BX.Palette.text)
                    .lineLimit(2)
                    .multilineTextAlignment(.leading)
                Spacer(minLength: 0)
            }
            HStack(spacing: 8) {
                BXLatencyBar(rttMs: node.rttMs, isCurrent: f.isCurrent)
                Text(f.latencyText)
                    .font(BX.Typo.figureNote.weight(.semibold))
                    .foregroundStyle(f.timedOut ? BX.Palette.amber : BX.Palette.text)
                    .lineLimit(1)
                    .fixedSize()
            }
            Text(f.isCurrent ? "正在使用 · \(regionDetail(node))" : regionDetail(node))
                .font(BX.Typo.note)
                .foregroundStyle(f.isCurrent ? BX.Palette.ember : BX.Palette.text2)
                .lineLimit(1)
        }
        .padding(12)
    }

    private func compactCardBody(_ node: NodeView, _ f: ExitFacts) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(node.name)
                .font(BX.Typo.note.weight(.semibold))
                .foregroundStyle(BX.Palette.text)
                .lineLimit(2)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, minHeight: 32, alignment: .topLeading)
            Text(f.latencyText)
                .font(BX.Typo.figureNote.weight(.semibold))
                .foregroundStyle(f.timedOut ? BX.Palette.amber : (f.isCurrent ? BX.Palette.ember : BX.Palette.text2))
                .lineLimit(1)
        }
        .padding(8)
    }

    private func exitRow(_ node: NodeView) -> some View {
        let f = facts(node)
        return Button {
            pick(node)
        } label: {
            HStack(spacing: 10) {
                BXRegionBadge(code: NodeDisplayHelper.regionCode(for: node), isCurrent: f.isCurrent, size: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text(node.name)
                        .font(BX.Typo.body)
                        .foregroundStyle(BX.Palette.text)
                        .lineLimit(1)
                    Text(regionDetail(node))
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text3)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                Text(f.latencyText)
                    .font(BX.Typo.figureNote)
                    .foregroundStyle(f.timedOut ? BX.Palette.amber : BX.Palette.text2)
                Image(systemName: "checkmark")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(BX.Palette.ember)
                    .opacity(f.isCurrent ? 1 : 0)
            }
            .padding(.horizontal, 10)
            .frame(minHeight: 50)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(exitSpokenLabel(node, isCurrent: f.isCurrent, timedOut: f.timedOut))
        .accessibilityHint(f.isCurrent ? "" : "设为当前出口")
        .accessibilityAddTraits(.isButton)
        .accessibilityAddTraits(f.isCurrent ? .isSelected : [])
    }

    private func exitSpokenLabel(_ node: NodeView, isCurrent: Bool, timedOut: Bool) -> String {
        var parts = [node.name]
        if let ms = node.rttMs {
            parts.append("延迟 \(ms) 毫秒")
        } else {
            parts.append(timedOut ? "超时" : "还没测速")
        }
        if isCurrent { parts.append("正在使用") }
        return parts.joined(separator: "，")
    }

    // MARK: - Sources

    private var sourcesList: some View {
        VStack(alignment: .leading, spacing: 10) {
            if vm.subscriptions.isEmpty {
                Text("还没有订阅来源，现在的出口都是手动添加的。")
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text2)
                    .padding(.horizontal, 4)
            }
            ForEach(vm.subscriptions, id: \.profileId) { sub in
                sourceCard(sub)
            }
        }
    }

    private func sourceCard(_ sub: SubscriptionView) -> some View {
        let isActive = vm.activeProfileId == sub.profileId
        let hasPending = vm.pendingUpdates.contains {
            $0.sourceKind == "subscription" && $0.sourceName == sub.name
        }
        return BXCard(padding: 14) {
            HStack(alignment: .top, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(sub.name)
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                        .lineLimit(1)
                    Text(sourceNote(sub, isActive: isActive))
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                    if hasPending {
                        HStack(spacing: 6) {
                            BXRouteGlyph(destination: .attention, size: 9)
                            Text("更新待确认")
                                .font(BX.Typo.note)
                                .foregroundStyle(BX.Palette.amber)
                        }
                    }
                }
                Spacer(minLength: 8)
                sourceMenu(sub)
            }
            if let total = sub.totalBytes, total > 0 {
                usageBar(sub, total: total)
            }
            if !isActive {
                Button("改用这个来源") {
                    BXHaptics.tap()
                    vm.activateConfigFile(profileId: sub.profileId)
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))
            }
        }
        .overlay(
            RoundedRectangle(cornerRadius: BX.Metric.cardRadius, style: .continuous)
                .strokeBorder(isActive ? BX.Palette.ember : Color.clear, lineWidth: 1.5)
        )
    }

    private func sourceNote(_ sub: SubscriptionView, isActive: Bool) -> String {
        var parts: [String] = []
        if isActive { parts.append("正在使用") }
        parts.append("\(sub.nodeCount) 个出口")
        let ts = NodeDisplayHelper.formatTimestampMs(sub.updatedAtMs)
        if !ts.isEmpty { parts.append("更新于 \(ts)") }
        return parts.joined(separator: " · ")
    }

    private func sourceMenu(_ sub: SubscriptionView) -> some View {
        Menu {
            if sub.sourceUrl != nil {
                Button {
                    vm.refreshSubscription(profileId: sub.profileId)
                } label: {
                    Label("立即更新", systemImage: "arrow.clockwise")
                }
            }
            Button {
                vm.loadSubscriptionReport(profileId: sub.profileId)
                reportTargetName = sub.name
                showReport = true
            } label: {
                Label("更新报告", systemImage: "doc.text.magnifyingglass")
            }
            Button {
                renameDraft = sub.name
                renameTargetId = sub.profileId
            } label: {
                Label("重命名", systemImage: "pencil")
            }
            Button(role: .destructive) {
                deleteTarget = sub
            } label: {
                Label("删除", systemImage: "trash")
            }
        } label: {
            Image(systemName: "ellipsis")
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(BX.Palette.soft)
                .frame(width: BX.Metric.minTap, height: BX.Metric.minTap)
                .contentShape(Rectangle())
        }
        .disabled(vm.isBusy)
        .accessibilityLabel("\(sub.name) 的操作")
    }

    private func usageBar(_ sub: SubscriptionView, total: UInt64) -> some View {
        let used = (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0)
        let fraction = min(Double(used) / Double(total), 1.0)
        return VStack(alignment: .leading, spacing: 6) {
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(BX.Palette.raised)
                    Capsule()
                        .fill(fraction > 0.9 ? BX.Palette.amber : BX.Palette.tide)
                        .frame(width: max(4, geo.size.width * fraction))
                }
            }
            .frame(height: 5)
            HStack {
                Text("已用 \(BXExitsView.bytesText(used)) / \(BXExitsView.bytesText(total))")
                Spacer(minLength: 8)
                if let exp = sub.expireUnix, exp > 0 {
                    Text("到期 \(Date(timeIntervalSince1970: TimeInterval(exp)), style: .date)")
                }
            }
            .font(BX.Typo.figureNote)
            .foregroundStyle(BX.Palette.text2)
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: - Empty state and test bar

    private var emptyCard: some View {
        BXCard {
            Text(vm.subscriptions.isEmpty ? "还没有出口" : "当前来源里没有出口")
                .font(BX.Typo.headline)
                .foregroundStyle(BX.Palette.text)
            Text("添加订阅链接或节点，也可以扫二维码导入。支持 URI 列表、Clash、sing-box、SIP008 和 .conf 配置。")
                .font(BX.Typo.body)
                .foregroundStyle(BX.Palette.text2)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                Button("添加出口") {
                    BXHaptics.tap()
                    showAddNode = true
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .primary))
                #if os(iOS)
                Button("扫码导入") {
                    BXHaptics.tap()
                    showQRScanner = true
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))
                #endif
            }
        }
    }

    private var testBar: some View {
        HStack(spacing: 10) {
            Button {
                BXHaptics.tap()
                vm.smartSelectFastestNode()
            } label: {
                Text("换到最快")
            }
            .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))
            .accessibilityHint("测一遍，然后换到最快的出口")

            Button {
                BXHaptics.tap()
                vm.probeAllNodes()
            } label: {
                HStack(spacing: 8) {
                    if vm.isProbing {
                        ProgressView().tint(BX.Palette.onEmber)
                    }
                    Text(vm.isProbing ? "正在测…" : "全部测一遍")
                }
            }
            .buttonStyle(BXCapsuleButtonStyle(tone: .primary))
            .accessibilityHint("测每个出口的延迟")
        }
        .disabled(vm.isProbing)
        .padding(.horizontal, BX.Metric.pagePadding)
        .padding(.top, 8)
        .padding(.bottom, 8)
        .background(
            LinearGradient(
                colors: [BX.Palette.ink.opacity(0), BX.Palette.ink],
                startPoint: .top,
                endPoint: .center
            )
        )
    }

    // MARK: - Presentation helpers

    static func strategyNote(_ strategy: GroupStrategy) -> String {
        switch strategy {
        case .manual: return "手动选"
        case .smartAuto: return "自动选最快"
        case .fallback: return "按顺序回退"
        case .loadBalance: return "分摊到多个出口"
        case .smart: return "智能选路"
        }
    }

    /// Short Chinese region names for the region letters; falls back to the
    /// system name, then to the letters themselves.
    static func regionName(_ code: String) -> String {
        guard !code.isEmpty else { return "未识别地区" }
        let short: [String: String] = [
            "LAN": "局域网",
            "HK": "香港", "TW": "台湾", "MO": "澳门", "CN": "中国大陆", "JP": "日本",
            "KR": "韩国", "SG": "新加坡", "US": "美国", "GB": "英国", "DE": "德国",
            "FR": "法国", "NL": "荷兰", "CA": "加拿大", "AU": "澳大利亚", "IN": "印度",
            "RU": "俄罗斯", "TR": "土耳其", "MY": "马来西亚", "TH": "泰国", "VN": "越南",
            "PH": "菲律宾", "ID": "印度尼西亚", "AR": "阿根廷", "BR": "巴西",
        ]
        if let name = short[code] { return name }
        return Locale(identifier: "zh_Hans").localizedString(forRegionCode: code) ?? code
    }

    static func bytesText(_ bytes: UInt64) -> String {
        let gb = Double(bytes) / 1_073_741_824.0
        if gb >= 1 { return String(format: "%.2f GB", gb) }
        return String(format: "%.1f MB", Double(bytes) / 1_048_576.0)
    }
}

/// Faster exits get a longer bar; no bar when untested or timed out.
struct BXLatencyBar: View {
    let rttMs: UInt32?
    var isCurrent: Bool = false

    private var fraction: CGFloat {
        guard let ms = rttMs else { return 0 }
        return max(0.08, 1 - CGFloat(min(ms, 800)) / 800)
    }

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .leading) {
                Capsule().fill(BX.Palette.raised)
                if fraction > 0 {
                    Capsule()
                        .fill(isCurrent ? BX.Palette.ember : BX.Palette.soft.opacity(0.7))
                        .frame(width: geo.size.width * fraction)
                }
            }
        }
        .frame(height: 4)
        .accessibilityHidden(true)
    }
}

/// One line (policy group): pick which exit it uses. Members can be exits or
/// other lines, so each is shown by name when it is a known exit.
struct BXLineDetailView: View {
    @ObservedObject var vm: AetherViewModel
    let groupId: String

    private var group: GroupView? {
        vm.groups.first(where: { $0.id == groupId })
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BX.Metric.gap) {
                if let group {
                    Text(BXExitsView.strategyNote(group.strategy))
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                    if group.strategy == .smart {
                        Text(smartSummary(group))
                            .font(BX.Typo.body)
                            .foregroundStyle(BX.Palette.text)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    BXCard(padding: 6) {
                        VStack(spacing: 0) {
                            ForEach(group.memberIds, id: \.self) { member in
                                memberRow(member, in: group)
                            }
                        }
                    }
                } else {
                    Text("这条线路已经不在了。")
                        .font(BX.Typo.body)
                        .foregroundStyle(BX.Palette.text2)
                }
            }
            .padding(.horizontal, BX.Metric.pagePadding)
            .padding(.vertical, 12)
        }
        .background(BX.Palette.ink.ignoresSafeArea())
        .navigationTitle(group?.name ?? "线路")
        .onAppear {
            if vm.isConnected, group?.strategy == .smart {
                vm.refreshSmartRouting()
            }
        }
    }

    private func memberRow(_ member: String, in group: GroupView) -> some View {
        let node = vm.nodes.first(where: { $0.id == member })
        let selected = group.activeNodeId == member
        return Button {
            BXHaptics.tap()
            vm.selectNode(groupId: group.id, nodeId: member)
        } label: {
            HStack(spacing: 10) {
                BXRegionBadge(code: node.flatMap { NodeDisplayHelper.regionCode(for: $0) }, isCurrent: selected, size: 30)
                Text(node?.name ?? member)
                    .font(BX.Typo.rowTitle)
                    .foregroundStyle(BX.Palette.text)
                    .lineLimit(1)
                Spacer(minLength: 8)
                if let ms = node?.rttMs {
                    Text("\(ms) ms")
                        .font(BX.Typo.figureNote)
                        .foregroundStyle(BX.Palette.text2)
                }
                if selected {
                    Image(systemName: "checkmark")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(BX.Palette.ember)
                }
            }
            .padding(.horizontal, 10)
            .frame(minHeight: 50)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func smartSummary(_ group: GroupView) -> String {
        guard vm.isConnected else { return "连接后，会按真实连接为每个网站选出口。" }
        guard let st = vm.smartGroups.first(where: { $0.groupId == group.id || $0.groupName == group.name }) else {
            return "正在读取智能选路的状态…"
        }
        let sites = st.choices.filter { $0.site != "*" }
        let healthy = st.nodes.filter { $0.health == "healthy" }.count
        guard !sites.isEmpty else {
            return "还没有记住任何网站，\(healthy)/\(st.nodes.count) 个出口状态良好。"
        }
        var counts: [String: Int] = [:]
        for c in sites { counts[c.nodeName, default: 0] += 1 }
        var text = "已为 \(sites.count) 个网站记住出口"
        if let top = counts.max(by: { $0.value < $1.value }) {
            text += "，最常用 \(top.key)（\(top.value) 个网站）"
        }
        text += "；\(healthy)/\(st.nodes.count) 个出口状态良好。"
        return text
    }
}

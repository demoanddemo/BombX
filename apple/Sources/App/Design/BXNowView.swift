import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#endif

/// 此刻 (redesign step 3): is traffic going through BombX, through which
/// exit, how fast, and what is happening right now. Presentation only: every
/// figure comes from the view model, every action calls an existing method.
struct BXNowView: View {
    @ObservedObject var vm: AetherViewModel

    @AppStorage("routing_scene_mode_active", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var sceneModeActive: Bool = false
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true

    @Environment(\.bxOpenSettings) private var openSettings
    @Environment(\.bxSelectTab) private var selectTab
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var showAsk = false
    @State private var showAddNode = false
    @State private var showQRScanner = false
    @State private var showOnboarding = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BX.Metric.gap) {
                    header
                    BXSeasonalWhisper()
                    connectionCard
                    modeCard
                    figureTiles
                    happeningCard
                    notices
                    toolsCard
                }
                .padding(.horizontal, BX.Metric.pagePadding)
                .padding(.top, 8)
                .padding(.bottom, 12)
            }
            .background(
                ZStack(alignment: .top) {
                    BX.Palette.ink.ignoresSafeArea()
                    BXSeasonalBackdrop()
                        .ignoresSafeArea(edges: .top)
                }
            )
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
            .navigationTitle("此刻")
            .navigationDestination(isPresented: $showAsk) { AiAssistantView(vm: vm) }
            .navigationDestination(isPresented: $showAddNode) { AddNodeView(vm: vm) }
            .sheet(isPresented: $showQRScanner) {
                QRCodeScannerView { payload in
                    vm.handleScannedPayload(payload)
                }
            }
            .sheet(isPresented: $showOnboarding) {
                OnboardingView(vm: vm)
            }
            .onAppear {
                if vm.isConnected {
                    vm.refreshConnectionsFromDecisionLog()
                    if vm.groups.contains(where: { $0.strategy == .smart }) {
                        vm.refreshSmartRouting()
                    }
                }
                if vm.nodes.isEmpty && vm.subscriptions.isEmpty
                    && !UserDefaults.standard.bool(forKey: "onboarding_done")
                {
                    showOnboarding = true
                }
            }
        }
    }

    // MARK: - Header

    private var header: some View {
        HStack(spacing: 10) {
            Text("此刻")
                .font(BX.Typo.pageTitle)
                .foregroundStyle(BX.Palette.text)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 8)
            if !isBeginnerMode {
                BXRoundIconButton(kind: .ask, label: "问 BombX", tint: BX.Palette.ember) {
                    showAsk = true
                }
            }
            if let openSettings {
                BXRoundIconButton(kind: .settings, label: "设置") {
                    openSettings()
                }
            }
        }
        .padding(.top, 4)
    }

    // MARK: - Connection

    private var activeNode: NodeView? {
        guard let id = vm.activeNodeId else { return nil }
        return vm.nodes.first(where: { $0.id == id })
    }

    private var activeRegionCode: String? {
        activeNode.flatMap { NodeDisplayHelper.regionCode(for: $0) }
    }

    private var activeRegionDisplay: String? {
        guard let code = activeRegionCode else { return nil }
        let name = BXExitsView.regionName(code)
        if let flag = NodeDisplayHelper.flag(forRegionCode: code) {
            return "\(flag) \(name)"
        }
        return name
    }

    private var routeExitLabel: String {
        if let region = activeRegionDisplay {
            return region
        }
        return activeNode.map { "出口 · \($0.name)" } ?? "出口"
    }

    private var hasNoExits: Bool {
        vm.nodes.isEmpty && vm.subscriptions.isEmpty
    }

    private var connectionCard: some View {
        BXCard {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(vm.isConnected ? "流量正经过 BombX" : "流量没有经过 BombX")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                    HStack(spacing: 8) {
                        Text(vm.isConnected ? "已连接" : "未连接")
                            .font(BX.Typo.headline)
                            .foregroundStyle(BX.Palette.text)
                        if let region = activeRegionDisplay {
                            Text(region)
                                .font(BX.Typo.note.weight(.semibold))
                                .foregroundStyle(vm.isConnected ? BX.Palette.ember : BX.Palette.text2)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 3)
                                .background(
                                    Capsule(style: .continuous)
                                        .fill(vm.isConnected ? BX.Palette.emberSoft : BX.Palette.badge)
                                )
                                .lineLimit(1)
                        }
                    }
                }
                Spacer(minLength: 8)
                if vm.isConnected, let since = vm.connectedSince {
                    TimelineView(.periodic(from: since, by: 1)) { context in
                        Text(Self.uptimeText(from: since, to: context.date))
                            .font(BX.Typo.figureNote)
                            .foregroundStyle(BX.Palette.text2)
                            .accessibilityLabel("已连接 \(Self.uptimeText(from: since, to: context.date))")
                    }
                }
            }

            BXRouteLine(
                isConnected: vm.isConnected,
                accessibilitySummary: routeSummary,
                deviceLabel: Self.deviceLabel,
                exitLabel: routeExitLabel,
                internetLabel: "互联网"
            )

            if hasNoExits {
                emptyExitRow
            } else {
                exitRow
            }

            Button {
                BXHaptics.tap()
                vm.toggleTunnel()
            } label: {
                Text(vm.isConnected ? "断开" : "连接")
            }
            .buttonStyle(BXCapsuleButtonStyle(tone: vm.isConnected ? .quiet : .primary))
            .accessibilityHint(vm.isConnected ? "让流量不再经过 BombX" : "让流量经过 BombX")
        }
    }

    private var routeSummary: String {
        guard vm.isConnected else { return "未连接，流量直接上网" }
        var parts = ["已连接"]
        if let code = activeRegionCode {
            parts.append("地区 \(BXExitsView.regionName(code))")
        }
        if let node = activeNode { parts.append("出口 \(node.name)") }
        if let ms = activeNode?.rttMs { parts.append("延迟 \(ms) 毫秒") }
        return parts.joined(separator: "，")
    }

    private var exitRow: some View {
        Button {
            BXHaptics.tap()
            selectTab?(.exits)
        } label: {
            HStack(spacing: 12) {
                BXRegionFlagBadge(
                    code: activeRegionCode,
                    isConnected: vm.isConnected && activeNode != nil
                )
                VStack(alignment: .leading, spacing: 3) {
                    Text(activeNode?.name ?? "还没选出口")
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(exitNote)
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                HStack(spacing: 3) {
                    Text("换出口")
                        .font(BX.Typo.note.weight(.semibold))
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.bold))
                }
                .foregroundStyle(BX.Palette.ember)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .frame(minHeight: BX.Metric.minTap)
            .background(
                RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                    .fill(BX.Palette.ink.opacity(0.55))
            )
            .overlay(
                RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                    .strokeBorder(BX.Palette.stroke, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(selectTab == nil)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(exitRowAccessibilityLabel)
        .accessibilityHint("去出口页切换节点")
    }

    private var exitRowAccessibilityLabel: String {
        var parts: [String] = []
        if let code = activeRegionCode {
            parts.append(BXExitsView.regionName(code))
        }
        parts.append(activeNode?.name ?? "还没选出口")
        parts.append(exitNote)
        return parts.joined(separator: "，")
    }

    /// 智能选优 · 42 ms · 解锁 4/5 — only the parts that are known.
    private var exitNote: String {
        var parts: [String] = []
        if let group = vm.groups.first {
            parts.append(Self.strategyLabel(group.strategy))
        }
        if let ms = activeNode?.rttMs {
            parts.append("\(ms) ms")
        }
        if let report = vm.unlockReport, !report.services.isEmpty {
            let unlocked = report.services.filter { $0.status == "unlocked" }.count
            parts.append("解锁 \(unlocked)/\(report.services.count)")
        }
        if parts.isEmpty {
            return vm.nodes.isEmpty ? "订阅里还没有出口" : "共 \(vm.nodes.count) 个出口可选"
        }
        return parts.joined(separator: " · ")
    }

    private var emptyExitRow: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("还没有出口。添加订阅链接或节点后就能连接，也可以扫二维码导入。")
                .font(BX.Typo.body)
                .foregroundStyle(BX.Palette.text2)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                Button("添加出口") {
                    BXHaptics.tap()
                    showAddNode = true
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))
                #if os(iOS)
                Button("扫码导入") {
                    BXHaptics.tap()
                    showQRScanner = true
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))
                #endif
            }
            Button {
                showOnboarding = true
            } label: {
                Text("三步上手")
                    .font(BX.Typo.rowTitle)
                    .foregroundStyle(BX.Palette.ember)
                    .frame(minHeight: BX.Metric.minTap)
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: - Routing mode

    private var modeCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            BXSegmented(
                options: [
                    (value: RoutingMode.rule, title: "智能分流"),
                    (value: RoutingMode.global, title: "全程代理"),
                    (value: RoutingMode.direct, title: "直连"),
                ],
                selection: Binding(
                    get: { vm.routingMode },
                    set: { mode in
                        sceneModeActive = false
                        vm.setRoutingMode(mode)
                    }
                ),
                accessibilityTitle: "分流方式"
            )
            Text(modeDescription)
                .font(BX.Typo.note)
                .foregroundStyle(BX.Palette.text2)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 4)
        }
    }

    private var modeDescription: String {
        if sceneModeActive {
            return "场景模式开启中，会按场景自动切换。要改回固定方式，去下方「分流方式与回退」。"
        }
        switch vm.routingMode {
        case .rule: return "按规则和智能选路，为每个请求挑出口"
        case .global: return "所有流量都从当前出口走"
        case .direct: return "流量直接上网，BombX 只做记录"
        }
    }

    // MARK: - Figures

    private var figureTiles: some View {
        let down = Self.rateParts(vm.isConnected ? (vm.latestTick?.downloadBps ?? 0) : 0)
        let up = Self.rateParts(vm.isConnected ? (vm.latestTick?.uploadBps ?? 0) : 0)
        let today = vm.dailyTraffic.max(by: { $0.dayKey < $1.dayKey })
        let total = Self.byteParts((today?.uploadBytes ?? 0) + (today?.downloadBytes ?? 0))
        return HStack(spacing: 10) {
            BXFigureTile(label: "下行", value: down.value, unit: down.unit)
            BXFigureTile(label: "上行", value: up.value, unit: up.unit)
            BXFigureTile(label: "今天", value: total.value, unit: total.unit)
        }
    }

    // MARK: - What is happening

    private var happeningCard: some View {
        BXCard {
            HStack {
                Text("此刻在发生")
                    .font(BX.Typo.section)
                    .foregroundStyle(BX.Palette.text)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                allFlowLink
            }
            let rows = Array(vm.recentConnections.prefix(3))
            if rows.isEmpty {
                Text(vm.isConnected ? "还没有新的请求。" : "连接后，这里会显示正在发生的请求。")
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text2)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(rows.enumerated()), id: \.element.connId) { index, conn in
                        if index > 0 {
                            Divider().overlay(BX.Palette.divider)
                        }
                        happeningRow(conn)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var allFlowLink: some View {
        if isBeginnerMode {
            NavigationLink {
                InspectorView(vm: vm)
            } label: {
                allFlowLabel
            }
            .buttonStyle(.plain)
        } else {
            Button {
                BXHaptics.tap()
                selectTab?(.flow)
            } label: {
                allFlowLabel
            }
            .buttonStyle(.plain)
            .disabled(selectTab == nil)
        }
    }

    private var allFlowLabel: some View {
        HStack(spacing: 2) {
            Text("全部流向")
            Image(systemName: "chevron.right").font(.caption.weight(.semibold))
        }
        .font(BX.Typo.note.weight(.semibold))
        .foregroundStyle(BX.Palette.ember)
        .frame(minHeight: BX.Metric.minTap)
        .contentShape(Rectangle())
    }

    private func happeningRow(_ conn: ConnectionSummary) -> some View {
        let destination = Self.destination(for: conn)
        let exit = Self.exitName(for: conn)
        let rule = conn.matchedRule.isEmpty ? "未命中规则" : conn.matchedRule
        return HStack(spacing: 12) {
            BXRouteGlyph(destination: destination, size: 10)
            VStack(alignment: .leading, spacing: 2) {
                Text(conn.host.isEmpty ? (conn.dstIp ?? "未知") : conn.host)
                    .font(BX.Typo.rowTitle)
                    .foregroundStyle(BX.Palette.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text("\(rule) › \(exit)")
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 10)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(conn.host)，\(destination.spokenName)，规则 \(rule)，出口 \(exit)")
    }

    // MARK: - Notices

    @ViewBuilder
    private var notices: some View {
        if !vm.pendingUpdates.isEmpty {
            NavigationLink {
                PendingUpdatesView(vm: vm)
            } label: {
                noticeRow(
                    destination: .attention,
                    text: "有 \(vm.pendingUpdates.count) 个更新被暂缓，等你确认",
                    showsChevron: true
                )
            }
            .buttonStyle(.plain)
        }
        if let banner = vm.smartBanner {
            HStack(spacing: 0) {
                noticeRow(destination: .proxy, text: banner, showsChevron: false)
                Button {
                    BXMotion.run(reduceMotion: reduceMotion) { vm.smartBanner = nil }
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(BX.Palette.text2)
                        .frame(width: BX.Metric.minTap, height: BX.Metric.minTap)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("关闭提示")
            }
        }
        if let warning = vm.memoryWarning {
            noticeRow(destination: .attention, text: warning, showsChevron: false)
        }
    }

    private func noticeRow(destination: BXDestination, text: String, showsChevron: Bool) -> some View {
        HStack(spacing: 12) {
            BXRouteGlyph(destination: destination, size: 11)
            Text(text)
                .font(BX.Typo.body)
                .foregroundStyle(BX.Palette.text)
                .fixedSize(horizontal: false, vertical: true)
                .multilineTextAlignment(.leading)
            Spacer(minLength: 8)
            if showsChevron {
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BX.Palette.text3)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: BX.Metric.minTap, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                .fill(BX.Palette.surface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                .strokeBorder(BX.Palette.stroke, lineWidth: 1)
        )
        .contentShape(Rectangle())
    }

    // MARK: - Tools

    private var toolsCard: some View {
        BXCard(padding: 6) {
            Text("工具")
                .font(BX.Typo.section)
                .foregroundStyle(BX.Palette.text)
                .padding(.horizontal, 12)
                .padding(.top, 10)
                .accessibilityAddTraits(.isHeader)
            VStack(spacing: 0) {
                toolRow(title: "网站诊断", note: nil) { SiteDiagnosisView(vm: vm) }
                if !isBeginnerMode {
                    toolRow(title: "网络实验室", note: "解锁检测 · 测速") { NetworkLabView(vm: vm) }
                }
                toolRow(
                    title: "智能选路",
                    note: vm.smartUpgradeCandidates.isEmpty ? nil : "\(vm.smartUpgradeCandidates.count) 个组可升级"
                ) { SmartGroupsView(vm: vm) }
                toolRow(title: "分流方式与回退", note: sceneModeActive ? "场景" : nil) { GlobalRoutingView(vm: vm) }
            }
        }
    }

    private func toolRow<Destination: View>(
        title: String,
        note: String?,
        @ViewBuilder destination: @escaping () -> Destination
    ) -> some View {
        NavigationLink {
            destination()
        } label: {
            HStack(spacing: 8) {
                Text(title)
                    .font(BX.Typo.rowTitle)
                    .foregroundStyle(BX.Palette.text)
                Spacer(minLength: 8)
                if let note {
                    Text(note)
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.amber)
                }
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BX.Palette.text3)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 48)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    // MARK: - Presentation helpers

    private static var deviceLabel: String {
        #if os(iOS)
        return "这台 \(UIDevice.current.model)"
        #else
        return "这台 Mac"
        #endif
    }

    private static func strategyLabel(_ strategy: GroupStrategy) -> String {
        switch strategy {
        case .manual: return "手动选择"
        case .smartAuto: return "自动选优"
        case .fallback: return "故障转移"
        case .loadBalance: return "负载均衡"
        case .smart: return "智能选优"
        }
    }

    /// Where a finished or running request went, read from its outbound chain.
    private static func destination(for conn: ConnectionSummary) -> BXDestination {
        let last = (conn.outboundChain.last ?? "").uppercased()
        if last.hasPrefix("REJECT") { return .blocked }
        if conn.errorReason != nil { return .attention }
        if last.isEmpty || last == "DIRECT" { return .direct }
        return .proxy
    }

    private static func exitName(for conn: ConnectionSummary) -> String {
        guard let last = conn.outboundChain.last, !last.isEmpty else { return "直连" }
        switch last.uppercased() {
        case "DIRECT": return "直连"
        case let s where s.hasPrefix("REJECT"): return "拦截"
        default: return last
        }
    }

    private static func uptimeText(from start: Date, to now: Date) -> String {
        let seconds = max(0, Int(now.timeIntervalSince(start)))
        let days = seconds / 86_400
        let h = (seconds % 86_400) / 3600
        let m = (seconds % 3600) / 60
        let s = seconds % 60
        let clock = String(format: "%02d:%02d:%02d", h, m, s)
        return days > 0 ? "\(days) 天 \(clock)" : clock
    }

    private static func rateParts(_ bps: UInt64) -> (value: String, unit: String) {
        if bps >= 1_000_000 {
            return (String(format: "%.1f", Double(bps) / 1_000_000.0), "MB/s")
        } else if bps >= 1_000 {
            return (String(format: "%.1f", Double(bps) / 1_000.0), "KB/s")
        }
        return ("\(bps)", "B/s")
    }

    private static func byteParts(_ bytes: UInt64) -> (value: String, unit: String) {
        let kb = Double(bytes) / 1024.0
        let mb = kb / 1024.0
        let gb = mb / 1024.0
        if gb >= 1 { return (String(format: "%.2f", gb), "GB") }
        if mb >= 1 { return (String(format: "%.1f", mb), "MB") }
        if kb >= 1 { return (String(format: "%.0f", kb), "KB") }
        return ("\(bytes)", "B")
    }
}

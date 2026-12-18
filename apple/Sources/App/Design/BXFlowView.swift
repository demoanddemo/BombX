import SwiftUI
import AetherKit

// 流向 (redesign step 5): every recent request, where it went and why.
// Presentation only: the requests, the decision chain and the HTTP records
// come from the view model; filtering and counting here only arrange them.

// MARK: - Shared reading of a connection

extension ConnectionSummary {
    /// Where the request was sent by the rules, ignoring whether it failed.
    var bxRoute: BXDestination {
        let last = (outboundChain.last ?? "").uppercased()
        if last.hasPrefix("REJECT") { return .blocked }
        if last.isEmpty || last == "DIRECT" { return .direct }
        return .proxy
    }

    /// What the row glyph shows: the route, or "needs a look" when it failed.
    var bxDestination: BXDestination {
        if bxRoute == .blocked { return .blocked }
        if errorReason != nil { return .attention }
        return bxRoute
    }

    /// The exit in plain words: 直连, 拦截 or the exit's name.
    var bxExitName: String {
        guard let last = outboundChain.last, !last.isEmpty else { return "直连" }
        let trimmed = last.hasPrefix("fallback:") ? String(last.dropFirst("fallback:".count)) : last
        switch trimmed.uppercased() {
        case "DIRECT": return "直连"
        case let s where s.hasPrefix("REJECT"): return "拦截"
        default: return trimmed
        }
    }

    var bxHostLabel: String {
        host.isEmpty ? (dstIp ?? "未知目标") : host
    }

    var bxRuleLabel: String {
        matchedRule.isEmpty ? "未命中规则" : matchedRule
    }

    /// "TCP · 443".
    var bxTransportLabel: String {
        let kind: String
        switch network {
        case .tcp: kind = "TCP"
        case .udp: kind = "UDP"
        }
        return "\(kind) · \(dstPort)"
    }
}

enum BXFormat {
    static func bytes(_ bytes: UInt64) -> String {
        let kb = Double(bytes) / 1024.0
        let mb = kb / 1024.0
        let gb = mb / 1024.0
        if gb >= 1 { return String(format: "%.2f GB", gb) }
        if mb >= 1 { return String(format: "%.1f MB", mb) }
        if kb >= 1 { return String(format: "%.0f KB", kb) }
        return "\(bytes) B"
    }

    static func clock(ms: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000)
        return clockFormatter.string(from: date)
    }

    private static let clockFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()
}

// MARK: - Filters

enum BXFlowFilter: String, CaseIterable {
    case all, proxy, direct, blocked, decrypted

    var title: String {
        switch self {
        case .all: return "全部"
        case .proxy: return "代理"
        case .direct: return "直连"
        case .blocked: return "拦截"
        case .decrypted: return "已解密"
        }
    }
}

// MARK: - 流向

struct BXFlowView: View {
    @ObservedObject var vm: AetherViewModel

    @Environment(\.bxOpenSettings) private var openSettings

    @State private var filter: BXFlowFilter = .all
    @State private var searching = false
    @State private var searchText = ""
    @State private var showHttpList = false
    @State private var showData = false
    @FocusState private var searchFocused: Bool

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BX.Metric.gap) {
                    header
                    if searching {
                        searchField
                    }
                    chips
                    summaryCard
                    listCard
                }
                .padding(.horizontal, BX.Metric.pagePadding)
                .padding(.top, 8)
                .padding(.bottom, 12)
            }
            .background(BX.Palette.ink.ignoresSafeArea())
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
            .navigationTitle("流向")
            .navigationDestination(for: ConnectionSummary.self) { conn in
                BXRequestDetailView(vm: vm, conn: conn)
            }
            .refreshable { refresh() }
            .onAppear { refresh() }
            .sheet(isPresented: $showHttpList) { InspectorView(vm: vm) }
            .sheet(isPresented: $showData) { DataTabView(vm: vm) }
        }
    }

    private func refresh() {
        vm.refreshConnectionsFromDecisionLog()
        vm.refreshHttpRecords()
    }

    // MARK: Counting

    private var decryptedIds: Set<UInt64> {
        Set(vm.httpRecords.filter { $0.decrypted }.map { $0.connId })
    }

    private func matches(_ conn: ConnectionSummary, _ filter: BXFlowFilter, decrypted: Set<UInt64>) -> Bool {
        switch filter {
        case .all: return true
        case .proxy: return conn.bxRoute == .proxy
        case .direct: return conn.bxRoute == .direct
        case .blocked: return conn.bxRoute == .blocked
        case .decrypted: return decrypted.contains(conn.connId)
        }
    }

    private func count(_ filter: BXFlowFilter, decrypted: Set<UInt64>) -> Int {
        vm.recentConnections.filter { matches($0, filter, decrypted: decrypted) }.count
    }

    private var visibleConnections: [ConnectionSummary] {
        let decrypted = decryptedIds
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return vm.recentConnections.filter { conn in
            guard matches(conn, filter, decrypted: decrypted) else { return false }
            guard !query.isEmpty else { return true }
            return conn.bxHostLabel.localizedCaseInsensitiveContains(query)
                || conn.bxRuleLabel.localizedCaseInsensitiveContains(query)
                || conn.bxExitName.localizedCaseInsensitiveContains(query)
        }
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("流向")
                    .font(BX.Typo.pageTitle)
                    .foregroundStyle(BX.Palette.text)
                    .accessibilityAddTraits(.isHeader)
                HStack(spacing: 6) {
                    Circle()
                        .fill(vm.isConnected ? BX.Palette.tide : BX.Palette.text3)
                        .frame(width: 7, height: 7)
                        .accessibilityHidden(true)
                    Text(subtitle)
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                }
            }
            Spacer(minLength: 8)
            iconButton(symbol: searching ? "xmark" : "magnifyingglass", label: searching ? "收起搜索" : "搜索") {
                withAnimation(.easeOut(duration: 0.2)) {
                    searching.toggle()
                    if !searching { searchText = "" }
                }
                searchFocused = searching
            }
            moreMenu
            if let openSettings {
                BXRoundIconButton(kind: .settings, label: "设置") { openSettings() }
            }
        }
        .padding(.top, 4)
    }

    private var subtitle: String {
        let n = vm.recentConnections.count
        if vm.isConnected {
            return n == 0 ? "实时 · 还没有请求" : "实时 · 最近 \(n) 个请求"
        }
        return n == 0 ? "未连接" : "未连接 · 上次的 \(n) 个请求"
    }

    private func iconButton(symbol: String, label: String, action: @escaping () -> Void) -> some View {
        Button {
            BXHaptics.tap()
            action()
        } label: {
            circleLabel(symbol: symbol)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }

    private func circleLabel(symbol: String) -> some View {
        Image(systemName: symbol)
            .font(.system(size: 17, weight: .semibold))
            .foregroundStyle(BX.Palette.soft)
            .frame(width: BX.Metric.minTap, height: BX.Metric.minTap)
            .background(Circle().fill(BX.Palette.surface))
            .overlay(Circle().strokeBorder(BX.Palette.stroke, lineWidth: 1))
    }

    /// The old full lists and the 数据 page stay reachable here until they
    /// move into the settings panel (redesign step 7).
    private var moreMenu: some View {
        Menu {
            Button {
                showHttpList = true
            } label: {
                Label("HTTP 请求记录", systemImage: "list.bullet.rectangle")
            }
            Button {
                showData = true
            } label: {
                Label("日志、统计与数据", systemImage: "tray.full")
            }
        } label: {
            circleLabel(symbol: "ellipsis")
        }
        .accessibilityLabel("更多")
    }

    private var searchField: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(BX.Palette.text3)
                .accessibilityHidden(true)
            TextField("搜索域名、规则或出口", text: $searchText)
                .font(BX.Typo.body)
                .foregroundStyle(BX.Palette.text)
                .focused($searchFocused)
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

    // MARK: Filters

    private var chips: some View {
        let decrypted = decryptedIds
        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(BXFlowFilter.allCases, id: \.self) { item in
                    BXChip(
                        title: item.title,
                        count: count(item, decrypted: decrypted),
                        isSelected: filter == item
                    ) {
                        filter = item
                    }
                }
            }
        }
    }

    // MARK: Proportions

    @ViewBuilder
    private var summaryCard: some View {
        let all = vm.recentConnections
        if !all.isEmpty {
            let proxy = all.filter { $0.bxRoute == .proxy }.count
            let direct = all.filter { $0.bxRoute == .direct }.count
            let blocked = all.filter { $0.bxRoute == .blocked }.count
            BXCard(padding: 16) {
                proportionBar(proxy: proxy, direct: direct, blocked: blocked)
                HStack(spacing: 14) {
                    legend(.proxy, percent: percent(proxy, of: all.count))
                    legend(.direct, percent: percent(direct, of: all.count))
                    legend(.blocked, percent: percent(blocked, of: all.count))
                    Spacer(minLength: 0)
                    Text("已解密 \(decryptedIds.count)")
                        .font(BX.Typo.figureNote)
                        .foregroundStyle(BX.Palette.ember)
                }
            }
        }
    }

    private func percent(_ part: Int, of total: Int) -> Int {
        guard total > 0 else { return 0 }
        return Int((Double(part) / Double(total) * 100).rounded())
    }

    private func proportionBar(proxy: Int, direct: Int, blocked: Int) -> some View {
        let total = max(1, proxy + direct + blocked)
        let parts: [(BXDestination, Int)] = [
            (BXDestination.proxy, proxy),
            (BXDestination.direct, direct),
            (BXDestination.blocked, blocked),
        ].filter { $0.1 > 0 }
        return GeometryReader { geo in
            HStack(spacing: 2) {
                ForEach(parts, id: \.0.spokenName) { item in
                    RoundedRectangle(cornerRadius: 3, style: .continuous)
                        .fill(item.0.color)
                        .frame(width: max(4, geo.size.width * CGFloat(item.1) / CGFloat(total) - 2))
                }
            }
        }
        .frame(height: 8)
        .accessibilityElement()
        .accessibilityLabel("代理 \(proxy) 个，直连 \(direct) 个，拦截 \(blocked) 个")
    }

    private func legend(_ destination: BXDestination, percent: Int) -> some View {
        HStack(spacing: 5) {
            BXRouteGlyph(destination: destination, size: 8)
            Text("\(destination.spokenName) \(percent)%")
                .font(BX.Typo.figureNote)
                .foregroundStyle(BX.Palette.text2)
        }
    }

    // MARK: List

    @ViewBuilder
    private var listCard: some View {
        let rows = visibleConnections
        if let error = vm.connectionsError {
            BXCard {
                Text("读不到隧道的连接记录：\(error)")
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text2)
            }
        } else if rows.isEmpty {
            BXCard {
                Text(emptyText)
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text2)
            }
        } else {
            let decrypted = decryptedIds
            BXCard(padding: 0) {
                LazyVStack(spacing: 0) {
                    ForEach(Array(rows.enumerated()), id: \.element.connId) { index, conn in
                        if index > 0 {
                            Divider().overlay(BX.Palette.divider).padding(.leading, 38)
                        }
                        NavigationLink(value: conn) {
                            row(conn, decrypted: decrypted.contains(conn.connId))
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    private var emptyText: String {
        if !vm.recentConnections.isEmpty {
            return searchText.isEmpty ? "这一类里还没有请求。" : "没有找到相符的请求。"
        }
        return vm.isConnected
            ? "还没有请求。打开任意 App 上网，请求就会出现在这里，下拉可以刷新。"
            : "连接后，经过 BombX 的请求会出现在这里。"
    }

    private func row(_ conn: ConnectionSummary, decrypted: Bool) -> some View {
        HStack(spacing: 12) {
            BXRouteGlyph(destination: conn.bxDestination, size: 10)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(conn.bxHostLabel)
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if decrypted {
                        BXDecryptedTag()
                    }
                }
                Text("\(conn.bxRuleLabel) › \(conn.bxExitName)")
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            VStack(alignment: .trailing, spacing: 3) {
                Text(BXFormat.bytes(conn.uploadBytes + conn.downloadBytes))
                    .font(BX.Typo.figureNote)
                    .foregroundStyle(BX.Palette.text2)
                Text(BXFormat.clock(ms: conn.startedAtMs))
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text3)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
        .frame(minHeight: BX.Metric.minTap)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(conn.bxHostLabel)，\(conn.bxDestination.spokenName)\(decrypted ? "，已解密" : "")，规则 \(conn.bxRuleLabel)，出口 \(conn.bxExitName)"
        )
        .accessibilityHint("看这条请求为什么走这里")
    }
}

/// Small ember tag after a decrypted request's domain.
struct BXDecryptedTag: View {
    var body: some View {
        Text("已解密")
            .font(BX.Typo.note.weight(.semibold))
            .foregroundStyle(BX.Palette.ember)
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(Capsule(style: .continuous).fill(BX.Palette.emberSoft))
            .fixedSize()
    }
}

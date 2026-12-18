import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#endif

// M4.14 pages: per-network policies, persistent log, export, import report.
// Display only: matching, validation and redaction all happen in the core.

// MARK: - Beginner / expert mode

/// Interface mode, shared through the App Group so extensions can read it.
/// New installs start in beginner mode; people who already finished the old
/// onboarding keep the full interface (Q29).
enum InterfaceMode {
    static let key = "app_beginner_mode"
    static var store: UserDefaults {
        UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier) ?? .standard
    }

    static func migrateIfNeeded() {
        let group = store
        guard group.object(forKey: key) == nil else { return }
        if let old = UserDefaults.standard.object(forKey: key) as? Bool {
            group.set(old, forKey: key)
        } else {
            group.set(!UserDefaults.standard.bool(forKey: "onboarding_done"), forKey: key)
        }
    }
}

/// Shown where a beginner reaches something that only the expert pages explain.
struct SwitchToExpertButton: View {
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true

    var body: some View {
        if isBeginnerMode {
            Button {
                isBeginnerMode = false
            } label: {
                Label("切到专家模式查看", systemImage: "slider.horizontal.3")
            }
        }
    }
}

// MARK: - Network policies

private func matcherTitle(_ m: NetworkMatch) -> String {
    switch m {
    case .wifi(let ssid): return "Wi-Fi「\(ssid)」"
    case .anyWifi: return "任意 Wi-Fi"
    case .cellular: return "蜂窝网络"
    }
}

private func policySummary(_ p: NetworkPolicy) -> String {
    if p.disconnectVpn { return "断开 VPN" }
    var parts: [String] = []
    switch p.mode {
    case .none: break
    case .some(.rule): parts.append("规则模式")
    case .some(.global(let group)): parts.append("全局走「\(group)」")
    case .some(.direct): parts.append("全部直连")
    }
    for sel in p.selections {
        parts.append("\(sel.group) → \(sel.target)")
    }
    return parts.isEmpty ? "不改变" : parts.joined(separator: "，")
}

private struct PolicyDraft: Identifiable {
    let id = UUID()
    var existing: NetworkPolicy?
    var ssid: String?
}

private func shortTime(_ ms: UInt64) -> String {
    let d = Date(timeIntervalSince1970: TimeInterval(ms) / 1000)
    return d.formatted(date: Calendar.current.isDateInToday(d) ? .omitted : .abbreviated, time: .shortened)
}

struct NetworkPoliciesView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var draft: PolicyDraft? = nil

    private var currentWifi: String? { vm.currentWifiName ?? vm.networkHistory?.currentWifi }

    private func hasRule(for ssid: String) -> Bool {
        vm.networkPolicies.contains { if case .wifi(let s) = $0.matcher { return s == ssid } else { return false } }
    }

    var body: some View {
        List {
            Section {
                if let wifi = currentWifi {
                    LabeledContent("当前网络", value: "Wi-Fi「\(wifi)」")
                } else if let net = vm.networkHistory?.currentNetwork {
                    LabeledContent("当前网络", value: net)
                } else {
                    LabeledContent("当前网络", value: "未知")
                }
                LabeledContent("生效的规则", value: vm.networkHistory?.activePolicy ?? "无（按配置本身）")
                if let wifi = currentWifi, !hasRule(for: wifi) {
                    Button {
                        draft = PolicyDraft(existing: nil, ssid: wifi)
                    } label: {
                        Label("为「\(wifi)」添加规则", systemImage: "plus.circle")
                    }
                }
                NavigationLink {
                    NetworkHistoryEventsView(vm: vm)
                } label: {
                    Label("切换记录", systemImage: "clock")
                }
            } footer: {
                Text("「生效的规则」由隧道记录，VPN 关着时不更新。")
            }

            let others = (vm.networkHistory?.recentWifi ?? []).filter { $0.ssid != currentWifi }
            if !others.isEmpty {
                Section("连过的 Wi-Fi") {
                    ForEach(others, id: \.ssid) { w in
                        Button {
                            draft = PolicyDraft(existing: nil, ssid: w.ssid)
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(w.ssid).foregroundStyle(.primary)
                                    Text("上次 \(shortTime(w.lastSeenMs)) · 连过 \(w.times) 次")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if hasRule(for: w.ssid) {
                                    Text("已有规则").font(.caption2).foregroundStyle(.secondary)
                                } else {
                                    Image(systemName: "plus.circle").foregroundStyle(Color.accentColor)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            Section {
                if vm.networkPolicies.isEmpty {
                    Text("还没有规则。比如在家里的 Wi-Fi 下全部直连，在公司 Wi-Fi 下走指定节点。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                ForEach(vm.networkPolicies, id: \.id) { p in
                    Button {
                        draft = PolicyDraft(existing: p, ssid: nil)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(p.name.isEmpty ? matcherTitle(p.matcher) : p.name)
                                    .foregroundStyle(p.enabled ? .primary : .secondary)
                                Text("\(matcherTitle(p.matcher)) · \(policySummary(p))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                ForEach(p.issues, id: \.self) { issue in
                                    Label(issue, systemImage: "exclamationmark.triangle")
                                        .font(.caption2)
                                        .foregroundStyle(.orange)
                                }
                            }
                            Spacer()
                            if !p.enabled {
                                Text("已停用").font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            vm.deleteNetworkPolicy(id: p.id)
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }
                .onMove { from, to in
                    guard let src = from.first, src < vm.networkPolicies.count else { return }
                    let id = vm.networkPolicies[src].id
                    vm.moveNetworkPolicy(id: id, to: to > src ? to - 1 : to)
                }
            } header: {
                Text("按网络自动切换")
            } footer: {
                Text("从上到下，第一条符合当前网络的规则生效；都不符合时按配置本身的设置。切换只影响新连接，正在进行的连接不会断开。隧道在后台也会自己切换。")
            }
        }
        .navigationTitle("Wi-Fi 规则")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            #if os(iOS)
            ToolbarItem(placement: .navigationBarLeading) { EditButton() }
            #endif
            ToolbarItem(placement: .automatic) {
                Button {
                    draft = PolicyDraft(existing: nil, ssid: currentWifi.flatMap { hasRule(for: $0) ? nil : $0 })
                } label: { Image(systemName: "plus") }
                    .accessibilityLabel("添加规则")
            }
        }
        .sheet(item: $draft) { d in
            NetworkPolicyEditor(vm: vm, existing: d.existing, presetSsid: d.ssid)
        }
        .onAppear {
            vm.loadNetworkPolicies()
            vm.migrateLegacyScenesIfNeeded()
            vm.loadNetworkHistory()
            vm.fetchCurrentWifi()
        }
        .refreshable {
            vm.loadNetworkHistory()
            vm.fetchCurrentWifi()
        }
    }
}

/// Network changes and rule switches, as the tunnel recorded them.
struct NetworkHistoryEventsView: View {
    @ObservedObject var vm: AetherViewModel

    var body: some View {
        List {
            let events = vm.networkHistory?.events ?? []
            if events.isEmpty {
                Text("还没有记录。开着 VPN 换一次网络就会有。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            ForEach(Array(events.enumerated()), id: \.offset) { _, e in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: e.isPolicyChange ? "arrow.triangle.branch" : (e.ssid != nil ? "wifi" : "antenna.radiowaves.left.and.right"))
                        .foregroundStyle(e.isPolicyChange ? Color.accentColor : .secondary)
                        .frame(width: 20)
                    VStack(alignment: .leading, spacing: 2) {
                        if e.isPolicyChange {
                            Text(e.policy.map { "规则「\($0)」生效" } ?? "不再命中规则，按配置本身")
                        } else {
                            Text("连上 \(e.network)")
                        }
                        Text(e.isPolicyChange ? "在 \(e.network)" : (e.policy.map { "当时生效：\($0)" } ?? ""))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(shortTime(e.tMs))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("切换记录")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .onAppear { vm.loadNetworkHistory() }
        .refreshable { vm.loadNetworkHistory() }
    }
}

private enum MatchKind: String, CaseIterable, Identifiable {
    case wifi = "指定 Wi-Fi"
    case anyWifi = "任意 Wi-Fi"
    case cellular = "蜂窝网络"
    var id: String { rawValue }
}

private enum ActionKind: String, CaseIterable, Identifiable {
    case keep = "不改变模式"
    case rule = "规则模式"
    case global = "全局代理"
    case direct = "全部直连"
    case vpnOff = "断开 VPN"
    var id: String { rawValue }
}

struct NetworkPolicyEditor: View {
    @ObservedObject var vm: AetherViewModel
    let existing: NetworkPolicy?
    var presetSsid: String? = nil
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var enabled = true
    @State private var matchKind: MatchKind = .wifi
    @State private var ssid = ""
    @State private var action: ActionKind = .keep
    @State private var globalGroup = ""
    @State private var selections: [NetworkSelection] = []

    private var groupNames: [String] { vm.groups.map(\.name) }

    private var currentWifi: String? { vm.currentWifiName ?? vm.networkHistory?.currentWifi }

    /// Current Wi-Fi first, then the ones the tunnel has seen.
    private var ssidChoices: [String] {
        var out: [String] = []
        if let c = currentWifi { out.append(c) }
        for w in vm.networkHistory?.recentWifi ?? [] where !out.contains(w.ssid) {
            out.append(w.ssid)
        }
        return out
    }

    private func members(of group: String) -> [String] {
        guard let g = vm.groups.first(where: { $0.name == group }) else { return [] }
        let byId = Dictionary(uniqueKeysWithValues: vm.nodes.map { ($0.id, $0.name) })
        let groupNamesById = Dictionary(uniqueKeysWithValues: vm.groups.map { ($0.id, $0.name) })
        return g.memberIds.map { byId[$0] ?? groupNamesById[$0] ?? $0 }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("网络") {
                    Picker("当处在", selection: $matchKind) {
                        ForEach(MatchKind.allCases) { Text($0.rawValue).tag($0) }
                    }
                    if matchKind == .wifi {
                        HStack {
                            TextField("Wi-Fi 名称", text: $ssid)
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif
                                .autocorrectionDisabled()
                            if !ssidChoices.isEmpty {
                                Menu {
                                    ForEach(ssidChoices, id: \.self) { name in
                                        Button(name == currentWifi ? "\(name)（当前）" : name) { ssid = name }
                                    }
                                } label: {
                                    Image(systemName: "wifi")
                                }
                                .accessibilityLabel("选择 Wi-Fi")
                            }
                        }
                    }
                }
                Section {
                    Picker("就", selection: $action) {
                        ForEach(ActionKind.allCases) { kind in
                            if kind != .vpnOff || matchKind == .wifi {
                                Text(kind.rawValue).tag(kind)
                            }
                        }
                    }
                    if action == .global {
                        Picker("走策略组", selection: $globalGroup) {
                            ForEach(groupNames, id: \.self) { Text($0).tag($0) }
                        }
                    }
                } header: {
                    Text("路由")
                } footer: {
                    if action == .vpnOff {
                        Text("连上这个 Wi-Fi 时由系统断开 VPN，需要在「按需求连接」里开启按需连接才会自动重新连上。")
                    }
                }
                if action != .vpnOff && action != .direct {
                    Section {
                        ForEach(selections.indices, id: \.self) { i in
                            HStack {
                                Picker("策略组", selection: $selections[i].group) {
                                    ForEach(groupNames, id: \.self) { Text($0).tag($0) }
                                }
                                .labelsHidden()
                                Image(systemName: "arrow.right").foregroundStyle(.secondary)
                                Picker("节点", selection: $selections[i].target) {
                                    Text("DIRECT").tag("DIRECT")
                                    ForEach(members(of: selections[i].group), id: \.self) { Text($0).tag($0) }
                                }
                                .labelsHidden()
                            }
                        }
                        .onDelete { selections.remove(atOffsets: $0) }
                        if let first = groupNames.first {
                            Button("添加一条") {
                                selections.append(NetworkSelection(group: first, target: members(of: first).first ?? "DIRECT"))
                            }
                        }
                    } header: {
                        Text("指定节点")
                    } footer: {
                        Text("在这个网络下，把策略组临时换成指定的节点；离开后恢复你手动选的节点。")
                    }
                }
                Section {
                    TextField("名称（可选）", text: $name)
                    Toggle("启用", isOn: $enabled)
                }
            }
            .navigationTitle(existing == nil ? "添加规则" : "编辑规则")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        if vm.saveNetworkPolicy(build()) { dismiss() }
                    }
                    .disabled(matchKind == .wifi && ssid.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .onAppear(perform: load)
        }
    }

    private func load() {
        globalGroup = groupNames.first ?? ""
        guard let p = existing else {
            // A new rule starts from the Wi-Fi the phone is on now.
            if let preset = presetSsid ?? currentWifi {
                matchKind = .wifi
                ssid = preset
            }
            return
        }
        name = p.name
        enabled = p.enabled
        switch p.matcher {
        case .wifi(let s): matchKind = .wifi; ssid = s
        case .anyWifi: matchKind = .anyWifi
        case .cellular: matchKind = .cellular
        }
        if p.disconnectVpn {
            action = .vpnOff
        } else {
            switch p.mode {
            case .none: action = .keep
            case .some(.rule): action = .rule
            case .some(.global(let g)): action = .global; globalGroup = g
            case .some(.direct): action = .direct
            }
        }
        selections = p.selections
    }

    private func build() -> NetworkPolicy {
        let matcher: NetworkMatch
        switch matchKind {
        case .wifi: matcher = .wifi(ssid: ssid.trimmingCharacters(in: .whitespaces))
        case .anyWifi: matcher = .anyWifi
        case .cellular: matcher = .cellular
        }
        let mode: NetworkRouteMode?
        switch action {
        case .keep, .vpnOff: mode = nil
        case .rule: mode = .rule
        case .global: mode = .global(group: globalGroup)
        case .direct: mode = .direct
        }
        let keepSelections = action != .vpnOff && action != .direct
        return NetworkPolicy(
            id: existing?.id ?? "",
            name: name.trimmingCharacters(in: .whitespaces),
            enabled: enabled,
            matcher: matcher,
            mode: mode,
            selections: keepSelections ? selections : [],
            disconnectVpn: action == .vpnOff,
            issues: []
        )
    }
}

// MARK: - Persistent log

struct PersistentLogView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var confirmDelete = false
    @State private var exportText: String? = nil

    var body: some View {
        List {
            if let s = vm.logSettings {
                Section {
                    Toggle("事件日志", isOn: Binding(
                        get: { s.eventsEnabled },
                        set: { v in vm.updateLogSettings { $0.eventsEnabled = v } }
                    ))
                    Toggle("连接日志", isOn: Binding(
                        get: { s.connectionsEnabled },
                        set: { v in vm.updateLogSettings { $0.connectionsEnabled = v } }
                    ))
                    Picker("保留", selection: Binding(
                        get: { s.retentionDays },
                        set: { v in vm.updateLogSettings { $0.retentionDays = v } }
                    )) {
                        Text("1 天").tag(UInt32(1))
                        Text("3 天").tag(UInt32(3))
                        Text("7 天").tag(UInt32(7))
                    }
                } header: {
                    Text("记录")
                } footer: {
                    Text("事件日志记下启动停止、网络切换、配置更新、Tailscale 路径变化和错误。连接日志记下每条连接去了哪里、走了哪个节点，相当于浏览记录，只存在本机，默认关闭。写入前去掉密码和密钥；总量最多 20 MB。")
                }
            }

            Section("按天查看") {
                if vm.logDays.isEmpty {
                    Text("还没有日志。开启 VPN 后会开始记录。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                ForEach(vm.logDays, id: \.day) { d in
                    NavigationLink {
                        LogDayView(vm: vm, day: d.day)
                    } label: {
                        HStack {
                            Text(d.day)
                            Spacer()
                            Text(ByteCountFormatter.string(fromByteCount: Int64(d.bytes), countStyle: .file))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            if !vm.logDays.isEmpty {
                Section {
                    if let all = exportText {
                        ShareLink(item: all, preview: SharePreview("BombX 日志")) {
                            Label("分享导出的日志", systemImage: "square.and.arrow.up")
                        }
                    } else {
                        Button {
                            exportText = vm.exportLog(day: nil)
                        } label: {
                            Label("导出全部日志", systemImage: "square.and.arrow.up")
                        }
                    }
                    Button(role: .destructive) {
                        confirmDelete = true
                    } label: {
                        Label("删除全部日志", systemImage: "trash")
                    }
                } footer: {
                    Text("导出前会再去一次敏感信息。")
                }
            }
        }
        .navigationTitle("日志")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .onAppear { vm.loadLogs() }
        .refreshable { vm.loadLogs() }
        .alert("删除全部日志？", isPresented: $confirmDelete) {
            Button("取消", role: .cancel) {}
            Button("删除", role: .destructive) { vm.deleteLogs() }
        } message: {
            Text("删除后无法恢复。")
        }
    }
}

private enum LogFilter: String, CaseIterable, Identifiable {
    case all = "全部"
    case events = "事件"
    case connections = "连接"
    var id: String { rawValue }
    var kind: LogKind? {
        switch self {
        case .all: return nil
        case .events: return .event
        case .connections: return .connection
        }
    }
}

private struct LogDayView: View {
    @ObservedObject var vm: AetherViewModel
    let day: String
    @State private var filter: LogFilter = .all
    @State private var keyword = ""
    @State private var entries: [LogEntry] = []
    @State private var total: UInt32 = 0
    @State private var exportText: String? = nil
    private let pageSize: UInt32 = 200

    var body: some View {
        List {
            Section {
                Picker("类型", selection: $filter) {
                    ForEach(LogFilter.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
            } footer: {
                Text("共 \(total) 条，最新的在前。")
            }
            Section {
                ForEach(Array(entries.enumerated()), id: \.offset) { _, e in
                    LogEntryRow(entry: e)
                }
                if UInt32(entries.count) < total {
                    Button("加载更多") { load(reset: false) }
                }
            }
        }
        .searchable(text: $keyword, prompt: "关键字")
        .navigationTitle(day)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .automatic) {
                if let text = exportText {
                    ShareLink(item: text, preview: SharePreview("BombX 日志 \(day)")) {
                        Image(systemName: "square.and.arrow.up")
                    }
                } else {
                    Button {
                        exportText = vm.exportLog(day: day)
                    } label: {
                        Image(systemName: "square.and.arrow.up")
                    }
                    .accessibilityLabel("导出这一天的日志")
                }
            }
        }
        .onAppear { load(reset: true) }
        .onChange(of: filter) { _ in load(reset: true) }
        .onSubmit(of: .search) { load(reset: true) }
        .onChange(of: keyword) { v in if v.isEmpty { load(reset: true) } }
    }

    private func load(reset: Bool) {
        let offset = reset ? 0 : UInt32(entries.count)
        let kw = keyword.trimmingCharacters(in: .whitespaces)
        guard let page = vm.readLog(
            day: day, kind: filter.kind, keyword: kw.isEmpty ? nil : kw,
            offset: offset, limit: pageSize
        ) else { return }
        total = page.total
        entries = reset ? page.entries : entries + page.entries
    }
}

private struct LogEntryRow: View {
    let entry: LogEntry

    private static let time: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(Self.time.string(from: Date(timeIntervalSince1970: TimeInterval(entry.tMs) / 1000)))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                if entry.level == "error" || entry.error != nil {
                    Image(systemName: "xmark.octagon.fill").font(.caption2).foregroundStyle(.red)
                } else if entry.level == "warn" {
                    Image(systemName: "exclamationmark.triangle.fill").font(.caption2).foregroundStyle(.orange)
                }
                if entry.kind == .connection {
                    Image(systemName: "arrow.left.arrow.right").font(.caption2).foregroundStyle(.secondary)
                }
            }
            Text(entry.message).font(.footnote)
            if entry.kind == .connection {
                Text(connectionLine)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            if let err = entry.error {
                Text(err).font(.caption2).foregroundStyle(.red)
            }
        }
        .padding(.vertical, 1)
    }

    private var connectionLine: String {
        var parts: [String] = []
        if !entry.chain.isEmpty { parts.append(entry.chain.joined(separator: " → ")) }
        parts.append("↑\(ByteCountFormatter.string(fromByteCount: Int64(entry.uploadBytes), countStyle: .file))")
        parts.append("↓\(ByteCountFormatter.string(fromByteCount: Int64(entry.downloadBytes), countStyle: .file))")
        parts.append("\(entry.durationMs) ms")
        return parts.joined(separator: " · ")
    }
}

// MARK: - Export

private let exportFormats: [(ExportFormat, String)] = [
    (.clash, "Clash / mihomo"),
    (.singBox, "sing-box"),
    (.surge, "Surge"),
    (.shadowrocket, "Shadowrocket"),
    (.quantumultX, "Quantumult X"),
    (.loon, "Loon"),
]

struct ExportProfileView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var formatIndex = 0
    @State private var includeSecrets = true
    @State private var result: ExportResult? = nil
    @State private var copied = false

    var body: some View {
        Form {
            Section {
                Picker("格式", selection: $formatIndex) {
                    ForEach(exportFormats.indices, id: \.self) { i in
                        Text(exportFormats[i].1).tag(i)
                    }
                }
                Picker("内容", selection: $includeSecrets) {
                    Text("完整版").tag(true)
                    Text("分享版").tag(false)
                }
                .pickerStyle(.segmented)
            } footer: {
                Text(includeSecrets
                     ? "完整版包含节点密码、UUID 和私钥，用来迁移到你自己的另一台设备或另一个 App。不要发给别人。"
                     : "分享版把密码、UUID 和私钥换成占位符，可以发给别人参考规则和分组，对方要填上自己的节点才能用。")
            }

            Section {
                Button {
                    copied = false
                    result = vm.exportProfile(format: exportFormats[formatIndex].0, includeSecrets: includeSecrets)
                } label: {
                    Label("生成", systemImage: "doc.badge.gearshape")
                }
            }

            if let r = result {
                Section {
                    LabeledContent("文件名", value: r.fileName)
                    ShareLink(item: r.text, preview: SharePreview(r.fileName)) {
                        Label("分享或存储", systemImage: "square.and.arrow.up")
                    }
                    Button {
                        #if os(iOS)
                        UIPasteboard.general.string = r.text
                        #else
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(r.text, forType: .string)
                        #endif
                        copied = true
                    } label: {
                        Label(copied ? "已复制" : "复制全文", systemImage: "doc.on.doc")
                    }
                } footer: {
                    if r.includesSecrets {
                        Text("这份导出包含密码。").foregroundStyle(.orange)
                    }
                }
                if !r.unsupported.isEmpty {
                    Section("这个格式表达不了，没导出") {
                        ForEach(r.unsupported, id: \.self) { Text($0).font(.footnote) }
                    }
                }
                Section("预览") {
                    Text(String(r.text.prefix(4000)))
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                }
            }
        }
        .navigationTitle("导出配置")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .onChange(of: formatIndex) { _ in result = nil }
        .onChange(of: includeSecrets) { _ in result = nil }
    }
}

// MARK: - Import report

/// Summary of what the last config import brought in (M4.14 + M4.15 T17):
/// HTTP rules / scripts / MITM hosts, remote node lists, remote rewrite/plugin
/// modules, Wi-Fi rules, optional embedded CA confirmation, and any remaining
/// unsupported sections.
struct ImportReportSummary: View {
    let report: ImportReport
    var onImportEmbeddedCa: (() -> Void)? = nil
    @State private var showEmbeddedCaConfirm = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if report.importedHttpRules > 0 || report.importedScripts > 0 || report.importedMitmHosts > 0 {
                Text("已导入配置内能力：\(report.importedHttpRules) 条改写 · \(report.importedScripts) 个脚本 · \(report.importedMitmHosts) 个 MITM 域名")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if report.remoteListsTotal > 0 {
                Text("远程节点列表：\(report.remoteListsFetched)/\(report.remoteListsTotal) 个已下载")
                    .font(.footnote)
                    .foregroundStyle(report.remoteListsFetched < report.remoteListsTotal ? .orange : .secondary)
            }
            if report.remoteModulesTotal > 0 {
                Text("远程重写 / 插件：\(report.remoteModulesImported)/\(report.remoteModulesTotal) 个已转为模块")
                    .font(.footnote)
                    .foregroundStyle(report.remoteModulesImported < report.remoteModulesTotal ? .orange : .secondary)
            }
            if report.networkPoliciesAdded > 0 {
                Text("新增 \(report.networkPoliciesAdded) 条 Wi-Fi 规则")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if report.hasEmbeddedCa {
                VStack(alignment: .leading, spacing: 4) {
                    Text("该配置内含 MITM CA 私钥（出于安全未自动导入）")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.orange)
                    if onImportEmbeddedCa != nil {
                        Button("单独确认并导入 CA 私钥") {
                            showEmbeddedCaConfirm = true
                        }
                        .font(.footnote.weight(.semibold))
                    }
                }
                .alert("确认导入配置中的 CA 私钥？", isPresented: $showEmbeddedCaConfirm) {
                    Button("取消", role: .cancel) {}
                    Button("确认导入到钥匙串", role: .destructive) {
                        onImportEmbeddedCa?()
                    }
                } message: {
                    Text("该私钥可用于解密 HTTPS 流量。导入后会仅保存在本机钥匙串，并立即从配置原文中抹除私钥与口令。")
                }
            }
            if !report.skippedSections.isEmpty {
                Text("未支持的段落（已跳过）")
                    .font(.footnote.weight(.semibold))
                ForEach(report.skippedSections, id: \.name) { s in
                    HStack {
                        Text(s.name).font(.footnote)
                        Spacer()
                        Text("\(s.lines) 行").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Text("上述段落当前不支持并已跳过，其余配置照常生效。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

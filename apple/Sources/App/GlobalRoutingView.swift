import SwiftUI
import AetherKit

// MARK: - Models & Persistence (App Group UserDefaults)

enum GlobalRoutingSelection: String, CaseIterable, Identifiable {
    case config = "配置"
    case proxy = "代理"
    case direct = "直连"
    case scene = "场景"

    var id: String { rawValue }

    var subtitle: String {
        switch self {
        case .config: return "根据配置文件规则转发流量。"
        case .proxy: return "通过代理转发流量。"
        case .direct: return "不使用代理转发流量。"
        case .scene: return "按配置规则转发；「Wi-Fi 规则」在任何模式下都会按网络自动切换。"
        }
    }

    var rustRoutingMode: RoutingMode {
        switch self {
        case .config, .scene: return .rule
        case .proxy: return .global
        case .direct: return .direct
        }
    }
}

struct CustomProxyGroup: Identifiable, Codable, Equatable {
    var id: String = UUID().uuidString
    var name: String
    var urlTest: Bool
    var regexPattern: String
    var selectedNodeIds: [String]
}

enum SceneNetworkKind: String, CaseIterable, Codable, Identifiable {
    case wifi = "无线局域网"
    case cellular = "蜂窝数据"
    case `default` = "默认"

    var id: String { rawValue }
}

enum SceneRouteKind: String, CaseIterable, Codable, Identifiable {
    case config = "配置"
    case proxy = "代理"
    case direct = "直连"

    var id: String { rawValue }

    var rustRoutingMode: RoutingMode {
        switch self {
        case .config: return .rule
        case .proxy: return .global
        case .direct: return .direct
        }
    }
}

enum SceneTargetType: String, CaseIterable, Codable, Identifiable {
    case node = "服务器节点"
    case group = "代理分组"

    var id: String { rawValue }
}

struct RoutingScene: Identifiable, Codable, Equatable {
    var id: String = UUID().uuidString
    var networkKind: SceneNetworkKind = .wifi
    var ssid: String = ""
    var routeKind: SceneRouteKind = .config
    var targetType: SceneTargetType = .node
    var targetId: String = "" // empty = 默认
    var configProfileId: String = "" // empty = 默认
    var remark: String = ""
}

enum RoutingPreferencesStore {
    private static let groupsKey = "bombx_custom_groups_v1"
    private static let scenesKey = "bombx_routing_scenes_v1"

    private static var defaults: UserDefaults {
        UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier) ?? .standard
    }

    static func loadGroups() -> [CustomProxyGroup] {
        guard let data = defaults.data(forKey: groupsKey),
              let decoded = try? JSONDecoder().decode([CustomProxyGroup].self, from: data)
        else { return [] }
        return decoded
    }

    static func saveGroups(_ groups: [CustomProxyGroup]) {
        if let data = try? JSONEncoder().encode(groups) {
            defaults.set(data, forKey: groupsKey)
        }
    }

    static func loadScenes() -> [RoutingScene] {
        guard let data = defaults.data(forKey: scenesKey),
              let decoded = try? JSONDecoder().decode([RoutingScene].self, from: data)
        else { return [] }
        return decoded
    }

    static func saveScenes(_ scenes: [RoutingScene]) {
        if let data = try? JSONEncoder().encode(scenes) {
            defaults.set(data, forKey: scenesKey)
        }
    }
}

// MARK: - Country Flag & Node Formatting Helpers

enum NodeDisplayHelper {
    static func flagEmoji(for node: NodeView) -> String {
        if let tag = node.regionTag?.uppercased(), let emoji = flagFromIso(tag) {
            return emoji
        }
        let name = node.name
        let upper = name.uppercased()
        // If node name already starts with a regional indicator flag emoji, return it.
        if let first = name.first, first.unicodeScalars.count == 2,
           first.unicodeScalars.allSatisfy({ $0.value >= 0x1F1E6 && $0.value <= 0x1F1FF })
        {
            return String(first)
        }
        let rules: [(keys: [String], flag: String)] = [
            (["香港", "HONG KONG", "HK", "HKG"], "🇭🇰"),
            (["台湾", "台灣", "TAIWAN", "TW", "TPE"], "🇹🇼"),
            (["日本", "JAPAN", "TOKYO", "OSAKA", "JP", "NRT", "KIX"], "🇯🇵"),
            (["新加坡", "SINGAPORE", "SG", "SIN"], "🇸🇬"),
            (["美国", "美國", "UNITED STATES", "USA", "US", "LOS ANGELES", "SAN JOSE", "SEATTLE", "NEW YORK", "DALLAS"], "🇺🇸"),
            (["韩国", "韓國", "KOREA", "SEOUL", "KR", "ICN"], "🇰🇷"),
            (["英国", "英國", "UK", "GB", "LONDON"], "🇬🇧"),
            (["德国", "德國", "GERMANY", "DE", "FRANKFURT", "FRA"], "🇩🇪"),
            (["荷兰", "荷蘭", "NETHERLANDS", "NL", "AMSTERDAM"], "🇳🇱"),
            (["法国", "法國", "FRANCE", "FR", "PARIS"], "🇫🇷"),
            (["加拿大", "CANADA", "CA", "TORONTO", "VANCOUVER"], "🇨🇦"),
            (["澳大利亚", "澳洲", "AUSTRALIA", "AU", "SYDNEY"], "🇦🇺"),
            (["俄罗斯", "俄羅斯", "RUSSIA", "RU", "MOSCOW"], "🇷🇺"),
            (["印度", "INDIA", "IN", "MUMBAI"], "🇮🇳"),
            (["土耳其", "TURKEY", "TR", "ISTANBUL"], "🇹🇷"),
            (["马来西亚", "馬來西亞", "MALAYSIA", "MY"], "🇲🇾"),
            (["泰国", "泰國", "THAILAND", "TH"], "🇹🇭"),
            (["越南", "VIETNAM", "VN"], "🇻🇳"),
            (["菲律宾", "菲律賓", "PHILIPPINES", "PH"], "🇵🇭"),
            (["瑞士", "SWITZERLAND", "CH"], "🇨🇭"),
            (["瑞典", "SWEDEN", "SE"], "🇸🇪"),
            (["意大利", "ITALY", "IT"], "🇮🇹"),
            (["西班牙", "SPAIN", "ES"], "🇪🇸"),
            (["巴西", "BRAZIL", "BR"], "🇧🇷"),
            (["阿根廷", "ARGENTINA", "AR"], "🇦🇷"),
            (["中国", "中國", "CHINA", "CN"], "🇨🇳"),
        ]
        for rule in rules {
            for k in rule.keys {
                if k.count == 2 {
                    // Avoid false positives for 2-letter codes by checking separators.
                    let patterns = ["\(k)|", "|\(k)", "\(k)-", "-\(k)", "\(k) ", " \(k)", "[\(k)]", "(\(k))"]
                    if upper.hasPrefix("\(k)|") || upper.hasPrefix("\(k)-") || upper.hasPrefix("\(k) ")
                        || patterns.contains(where: { upper.contains($0) })
                    {
                        return rule.flag
                    }
                } else if upper.contains(k) {
                    return rule.flag
                }
            }
        }
        return "🌐"
    }

    private static func flagFromIso(_ code: String) -> String? {
        guard code.count == 2 else { return nil }
        let scalars = code.unicodeScalars.compactMap { scalar -> UnicodeScalar? in
            let v = scalar.value
            guard v >= 65 && v <= 90 else { return nil }
            return UnicodeScalar(0x1F1E6 + (v - 65))
        }
        guard scalars.count == 2 else { return nil }
        return String(String.UnicodeScalarView(scalars))
    }

    static func protocolSubtitle(for node: NodeView) -> String {
        let proto: String
        switch node.`protocol` {
        case .vless: proto = "VLESS"
        case .vmess: proto = "VMESS"
        case .trojan: proto = "TROJAN"
        case .shadowsocks: proto = "SHADOWSOCKS"
        case .hysteria2: proto = "HYSTERIA2"
        case .tuic: proto = "TUIC"
        case .wireGuard: proto = "WIREGUARD"
        case .socks5: proto = "SOCKS5"
        case .http: proto = "HTTP"
        case .anyTls: proto = "ANYTLS"
        }
        return "\(proto) / UDP"
    }

    static func formatTimestampMs(_ ms: UInt64) -> String {
        guard ms > 0 else { return "" }
        let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000.0)
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return df.string(from: date)
    }
}

// MARK: - 1. 全局路由 (Screenshot 8)

struct GlobalRoutingView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("routing_fallback_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var fallbackEnabled: Bool = false
    @AppStorage("routing_scene_mode_active", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var sceneModeActive: Bool = false

    private var currentSelection: GlobalRoutingSelection {
        if sceneModeActive { return .scene }
        switch vm.routingMode {
        case .rule: return .config
        case .global: return .proxy
        case .direct: return .direct
        }
    }

    var body: some View {
        List {
            // Section 1: 启用回退
            Section {
                Toggle("启用回退", isOn: $fallbackEnabled)
            } footer: {
                Text("如果当前节点不可用，BombX 将尝试使用其他可用节点。")
            }

            // Section 2: 全局路由
            Section("全局路由") {
                ForEach(GlobalRoutingSelection.allCases) { option in
                    Button {
                        if option == .scene {
                            sceneModeActive = true
                            vm.setRoutingMode(.rule)
                        } else {
                            sceneModeActive = false
                            vm.setRoutingMode(option.rustRoutingMode)
                        }
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(option.rawValue)
                                    .foregroundStyle(.primary)
                                Text(option.subtitle)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if currentSelection == option {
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

            // Section 3: 设置 (分组 / 场景)
            Section("设置") {
                NavigationLink {
                    GroupsSettingsView(vm: vm)
                } label: {
                    Text("分组")
                }

                NavigationLink {
                    NetworkPoliciesView(vm: vm)
                } label: {
                    HStack {
                        Text("Wi-Fi 规则")
                        Spacer()
                        if !vm.networkPolicies.isEmpty {
                            Text("\(vm.networkPolicies.filter(\.enabled).count) 条生效")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle("全局路由")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

// MARK: - 2. 分组 (Screenshot 7)

struct GroupsSettingsView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("simple_mode_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var simpleModeEnabled: Bool = false

    @State private var groups: [CustomProxyGroup] = RoutingPreferencesStore.loadGroups()
    @State private var showAddGroup = false
    @State private var editingGroup: CustomProxyGroup? = nil

    var body: some View {
        List {
            Section {
                NavigationLink {
                    SimpleModeView()
                } label: {
                    HStack {
                        Text("简单模式")
                        Spacer()
                        Text(simpleModeEnabled ? "开启" : "关闭")
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Section("分组") {
                ForEach(groups) { group in
                    Button {
                        editingGroup = group
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(group.name)
                                    .foregroundStyle(.primary)
                                let desc = group.regexPattern.isEmpty
                                    ? "\(group.selectedNodeIds.count) 个节点"
                                    : "正则: \(group.regexPattern)"
                                Text(group.urlTest ? "测速 • \(desc)" : desc)
                                    .font(.caption)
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
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            groups.removeAll { $0.id == group.id }
                            RoutingPreferencesStore.saveGroups(groups)
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }

                Button {
                    showAddGroup = true
                } label: {
                    HStack {
                        Text("添加分组...")
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
            }
        }
        .navigationTitle("分组")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    showAddGroup = true
                } label: {
                    Image(systemName: "plus")
                }
            }
        }
        .sheet(isPresented: $showAddGroup) {
            AddGroupSheet(vm: vm, existing: nil) { saved in
                groups.append(saved)
                RoutingPreferencesStore.saveGroups(groups)
            }
        }
        .sheet(item: $editingGroup) { grp in
            AddGroupSheet(vm: vm, existing: grp) { saved in
                if let idx = groups.firstIndex(where: { $0.id == saved.id }) {
                    groups[idx] = saved
                } else {
                    groups.append(saved)
                }
                RoutingPreferencesStore.saveGroups(groups)
            }
        }
    }
}

// MARK: - 3. 简单模式 (Screenshot 6)

struct SimpleModeView: View {
    @AppStorage("simple_mode_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var simpleModeEnabled: Bool = false

    var body: some View {
        List {
            Section {
                Toggle("简单模式", isOn: $simpleModeEnabled)
            } footer: {
                Text("启用后服务器会自动切换。如果不选择分组，所有节点作为一个代理组做速度测试。")
            }
        }
        .navigationTitle("简单模式")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

// MARK: - 4. 添加分组... (Screenshot 5)

struct AddGroupSheet: View {
    @ObservedObject var vm: AetherViewModel
    let existing: CustomProxyGroup?
    let onSave: (CustomProxyGroup) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var urlTest: Bool = false
    @State private var name: String = ""
    @State private var regexPattern: String = ""
    @State private var selectedNodeIds: Set<String> = []
    @State private var localExpanded: Bool = true
    @State private var expandedSubIds: Set<String> = []

    var body: some View {
        NavigationStack {
            List {
                // Top form section
                Section {
                    Toggle("测速", isOn: $urlTest)
                    HStack {
                        Text("名称")
                            .frame(width: 56, alignment: .leading)
                        TextField("分组名称", text: $name)
                    }
                    HStack {
                        Text("正则")
                            .frame(width: 56, alignment: .leading)
                        TextField("可选的", text: $regexPattern)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                    }
                } footer: {
                    Text("通过正则表达式筛选节点，如果正则表达式留空，则需要选择节点。")
                }

                // Local / Active nodes collapsible card
                if !vm.nodes.isEmpty {
                    Section {
                        Button {
                            withAnimation { localExpanded.toggle() }
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: localExpanded ? "chevron.down" : "chevron.right")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .frame(width: 16)
                                Text("本地节点")
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(.primary)
                                Spacer()
                                Text("\(vm.nodes.count)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)

                        if localExpanded {
                            ForEach(vm.nodes, id: \.id) { node in
                                selectableNodeRow(node)
                            }
                        }
                    }
                }

                // Remote subscriptions collapsible cards (with timestamp & refresh icon)
                ForEach(vm.subscriptions, id: \.profileId) { sub in
                    let isExpanded = expandedSubIds.contains(sub.profileId)
                    Section {
                        HStack(spacing: 10) {
                            Button {
                                withAnimation {
                                    if isExpanded {
                                        expandedSubIds.remove(sub.profileId)
                                    } else {
                                        expandedSubIds.insert(sub.profileId)
                                    }
                                }
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                        .frame(width: 16)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(sub.name)
                                            .font(.subheadline.weight(.medium))
                                            .foregroundStyle(.primary)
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
                                Button {
                                    vm.refreshSubscription(profileId: sub.profileId)
                                } label: {
                                    Image(systemName: "arrow.triangle.2.circlepath")
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .disabled(vm.isBusy)
                            }
                        }

                        if isExpanded && vm.activeProfileId == sub.profileId {
                            ForEach(vm.nodes, id: \.id) { node in
                                selectableNodeRow(node)
                            }
                        }
                    }
                }
            }
            .navigationTitle(existing == nil ? "添加分组..." : "编辑分组")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        dismiss()
                    } label: {
                        Image(systemName: "xmark")
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") {
                        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        let result = CustomProxyGroup(
                            id: existing?.id ?? UUID().uuidString,
                            name: trimmedName.isEmpty ? "自定义分组" : trimmedName,
                            urlTest: urlTest,
                            regexPattern: regexPattern.trimmingCharacters(in: .whitespacesAndNewlines),
                            selectedNodeIds: Array(selectedNodeIds)
                        )
                        onSave(result)
                        dismiss()
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .onAppear {
                if let existing {
                    urlTest = existing.urlTest
                    name = existing.name
                    regexPattern = existing.regexPattern
                    selectedNodeIds = Set(existing.selectedNodeIds)
                }
                if let activeId = vm.activeProfileId {
                    expandedSubIds.insert(activeId)
                }
            }
        }
    }

    private func selectableNodeRow(_ node: NodeView) -> some View {
        let isPicked = selectedNodeIds.contains(node.id)
        return Button {
            if isPicked {
                selectedNodeIds.remove(node.id)
            } else {
                selectedNodeIds.insert(node.id)
            }
        } label: {
            HStack(spacing: 12) {
                Text(NodeDisplayHelper.flagEmoji(for: node))
                    .font(.title2)
                VStack(alignment: .leading, spacing: 2) {
                    Text(node.name)
                        .font(.subheadline)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(NodeDisplayHelper.protocolSubtitle(for: node))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if isPicked {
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

// MARK: - 5. 场景列表 (Screenshot 4)

struct ScenesListView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var scenes: [RoutingScene] = RoutingPreferencesStore.loadScenes()
    @State private var showAddScene = false
    @State private var editingScene: RoutingScene? = nil

    var body: some View {
        List {
            Section("场景") {
                ForEach(scenes) { scene in
                    Button {
                        editingScene = scene
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                let title = scene.networkKind == .wifi && !scene.ssid.isEmpty
                                    ? "\(scene.networkKind.rawValue) (\(scene.ssid))"
                                    : scene.networkKind.rawValue
                                Text(scene.remark.isEmpty ? title : scene.remark)
                                    .foregroundStyle(.primary)
                                Text("\(title) • 路由: \(scene.routeKind.rawValue)")
                                    .font(.caption)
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
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            scenes.removeAll { $0.id == scene.id }
                            RoutingPreferencesStore.saveScenes(scenes)
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }

                Button {
                    showAddScene = true
                } label: {
                    HStack {
                        Text("添加场景...")
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
            }
        }
        .navigationTitle("场景")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    showAddScene = true
                } label: {
                    Image(systemName: "plus")
                }
            }
        }
        .sheet(isPresented: $showAddScene) {
            AddSceneSheet(vm: vm, existing: nil) { saved in
                scenes.append(saved)
                RoutingPreferencesStore.saveScenes(scenes)
            }
        }
        .sheet(item: $editingScene) { sc in
            AddSceneSheet(vm: vm, existing: sc) { saved in
                if let idx = scenes.firstIndex(where: { $0.id == saved.id }) {
                    scenes[idx] = saved
                } else {
                    scenes.append(saved)
                }
                RoutingPreferencesStore.saveScenes(scenes)
            }
        }
    }
}

// MARK: - 6. 添加/编辑场景 (Screenshots 1, 2, 3)

struct AddSceneSheet: View {
    @ObservedObject var vm: AetherViewModel
    let existing: RoutingScene?
    let onSave: (RoutingScene) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var networkKind: SceneNetworkKind = .wifi
    @State private var ssid: String = ""
    @State private var routeKind: SceneRouteKind = .config
    @State private var targetType: SceneTargetType = .node
    @State private var targetId: String = ""
    @State private var configProfileId: String = ""
    @State private var remark: String = ""

    private var targetDisplayName: String {
        if targetId.isEmpty { return "默认" }
        if targetType == .node {
            return vm.nodes.first(where: { $0.id == targetId })?.name ?? targetId
        }
        return vm.groups.first(where: { $0.id == targetId })?.name ?? targetId
    }

    private var configDisplayName: String {
        if configProfileId.isEmpty { return "默认" }
        return vm.configFiles.first(where: { $0.profileId == configProfileId })?.name ?? configProfileId
    }

    var body: some View {
        NavigationStack {
            Form {
                // Card 1: 场景 + SSID
                Section {
                    NavigationLink {
                        SceneNetworkPickerView(selection: $networkKind)
                    } label: {
                        HStack {
                            Text("场景")
                            Spacer()
                            Text(networkKind.rawValue)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if networkKind == .wifi {
                        HStack {
                            Text("SSID")
                                .frame(width: 56, alignment: .leading)
                            TextField("Wi-Fi 名称", text: $ssid)
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif
                                .autocorrectionDisabled()
                        }
                    }
                }

                // Card 2: 路由 + 类型 + 服务器节点
                Section {
                    NavigationLink {
                        SceneRoutePickerView(selection: $routeKind)
                    } label: {
                        HStack {
                            Text("路由")
                            Spacer()
                            Text(routeKind.rawValue)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Picker("类型", selection: $targetType) {
                        ForEach(SceneTargetType.allCases) { t in
                            Text(t.rawValue).tag(t)
                        }
                    }
                    .onChange(of: targetType) { _ in
                        targetId = ""
                    }

                    NavigationLink {
                        SceneTargetPickerView(
                            vm: vm,
                            targetType: targetType,
                            selectedId: $targetId
                        )
                    } label: {
                        HStack {
                            Text(targetType.rawValue)
                            Spacer()
                            Text(targetDisplayName)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                }

                // Card 3: 配置
                Section {
                    NavigationLink {
                        SceneConfigPickerView(vm: vm, selectedProfileId: $configProfileId)
                    } label: {
                        HStack {
                            Text("配置")
                            Spacer()
                            Text(configDisplayName)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                }

                // Card 4: 备注
                Section {
                    HStack {
                        Text("备注")
                            .frame(width: 56, alignment: .leading)
                        TextField("备注", text: $remark)
                    }
                }
            }
            .navigationTitle("场景")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        dismiss()
                    } label: {
                        Image(systemName: "xmark")
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let scene = RoutingScene(
                            id: existing?.id ?? UUID().uuidString,
                            networkKind: networkKind,
                            ssid: ssid.trimmingCharacters(in: .whitespacesAndNewlines),
                            routeKind: routeKind,
                            targetType: targetType,
                            targetId: targetId,
                            configProfileId: configProfileId,
                            remark: remark.trimmingCharacters(in: .whitespacesAndNewlines)
                        )
                        onSave(scene)
                        dismiss()
                    }
                }
            }
            .onAppear {
                if let existing {
                    networkKind = existing.networkKind
                    ssid = existing.ssid
                    routeKind = existing.routeKind
                    targetType = existing.targetType
                    targetId = existing.targetId
                    configProfileId = existing.configProfileId
                    remark = existing.remark
                }
            }
        }
    }
}

/// Screenshot 2: 场景类型选择 (无线局域网 / 蜂窝数据 / 默认)
struct SceneNetworkPickerView: View {
    @Binding var selection: SceneNetworkKind
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            Section {
                ForEach(SceneNetworkKind.allCases) { item in
                    Button {
                        selection = item
                        dismiss()
                    } label: {
                        HStack {
                            Text(item.rawValue)
                                .foregroundStyle(.primary)
                            Spacer()
                            if selection == item {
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
        }
        .navigationTitle("场景")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

/// Screenshot 1: 路由选择 (配置 / 代理 / 直连)
struct SceneRoutePickerView: View {
    @Binding var selection: SceneRouteKind
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            Section {
                ForEach(SceneRouteKind.allCases) { item in
                    Button {
                        selection = item
                        dismiss()
                    } label: {
                        HStack {
                            Text(item.rawValue)
                                .foregroundStyle(.primary)
                            Spacer()
                            if selection == item {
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
        }
        .navigationTitle("路由")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

struct SceneTargetPickerView: View {
    @ObservedObject var vm: AetherViewModel
    let targetType: SceneTargetType
    @Binding var selectedId: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            Section {
                Button {
                    selectedId = ""
                    dismiss()
                } label: {
                    HStack {
                        Text("默认")
                            .foregroundStyle(.primary)
                        Spacer()
                        if selectedId.isEmpty {
                            Image(systemName: "checkmark")
                                .foregroundStyle(Color.accentColor)
                                .fontWeight(.semibold)
                        }
                    }
                }
                .buttonStyle(.plain)

                if targetType == .node {
                    ForEach(vm.nodes, id: \.id) { node in
                        Button {
                            selectedId = node.id
                            dismiss()
                        } label: {
                            HStack(spacing: 10) {
                                Text(NodeDisplayHelper.flagEmoji(for: node))
                                Text(node.name)
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                Spacer()
                                if selectedId == node.id {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(Color.accentColor)
                                        .fontWeight(.semibold)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                } else {
                    ForEach(vm.groups, id: \.id) { grp in
                        Button {
                            selectedId = grp.id
                            dismiss()
                        } label: {
                            HStack {
                                Text(grp.name)
                                    .foregroundStyle(.primary)
                                Spacer()
                                if selectedId == grp.id {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(Color.accentColor)
                                        .fontWeight(.semibold)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .navigationTitle(targetType.rawValue)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

struct SceneConfigPickerView: View {
    @ObservedObject var vm: AetherViewModel
    @Binding var selectedProfileId: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            Section {
                Button {
                    selectedProfileId = ""
                    dismiss()
                } label: {
                    HStack {
                        Text("默认")
                            .foregroundStyle(.primary)
                        Spacer()
                        if selectedProfileId.isEmpty {
                            Image(systemName: "checkmark")
                                .foregroundStyle(Color.accentColor)
                                .fontWeight(.semibold)
                        }
                    }
                }
                .buttonStyle(.plain)

                ForEach(vm.configFiles, id: \.profileId) { cfg in
                    Button {
                        selectedProfileId = cfg.profileId
                        dismiss()
                    } label: {
                        HStack {
                            Text(cfg.name)
                                .foregroundStyle(.primary)
                            Spacer()
                            if selectedProfileId == cfg.profileId {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(Color.accentColor)
                                    .fontWeight(.semibold)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .navigationTitle("配置")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

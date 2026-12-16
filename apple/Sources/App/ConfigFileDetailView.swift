import SwiftUI
import AetherKit

// MARK: - Shadowrocket .conf INI Parser / Serializer

struct ShadowrocketConfDocument {
    var rawText: String

    func lines(in sectionName: String) -> [String] {
        var inTarget = false
        var result: [String] = []
        for raw in rawText.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") && line.hasSuffix("]") {
                let name = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                inTarget = name.caseInsensitiveCompare(sectionName) == .orderedSame
                continue
            }
            if !inTarget || line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") || line.hasPrefix("//") {
                continue
            }
            result.append(line)
        }
        return result
    }

    func generalValue(for key: String) -> String? {
        for line in lines(in: "General") {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let k = line[..<eq].trimmingCharacters(in: .whitespaces)
            if k.caseInsensitiveCompare(key) == .orderedSame {
                return line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    func generalList(for key: String) -> [String] {
        guard let val = generalValue(for: key), !val.isEmpty else { return [] }
        return val.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    func generalBool(for key: String, default defaultVal: Bool = false) -> Bool {
        guard let val = generalValue(for: key)?.lowercased() else { return defaultVal }
        return val == "true" || val == "1" || val == "yes"
    }

    func mitmValue(for key: String) -> String? {
        for line in lines(in: "MITM") {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let k = line[..<eq].trimmingCharacters(in: .whitespaces)
            if k.caseInsensitiveCompare(key) == .orderedSame {
                return line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    var ruleSetUrls: [(url: String, target: String)] {
        lines(in: "Rule").compactMap { line in
            let parts = line.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count >= 3,
                  parts[0].caseInsensitiveCompare("RULE-SET") == .orderedSame,
                  parts[1].hasPrefix("http://") || parts[1].hasPrefix("https://")
            else { return nil }
            return (url: parts[1], target: parts[2])
        }
    }

    var scriptUrls: [String] {
        lines(in: "Script").compactMap { line in
            guard let range = line.range(of: "script-path=") else { return nil }
            let tail = line[range.upperBound...]
            let url = tail.split(separator: ",").first.map { String($0).trimmingCharacters(in: .whitespaces) } ?? ""
            return (url.hasPrefix("http://") || url.hasPrefix("https://")) ? url : nil
        }
    }

    mutating func replacingSection(_ sectionName: String, with newLines: [String]) {
        var output: [String] = []
        var inTarget = false
        var found = false
        for raw in rawText.components(separatedBy: .newlines) {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                let name = String(trimmed.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                if inTarget {
                    inTarget = false
                }
                if name.caseInsensitiveCompare(sectionName) == .orderedSame {
                    inTarget = true
                    found = true
                    output.append("[\(sectionName)]")
                    output.append(contentsOf: newLines)
                    continue
                }
            }
            if !inTarget {
                output.append(raw)
            }
        }
        if !found {
            if !output.isEmpty && !(output.last?.isEmpty ?? true) {
                output.append("")
            }
            output.append("[\(sectionName)]")
            output.append(contentsOf: newLines)
        }
        rawText = output.joined(separator: "\n")
    }
}

// MARK: - Main Config File Detail View (Screenshots 7 & 10)

struct ConfigFileDetailView: View {
    @ObservedObject var vm: AetherViewModel
    let config: ConfigFileView

    @State private var rawText: String = ""
    @State private var statusBanner: String? = nil
    @State private var showReplacePolicySheet = false
    @State private var replaceFrom = "PROXY"
    @State private var replaceTo = "DIRECT"

    private var doc: ShadowrocketConfDocument {
        ShadowrocketConfDocument(rawText: rawText)
    }

    var body: some View {
        List {
            if let banner = statusBanner {
                Section {
                    Label(banner, systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.footnote)
                }
            }

            // Section 1: Structured .conf sections
            Section {
                NavigationLink {
                    ConfigGeneralEditorView(rawText: $rawText) { saveAndCompile() }
                } label: {
                    countRow("通用", count: doc.lines(in: "General").count)
                }

                NavigationLink {
                    ConfigSectionListView(
                        title: "规则",
                        sectionName: "Rule",
                        placeholder: "例如：DOMAIN-SUFFIX,google.com,PROXY",
                        rawText: $rawText,
                        onSave: { saveAndCompile() }
                    )
                } label: {
                    countRow("规则", count: doc.lines(in: "Rule").count)
                }

                NavigationLink {
                    ConfigHostsEditorView(rawText: $rawText) { saveAndCompile() }
                } label: {
                    countRow("Hosts", count: doc.lines(in: "Host").count)
                }

                NavigationLink {
                    ConfigSectionListView(
                        title: "URL 重写",
                        sectionName: "URL Rewrite",
                        placeholder: "例如：^https?://(www.)?g.cn https://www.google.com 302",
                        rawText: $rawText,
                        onSave: { saveAndCompile() }
                    )
                } label: {
                    countRow("URL 重写", count: doc.lines(in: "URL Rewrite").count)
                }

                NavigationLink {
                    ConfigSectionListView(
                        title: "头部重写",
                        sectionName: "Header Rewrite",
                        placeholder: "例如：^https?://example.com header-add X-Test 1",
                        rawText: $rawText,
                        onSave: { saveAndCompile() }
                    )
                } label: {
                    countRow("头部重写", count: doc.lines(in: "Header Rewrite").count)
                }

                NavigationLink {
                    ConfigSectionListView(
                        title: "正文重写",
                        sectionName: "Body Rewrite",
                        placeholder: "例如：http-response ^https?://example.com old new",
                        rawText: $rawText,
                        onSave: { saveAndCompile() }
                    )
                } label: {
                    countRow("正文重写", count: doc.lines(in: "Body Rewrite").count)
                }

                NavigationLink {
                    ConfigSectionListView(
                        title: "本地映射",
                        sectionName: "Map Local",
                        placeholder: "例如：^https?://example.com/mock data=\"ok\"",
                        rawText: $rawText,
                        onSave: { saveAndCompile() }
                    )
                } label: {
                    countRow("本地映射", count: doc.lines(in: "Map Local").count)
                }

                NavigationLink {
                    ConfigMitmEditorView(rawText: $rawText) { saveAndCompile() }
                } label: {
                    let mitmCount = doc.mitmValue(for: "hostname")?
                        .split(separator: ",")
                        .filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
                        .count ?? 0
                    countRow("HTTPS 解密", count: mitmCount)
                }

                NavigationLink {
                    ConfigSectionListView(
                        title: "脚本",
                        sectionName: "Script",
                        placeholder: "例如：name = type=http-response,pattern=...",
                        rawText: $rawText,
                        onSave: { saveAndCompile() }
                    )
                } label: {
                    countRow("脚本", count: doc.lines(in: "Script").count)
                }

                NavigationLink {
                    ConfigProxyGroupsView(rawText: $rawText) { saveAndCompile() }
                } label: {
                    countRow("代理分组", count: doc.lines(in: "Proxy Group").count)
                }
            }

            // Section 2: Remote Ruleset & Script URLs
            Section {
                NavigationLink {
                    ConfigRuleSetUrlsView(vm: vm, urls: doc.ruleSetUrls)
                } label: {
                    let total = doc.ruleSetUrls.count
                    HStack {
                        Text("规则集 URL")
                        Spacer()
                        Text("\(total)/\(total)")
                            .foregroundStyle(.secondary)
                    }
                }

                NavigationLink {
                    List {
                        if doc.scriptUrls.isEmpty {
                            Text("当前配置没有远程脚本 URL。")
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(doc.scriptUrls, id: \.self) { url in
                                Text(url)
                                    .font(.caption.monospaced())
                            }
                        }
                    }
                    .navigationTitle("脚本 URL")
                } label: {
                    let total = doc.scriptUrls.count
                    HStack {
                        Text("脚本 URL")
                        Spacer()
                        Text("\(total)/\(total)")
                            .foregroundStyle(.secondary)
                    }
                }
            }

            // Section 3: Plain Text Editor, Compile, Modules, Export
            Section {
                NavigationLink {
                    ConfigPlainTextEditorView(title: config.name, rawText: $rawText) {
                        saveAndCompile()
                    }
                } label: {
                    Text("编辑纯文本")
                }

                Button {
                    if let summary = vm.saveConfigRawContent(profileId: config.profileId, rawContent: rawText) {
                        statusBanner = "编译成功：Gen #\(summary.generation) • \(summary.ruleCount) 条规则 • \(summary.ruleBlobBytes) B（\(summary.compileMs) ms）"
                    }
                } label: {
                    Text("编译配置")
                        .foregroundStyle(.primary)
                }

                NavigationLink {
                    ModulesSubView(vm: vm)
                } label: {
                    Text("扩展")
                }

                ShareLink(item: rawText) {
                    Text("导出配置")
                        .foregroundStyle(.primary)
                }
            }

            // Section 4: Duplicate, Replace Policy, Test Rules
            Section {
                Button {
                    vm.importSubscription(rawContent: rawText, sourceUrl: "copy_\(config.name)")
                    statusBanner = "已复制配置文件副本"
                } label: {
                    Text("复制")
                        .foregroundStyle(.primary)
                }

                Button {
                    showReplacePolicySheet = true
                } label: {
                    Text("替换策略")
                        .foregroundStyle(.primary)
                }

                NavigationLink {
                    RuleTesterSubView(vm: vm)
                } label: {
                    Text("测试规则")
                }
            }
        }
        .navigationTitle(config.name)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .onAppear {
            if rawText.isEmpty {
                rawText = vm.getConfigRawContent(profileId: config.profileId)
            }
        }
        .sheet(isPresented: $showReplacePolicySheet) {
            NavigationStack {
                Form {
                    Section("批量替换 [Rule] 中的策略目标") {
                        TextField("原策略（例如 PROXY）", text: $replaceFrom)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                        TextField("新策略（例如 DIRECT 或节点组名）", text: $replaceTo)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                    }
                }
                .navigationTitle("替换策略")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showReplacePolicySheet = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("替换并保存") {
                            var d = ShadowrocketConfDocument(rawText: rawText)
                            let updatedRules = d.lines(in: "Rule").map { line -> String in
                                let parts = line.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                                guard !parts.isEmpty else { return line }
                                let mapped = parts.map { part in
                                    part.caseInsensitiveCompare(replaceFrom) == .orderedSame ? replaceTo : part
                                }
                                return mapped.joined(separator: ",")
                            }
                            d.replacingSection("Rule", with: updatedRules)
                            rawText = d.rawText
                            saveAndCompile()
                            showReplacePolicySheet = false
                        }
                        .disabled(replaceFrom.isEmpty || replaceTo.isEmpty)
                    }
                }
            }
        }
    }

    private func countRow(_ title: String, count: Int) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text("\(count)")
                .foregroundStyle(.secondary)
        }
    }

    private func saveAndCompile() {
        if let summary = vm.saveConfigRawContent(profileId: config.profileId, rawContent: rawText) {
            statusBanner = "已保存并编译：Gen #\(summary.generation) • \(summary.ruleCount) 条规则"
        }
    }
}

// MARK: - 1. 通用 Editor (Screenshots 8, 6, 5, 3)

struct ConfigGeneralEditorView: View {
    @Binding var rawText: String
    let onSave: () -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var ipv6Enabled = true
    @State private var preferIpv6 = false
    @State private var privateIpAnswer = true
    @State private var dnsServers: [String] = []
    @State private var directDns: [String] = []
    @State private var dnsFallbackEnabled = true
    @State private var dnsFallbackServers: [String] = ["system"]
    @State private var skipProxy: [String] = []
    @State private var tunExcludedRoutes: [String] = []
    @State private var tunIncludedRoutes: [String] = []
    @State private var alwaysRealIp: [String] = []
    @State private var hijackDns: [String] = []

    var body: some View {
        List {
            Section {
                Toggle("启用 IPv6", isOn: $ipv6Enabled)
                Toggle("首选 IPv6", isOn: $preferIpv6)
            } footer: {
                Text("启用完整的 IPv6 支持。")
            }

            Section {
                Toggle("私有 IP 应答", isOn: $privateIpAnswer)
            } footer: {
                Text("如果关闭该选项，域名解析返回私有 IP，BombX 会认为该域名被劫持而强制使用代理。")
            }

            editableChipSection(
                title: "DNS 覆写",
                placeholder: "以逗号分隔",
                footer: "你可以使用此选项覆盖默认的 DNS 服务器。iOS 系统不允许你在蜂窝网络上修改 DNS 设置，现在使用 BombX 你可以很容易地做到这一点。",
                items: $dnsServers
            )

            editableChipSection(
                title: "直连 DNS",
                placeholder: "以逗号分隔",
                footer: "直连 DNS 用于解析匹配直连域名规则的域名。如果解析失败，将使用回退 DNS。",
                items: $directDns
            )

            Section {
                Toggle("启用回退", isOn: $dnsFallbackEnabled)
                ForEach(dnsFallbackServers, id: \.self) { item in
                    removableRow(item) { dnsFallbackServers.removeAll { $0 == item } }
                }
                AddCommaEntryRow(placeholder: "以逗号分隔") { entries in
                    dnsFallbackServers.append(contentsOf: entries)
                }
            } footer: {
                Text("如果使用 DNS-over-TLS、DNS-over-HTTPS 或者 DNS-over-QUIC 的域名查询因某种原因而失败，BombX 将退回并使用操作系统配置的默认 DNS，而不是显示错误。")
            }

            editableChipSection(
                title: "跳过代理",
                placeholder: "以逗号分隔",
                footer: "此选项强制这些域名或 IP 的连接范围由 BombX TUN 接口来处理，而不是代理服务器，用于解决一些应用程序的兼容性问题。",
                items: $skipProxy
            )

            editableChipSection(
                title: "TUN 旁路路由",
                placeholder: "IP-CIDR",
                footer: "使用此选项可以绕过指定的 IP 范围，让其他协议通过。",
                items: $tunExcludedRoutes
            )

            editableChipSection(
                title: "TUN 包含路由",
                placeholder: "IP-CIDR",
                footer: "默认情况下，BombX 接口会声明自己为默认路由，但由于 Wi-Fi 接口的路由较小，使用此选项可以添加一个较小的路由表。",
                items: $tunIncludedRoutes
            )

            editableChipSection(
                title: "总是真实 IP",
                placeholder: "*.apple.com",
                footer: "这个选项要求 BombX 在 TUN 处理 DNS 请求时返回一个真实的 IP 地址而不是假的 IP 地址。",
                items: $alwaysRealIp
            )

            editableChipSection(
                title: "劫持 DNS",
                placeholder: "8.8.8.8:53",
                footer: "默认情况下，BombX 只返回发送到内置 DNS 地址的假 IP（198.18.0.2）。你可以使用此选项劫持硬编码 DNS 查询（如 8.8.8.8:53）。",
                items: $hijackDns
            )
        }
        .navigationTitle("通用")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button {
                    writeBack()
                    onSave()
                    dismiss()
                } label: {
                    Image(systemName: "checkmark")
                }
            }
        }
        .onAppear { loadFromDoc() }
    }

    private func editableChipSection(
        title: String,
        placeholder: String,
        footer: String,
        items: Binding<[String]>
    ) -> some View {
        Section {
            ForEach(items.wrappedValue, id: \.self) { item in
                removableRow(item) { items.wrappedValue.removeAll { $0 == item } }
            }
            AddCommaEntryRow(placeholder: placeholder) { entries in
                items.wrappedValue.append(contentsOf: entries)
            }
        } header: {
            Text(title)
        } footer: {
            Text(footer)
        }
    }

    private func removableRow(_ text: String, onRemove: @escaping () -> Void) -> some View {
        HStack(spacing: 12) {
            Button(action: onRemove) {
                Image(systemName: "minus.circle.fill")
                    .foregroundStyle(.red)
            }
            .buttonStyle(.plain)
            Text(text)
                .font(.subheadline)
        }
    }

    private func loadFromDoc() {
        let doc = ShadowrocketConfDocument(rawText: rawText)
        ipv6Enabled = doc.generalBool(for: "ipv6", default: true)
        preferIpv6 = doc.generalBool(for: "prefer-ipv6", default: false)
        privateIpAnswer = doc.generalBool(for: "private-ip-answer", default: true)
        dnsServers = doc.generalList(for: "dns-server")
        directDns = doc.generalList(for: "dns-direct-system")
        dnsFallbackEnabled = doc.generalBool(for: "dns-fallback-system", default: true)
        let fb = doc.generalList(for: "dns-fallback")
        if !fb.isEmpty { dnsFallbackServers = fb }
        skipProxy = doc.generalList(for: "skip-proxy")
        tunExcludedRoutes = doc.generalList(for: "tun-excluded-routes")
        tunIncludedRoutes = doc.generalList(for: "tun-included-routes")
        alwaysRealIp = doc.generalList(for: "always-real-ip")
        hijackDns = doc.generalList(for: "hijack-dns")
    }

    private func writeBack() {
        var lines: [String] = [
            "bypass-system = true",
            "ipv6 = \(ipv6Enabled ? "true" : "false")",
            "prefer-ipv6 = \(preferIpv6 ? "true" : "false")",
            "private-ip-answer = \(privateIpAnswer ? "true" : "false")",
        ]
        if !dnsServers.isEmpty {
            lines.append("dns-server = \(dnsServers.joined(separator: ", "))")
        }
        if !directDns.isEmpty {
            lines.append("dns-direct-system = \(directDns.joined(separator: ", "))")
        }
        lines.append("dns-fallback-system = \(dnsFallbackEnabled ? "true" : "false")")
        if !dnsFallbackServers.isEmpty {
            lines.append("dns-fallback = \(dnsFallbackServers.joined(separator: ", "))")
        }
        if !skipProxy.isEmpty {
            lines.append("skip-proxy = \(skipProxy.joined(separator: ", "))")
        }
        if !tunExcludedRoutes.isEmpty {
            lines.append("tun-excluded-routes = \(tunExcludedRoutes.joined(separator: ", "))")
        }
        if !tunIncludedRoutes.isEmpty {
            lines.append("tun-included-routes = \(tunIncludedRoutes.joined(separator: ", "))")
        }
        if !alwaysRealIp.isEmpty {
            lines.append("always-real-ip = \(alwaysRealIp.joined(separator: ", "))")
        }
        if !hijackDns.isEmpty {
            lines.append("hijack-dns = \(hijackDns.joined(separator: ", "))")
        }
        var doc = ShadowrocketConfDocument(rawText: rawText)
        doc.replacingSection("General", with: lines)
        rawText = doc.rawText
    }
}

private struct AddCommaEntryRow: View {
    let placeholder: String
    let onAdd: ([String]) -> Void
    @State private var input = ""

    var body: some View {
        HStack(spacing: 12) {
            Button {
                commit()
            } label: {
                Image(systemName: "plus.circle.fill")
                    .foregroundStyle(.green)
            }
            .buttonStyle(.plain)
            .disabled(input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

            TextField(placeholder, text: $input)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .autocorrectionDisabled()
                .onSubmit { commit() }
        }
    }

    private func commit() {
        let items = input
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !items.isEmpty else { return }
        onAdd(items)
        input = ""
    }
}

// MARK: - 2. Host Editor (Screenshot 1)

struct ConfigHostsEditorView: View {
    @Binding var rawText: String
    let onSave: () -> Void

    @State private var searchText = ""
    @State private var entries: [(host: String, value: String)] = []
    @State private var showAddSheet = false
    @State private var newHost = ""
    @State private var newValue = ""

    private var filtered: [(host: String, value: String)] {
        if searchText.isEmpty { return entries }
        let q = searchText.lowercased()
        return entries.filter { $0.host.lowercased().contains(q) || $0.value.lowercased().contains(q) }
    }

    var body: some View {
        List {
            Section {
                ForEach(Array(filtered.enumerated()), id: \.offset) { _, item in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.host)
                            .font(.body)
                        Text(item.value)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            entries.removeAll { $0.host == item.host && $0.value == item.value }
                            persist()
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }
            }
        }
        .searchable(text: $searchText, prompt: "搜索")
        .navigationTitle("Host")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    showAddSheet = true
                } label: {
                    Image(systemName: "plus")
                }
            }
        }
        .onAppear { load() }
        .sheet(isPresented: $showAddSheet) {
            NavigationStack {
                Form {
                    TextField("域名（例如 *.apple.com 或 localhost）", text: $newHost)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                    TextField("值（例如 127.0.0.1 或 server:system）", text: $newValue)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                }
                .navigationTitle("添加 Host")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showAddSheet = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("保存") {
                            let h = newHost.trimmingCharacters(in: .whitespacesAndNewlines)
                            let v = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !h.isEmpty && !v.isEmpty {
                                entries.append((host: h, value: v))
                                persist()
                            }
                            newHost = ""
                            newValue = ""
                            showAddSheet = false
                        }
                    }
                }
            }
        }
    }

    private func load() {
        let doc = ShadowrocketConfDocument(rawText: rawText)
        entries = doc.lines(in: "Host").compactMap { line in
            guard let eq = line.firstIndex(of: "=") else { return nil }
            let h = line[..<eq].trimmingCharacters(in: .whitespaces)
            let v = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            return (host: h, value: v)
        }
    }

    private func persist() {
        var doc = ShadowrocketConfDocument(rawText: rawText)
        doc.replacingSection("Host", with: entries.map { "\($0.host) = \($0.value)" })
        rawText = doc.rawText
        onSave()
    }
}

// MARK: - 3. HTTPS 解密 (MitM) Editor (Screenshot 2)

struct ConfigMitmEditorView: View {
    @Binding var rawText: String
    let onSave: () -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var enabled = false
    @State private var h2Enabled = false
    @State private var hostnames: [String] = []
    @State private var caPassphrase = ""

    var body: some View {
        List {
            Section {
                Toggle("HTTPS 解密", isOn: $enabled)
            } footer: {
                Text("启用该选项后，BombX 会使用中间人方式解密指定域名的 HTTPS 流量。")
            }

            Section {
                Toggle("通过 HTTP/2 进行中间人攻击 (MitM)", isOn: $h2Enabled)
            } footer: {
                Text("为 MitM 连接使用 HTTP/2 以提高性能并降低延迟。")
            }

            Section {
                ForEach(hostnames, id: \.self) { host in
                    HStack(spacing: 12) {
                        Button {
                            hostnames.removeAll { $0 == host }
                        } label: {
                            Image(systemName: "minus.circle.fill")
                                .foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                        Text(host)
                    }
                }
                AddCommaEntryRow(placeholder: "以逗号分隔") { items in
                    hostnames.append(contentsOf: items)
                }
            } header: {
                Text("域名")
            } footer: {
                Text("BombX 仅会解密这里指定的域名的请求，可以使用通配符。iOS 系统和某些应用有严格的安全策略，仅信任某些特定的证书，对这些域名启用解密可能导致问题，如 *.apple.com, *.icloud.com。")
            }

            Section("证书授权") {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("证书")
                        Text("无")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "info.circle")
                        .foregroundStyle(.secondary)
                }
            }

            Section("密码") {
                SecureField("密码", text: $caPassphrase)
            }
        }
        .navigationTitle("HTTPS 解密")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button {
                    var lines: [String] = [
                        "enable = \(enabled ? "true" : "false")",
                        "h2 = \(h2Enabled ? "true" : "false")",
                    ]
                    if !hostnames.isEmpty {
                        lines.append("hostname = \(hostnames.joined(separator: ", "))")
                    }
                    if !caPassphrase.isEmpty {
                        lines.append("ca-passphrase = \(caPassphrase)")
                    }
                    var doc = ShadowrocketConfDocument(rawText: rawText)
                    doc.replacingSection("MITM", with: lines)
                    rawText = doc.rawText
                    onSave()
                    dismiss()
                } label: {
                    Image(systemName: "checkmark")
                }
            }
        }
        .onAppear {
            let doc = ShadowrocketConfDocument(rawText: rawText)
            enabled = (doc.mitmValue(for: "enable")?.lowercased() == "true")
            h2Enabled = (doc.mitmValue(for: "h2")?.lowercased() == "true")
            hostnames = (doc.mitmValue(for: "hostname") ?? "")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            caPassphrase = doc.mitmValue(for: "ca-passphrase") ?? ""
        }
    }
}

// MARK: - 4. 代理分组 (Screenshots 4 & 9)

struct ConfigProxyGroupsView: View {
    @Binding var rawText: String
    let onSave: () -> Void

    @State private var searchText = ""
    @State private var groups: [(name: String, strategy: String, summary: String, raw: String)] = []
    @State private var inspectingRaw: String? = nil

    private var filtered: [(name: String, strategy: String, summary: String, raw: String)] {
        if searchText.isEmpty { return groups }
        let q = searchText.lowercased()
        return groups.filter { $0.name.lowercased().contains(q) || $0.strategy.lowercased().contains(q) }
    }

    var body: some View {
        List {
            Section {
                if filtered.isEmpty {
                    Text("当前配置没有定义 [Proxy Group]。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(filtered.enumerated()), id: \.offset) { _, g in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(g.name)
                                    .font(.body)
                                Text("\(g.strategy) > \(g.summary)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button {
                                inspectingRaw = g.raw
                            } label: {
                                Image(systemName: "info.circle")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
        }
        .searchable(text: $searchText, prompt: "搜索")
        .navigationTitle("代理分组")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .onAppear { load() }
        .alert("分组定义", isPresented: Binding(
            get: { inspectingRaw != nil },
            set: { if !$0 { inspectingRaw = nil } }
        )) {
            Button("好", role: .cancel) {}
        } message: {
            Text(inspectingRaw ?? "")
        }
    }

    private func load() {
        let doc = ShadowrocketConfDocument(rawText: rawText)
        groups = doc.lines(in: "Proxy Group").compactMap { line in
            guard let eq = line.firstIndex(of: "=") else { return nil }
            let name = line[..<eq].trimmingCharacters(in: .whitespaces)
            let rhs = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            let parts = rhs.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            let strat = (parts.first ?? "SELECT").uppercased()
            let firstMember = parts.dropFirst().first(where: { !$0.contains("=") }) ?? "None"
            return (name: name, strategy: strat, summary: firstMember, raw: line)
        }
    }
}

// MARK: - 5. Generic Section List, Ruleset URLs & Plain Text Editor

struct ConfigSectionListView: View {
    let title: String
    let sectionName: String
    let placeholder: String
    @Binding var rawText: String
    let onSave: () -> Void

    @State private var searchText = ""
    @State private var items: [String] = []
    @State private var showAdd = false
    @State private var newLine = ""

    private var filtered: [String] {
        if searchText.isEmpty { return items }
        let q = searchText.lowercased()
        return items.filter { $0.lowercased().contains(q) }
    }

    var body: some View {
        List {
            Section {
                ForEach(Array(filtered.enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.caption.monospaced())
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                items.removeAll { $0 == line }
                                persist()
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                }
            }
        }
        .searchable(text: $searchText, prompt: "搜索")
        .navigationTitle(title)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button { showAdd = true } label: { Image(systemName: "plus") }
            }
        }
        .onAppear {
            items = ShadowrocketConfDocument(rawText: rawText).lines(in: sectionName)
        }
        .sheet(isPresented: $showAdd) {
            NavigationStack {
                Form {
                    TextField(placeholder, text: $newLine)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                }
                .navigationTitle("添加\(title)")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showAdd = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("保存") {
                            let t = newLine.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !t.isEmpty {
                                items.insert(t, at: 0)
                                persist()
                            }
                            newLine = ""
                            showAdd = false
                        }
                    }
                }
            }
        }
    }

    private func persist() {
        var doc = ShadowrocketConfDocument(rawText: rawText)
        doc.replacingSection(sectionName, with: items)
        rawText = doc.rawText
        onSave()
    }
}

struct ConfigRuleSetUrlsView: View {
    @ObservedObject var vm: AetherViewModel
    let urls: [(url: String, target: String)]

    var body: some View {
        List {
            if urls.isEmpty {
                Text("当前配置没有远程 RULE-SET URL。")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(Array(urls.enumerated()), id: \.offset) { idx, item in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.target)
                                .font(.subheadline.weight(.medium))
                            Text(item.url)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                        Spacer()
                        Button {
                            vm.fetchRemoteRuleset(url: item.url, name: "rs-\(idx)")
                        } label: {
                            Image(systemName: "arrow.down.circle")
                        }
                        .disabled(vm.isBusy)
                    }
                }
            }
        }
        .navigationTitle("规则集 URL")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

struct ConfigPlainTextEditorView: View {
    let title: String
    @Binding var rawText: String
    let onSave: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        TextEditor(text: $rawText)
            .font(.system(.footnote, design: .monospaced))
            .padding(8)
            .navigationTitle(title)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        onSave()
                        dismiss()
                    }
                }
            }
    }
}

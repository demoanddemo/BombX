import SwiftUI
import UniformTypeIdentifiers
import AetherKit
#if os(iOS)
import UIKit
#endif

/// Shadowrocket-style "配置" tab:
/// - Reset default config, Import (File/URL/Text/QR), Wi-Fi Upload, Modules, Rule Tester, Rules/Rewrite Manager
/// - Local configuration files list with default dot, active checkmark, modified time & size, and (i) viewer.
struct ConfigTabView: View {
    @ObservedObject var vm: AetherViewModel

    @State private var showResetConfirm = false
    @State private var showFileImporter = false
    @State private var showUrlImportSheet = false
    @State private var showQRScanner = false
    @State private var importUrlText = ""
    @State private var inspectingConfig: ConfigFileView? = nil
    @State private var inspectingRawText = ""

    var body: some View {
        NavigationStack {
            List {
                // Top action group matching Shadowrocket Config tab
                Section {
                    Button {
                        showResetConfirm = true
                    } label: {
                        Label("恢复默认配置", systemImage: "arrow.uturn.backward")
                            .foregroundStyle(.primary)
                    }

                    Menu {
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
                    } label: {
                        Label("导入...", systemImage: "icloud.and.arrow.down")
                            .foregroundStyle(.primary)
                    }

                    NavigationLink {
                        WifiUploadSubView(vm: vm)
                    } label: {
                        Label("Wi-Fi 上传", systemImage: "wifi")
                    }

                    NavigationLink {
                        ModulesSubView(vm: vm)
                    } label: {
                        HStack {
                            Label("模块", systemImage: "chevron.left.forwardslash.chevron.right")
                            Spacer()
                            if !vm.modules.isEmpty {
                                Text("\(vm.modules.filter(\.enabled).count)/\(vm.modules.count)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    NavigationLink {
                        RuleTesterSubView(vm: vm)
                    } label: {
                        Label("测试规则", systemImage: "flask")
                    }

                    NavigationLink {
                        RulesAndToolsView(vm: vm)
                    } label: {
                        Label("规则 / 重写 / DNS 工具箱", systemImage: "slider.horizontal.3")
                    }
                }

                // Local configuration files list
                Section {
                    if vm.configFiles.isEmpty {
                        Text("暂无本地配置文件，请点击上方「导入」或「恢复默认配置」。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(vm.configFiles, id: \.profileId) { cfg in
                            HStack(spacing: 10) {
                                Circle()
                                    .fill(cfg.isDefault ? Color.accentColor : Color.clear)
                                    .frame(width: 8, height: 8)

                                Button {
                                    vm.activateConfigFile(profileId: cfg.profileId)
                                } label: {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(cfg.name)
                                            .font(.body)
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text("\(formatDate(cfg.updatedAtMs)) - \(formatSize(cfg.sizeBytes))")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)

                                if cfg.isActive {
                                    Image(systemName: "checkmark")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(Color.accentColor)
                                }

                                Button {
                                    inspectingRawText = vm.getConfigRawContent(profileId: cfg.profileId)
                                    inspectingConfig = cfg
                                } label: {
                                    Image(systemName: "info.circle")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                            }
                            .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                Button(role: .destructive) {
                                    vm.deleteSubscription(profileId: cfg.profileId)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                        }
                    }
                } header: {
                    Text("本地文件")
                } footer: {
                    Text("圆点代表默认配置，复选标记代表正在使用的配置。")
                }
            }
            .navigationTitle("配置")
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
                        showUrlImportSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .alert("恢复默认配置", isPresented: $showResetConfirm) {
                Button("取消", role: .cancel) {}
                Button("恢复", role: .destructive) {
                    vm.resetDefaultConfig()
                }
            } message: {
                Text("将生成并启用干净的 default.conf 规则模板（不包含任何内置节点）。")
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
                NavigationStack {
                    Form {
                        Section("从 URL 导入配置或订阅") {
                            TextField("https://example.com/config.conf", text: $importUrlText)
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                .keyboardType(.URL)
                                #endif
                                .autocorrectionDisabled()
                        }
                    }
                    .navigationTitle("导入配置")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("取消") { showUrlImportSheet = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("下载") {
                                vm.addSubscriptionUrl(url: importUrlText, name: nil, userAgent: nil)
                                importUrlText = ""
                                showUrlImportSheet = false
                            }
                            .disabled(importUrlText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }
                }
            }
            .sheet(isPresented: $showQRScanner) {
                QRCodeScannerView { payload in
                    vm.handleScannedPayload(payload)
                }
            }
            .sheet(item: Binding(
                get: { inspectingConfig.map { IdentifiableConfig(cfg: $0) } },
                set: { if $0 == nil { inspectingConfig = nil } }
            )) { wrapper in
                NavigationStack {
                    ScrollView {
                        Text(inspectingRawText.isEmpty ? "(空配置)" : inspectingRawText)
                            .font(.system(.caption, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding()
                            .textSelection(.enabled)
                    }
                    .navigationTitle(wrapper.cfg.name)
                    .toolbar {
                        #if os(iOS)
                        ToolbarItem(placement: .automatic) {
                            Button("复制") {
                                UIPasteboard.general.string = inspectingRawText
                            }
                        }
                        #endif
                        ToolbarItem(placement: .confirmationAction) {
                            Button("完成") { inspectingConfig = nil }
                        }
                    }
                }
            }
        }
    }

    private func formatDate(_ ms: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000.0)
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f.string(from: date)
    }

    private func formatSize(_ bytes: UInt64) -> String {
        if bytes >= 1_048_576 {
            return String(format: "%.1fM", Double(bytes) / 1_048_576.0)
        } else if bytes >= 1024 {
            return String(format: "%.1fK", Double(bytes) / 1024.0)
        }
        return "\(bytes)B"
    }
}

private struct IdentifiableConfig: Identifiable {
    let cfg: ConfigFileView
    var id: String { cfg.profileId }
}

/// Shadowrocket-style "Wi-Fi 上传" subpage.
struct WifiUploadSubView: View {
    @ObservedObject var vm: AetherViewModel

    var body: some View {
        List {
            Section {
                HStack {
                    Spacer()
                    ZStack {
                        Circle()
                            .fill(Color.accentColor.opacity(0.18))
                            .frame(width: 72, height: 72)
                        Circle()
                            .fill(Color.accentColor.opacity(0.35))
                            .frame(width: 46, height: 46)
                        Circle()
                            .fill(Color.accentColor)
                            .frame(width: 22, height: 22)
                    }
                    Spacer()
                }
                .listRowBackground(Color.clear)
                .padding(.vertical, 12)
            }

            Section {
                Text("1: 连接到同一个 Wi-Fi")
                if let url = vm.wifiUploadUrl {
                    HStack {
                        Text("2: 在计算机打开 \(url)")
                            .textSelection(.enabled)
                        #if os(iOS)
                        Spacer()
                        Button {
                            UIPasteboard.general.string = url
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }
                        #endif
                    }
                } else {
                    Text("2: 正在启动本地上传服务...")
                        .foregroundStyle(.secondary)
                }
                Text("3: 上传时请不要离开此页或锁定手机")
            }
        }
        .navigationTitle("Wi-Fi 上传")
        .onAppear { vm.startWifiUpload(port: 8080) }
        .onDisappear { vm.stopWifiUpload() }
    }
}

/// Shadowrocket-style "模块" subpage.
struct ModulesSubView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var showNewSheet = false
    @State private var showUrlSheet = false
    @State private var moduleContent = "#!name=My Module\n#!desc=Custom rules override\n\n[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\n"
    @State private var moduleUrl = ""

    var body: some View {
        List {
            Section {
                Button {
                    showNewSheet = true
                } label: {
                    Label("新建模块", systemImage: "doc.badge.plus")
                        .foregroundStyle(.primary)
                }
                Button {
                    showUrlSheet = true
                } label: {
                    Label("从 URL 导入模块", systemImage: "arrow.down.circle")
                        .foregroundStyle(.primary)
                }
            } footer: {
                Text("模块的语法与配置相同。你可以在模块文件中添加元数据：\n#!name=Name Here\n#!desc=Description Here")
            }

            Section {
                if vm.modules.isEmpty {
                    Text("模块是一组覆盖当前配置的设置。你可以使用模块来改变部分设置，只需一次点击。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(vm.modules, id: \.id) { mod in
                        Toggle(isOn: Binding(
                            get: { mod.enabled },
                            set: { vm.setModuleEnabled(moduleId: mod.id, enabled: $0) }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(mod.name).font(.body)
                                if !mod.description.isEmpty {
                                    Text(mod.description)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                            Button(role: .destructive) {
                                vm.deleteModule(moduleId: mod.id)
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                    }
                }
            } header: {
                Text("已安装模块")
            }
        }
        .navigationTitle("模块")
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button { showNewSheet = true } label: { Image(systemName: "plus") }
            }
        }
        .sheet(isPresented: $showNewSheet) {
            NavigationStack {
                TextEditor(text: $moduleContent)
                    .font(.system(.footnote, design: .monospaced))
                    .padding()
                    .navigationTitle("新建模块")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("取消") { showNewSheet = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("保存") {
                                vm.saveModule(name: nil, rawContent: moduleContent)
                                showNewSheet = false
                            }
                        }
                    }
            }
        }
        .sheet(isPresented: $showUrlSheet) {
            NavigationStack {
                Form {
                    TextField("https://example.com/module.sgmodule", text: $moduleUrl)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                }
                .navigationTitle("导入模块")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showUrlSheet = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("下载") {
                            vm.fetchModuleUrl(url: moduleUrl)
                            moduleUrl = ""
                            showUrlSheet = false
                        }
                        .disabled(moduleUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
        }
    }
}

/// Shadowrocket-style "测试规则" subpage.
struct RuleTesterSubView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var hostInput = ""

    var body: some View {
        List {
            Section("Host") {
                HStack {
                    TextField("必填，域名或 IP", text: $hostInput)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                    Button("测试") {
                        vm.testDomainRule(domain: hostInput)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(hostInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }

            if let res = vm.ruleTestResult {
                Section("匹配结果") {
                    LabeledContent("Host", value: res.domain)
                    LabeledContent("命中规则", value: res.matchedRule)
                    LabeledContent("最终策略", value: res.action)
                }
            }
        }
        .navigationTitle("测试规则")
    }
}

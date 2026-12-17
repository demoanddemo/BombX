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
    @State private var detailConfig: ConfigFileView? = nil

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
                        ExportProfileView(vm: vm)
                    } label: {
                        Label("导出配置", systemImage: "square.and.arrow.up")
                            .foregroundStyle(.primary)
                    }

                    NavigationLink {
                        WifiUploadSubView(vm: vm)
                    } label: {
                        HStack {
                            Label("家庭控制台 & Wi-Fi 上传", systemImage: "wifi.router")
                            Spacer()
                            Text("Web 遥控 • 上传")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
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
                        RuleDebuggerView(vm: vm)
                    } label: {
                        HStack {
                            Label("规则调试器 & 体检", systemImage: "flask")
                            Spacer()
                            Text("模拟 • 体检 • 导出")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink {
                        SmartRoutingExplainView(vm: vm)
                    } label: {
                        HStack {
                            Label("智能路由解释 & 固定", systemImage: "sparkles.rectangle.stack")
                            Spacer()
                            Text("解释 • 站点固定")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink {
                        AiAssistantView(vm: vm)
                    } label: {
                        HStack {
                            Label("AI 配置助手", systemImage: "wand.and.stars")
                            Spacer()
                            Text("自然语言 • 诊断 • 回滚")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink {
                        RulesAndToolsView(vm: vm)
                    } label: {
                        Label("规则 / 重写 / DNS 工具箱", systemImage: "slider.horizontal.3")
                    }
                }

                if let report = vm.lastImportReport,
                   !report.skippedSections.isEmpty || report.remoteListsTotal > 0 || report.networkPoliciesAdded > 0
                {
                    Section {
                        ImportReportSummary(report: report)
                        Button("知道了") { vm.lastImportReport = nil }
                            .font(.footnote)
                    } header: {
                        Text("上次导入")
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
                                    detailConfig = cfg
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
            .navigationDestination(isPresented: Binding(
                get: { detailConfig != nil },
                set: { if !$0 { detailConfig = nil } }
            )) {
                if let cfg = detailConfig {
                    ConfigFileDetailView(vm: vm, config: cfg)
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

/// PRD Phase P4 LAN Web Dashboard Family Console + Shadowrocket "Wi-Fi 上传".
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
                        Image(systemName: "wifi.router.fill")
                            .font(.title3)
                            .foregroundStyle(Color.accentColor)
                    }
                    Spacer()
                }
                .listRowBackground(Color.clear)
                .padding(.vertical, 12)
            }

            Section("局域网家庭控制台（Web Dashboard）") {
                Text("1: 确保电脑、iPad、电视或家人手机与本机在同一 Wi-Fi 下")
                if let url = vm.wifiUploadUrl {
                    HStack {
                        Text("2: 浏览器打开 \(url)")
                            .font(.system(.subheadline, design: .monospaced))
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
                    ShareLink(item: url) {
                        Label("分享控制台地址给同局域网设备", systemImage: "square.and.arrow.up")
                    }
                } else {
                    Text("2: 正在启动局域网 Web 控制台...")
                        .foregroundStyle(.secondary)
                }
                Text("3: 使用期间请保持此页面开启，退出页面自动关闭局域网服务")
            }

            Section("Web 控制台支持的能力") {
                Label("远程一键切换全局路由模式（规则 / 全局 / 直连）", systemImage: "arrow.triangle.branch")
                Label("实时节点延迟测速与点击切换节点", systemImage: "bolt.horizontal.circle")
                Label("查看已固定站点专属出口", systemImage: "pin.circle")
                Label("直接拖拽上传 .conf / .yaml / .json 配置文件", systemImage: "arrow.up.doc")
            }
            .font(.footnote)
        }
        .navigationTitle("家庭控制台")
        .onAppear { vm.startWifiUpload(port: 8080) }
        .onDisappear { vm.stopWifiUpload() }
    }
}

/// Shadowrocket-style "模块" subpage with PRD P2 Security Audit & SHA-256 Hash Lock.
struct ModulesSubView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var showNewSheet = false
    @State private var showUrlSheet = false
    @State private var moduleContent = "#!name=My Module\n#!desc=Custom rules override\n\n[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\n"
    @State private var moduleUrl = ""
    @State private var selectedAudit: IdentifiableModuleAudit? = nil

    private func auditFor(_ moduleId: String) -> ModuleAuditReport? {
        vm.moduleAudits.first { $0.moduleId == moduleId }
    }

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
                Button {
                    vm.verifyAllModulesIntegrity()
                } label: {
                    Label("重新校验全部模块 SHA-256", systemImage: "checkmark.shield")
                        .foregroundStyle(Color.accentColor)
                }
            } footer: {
                Text("所有模块在启用前都会进行权限审计（MITM/脚本/重写/DNS），支持锁定 SHA-256 指纹防止远程篡改。")
            }

            Section {
                if vm.modules.isEmpty {
                    Text("模块是一组覆盖当前配置的设置。你可以使用模块来改变部分设置，只需一次点击。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(vm.modules, id: \.id) { mod in
                        let audit = auditFor(mod.id)
                        HStack(spacing: 10) {
                            Toggle(isOn: Binding(
                                get: { mod.enabled },
                                set: { vm.setModuleEnabled(moduleId: mod.id, enabled: $0) }
                            )) {
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(mod.name).font(.body)
                                        if let audit {
                                            Text(riskLabel(audit.overallRisk))
                                                .font(.caption2.bold())
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1)
                                                .background(riskColor(audit.overallRisk).opacity(0.15))
                                                .foregroundStyle(riskColor(audit.overallRisk))
                                                .clipShape(Capsule())
                                            if audit.hashMismatch {
                                                Image(systemName: "exclamationmark.shield.fill")
                                                    .foregroundStyle(.red)
                                                    .font(.caption)
                                            } else if audit.hashLocked {
                                                Image(systemName: "lock.shield.fill")
                                                    .foregroundStyle(.green)
                                                    .font(.caption)
                                            }
                                        }
                                    }
                                    if !mod.description.isEmpty {
                                        Text(mod.description)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    if let audit, audit.hashMismatch {
                                        Text("SHA-256 指纹不一致，疑似被修改！")
                                            .font(.caption2.bold())
                                            .foregroundStyle(.red)
                                    }
                                }
                            }

                            Button {
                                if let audit {
                                    selectedAudit = IdentifiableModuleAudit(report: audit)
                                } else {
                                    vm.verifyAllModulesIntegrity()
                                    if let fresh = auditFor(mod.id) {
                                        selectedAudit = IdentifiableModuleAudit(report: fresh)
                                    }
                                }
                            } label: {
                                Image(systemName: "shield.lefthalf.filled")
                                    .foregroundStyle(audit?.hashMismatch == true ? .red : .accentColor)
                            }
                            .buttonStyle(.borderless)
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                            Button(role: .destructive) {
                                vm.deleteModule(moduleId: mod.id)
                                vm.verifyAllModulesIntegrity()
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
        .navigationTitle("安全模块")
        .onAppear { vm.verifyAllModulesIntegrity() }
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button { showNewSheet = true } label: { Image(systemName: "plus") }
            }
        }
        .sheet(item: $selectedAudit) { wrapper in
            ModuleAuditSheetView(vm: vm, report: wrapper.report)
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
                        ToolbarItem(placement: .automatic) {
                            Button("安全预审") {
                                if let rep = vm.auditModuleContent(
                                    name: "新建模块预览",
                                    rawContent: moduleContent,
                                    moduleId: nil
                                ) {
                                    selectedAudit = IdentifiableModuleAudit(report: rep)
                                }
                            }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("保存") {
                                vm.saveModule(name: nil, rawContent: moduleContent)
                                vm.verifyAllModulesIntegrity()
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
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                                vm.verifyAllModulesIntegrity()
                            }
                        }
                        .disabled(moduleUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
        }
    }

    private func riskLabel(_ level: String) -> String {
        switch level {
        case "high": return "高风险"
        case "medium": return "中风险"
        default: return "低风险"
        }
    }

    private func riskColor(_ level: String) -> Color {
        switch level {
        case "high": return .red
        case "medium": return .orange
        default: return .green
        }
    }
}

private struct IdentifiableModuleAudit: Identifiable {
    let id = UUID()
    let report: ModuleAuditReport
}

private struct ModuleAuditSheetView: View {
    @ObservedObject var vm: AetherViewModel
    let report: ModuleAuditReport
    @Environment(\.dismiss) private var dismiss
    @State private var lockedFeedback = false

    var body: some View {
        NavigationStack {
            List {
                Section("安全评估摘要") {
                    HStack {
                        Image(systemName: report.hashMismatch ? "exclamationmark.triangle.fill" : "shield.checkered")
                            .foregroundStyle(report.overallRisk == "high" ? .red : (report.overallRisk == "medium" ? .orange : .green))
                        Text(report.summary)
                            .font(.subheadline)
                    }
                }

                Section("SHA-256 完整性指纹") {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(report.sha256Hex)
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                        if let pinned = report.pinnedSha256 {
                            Text("已锁定指纹：\(pinned)")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(report.hashMismatch ? .red : .green)
                        }
                    }

                    if let mid = report.moduleId {
                        Button {
                            vm.lockModuleHash(moduleId: mid)
                            lockedFeedback = true
                        } label: {
                            Label(
                                lockedFeedback ? "已锁定当前 SHA-256 指纹" : (report.hashLocked ? "重新锁定当前 SHA-256 指纹" : "锁定当前 SHA-256 指纹"),
                                systemImage: "lock.shield"
                            )
                        }
                    }
                }

                Section("权限声明清单（\(report.permissions.count)）") {
                    if report.permissions.isEmpty {
                        Text("未检测到敏感权限声明。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(Array(report.permissions.enumerated()), id: \.offset) { _, perm in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(perm.summary).font(.subheadline.weight(.medium))
                                    Spacer()
                                    Text(perm.riskLevel.uppercased())
                                        .font(.caption2.bold())
                                        .foregroundStyle(perm.riskLevel == "high" ? .red : (perm.riskLevel == "medium" ? .orange : .green))
                                }
                                ForEach(perm.targets, id: \.self) { t in
                                    Text("• \(t)")
                                        .font(.system(.caption2, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .lineLimit(2)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
            }
            .navigationTitle(report.name)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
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

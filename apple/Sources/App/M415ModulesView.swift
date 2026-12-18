import SwiftUI
import UniformTypeIdentifiers
import AetherKit

/// M4.15 T17 (ADR-0025): Full module management UI — install via URL / text /
/// file (`.sgmodule`, `.srmodule`, `.snippet`, `.plugin`), drag-to-reorder merge
/// priority, batch / single update with ADR-0018 pending confirmation, editable
/// module arguments, MITM / script / rewrite / skipped-section inspection, and
/// SHA-256 permission audit.
struct M415ModulesView: View {
    @ObservedObject var vm: AetherViewModel

    @State private var showUrlSheet = false
    @State private var showTextSheet = false
    @State private var showFileImporter = false
    @State private var urlDraft = ""
    @State private var urlNameDraft = ""
    @State private var textNameDraft = ""
    @State private var textBodyDraft = ""
    @State private var activeModuleId: String? = nil

    var body: some View {
        List {
            if !vm.pendingUpdates.isEmpty {
                Section {
                    NavigationLink {
                        PendingUpdatesView(vm: vm)
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.shield.fill")
                                .foregroundStyle(.orange)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("有 \(vm.pendingUpdates.count) 个待确认更新")
                                    .font(.subheadline.weight(.semibold))
                                Text("含新增 MITM 域名或脚本变更的模块更新会暂缓生效，点击审核")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }

            if !vm.lastModuleUpdateOutcomes.isEmpty {
                Section("最近一次模块更新") {
                    ForEach(vm.lastModuleUpdateOutcomes, id: \.moduleId) { item in
                        HStack(spacing: 8) {
                            Image(systemName: outcomeIcon(item.status))
                                .foregroundStyle(outcomeColor(item.status))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.name)
                                    .font(.subheadline.weight(.medium))
                                Text(item.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }

            if vm.modules.isEmpty {
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("还没有安装任何模块")
                            .font(.subheadline.weight(.semibold))
                        Text("支持 Surge（.sgmodule）、Shadowrocket 模块、Quantumult X 重写引用（.snippet）与 Loon 插件（.plugin）。点击右上角「+」通过链接、文本或文件安装。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }
            } else {
                Section {
                    ForEach(vm.modules, id: \.id) { mod in
                        moduleRow(mod)
                    }
                    .onMove { source, destination in
                        guard let from = source.first else { return }
                        let mod = vm.modules[from]
                        let to = destination > from ? destination - 1 : destination
                        vm.moveModule(id: mod.id, toIndex: UInt32(max(0, to)))
                    }
                    .onDelete { offsets in
                        for idx in offsets {
                            let id = vm.modules[idx].id
                            vm.deleteModule(moduleId: id)
                        }
                    }
                } header: {
                    Text("已安装模块（\(vm.modules.filter(\.enabled).count)/\(vm.modules.count) 启用 · 拖拽可调整优先级）")
                } footer: {
                    Text("规则与改写合并顺序：用户规则 → 启用模块（按上方列表顺序）→ 当前配置文件 → 订阅。")
                }
            }
        }
        .navigationTitle("模块与插件")
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                #if os(iOS)
                if vm.modules.count > 1 {
                    EditButton()
                }
                #endif
                if vm.modules.contains(where: { $0.sourceUrl != nil }) {
                    Button {
                        vm.updateAllModules()
                    } label: {
                        if vm.isBusy {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .disabled(vm.isBusy)
                    .accessibilityLabel("更新全部远程模块")
                }
                Menu {
                    Button {
                        urlDraft = ""
                        urlNameDraft = ""
                        showUrlSheet = true
                    } label: {
                        Label("从链接安装（URL）", systemImage: "link")
                    }
                    Button {
                        textNameDraft = ""
                        textBodyDraft = ""
                        showTextSheet = true
                    } label: {
                        Label("粘贴模块文本", systemImage: "doc.on.clipboard")
                    }
                    Button {
                        showFileImporter = true
                    } label: {
                        Label("从本地文件导入", systemImage: "folder")
                    }
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("安装模块")
            }
        }
        .sheet(isPresented: $showUrlSheet) {
            installUrlSheet
        }
        .sheet(isPresented: $showTextSheet) {
            installTextSheet
        }
        .sheet(item: Binding(
            get: { activeModuleId.map { IdentifiableModuleId(id: $0) } },
            set: { activeModuleId = $0?.id }
        )) { item in
            ModuleDetailSheet(vm: vm, moduleId: item.id)
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.plainText, .data],
            allowsMultipleSelection: false
        ) { result in
            guard case .success(let urls) = result, let fileUrl = urls.first else { return }
            let access = fileUrl.startAccessingSecurityScopedResource()
            defer { if access { fileUrl.stopAccessingSecurityScopedResource() } }
            if let content = try? String(contentsOf: fileUrl, encoding: .utf8) {
                let name = fileUrl.deletingPathExtension().lastPathComponent
                vm.installModuleText(name: name, content: content, sourceUrl: nil)
            }
        }
    }

    private func moduleRow(_ mod: ModuleView) -> some View {
        HStack(spacing: 10) {
            Toggle(isOn: Binding(
                get: { mod.enabled },
                set: { vm.setModuleEnabled(moduleId: mod.id, enabled: $0) }
            )) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(mod.name)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                    if !mod.description.isEmpty {
                        Text(mod.description)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    if let url = mod.sourceUrl, !url.isEmpty {
                        Text(url)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                    }
                }
            }
            Button {
                activeModuleId = mod.id
            } label: {
                Image(systemName: "info.circle")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("查看模块详情：\(mod.name)")
        }
    }

    private var installUrlSheet: some View {
        NavigationStack {
            Form {
                Section("模块链接") {
                    TextField("https://example.com/module.sgmodule", text: $urlDraft)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                    TextField("自定义名称（可选）", text: $urlNameDraft)
                }
                Section {
                    Button {
                        let url = urlDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        let name = urlNameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        showUrlSheet = false
                        vm.installModuleFromUrl(url: url, name: name.isEmpty ? nil : name)
                    } label: {
                        Text("下载并安装")
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(urlDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || vm.isBusy)
                } footer: {
                    Text("安装时会自动拉取模块引用的脚本与本地映射文件；如任一依赖下载失败，不会写入残缺状态。")
                }
            }
            .navigationTitle("从链接安装模块")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showUrlSheet = false }
                }
            }
        }
    }

    private var installTextSheet: some View {
        NavigationStack {
            Form {
                Section("名称（留空则读取 #!name）") {
                    TextField("模块名称（可选）", text: $textNameDraft)
                }
                Section("模块原文") {
                    TextEditor(text: $textBodyDraft)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 180)
                }
                Section {
                    Button {
                        let name = textNameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        let body = textBodyDraft
                        showTextSheet = false
                        vm.installModuleText(name: name, content: body, sourceUrl: nil)
                    } label: {
                        Text("解析并安装")
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(textBodyDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || vm.isBusy)
                }
            }
            .navigationTitle("粘贴模块文本")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showTextSheet = false }
                }
            }
        }
    }

    private func outcomeIcon(_ status: String) -> String {
        switch status {
        case "updated": return "checkmark.circle.fill"
        case "unchanged": return "minus.circle"
        case "pending": return "exclamationmark.shield.fill"
        default: return "xmark.octagon.fill"
        }
    }

    private func outcomeColor(_ status: String) -> Color {
        switch status {
        case "updated": return .green
        case "unchanged": return .secondary
        case "pending": return .orange
        default: return .red
        }
    }
}

private struct IdentifiableModuleId: Identifiable {
    let id: String
}

private struct ModuleDetailSheet: View {
    @ObservedObject var vm: AetherViewModel
    let moduleId: String
    @Environment(\.dismiss) private var dismiss

    @State private var argDrafts: [String: String] = [:]

    private var detail: ModuleDetail? {
        if let d = vm.selectedModuleDetail, d.id == moduleId {
            return d
        }
        return nil
    }

    var body: some View {
        NavigationStack {
            Group {
                if let d = detail {
                    detailForm(d)
                } else {
                    ProgressView("正在解析模块详情…")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .navigationTitle(detail?.name ?? "模块详情")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .onAppear {
                vm.loadModuleDetail(id: moduleId)
            }
            .onReceive(vm.$selectedModuleDetail) { loaded in
                if let d = loaded, d.id == moduleId {
                    var map: [String: String] = [:]
                    for a in d.arguments {
                        map[a.name] = a.currentValue
                    }
                    argDrafts = map
                }
            }
        }
    }

    @ViewBuilder
    private func detailForm(_ d: ModuleDetail) -> some View {
        Form {
            Section("概览") {
                LabeledContent("格式", value: d.format.uppercased())
                if let cat = d.category, !cat.isEmpty {
                    LabeledContent("分类", value: cat)
                }
                if !d.description.isEmpty {
                    Text(d.description)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                LabeledContent(
                    "内容统计",
                    value: "\(d.summary.ruleCount) 规则 · \(d.summary.httpRuleCount) 改写 · \(d.summary.scriptCount) 脚本 · \(d.summary.mitmHostCount) 解密域名"
                )
                if d.sourceUrl != nil {
                    Button {
                        vm.updateModule(id: d.id)
                    } label: {
                        HStack {
                            Label("检查并更新此模块", systemImage: "arrow.clockwise")
                            Spacer()
                            if vm.isBusy { ProgressView().controlSize(.small) }
                        }
                    }
                    .disabled(vm.isBusy)
                }
            }

            if !d.arguments.isEmpty {
                Section("可调参数") {
                    ForEach(d.arguments, id: \.name) { arg in
                        argumentRow(arg)
                    }
                    Button("保存参数并重新编译") {
                        let values = d.arguments.map { a in
                            ModuleArgumentValue(
                                name: a.name,
                                value: argDrafts[a.name] ?? a.currentValue
                            )
                        }
                        vm.setModuleArguments(id: d.id, arguments: values)
                    }
                }
            }

            if !d.mitmHostnames.isEmpty {
                Section("MITM 解密域名（\(d.mitmHostnames.count)）") {
                    ForEach(d.mitmHostnames, id: \.self) { host in
                        Text(host)
                            .font(.system(.footnote, design: .monospaced))
                    }
                }
            }

            if !d.scriptNames.isEmpty {
                Section("脚本条目（\(d.scriptNames.count)）") {
                    ForEach(d.scriptNames, id: \.self) { s in
                        Text(s)
                            .font(.footnote)
                    }
                }
            }

            Section("安全权限审计") {
                LabeledContent("总体风险", value: riskLabel(d.audit.overallRisk))
                Text("SHA-256: \(d.audit.sha256Hex)")
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.secondary)
                ForEach(Array(d.audit.permissions.enumerated()), id: \.offset) { _, p in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(p.summary)
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(p.riskLevel == "high" ? .red : .primary)
                        if !p.targets.isEmpty {
                            Text(p.targets.joined(separator: ", "))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                Button {
                    vm.lockModuleHash(moduleId: d.id)
                    vm.loadModuleDetail(id: d.id)
                } label: {
                    Label(
                        d.audit.hashLocked ? "已锁定当前哈希（点击更新锁定）" : "锁定当前 SHA-256 哈希",
                        systemImage: d.audit.hashLocked ? "lock.fill" : "lock.open"
                    )
                }
            }

            if !d.summary.skippedSections.isEmpty || !d.warnings.isEmpty {
                Section("跳过的段与告警") {
                    if !d.summary.skippedSections.isEmpty {
                        LabeledContent("跳过的段", value: d.summary.skippedSections.joined(separator: ", "))
                    }
                    ForEach(Array(d.warnings.prefix(15).enumerated()), id: \.offset) { _, w in
                        Text(w)
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func argumentRow(_ arg: ModuleArgument) -> some View {
        let binding = Binding<String>(
            get: { argDrafts[arg.name] ?? arg.currentValue },
            set: { argDrafts[arg.name] = $0 }
        )
        VStack(alignment: .leading, spacing: 4) {
            switch arg.kind {
            case .select:
                Picker(arg.name, selection: binding) {
                    ForEach(arg.options, id: \.self) { opt in
                        Text(opt).tag(opt)
                    }
                }
            case .switch:
                Toggle(arg.name, isOn: Binding(
                    get: {
                        let v = (argDrafts[arg.name] ?? arg.currentValue).lowercased()
                        return v == "true" || v == "1"
                    },
                    set: { argDrafts[arg.name] = $0 ? "true" : "false" }
                ))
            case .input:
                Text(arg.name)
                    .font(.caption.weight(.semibold))
                TextField(arg.defaultValue, text: binding)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
            }
            if let desc = arg.description, !desc.isEmpty {
                Text(desc)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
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
}

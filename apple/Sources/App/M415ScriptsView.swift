import SwiftUI
import AetherKit

/// M4.15 T13: Script management — list, enable/disable, argument override,
/// offline dry-run tester, live `RunScriptNow` (cron), and encrypted script
/// store viewer / clearer.
struct ScriptsView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var selectedScript: ScriptView? = nil
    @State private var showStoreSheet = false

    var body: some View {
        List {
            if vm.scripts.isEmpty {
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("当前配置中没有脚本条目")
                            .font(.subheadline.weight(.semibold))
                        Text("支持 Surge / Shadowrocket 的 [Script]、Quantumult X 的 [task_local] / script-* 以及 Loon 的 [Script]。导入含脚本的配置后，脚本会出现在这里。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }
            } else {
                Section {
                    ForEach(vm.scripts, id: \.name) { script in
                        scriptRow(script)
                    }
                } header: {
                    Text("已加载脚本（\(vm.scripts.filter(\.enabled).count)/\(vm.scripts.count) 启用）")
                }
            }

            Section {
                Button {
                    showStoreSheet = true
                } label: {
                    HStack {
                        Label("脚本持久化存储（$persistentStore）", systemImage: "internaldrive")
                        Spacer()
                        if !vm.scriptStoreKeys.isEmpty {
                            Text("\(vm.scriptStoreKeys.count) 个键")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            } footer: {
                Text("脚本存储使用 AES-256-GCM 加密并由钥匙串保护，这里只展示键名与字节数，不显示值。")
            }
        }
        .navigationTitle("脚本")
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    vm.refreshScripts()
                } label: {
                    if vm.isBusy {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .disabled(vm.isBusy)
                .accessibilityLabel("刷新全部脚本")
            }
        }
        .onAppear {
            vm.loadScripts()
            if vm.isConnected {
                vm.loadScriptStoreKeys()
            }
        }
        .sheet(item: Binding(
            get: { selectedScript.map { IdentifiableScript(script: $0) } },
            set: { selectedScript = $0?.script }
        )) { wrapper in
            ScriptDetailSheet(vm: vm, script: wrapper.script)
        }
        .sheet(isPresented: $showStoreSheet) {
            ScriptStoreSheet(vm: vm)
        }
    }

    private func scriptRow(_ script: ScriptView) -> some View {
        HStack(spacing: 10) {
            Toggle(isOn: Binding(
                get: { script.enabled },
                set: { vm.setScriptEnabled(name: script.name, enabled: $0) }
            )) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(script.name)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        Text(kindBadge(script.kind))
                            .font(.caption2.bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color.accentColor.opacity(0.14))
                            .foregroundStyle(Color.accentColor)
                            .clipShape(Capsule())
                    }
                    if let detail = script.pattern ?? script.cron {
                        Text(detail)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    HStack(spacing: 6) {
                        Text(script.origin)
                        Text("·")
                        if script.downloaded {
                            Text("已缓存")
                                .foregroundStyle(.green)
                        } else if let err = script.lastError {
                            Text("下载失败：\(err)")
                                .foregroundStyle(.red)
                                .lineLimit(1)
                        } else {
                            Text("未下载")
                                .foregroundStyle(.orange)
                        }
                    }
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
            }

            Button {
                selectedScript = script
            } label: {
                Image(systemName: "slider.horizontal.3")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("详情与试运行：\(script.name)")
        }
    }

    private func kindBadge(_ kind: String) -> String {
        switch kind {
        case "http-request": return "请求"
        case "http-response": return "响应"
        case "cron": return "定时"
        default: return "通用"
        }
    }
}

private struct IdentifiableScript: Identifiable {
    let script: ScriptView
    var id: String { script.name }
}

private struct ScriptDetailSheet: View {
    @ObservedObject var vm: AetherViewModel
    let script: ScriptView
    @Environment(\.dismiss) private var dismiss

    @State private var argumentDraft: String = ""
    @State private var testUrl: String = "https://example.com/"
    @State private var testMethod: String = "GET"
    @State private var testStatus: String = "200"
    @State private var testBody: String = "{\"ok\":true}"

    var body: some View {
        NavigationStack {
            Form {
                Section("基本信息") {
                    LabeledContent("名称", value: script.name)
                    LabeledContent("类型", value: script.kind)
                    LabeledContent("来源语法", value: script.origin)
                    if let pat = script.pattern {
                        LabeledContent("匹配规则", value: pat)
                    }
                    if let cron = script.cron {
                        LabeledContent("定时表达式", value: cron)
                    }
                    LabeledContent("超时 / 正文上限", value: "\(script.timeoutS)s · \(script.maxSize / 1024) KiB")
                    if let sha = script.sha256 {
                        Text("SHA-256: \(sha)")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }

                Section {
                    TextField("自定义 $argument（留空使用配置默认值）", text: $argumentDraft)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                    Button("保存参数") {
                        vm.setScriptArgument(name: script.name, argument: argumentDraft)
                    }
                } header: {
                    Text("脚本参数")
                }

                Section {
                    if script.kind == "http-request" || script.kind == "http-response" {
                        TextField("测试 URL", text: $testUrl)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.URL)
                            #endif
                            .autocorrectionDisabled()
                        TextField("Method（GET / POST）", text: $testMethod)
                            #if os(iOS)
                            .textInputAutocapitalization(.characters)
                            #endif
                        if script.kind == "http-response" {
                            TextField("HTTP 状态码", text: $testStatus)
                                #if os(iOS)
                                .keyboardType(.numberPad)
                                #endif
                        }
                        TextEditor(text: $testBody)
                            .font(.system(.caption, design: .monospaced))
                            .frame(minHeight: 68)
                    }

                    Button {
                        let input = ScriptTestInput(
                            scriptName: script.name,
                            url: testUrl,
                            method: testMethod,
                            headers: [],
                            body: testBody.isEmpty ? nil : testBody,
                            status: UInt16(testStatus) ?? 200,
                            argument: argumentDraft.isEmpty ? nil : argumentDraft
                        )
                        vm.testScript(input: input)
                    } label: {
                        HStack {
                            Label("离线试运行", systemImage: "play.circle")
                            Spacer()
                            if vm.isRunningScript { ProgressView().controlSize(.small) }
                        }
                    }
                    .disabled(vm.isRunningScript || !script.downloaded)

                    if vm.isConnected {
                        Button {
                            vm.runScriptNow(name: script.name)
                        } label: {
                            Label("在隧道中立即运行（带网络与存储）", systemImage: "bolt.circle")
                        }
                        .disabled(vm.isRunningScript)
                    }
                } header: {
                    Text("试运行与手动触发")
                }

                if let run = vm.lastScriptRun, run.scriptName == script.name {
                    Section("运行结果") {
                        LabeledContent("状态", value: run.outcome)
                        LabeledContent("耗时", value: "\(run.elapsedMs) ms")
                        if let summary = run.outputSummary, !summary.isEmpty {
                            Text(summary)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        if !run.logs.isEmpty {
                            ForEach(Array(run.logs.enumerated()), id: \.offset) { _, line in
                                Text(line)
                                    .font(.system(.caption2, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }
            }
            .navigationTitle(script.name)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .onAppear {
                argumentDraft = script.argument ?? ""
            }
        }
    }
}

private struct ScriptStoreSheet: View {
    @ObservedObject var vm: AetherViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var showClearAllConfirm = false

    var body: some View {
        NavigationStack {
            List {
                if !vm.isConnected {
                    Section {
                        Text("连接隧道后可查看或清空加密脚本存储。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                } else if vm.scriptStoreKeys.isEmpty {
                    Section {
                        Text("脚本存储目前为空。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    let grouped = Dictionary(grouping: vm.scriptStoreKeys, by: \.scriptName)
                    ForEach(grouped.keys.sorted(), id: \.self) { scriptName in
                        Section {
                            ForEach(grouped[scriptName] ?? [], id: \.key) { item in
                                HStack {
                                    Text(item.key)
                                        .font(.system(.footnote, design: .monospaced))
                                    Spacer()
                                    Text("\(item.bytes) B")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Button(role: .destructive) {
                                vm.clearScriptStore(scriptName: scriptName)
                            } label: {
                                Text("清空「\(scriptName)」的存储")
                                    .font(.footnote)
                            }
                        } header: {
                            Text(scriptName)
                        }
                    }

                    Section {
                        Button(role: .destructive) {
                            showClearAllConfirm = true
                        } label: {
                            Label("清空全部脚本存储", systemImage: "trash")
                        }
                    }
                }
            }
            .navigationTitle("脚本存储")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .onAppear {
                if vm.isConnected {
                    vm.loadScriptStoreKeys()
                }
            }
            .alert("清空全部脚本存储", isPresented: $showClearAllConfirm) {
                Button("取消", role: .cancel) {}
                Button("清空", role: .destructive) {
                    vm.clearScriptStore(scriptName: nil)
                }
            } message: {
                Text("所有脚本保存的 $persistentStore / $prefs 数据将被删除，不可恢复。")
            }
        }
    }
}

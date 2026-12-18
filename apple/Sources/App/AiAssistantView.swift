import SwiftUI

/// PRD Phase P3: Built-in AI Configuration Assistant (BYOK, Redacted, Diff + Rollback).
struct AiAssistantView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var selectedTab: Int = 0

    // Tab 0: NL Rule Edit
    @State private var instructionInput: String = "把 claude.ai 和 anthropic.com 走代理"
    @State private var showRedactedPrompt: Bool = false

    // Tab 1: AI Diagnosis
    @State private var symptomInput: String = "网页打不开或提示地区不可用"
    @State private var targetHostInput: String = "claude.ai"

    // Tab 2: BYOK Settings
    @State private var baseUrlInput: String = "https://api.openai.com/v1"
    @State private var modelInput: String = "gpt-4o-mini"
    @State private var apiKeyInput: String = ""
    @State private var redactCredentials: Bool = true
    /// Last verified `baseUrl|model` signature so the "正常连通" badge persists
    /// until the user edits the endpoint or model.
    @AppStorage("ai_verified_signature") private var verifiedSignature: String = ""
    @AppStorage("ai_verified_latency_ms") private var verifiedLatencyMs: Int = 0

    private var currentSignature: String {
        "\(baseUrlInput.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/")))|\(modelInput.trimmingCharacters(in: .whitespacesAndNewlines))"
    }

    private var isVerifiedConnected: Bool {
        if let test = vm.aiConnectionTest {
            return test.ok
        }
        return !verifiedSignature.isEmpty && verifiedSignature == currentSignature && (vm.aiConfig?.apiKeySet == true || baseUrlInput.hasPrefix("http://127.0.0.1") || baseUrlInput.hasPrefix("http://localhost"))
    }

    private var verifiedDisplayLatency: Int? {
        if let test = vm.aiConnectionTest, test.ok {
            return Int(test.latencyMs)
        }
        if isVerifiedConnected && verifiedLatencyMs > 0 {
            return verifiedLatencyMs
        }
        return nil
    }

    private let quickInstructions = [
        "把 claude.ai 和 anthropic.com 走代理",
        "把 bilibili.com 和 taobao.com 直连",
        "屏蔽 ads.example.com",
        "让 github.com 和 openai.com 走代理",
    ]

    var body: some View {
        VStack(spacing: 0) {
            Picker("模式", selection: $selectedTab) {
                Text("自然语言改规则").tag(0)
                Text("AI 故障诊断").tag(1)
                Text("模型设置").tag(2)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            .padding(.vertical, 8)

            if selectedTab == 0 {
                ruleEditTab
            } else if selectedTab == 1 {
                diagnosisTab
            } else {
                settingsTab
            }
        }
        .navigationTitle("AI 配置助手")
        .onAppear {
            vm.loadAiConfig()
            if let cfg = vm.aiConfig {
                baseUrlInput = cfg.baseUrl
                modelInput = cfg.model
                redactCredentials = cfg.redactCredentials
            }
        }
        .onChange(of: vm.aiConnectionTest?.ok) { _ in
            guard let test = vm.aiConnectionTest else { return }
            if test.ok {
                verifiedSignature = currentSignature
                verifiedLatencyMs = Int(test.latencyMs)
            } else if verifiedSignature == currentSignature {
                verifiedSignature = ""
                verifiedLatencyMs = 0
            }
        }
    }

    /// Reusable connectivity status badge shown on both the Rule Edit header
    /// and the Model Settings tab.
    @ViewBuilder
    private var connectivityBadge: some View {
        if vm.isTestingAiConnection {
            HStack(spacing: 4) {
                ProgressView().controlSize(.mini)
                Text("测试中")
            }
            .font(.caption2.bold())
            .foregroundStyle(.secondary)
        } else if isVerifiedConnected {
            HStack(spacing: 4) {
                Circle()
                    .fill(Color.green)
                    .frame(width: 7, height: 7)
                if let ms = verifiedDisplayLatency {
                    Text("正常连通 · \(ms) ms")
                } else {
                    Text("正常连通")
                }
            }
            .font(.caption2.bold())
            .foregroundStyle(.green)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Color.green.opacity(0.14))
            .clipShape(Capsule())
        } else if let test = vm.aiConnectionTest, !test.ok {
            HStack(spacing: 4) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption2)
                Text("连接失败")
            }
            .font(.caption2.bold())
            .foregroundStyle(.red)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Color.red.opacity(0.14))
            .clipShape(Capsule())
        } else if vm.aiConfig?.apiKeySet == true {
            Text("已配置 · 未测试")
                .font(.caption2.bold())
                .foregroundStyle(.orange)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(Color.orange.opacity(0.14))
                .clipShape(Capsule())
        } else {
            Text("离线本地引擎")
                .font(.caption2.bold())
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - Tab 0: Natural Language Rule Edit
    private var ruleEditTab: some View {
        List {
            if let banner = vm.aiStatusBanner {
                Section {
                    Label(banner, systemImage: "checkmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(.green)
                }
            }

            Section {
                TextEditor(text: $instructionInput)
                    .frame(minHeight: 72)
                    .font(.body)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(quickInstructions, id: \.self) { sample in
                            Button(sample) {
                                instructionInput = sample
                            }
                            .font(.caption)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(Color.accentColor.opacity(0.12))
                            .foregroundStyle(Color.accentColor)
                            .clipShape(Capsule())
                        }
                    }
                    .padding(.vertical, 2)
                }

                HStack {
                    Button {
                        vm.proposeAiRuleEdit(instruction: instructionInput)
                    } label: {
                        HStack {
                            if vm.isAiWorking {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "wand.and.stars")
                            }
                            Text(vm.isAiWorking ? "生成中..." : "生成变更方案（Diff 预览）")
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(vm.isAiWorking || instructionInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                if vm.canRollbackAiEdit {
                    Button(role: .destructive) {
                        vm.rollbackLastAiEdit()
                    } label: {
                        Label("一键回滚上次 AI 规则变更", systemImage: "arrow.uturn.backward")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                }
            } header: {
                HStack {
                    Text("用自然语言描述规则需求")
                    Spacer()
                    connectivityBadge
                }
            } footer: {
                Text("所有变更必须先经结构化 Diff 预览确认后才会生效，且自动保存快照支持随时一键回滚。")
            }

            if let prop = vm.aiRuleProposal {
                Section("变更说明") {
                    Text(prop.explanation)
                        .font(.subheadline)
                }

                Section("结构化 Diff 预览（\(prop.addedRules.count) 条新增规则）") {
                    Text(prop.diffPreview)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(prop.addedRules.isEmpty ? Color.secondary : Color.green)
                        .textSelection(.enabled)

                    if !prop.addedRules.isEmpty {
                        Button {
                            vm.applyAiRuleProposal(rules: prop.addedRules)
                        } label: {
                            Label("确认应用并热重载生效", systemImage: "checkmark.seal.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                    }

                    DisclosureGroup("查看已脱敏上下文（零密码/UUID 泄露）", isExpanded: $showRedactedPrompt) {
                        Text(prop.redactedPromptPreview)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    // MARK: - Tab 1: AI Diagnosis
    private var diagnosisTab: some View {
        List {
            Section("描述连接或分流故障") {
                TextField("目标域名（可选，如 claude.ai）", text: $targetHostInput)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()

                TextField("问题现象（如：打不开 / 提示地区不可用 / 超时）", text: $symptomInput)

                Button {
                    vm.diagnoseIssueWithAi(symptom: symptomInput, targetHost: targetHostInput)
                } label: {
                    HStack {
                        if vm.isAiWorking {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "stethoscope")
                        }
                        Text(vm.isAiWorking ? "诊断中..." : "开始 AI 故障诊断")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(vm.isAiWorking || symptomInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            if let diag = vm.aiDiagnosis {
                Section(diag.summary) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("根因分析")
                            .font(.caption.bold())
                            .foregroundStyle(.secondary)
                        Text(diag.rootCause)
                            .font(.subheadline)
                    }

                    if !diag.suggestedSteps.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("建议修复步骤")
                                .font(.caption.bold())
                                .foregroundStyle(.secondary)
                            ForEach(diag.suggestedSteps, id: \.self) { step in
                                Text(step)
                                    .font(.footnote)
                            }
                        }
                    }

                    if let rule = diag.suggestedRule {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("推荐修复规则")
                                .font(.caption.bold())
                                .foregroundStyle(.secondary)
                            Text(rule)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.green)
                            Button {
                                vm.applyAiRuleProposal(rules: [rule])
                            } label: {
                                Label("一键应用此修复规则", systemImage: "bolt.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Tab 2: BYOK Settings
    private var settingsTab: some View {
        List {
            Section("快捷服务商模板") {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        providerChip("OpenAI", url: "https://api.openai.com/v1", model: "gpt-4o-mini")
                        providerChip("DeepSeek", url: "https://api.deepseek.com/v1", model: "deepseek-chat")
                        providerChip("Gemini", url: "https://generativelanguage.googleapis.com/v1beta/openai", model: "gemini-2.5-flash")
                        providerChip("本地 Ollama", url: "http://127.0.0.1:11434/v1", model: "qwen2.5:7b")
                    }
                    .padding(.vertical, 2)
                }
            }

            Section {
                HStack {
                    Text("当前连通状态")
                        .font(.subheadline)
                    Spacer()
                    connectivityBadge
                }

                if let test = vm.aiConnectionTest, !test.ok {
                    Text(test.message)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }

                TextField("API Base URL", text: $baseUrlInput)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()
                    .onChange(of: baseUrlInput) { _ in vm.aiConnectionTest = nil }

                TextField("模型名称（如 gpt-4o-mini）", text: $modelInput)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
                    .onChange(of: modelInput) { _ in vm.aiConnectionTest = nil }

                SecureField(
                    vm.aiConfig?.apiKeySet == true ? "已保存在钥匙串（\(vm.aiConfig?.apiKeyMasked ?? "****")），留空保持不变" : "输入 API Key（留空则使用本地离线引擎）",
                    text: $apiKeyInput
                )

                Toggle("发送前自动脱敏密码 / UUID / 密钥", isOn: $redactCredentials)

                HStack(spacing: 10) {
                    Button {
                        let keyArg: String? = apiKeyInput.isEmpty ? nil : apiKeyInput
                        vm.testAiConnection(
                            baseUrl: baseUrlInput,
                            model: modelInput,
                            apiKey: keyArg
                        )
                    } label: {
                        HStack(spacing: 6) {
                            if vm.isTestingAiConnection {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "bolt.horizontal.circle")
                            }
                            Text(vm.isTestingAiConnection ? "测试中..." : "测试连通性")
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(
                        vm.isTestingAiConnection
                            || baseUrlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || modelInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )

                    Button {
                        let keyToSave: String? = apiKeyInput.isEmpty ? nil : apiKeyInput
                        vm.saveAiConfig(
                            baseUrl: baseUrlInput,
                            model: modelInput,
                            apiKey: keyToSave,
                            redactCredentials: redactCredentials
                        )
                        apiKeyInput = ""
                    } label: {
                        Label("保存配置", systemImage: "checkmark.circle")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                }

                if vm.aiConfig?.apiKeySet == true {
                    Button(role: .destructive) {
                        vm.saveAiConfig(
                            baseUrl: baseUrlInput,
                            model: modelInput,
                            apiKey: "",
                            redactCredentials: redactCredentials
                        )
                        vm.aiConnectionTest = nil
                        verifiedSignature = ""
                        verifiedLatencyMs = 0
                    } label: {
                        Text("清除已保存的 API Key（切回离线模式）")
                            .frame(maxWidth: .infinity)
                    }
                }
            } header: {
                Text("BYOK 自带密钥设置")
            } footer: {
                Text("BombX 不内置任何第三方 AI 代理服务。API Key 仅保存在系统钥匙串（不写入数据库），且默认自动脱敏所有节点密码、UUID 与订阅密钥。")
            }
        }
    }

    private func providerChip(_ title: String, url: String, model: String) -> some View {
        Button(title) {
            baseUrlInput = url
            modelInput = model
        }
        .font(.caption.bold())
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(Color.accentColor.opacity(0.12))
        .foregroundStyle(Color.accentColor)
        .clipShape(Capsule())
    }
}

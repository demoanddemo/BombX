import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#endif

/// PRD Phase P1 — Rule Debugger, Rule Health Audit & Multi-Format Exporter:
/// 1. Multi-Dimension Simulator (URL / Domain / IP / Port -> full decision chain + skipped rules)
/// 2. Rule Health Audit (detects duplicate, shadowed, dead-after-FINAL, and unknown-target rules)
/// 3. Multi-Format Export (Surge `.conf`, Clash YAML, sing-box JSON)
struct RuleDebuggerView: View {
    @ObservedObject var vm: AetherViewModel

    /// `initialTarget` and `initialPort` prefill the simulator, so 请求详情's
    /// "用这条请求调试规则" opens on that request (redesign step 5).
    init(vm: AetherViewModel, initialTarget: String = "", initialPort: UInt16? = nil) {
        self.vm = vm
        _urlInput = State(initialValue: initialTarget)
        _portInput = State(initialValue: initialPort.map { String($0) } ?? "443")
    }

    @State private var selectedTab: Int = 0 // 0=Simulator, 1=Audit, 2=Export
    @State private var urlInput: String = ""
    @State private var ipInput: String = ""
    @State private var portInput: String = "443"
    @State private var showSkippedRules: Bool = false

    @State private var exportFormat: String = "surge"
    @State private var exportedText: String = ""
    @State private var copiedHint: String? = nil

    var body: some View {
        VStack(spacing: 0) {
            Picker("功能", selection: $selectedTab) {
                Text("模拟器").tag(0)
                Text("规则体检").tag(1)
                Text("多格式导出").tag(2)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            .padding(.vertical, 8)

            switch selectedTab {
            case 0:
                simulatorView
            case 1:
                auditView
            default:
                exportView
            }
        }
        .navigationTitle("规则调试器")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .onAppear {
            if vm.auditReport == nil {
                vm.runRuleAudit()
            }
        }
    }

    // MARK: - 1. Multi-Dimension Simulator

    private var simulatorView: some View {
        List {
            Section("模拟请求参数") {
                HStack {
                    Text("URL / 域名")
                        .frame(width: 82, alignment: .leading)
                    TextField("例如 https://api.github.com/repos", text: $urlInput)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                }
                HStack {
                    Text("目标 IP")
                        .frame(width: 82, alignment: .leading)
                    TextField("可选，例如 192.168.1.1", text: $ipInput)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                }
                HStack {
                    Text("端口")
                        .frame(width: 82, alignment: .leading)
                    TextField("443", text: $portInput)
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                }
                Button {
                    let port = UInt16(portInput.trimmingCharacters(in: .whitespacesAndNewlines))
                    vm.simulateRule(
                        urlOrDomain: urlInput,
                        ip: ipInput.isEmpty ? nil : ipInput,
                        port: port
                    )
                } label: {
                    Label("模拟匹配并追踪决策链", systemImage: "play.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(urlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && ipInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            if let rep = vm.simulationReport {
                Section("完整决策链") {
                    chainStep(step: "1", title: "嗅探目标", value: "\(rep.host.isEmpty ? ipInput : rep.host):\(rep.port)", color: .blue)
                    chainStep(step: "2", title: "规则来源", value: rep.matchedSource, color: .purple)
                    chainStep(
                        step: "3",
                        title: "命中规则（共评估 \(rep.evaluatedCount) 条）",
                        value: rep.matchedRule,
                        color: .orange
                    )
                    chainStep(
                        step: "4",
                        title: "最终动作 → 出口节点",
                        value: "\(rep.finalAction) → \(rep.resolvedNode)",
                        color: actionColor(rep.finalAction)
                    )
                }

                if !rep.skippedSample.isEmpty {
                    Section {
                        DisclosureGroup(
                            "展开查看之前跳过的规则（前 \(rep.skippedSample.count) 条）",
                            isExpanded: $showSkippedRules
                        ) {
                            ForEach(rep.skippedSample, id: \.self) { line in
                                Text(line)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - 2. Rule Health Audit

    private var auditView: some View {
        List {
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        if let rep = vm.auditReport {
                            Text(rep.issueCount == 0 ? "规则非常健康" : "发现 \(rep.issueCount) 个潜在问题")
                                .font(.headline)
                                .foregroundStyle(rep.issueCount == 0 ? .green : .orange)
                            Text("已扫描 \(rep.totalRules) 条生效规则（检测重复、遮蔽死规则与未知策略）")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("点击右侧按钮开始规则体检")
                                .font(.subheadline)
                        }
                    }
                    Spacer()
                    Button("重新体检") {
                        vm.runRuleAudit()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
                .padding(.vertical, 4)
            }

            if let rep = vm.auditReport, !rep.issues.isEmpty {
                Section("问题详情（\(rep.issues.count)）") {
                    ForEach(Array(rep.issues.enumerated()), id: \.offset) { _, issue in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(issueBadge(issue.kind))
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(issue.severity == "error" ? .red : .orange)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background((issue.severity == "error" ? Color.red : Color.orange).opacity(0.14))
                                    .clipShape(Capsule())
                                Text(issue.ruleIndex == UInt32.max ? "策略组" : "第 #\(issue.ruleIndex + 1) 条")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Text(issue.ruleText)
                                .font(.caption.monospaced())
                            Text(issue.reason)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
    }

    // MARK: - 3. Multi-Format Exporter

    private var exportView: some View {
        List {
            Section {
                Picker("导出目标格式", selection: $exportFormat) {
                    Text("Surge / SR (.conf)").tag("surge")
                    Text("Clash / mihomo (.yaml)").tag("clash")
                    Text("sing-box (.json)").tag("singbox")
                }
                .pickerStyle(.segmented)
                .onChange(of: exportFormat) { _ in
                    exportedText = vm.exportConfigFormat(exportFormat) ?? ""
                }

                HStack(spacing: 12) {
                    Button {
                        exportedText = vm.exportConfigFormat(exportFormat) ?? ""
                        #if os(iOS)
                        if !exportedText.isEmpty {
                            UIPasteboard.general.string = exportedText
                            copiedHint = "已生成并复制 \(exportFormat.uppercased()) 格式配置"
                        }
                        #endif
                    } label: {
                        Label("生成并复制", systemImage: "doc.on.doc")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)

                    if !exportedText.isEmpty {
                        ShareLink(item: exportedText) {
                            Label("分享", systemImage: "square.and.arrow.up")
                        }
                        .buttonStyle(.bordered)
                    }
                }
            } header: {
                Text("无锁定跨生态导出")
            } footer: {
                Text("随时将 BombX 的节点、策略组与分流规则一键导出为 Surge、Clash 或 sing-box 格式。")
            }

            if let hint = copiedHint {
                Section {
                    Label(hint, systemImage: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }

            if !exportedText.isEmpty {
                Section("导出预览") {
                    Text(exportedText)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
        }
        .onAppear {
            if exportedText.isEmpty {
                exportedText = vm.exportConfigFormat(exportFormat) ?? ""
            }
        }
    }

    private func chainStep(step: String, title: String, value: String, color: Color) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(step)
                .font(.caption2.bold())
                .foregroundStyle(.white)
                .frame(width: 20, height: 20)
                .background(color)
                .clipShape(Circle())
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.subheadline.monospaced().weight(.medium))
                    .foregroundStyle(.primary)
            }
        }
        .padding(.vertical, 2)
    }

    private func actionColor(_ action: String) -> Color {
        let u = action.uppercased()
        if u == "DIRECT" { return .green }
        if u.hasPrefix("REJECT") { return .red }
        return .blue
    }

    private func issueBadge(_ kind: String) -> String {
        switch kind {
        case "duplicate": return "重复规则"
        case "shadowed": return "遮蔽死规则"
        case "dead_after_final": return "FINAL 后死规则"
        case "unknown_target": return "未知策略"
        case "approximate_match": return "近似匹配"
        case "empty_group": return "空策略组"
        case "missing_member": return "成员不存在"
        case "group_cycle": return "策略组循环"
        default: return kind
        }
    }
}

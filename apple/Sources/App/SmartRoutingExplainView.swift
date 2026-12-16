import SwiftUI

/// PRD Phase P2: Explainable Smart Routing & Per-Domain Node Pinning.
struct SmartRoutingExplainView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var domainInput: String = "claude.ai"
    @State private var toastMessage: String? = nil

    private let quickDomains = ["claude.ai", "chatgpt.com", "netflix.com", "github.com", "youtube.com", "x.com"]

    var body: some View {
        List {
            Section {
                HStack {
                    TextField("输入目标站点（如 claude.ai）", text: $domainInput)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                    Button("分析") {
                        vm.explainSmartRoute(domain: domainInput)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(quickDomains, id: \.self) { host in
                            Button(host) {
                                domainInput = host
                                vm.explainSmartRoute(domain: host)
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
            } header: {
                Text("目标站点诊断")
            } footer: {
                Text("输入任意站点，查看智能路由为什么选择该节点，并可一键为该站点固定专属出口节点。")
            }

            if let toast = toastMessage {
                Section {
                    Label(toast, systemImage: "checkmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(.green)
                }
            }

            if let exp = vm.routeExplanation {
                Section("智能决策解释") {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Label(exp.recommendedNode, systemImage: exp.pinnedNode != nil ? "pin.fill" : "sparkles")
                                .font(.headline)
                                .foregroundStyle(exp.pinnedNode != nil ? .orange : .accentColor)
                            Spacer()
                            if let ms = exp.latencyMs {
                                Text("\(ms) ms")
                                    .font(.caption.monospacedDigit().bold())
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(latencyColor(ms).opacity(0.15))
                                    .foregroundStyle(latencyColor(ms))
                                    .clipShape(Capsule())
                            }
                        }

                        Text(exp.reason)
                            .font(.subheadline)
                            .foregroundStyle(.primary)

                        HStack(spacing: 6) {
                            Image(systemName: "arrow.triangle.branch")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Text("规则匹配：\(exp.matchedRuleSummary)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        if let pinned = exp.pinnedNode {
                            Button(role: .destructive) {
                                vm.unpinDomainNode(domain: exp.domain)
                                toastMessage = "已取消「\(exp.domain)」的固定节点（\(pinned)）"
                            } label: {
                                Label("取消站点固定（恢复自动选优）", systemImage: "pin.slash")
                                    .font(.caption)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    .padding(.vertical, 4)
                }

                if !exp.candidates.isEmpty {
                    Section("候选节点评分排行（点击固定）") {
                        ForEach(exp.candidates, id: \.nodeId) { cand in
                            HStack(spacing: 10) {
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(cand.nodeName)
                                            .font(.subheadline.weight(.medium))
                                            .lineLimit(1)
                                        Text(cand.status)
                                            .font(.caption2.bold())
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(statusColor(cand.status).opacity(0.15))
                                            .foregroundStyle(statusColor(cand.status))
                                            .clipShape(Capsule())
                                    }
                                    Text("综合评分 \(cand.score)/100 · \(cand.summary)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if exp.pinnedNode == cand.nodeName {
                                    Image(systemName: "pin.fill")
                                        .foregroundStyle(.orange)
                                } else {
                                    Button("固定") {
                                        vm.pinDomainNode(domain: exp.domain, nodeName: cand.nodeName)
                                        toastMessage = "已将「\(exp.domain)」固定至「\(cand.nodeName)」并实时生效"
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                        }
                    }
                }
            }

            Section("已固定站点列表（\(vm.domainPins.count)）") {
                if vm.domainPins.isEmpty {
                    Text("暂无站点固定规则。在上方分析任意站点后，点击「固定」即可为该站点绑定专属节点。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(vm.domainPins, id: \.domain) { pin in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(pin.domain).font(.body.weight(.medium))
                                Text("专属节点：\(pin.nodeName)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("分析") {
                                domainInput = pin.domain
                                vm.explainSmartRoute(domain: pin.domain)
                            }
                            .font(.caption)
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                            Button(role: .destructive) {
                                vm.unpinDomainNode(domain: pin.domain)
                                toastMessage = "已移除「\(pin.domain)」固定规则"
                            } label: {
                                Label("移除", systemImage: "pin.slash")
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("智能路由解释")
        .onAppear {
            vm.refreshDomainPins()
            if vm.routeExplanation == nil {
                vm.explainSmartRoute(domain: domainInput)
            }
        }
    }

    private func latencyColor(_ ms: UInt32) -> Color {
        if ms <= 80 { return .green }
        if ms <= 180 { return .orange }
        return .red
    }

    private func statusColor(_ status: String) -> Color {
        switch status {
        case "已固定": return .orange
        case "极速": return .green
        case "流畅": return .blue
        case "较慢": return .red
        default: return .secondary
        }
    }
}

import SwiftUI
import AetherKit

/// Latest update of one subscription (M4.11): what changed, what was skipped.
struct SubscriptionReportView: View {
    let report: SubscriptionUpdateReport?
    let fallbackName: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                if let report {
                    if report.pendingUpdateId != nil {
                        Section {
                            Label("这次更新会影响受保护的服务，已暂缓，没有生效。", systemImage: "exclamationmark.shield")
                                .foregroundStyle(.orange)
                        } footer: {
                            Text("到「设置 → 更新护栏 → 待处理更新」查看预览，选择放弃或仍然应用。下面是这次更新带来的节点变化。")
                        }
                    }
                    Section {
                        LabeledContent("时间", value: Self.format(report.updatedAtMs))
                        if let error = report.error {
                            Label(error, systemImage: "exclamationmark.triangle")
                                .foregroundStyle(.red)
                                .font(.footnote)
                        } else {
                            LabeledContent("节点", value: "\(report.nodeCount)")
                        }
                    } footer: {
                        if report.error != nil {
                            Text("更新失败，继续使用上次的节点。")
                        }
                    }

                    if report.error == nil {
                        Section("变化") {
                            LabeledContent("新增", value: "\(report.addedTotal)")
                            LabeledContent("移除", value: "\(report.removedTotal)")
                            LabeledContent("跳过重复节点", value: "\(report.duplicatesSkipped)")
                            LabeledContent("被过滤 / 截断", value: "\(report.filteredOut)")
                            LabeledContent("同名改名", value: "\(report.renamedDuplicates)")
                        }
                        nameSection("新增节点", report.addedNodes, total: report.addedTotal)
                        nameSection("移除节点", report.removedNodes, total: report.removedTotal)
                        if !report.warnings.isEmpty {
                            Section("跳过 / 不支持（\(report.warnings.count)）") {
                                ForEach(Array(report.warnings.enumerated()), id: \.offset) { _, w in
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(w.rawName ?? "\(String(describing: w.scope)) #\(w.index + 1)")
                                            .font(.footnote.weight(.semibold))
                                        Text(w.detail)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }
                } else {
                    Text("还没有更新记录。从链接添加或更新一次订阅后会生成报告。")
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle(report?.name ?? fallbackName)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }

    @ViewBuilder
    private func nameSection(_ title: String, _ names: [String], total: UInt32) -> some View {
        if !names.isEmpty {
            Section {
                ForEach(names, id: \.self) { Text($0).font(.footnote) }
            } header: {
                Text(title)
            } footer: {
                if total > UInt32(names.count) {
                    Text("只列出前 \(names.count) 个，共 \(total) 个。")
                }
            }
        }
    }

    private static func format(_ ms: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000)
        return date.formatted(date: .abbreviated, time: .shortened)
    }
}

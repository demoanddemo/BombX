import SwiftUI
import AetherKit

/// Decision chain of one connection (rule debugger, M4.8): host source, DNS,
/// matched rule (rules skipped before it can be expanded), policy groups,
/// node, timings, and whether the simulator agrees. All text comes from the
/// Rust facade; this view only lays it out.
struct ConnectionTraceSections: View {
    @ObservedObject var vm: AetherViewModel
    let connId: UInt64

    var body: some View {
        Group {
            if let trace = vm.connectionTrace, trace.connection.connId == connId {
                Section("决策链") {
                    ForEach(Array(trace.steps.enumerated()), id: \.offset) { _, step in
                        TraceStepRow(step: step)
                    }
                }
                if trace.skippedTotal > 0 {
                    Section {
                        DisclosureGroup("命中前跳过的 \(trace.skippedTotal) 条规则") {
                            ForEach(trace.skippedRules, id: \.self) { line in
                                Text(line)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            if trace.skippedTotal > UInt32(trace.skippedRules.count) {
                                Text("…以及另外 \(trace.skippedTotal - UInt32(trace.skippedRules.count)) 条")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                Section("与模拟器对比") {
                    Label(trace.simulatorNote, systemImage: simulatorIcon(trace.simulatorAgrees))
                        .foregroundStyle(simulatorColor(trace.simulatorAgrees))
                        .font(.callout)
                }
            } else if let error = vm.connectionTraceError {
                Section("决策链") {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                        .font(.callout)
                }
            } else {
                Section("决策链") {
                    ProgressView()
                }
            }
        }
        .onAppear { vm.loadConnectionTrace(connId: connId) }
    }

    private func simulatorIcon(_ agrees: Bool?) -> String {
        switch agrees {
        case .some(true): return "checkmark.seal"
        case .some(false): return "xmark.octagon"
        case .none: return "questionmark.circle"
        }
    }

    private func simulatorColor(_ agrees: Bool?) -> Color {
        switch agrees {
        case .some(true): return .green
        case .some(false): return .red
        case .none: return .secondary
        }
    }
}

private struct TraceStepRow: View {
    let step: TraceStep

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .foregroundStyle(step.stage == .rule ? Color.accentColor : Color.secondary)
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(step.title)
                        .font(step.stage == .rule ? .callout.weight(.semibold) : .callout)
                    Spacer()
                    if let ms = step.elapsedMs {
                        Text("\(ms) ms")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                Text(step.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
        .listRowBackground(step.stage == .rule ? Color.accentColor.opacity(0.08) : nil)
    }

    private var icon: String {
        switch step.stage {
        case .hostSource: return "globe"
        case .dns: return "magnifyingglass"
        case .routeOverride: return "arrow.triangle.branch"
        case .rule: return "list.number"
        case .policyGroup: return "square.stack.3d.up"
        case .node: return "server.rack"
        case .outcome: return "flag.checkered"
        case .mitm: return "lock.open"
        }
    }
}

import SwiftUI
import AetherKit

/// Track 1: Daily experience — connect toggle, health badge, scenario switcher,
/// real-time speed sparkline, and compliant empty-state profile import.
struct HomeDashboardView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var showImportSheet = false
    @State private var rawProfileText = ""

    var body: some View {
        NavigationStack {
            List {
                // Hero Connection & Health Badge
                Section {
                    HStack(spacing: 16) {
                        Button(action: { vm.toggleTunnel() }) {
                            Image(systemName: vm.isConnected ? "power.circle.fill" : "power.circle")
                                .font(.system(size: 44))
                                .foregroundStyle(vm.isConnected ? .green : .secondary)
                        }
                        .buttonStyle(.plain)

                        VStack(alignment: .leading, spacing: 4) {
                            Text(vm.statusText)
                                .font(.headline)
                            if let tick = vm.latestTick {
                                Text("↓ \(formatBps(tick.downloadBps))  ↑ \(formatBps(tick.uploadBps))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                Text(vm.nodes.isEmpty ? "No profile imported" : "\(vm.nodes.count) endpoints ready")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Spacer()

                        HealthScoreBadge(score: vm.latestTick?.activeGroupScore ?? 0)
                    }
                    .padding(.vertical, 4)

                    if !vm.downloadHistory.isEmpty {
                        SpeedSparkline(samples: vm.downloadHistory)
                            .frame(height: 44)
                    }
                }

                // Empty-state compliant onboarding (SPEC §6.1: zero bundled nodes)
                if vm.nodes.isEmpty {
                    Section("Get Started") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Import your own private network configuration (URI list, Clash YAML, sing-box JSON, SIP008, or Shadowrocket .conf).")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Button("Import Configuration") {
                                showImportSheet = true
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        .padding(.vertical, 4)
                    }
                }

                // Policy Groups / Scenario Switcher
                if !vm.groups.isEmpty {
                    Section("Policy Groups") {
                        ForEach(vm.groups, id: \.id) { group in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(group.name).font(.headline)
                                    Spacer()
                                    Text("\(group.strategy)")
                                        .font(.caption2)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(.thinMaterial)
                                        .clipShape(Capsule())
                                }
                                ScrollView(.horizontal, showsIndicators: false) {
                                    HStack(spacing: 8) {
                                        ForEach(group.memberIds, id: \.self) { member in
                                            let selected = group.activeNodeId == member
                                            Button(member) {
                                                vm.selectNode(groupId: group.id, nodeId: member)
                                            }
                                            .buttonStyle(.bordered)
                                            .tint(selected ? .accentColor : .secondary)
                                        }
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                if let warning = vm.memoryWarning {
                    Section {
                        Label(warning, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                    }
                }

                if let err = vm.lastError {
                    Section {
                        Label(err, systemImage: "xmark.octagon.fill")
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle(AetherSharedConstants.appName)
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    Button {
                        vm.triggerHealthProbe()
                    } label: {
                        Image(systemName: "waveform.path.ecg")
                    }
                }
                ToolbarItem(placement: .automatic) {
                    Button {
                        showImportSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .sheet(isPresented: $showImportSheet) {
                NavigationStack {
                    VStack(spacing: 12) {
                        TextEditor(text: $rawProfileText)
                            .font(.system(.footnote, design: .monospaced))
                            .border(.secondary.opacity(0.3))
                            .padding()
                    }
                    .navigationTitle("Import Configuration")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { showImportSheet = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Import") {
                                vm.importSubscription(rawContent: rawProfileText, sourceUrl: nil)
                                rawProfileText = ""
                                showImportSheet = false
                            }
                            .disabled(rawProfileText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }
                }
            }
        }
    }

    private func formatBps(_ bps: UInt64) -> String {
        if bps >= 1_000_000 {
            return String(format: "%.1f MB/s", Double(bps) / 1_000_000.0)
        } else if bps >= 1_000 {
            return String(format: "%.1f KB/s", Double(bps) / 1_000.0)
        }
        return "\(bps) B/s"
    }
}

private struct HealthScoreBadge: View {
    let score: UInt8

    var body: some View {
        let color: Color = score >= 80 ? .green : (score >= 50 ? .orange : .secondary)
        VStack(spacing: 2) {
            Text("\(score)")
                .font(.title3.bold())
                .foregroundStyle(color)
            Text("Health")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(color.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }
}

private struct SpeedSparkline: View {
    let samples: [UInt64]

    var body: some View {
        GeometryReader { geo in
            let maxVal = max(Double(samples.max() ?? 1), 1.0)
            Path { path in
                for (idx, val) in samples.enumerated() {
                    let x = geo.size.width * CGFloat(idx) / CGFloat(max(samples.count - 1, 1))
                    let y = geo.size.height * (1.0 - CGFloat(Double(val) / maxVal))
                    if idx == 0 {
                        path.move(to: CGPoint(x: x, y: y))
                    } else {
                        path.addLine(to: CGPoint(x: x, y: y))
                    }
                }
            }
            .stroke(Color.accentColor, lineWidth: 2)
        }
    }
}

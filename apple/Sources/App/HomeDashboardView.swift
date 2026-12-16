import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#endif

/// Track 1: Daily experience — connect toggle, Rule/Global/Direct switcher,
/// subscription URL manager with traffic/expiry, batch latency probe, QR scan,
/// manual single-node URI import, and compliant empty-state onboarding.
struct HomeDashboardView: View {
    @ObservedObject var vm: AetherViewModel

    @State private var showQRScanner = false
    @State private var showAddNode = false
    @State private var sortNodesByRtt = false

    private var displayedNodes: [NodeView] {
        if sortNodesByRtt {
            return vm.nodes.sorted { a, b in
                let ra = a.rttMs ?? UInt32.max
                let rb = b.rttMs ?? UInt32.max
                if ra != rb { return ra < rb }
                return a.name < b.name
            }
        }
        return vm.nodes
    }

    var body: some View {
        NavigationStack {
            List {
                // Hero Connection, Routing Mode & Health Badge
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

                    // Rule / Global / Direct segmented switcher
                    Picker(
                        "Routing Mode",
                        selection: Binding(
                            get: { vm.routingMode },
                            set: { vm.setRoutingMode($0) }
                        )
                    ) {
                        Text("Rule").tag(RoutingMode.rule)
                        Text("Global").tag(RoutingMode.global)
                        Text("Direct").tag(RoutingMode.direct)
                    }
                    .pickerStyle(.segmented)

                    if !vm.downloadHistory.isEmpty {
                        SpeedSparkline(samples: vm.downloadHistory)
                            .frame(height: 44)
                    }
                }

                // Empty-state compliant onboarding (SPEC §6.1: zero bundled nodes)
                if vm.nodes.isEmpty && vm.subscriptions.isEmpty {
                    Section("Get Started") {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Import your own private network configuration via Subscription URL, QR code, or raw text (URI list, Clash YAML, sing-box JSON, SIP008, Shadowrocket .conf).")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 10) {
                                Button {
                                    showAddNode = true
                                } label: {
                                    Label("添加节点 / 订阅", systemImage: "plus.circle.fill")
                                }
                                .buttonStyle(.borderedProminent)

                                #if os(iOS)
                                Button {
                                    showQRScanner = true
                                } label: {
                                    Label("扫描二维码", systemImage: "qrcode.viewfinder")
                                }
                                .buttonStyle(.bordered)
                                #endif
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                // Subscriptions section (URL refresh, traffic quota & expiry)
                if !vm.subscriptions.isEmpty {
                    Section {
                        ForEach(vm.subscriptions, id: \.profileId) { sub in
                            SubscriptionRow(
                                sub: sub,
                                isBusy: vm.isBusy,
                                onRefresh: { vm.refreshSubscription(profileId: sub.profileId) }
                            )
                            .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                Button(role: .destructive) {
                                    vm.deleteSubscription(profileId: sub.profileId)
                                } label: {
                                    Label("Delete", systemImage: "trash")
                                }
                            }
                        }
                    } header: {
                        HStack {
                            Text("Subscriptions")
                            Spacer()
                            if vm.isBusy {
                                ProgressView().controlSize(.mini)
                            }
                        }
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

                // Nodes list with tap-to-select, batch latency probe & sort
                if !vm.nodes.isEmpty {
                    Section {
                        ForEach(displayedNodes, id: \.id) { node in
                            let isSelected = vm.activeNodeId == node.id
                            Button {
                                vm.selectNode(groupId: vm.defaultGroupId, nodeId: node.id)
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(isSelected ? Color.accentColor : Color.secondary.opacity(0.4))
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(node.name)
                                            .font(.subheadline.weight(isSelected ? .semibold : .regular))
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text("\(node.`protocol`) • \(node.server):\(node.port)")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    RttBadge(rttMs: node.rttMs)
                                }
                                .contentShape(Rectangle())
                                .padding(.vertical, 2)
                            }
                            .buttonStyle(.plain)
                        }
                    } header: {
                        HStack(spacing: 12) {
                            Text("Nodes (\(vm.nodes.count))")
                            Spacer()
                            Button {
                                sortNodesByRtt.toggle()
                            } label: {
                                Label(
                                    sortNodesByRtt ? "Sorted" : "Sort",
                                    systemImage: "arrow.up.arrow.down"
                                )
                                .font(.caption)
                            }
                            Button {
                                vm.probeAllNodes()
                            } label: {
                                if vm.isProbing {
                                    ProgressView().controlSize(.mini)
                                } else {
                                    Label("Test Latency", systemImage: "bolt.horizontal")
                                        .font(.caption)
                                }
                            }
                            .disabled(vm.isProbing)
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
                #if os(iOS)
                ToolbarItem(placement: .automatic) {
                    Button {
                        showQRScanner = true
                    } label: {
                        Image(systemName: "qrcode.viewfinder")
                    }
                }
                #endif
                ToolbarItem(placement: .automatic) {
                    Button {
                        showAddNode = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .navigationDestination(isPresented: $showAddNode) {
                AddNodeView(vm: vm)
            }
            .sheet(isPresented: $showQRScanner) {
                QRCodeScannerView { payload in
                    vm.handleScannedPayload(payload)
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

private struct SubscriptionRow: View {
    let sub: SubscriptionView
    let isBusy: Bool
    let onRefresh: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(sub.name)
                        .font(.subheadline.weight(.semibold))
                    Text("\(sub.nodeCount) nodes")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if sub.sourceUrl != nil {
                    Button(action: onRefresh) {
                        Image(systemName: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isBusy)
                }
            }

            if let total = sub.totalBytes, total > 0 {
                let used = (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0)
                let fraction = min(Double(used) / Double(total), 1.0)
                ProgressView(value: fraction)
                    .tint(fraction > 0.9 ? .red : .accentColor)
                HStack {
                    Text("\(formatBytes(used)) / \(formatBytes(total))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if let exp = sub.expireUnix, exp > 0 {
                        let date = Date(timeIntervalSince1970: TimeInterval(exp))
                        Text("Exp \(date, style: .date)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .padding(.vertical, 2)
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        let gb = Double(bytes) / 1_073_741_824.0
        if gb >= 1.0 {
            return String(format: "%.2f GB", gb)
        }
        let mb = Double(bytes) / 1_048_576.0
        return String(format: "%.1f MB", mb)
    }
}

private struct RttBadge: View {
    let rttMs: UInt32?

    var body: some View {
        if let ms = rttMs {
            let color: Color = ms < 150 ? .green : (ms < 400 ? .orange : .red)
            Text("\(ms) ms")
                .font(.caption2.monospacedDigit().weight(.semibold))
                .foregroundStyle(color)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(color.opacity(0.14))
                .clipShape(Capsule())
        } else {
            Text("--")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(.secondary.opacity(0.1))
                .clipShape(Capsule())
        }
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

import SwiftUI

/// Track 2: Visual `detour` chain orchestration & redacted diagnostics export.
struct DetourAndDiagnosticsView: View {
    @ObservedObject var vm: AetherViewModel

    var body: some View {
        NavigationStack {
            List {
                Section("Chained Proxy (Detour)") {
                    if vm.nodes.isEmpty {
                        Text("Import a configuration first to configure detour chains.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(vm.nodes, id: \.id) { node in
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(node.name).font(.headline)
                                    Text("\(String(describing: node.`protocol`)) • \(node.server):\(node.port)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Menu(node.detourNodeId ?? "Direct") {
                                    Button("None (Direct)") {
                                        vm.setDetour(nodeId: node.id, detourNodeId: nil)
                                    }
                                    ForEach(vm.nodes.filter { $0.id != node.id }, id: \.id) { upstream in
                                        Button("via \(upstream.name)") {
                                            vm.setDetour(nodeId: node.id, detourNodeId: upstream.id)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                Section("Redacted Diagnostics") {
                    Button("Generate Redacted Diagnostics") {
                        vm.exportDiagnostics()
                    }
                    if let diag = vm.diagnosticsText {
                        Text(diag)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }
            .navigationTitle("Routing & Diagnostics")
        }
    }
}

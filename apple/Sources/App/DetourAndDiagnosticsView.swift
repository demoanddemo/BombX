import SwiftUI
#if os(iOS)
import UIKit
#endif

/// Track 2: Visual `detour` chain orchestration, E2EE encrypted sync, & redacted diagnostics export.
struct DetourAndDiagnosticsView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var syncPassphrase = ""
    @State private var syncPayload = ""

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

                Section("E2EE Encrypted Backup & Sync") {
                    SecureField("Sync Passphrase (min 4 chars)", text: $syncPassphrase)
                    HStack(spacing: 12) {
                        Button("Export & Copy") {
                            if let blob = vm.exportEncryptedBackup(passphrase: syncPassphrase) {
                                syncPayload = blob
                                #if os(iOS)
                                UIPasteboard.general.string = blob
                                #endif
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(syncPassphrase.count < 4)

                        Button("Restore") {
                            vm.importEncryptedBackup(passphrase: syncPassphrase, payload: syncPayload)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(syncPassphrase.count < 4 || syncPayload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                    TextField("Encrypted backup payload (paste here to restore)", text: $syncPayload)
                        .font(.system(.caption2, design: .monospaced))
                    if let msg = vm.backupMessage {
                        Text(msg)
                            .font(.caption)
                            .foregroundStyle(.green)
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

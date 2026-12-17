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

                Section {
                    Picker(
                        "接管方式",
                        selection: Binding(
                            get: { vm.takeoverMode },
                            set: { vm.setTakeoverMode($0) }
                        )
                    ) {
                        Text("TUN（接管全部流量）").tag(TakeoverMode.tun)
                        Text("系统代理（HTTP / HTTPS）").tag(TakeoverMode.systemProxy)
                    }
                } header: {
                    Text("接管方式")
                } footer: {
                    Text(vm.takeoverMode == .systemProxy
                        ? "连接后系统 HTTP / HTTPS 代理指向 127.0.0.1:\(vm.localProxyConfig.port)，不接管其他流量；断开后系统自动撤销。下次连接生效。"
                        : "所有 IP 流量进入隧道，按规则分流。下次连接生效。")
                }

                Section("Local HTTP / SOCKS5 Proxy (LAN Share)") {
                    Toggle(
                        "Enable Mixed Proxy (HTTP + SOCKS5)",
                        isOn: Binding(
                            get: { vm.localProxyConfig.enabled },
                            set: {
                                vm.updateLocalProxyConfig(
                                    enabled: $0,
                                    port: vm.localProxyConfig.port,
                                    allowLan: vm.localProxyConfig.allowLan
                                )
                            }
                        )
                    )
                    if vm.localProxyConfig.enabled {
                        Toggle(
                            "Allow LAN Connections (0.0.0.0)",
                            isOn: Binding(
                                get: { vm.localProxyConfig.allowLan },
                                set: {
                                    vm.updateLocalProxyConfig(
                                        enabled: vm.localProxyConfig.enabled,
                                        port: vm.localProxyConfig.port,
                                        allowLan: $0
                                    )
                                }
                            )
                        )
                        HStack {
                            Text("Listen Port")
                            Spacer()
                            Text("\(vm.localProxyConfig.allowLan ? "0.0.0.0" : "127.0.0.1"):\(vm.localProxyConfig.port)")
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Text("Takes effect next time you connect the VPN tunnel.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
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

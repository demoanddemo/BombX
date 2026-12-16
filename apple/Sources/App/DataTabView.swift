import SwiftUI
import UniformTypeIdentifiers
import AetherKit
#if os(iOS)
import UIKit
#endif

/// Shadowrocket-style "数据" tab (matching Screenshots 5 & 7):
/// - iCloud / E2EE encrypted backup & restore
/// - Logs: Auto-delete policy, Proxy logs (Inspector), DNS logs & lookup
/// - Server Nodes batch management: Overwrite existing, Auto-rename, Import, Export, Delete All
/// - Traffic Statistics (session + 7-day history).
struct DataTabView: View {
    @ObservedObject var vm: AetherViewModel

    @AppStorage("log_auto_delete") private var logAutoDelete: Int = 0 // 0=Off, 1=1d, 7=7d, 30=30d
    @AppStorage("import_overwrite_existing") private var overwriteExisting: Bool = false
    @AppStorage("import_auto_rename") private var autoRename: Bool = false

    @State private var showImportNodesSheet = false
    @State private var importNodesText = ""
    @State private var showExportSheet = false
    @State private var exportedUris = ""
    @State private var showDeleteAllConfirm = false
    @State private var showFileImporter = false

    var body: some View {
        NavigationStack {
            List {
                // 1. iCloud / E2EE Encrypted Backup
                Section {
                    NavigationLink {
                        ICloudBackupSubView(vm: vm)
                    } label: {
                        Label("iCloud / 加密备份", systemImage: "icloud")
                    }
                } footer: {
                    Text("使用端到端加密（XChaCha20-Poly1305）备份和恢复配置、节点与自定义规则。")
                }

                // 2. Logs (Auto-delete, Proxy, DNS)
                Section("日志") {
                    Picker(selection: $logAutoDelete) {
                        Text("关闭").tag(0)
                        Text("1 天").tag(1)
                        Text("7 天").tag(7)
                        Text("30 天").tag(30)
                    } label: {
                        Label("自动删除", systemImage: "clock.arrow.circlepath")
                    }

                    NavigationLink {
                        InspectorView(vm: vm)
                    } label: {
                        HStack {
                            Label("代理", systemImage: "square.stack.3d.up")
                            Spacer()
                            if !vm.recentConnections.isEmpty {
                                Text("\(vm.recentConnections.count)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    NavigationLink {
                        DnsLogSubView(vm: vm)
                    } label: {
                        Label("DNS", systemImage: "flag")
                    }
                }

                // 3. Server Nodes Batch Management
                Section("服务器节点") {
                    Toggle(isOn: $overwriteExisting) {
                        Label("覆盖现有", systemImage: "square.on.square")
                    }
                    Toggle(isOn: $autoRename) {
                        Label("自动重命名", systemImage: "doc.badge.plus")
                    }
                    Menu {
                        Button {
                            showImportNodesSheet = true
                        } label: {
                            Label("粘贴节点 URI / 列表", systemImage: "doc.on.clipboard")
                        }
                        Button {
                            showFileImporter = true
                        } label: {
                            Label("从文件导入节点", systemImage: "folder")
                        }
                    } label: {
                        Label("导入节点...", systemImage: "arrow.down.left.circle")
                            .foregroundStyle(.primary)
                    }

                    Button {
                        exportedUris = vm.exportAllNodesUris()
                        #if os(iOS)
                        if !exportedUris.isEmpty {
                            UIPasteboard.general.string = exportedUris
                        }
                        #endif
                        showExportSheet = true
                    } label: {
                        Label("导出节点 (\(vm.nodes.count))", systemImage: "arrowshape.turn.up.right")
                            .foregroundStyle(.primary)
                    }

                    Button(role: .destructive) {
                        showDeleteAllConfirm = true
                    } label: {
                        Label("删除所有节点", systemImage: "trash")
                    }
                }

                // 4. Statistics
                Section("统计") {
                    NavigationLink {
                        TrafficStatsSubView(vm: vm)
                    } label: {
                        Label("统计", systemImage: "waveform.path.ecg")
                    }
                }

                if let msg = vm.backupMessage {
                    Section {
                        Text(msg)
                            .font(.caption)
                            .foregroundStyle(.green)
                    }
                }
            }
            .navigationTitle("数据")
            .alert("删除所有节点", isPresented: $showDeleteAllConfirm) {
                Button("取消", role: .cancel) {}
                Button("全部删除", role: .destructive) {
                    vm.deleteAllNodes()
                }
            } message: {
                Text("将清空当前配置中的所有服务器节点，此操作不可撤销。")
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.plainText, .yaml, .json, .data],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let url = urls.first {
                    let granted = url.startAccessingSecurityScopedResource()
                    defer { if granted { url.stopAccessingSecurityScopedResource() } }
                    if let text = try? String(contentsOf: url, encoding: .utf8) {
                        vm.importNodesBatch(
                            rawContent: text,
                            overwriteExisting: overwriteExisting,
                            autoRename: autoRename
                        )
                    }
                }
            }
            .sheet(isPresented: $showImportNodesSheet) {
                NavigationStack {
                    VStack(spacing: 8) {
                        TextEditor(text: $importNodesText)
                            .font(.system(.footnote, design: .monospaced))
                            .border(.secondary.opacity(0.3))
                            .padding()
                    }
                    .navigationTitle("导入节点")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("取消") { showImportNodesSheet = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("导入") {
                                vm.importNodesBatch(
                                    rawContent: importNodesText,
                                    overwriteExisting: overwriteExisting,
                                    autoRename: autoRename
                                )
                                importNodesText = ""
                                showImportNodesSheet = false
                            }
                            .disabled(importNodesText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }
                }
            }
            .sheet(isPresented: $showExportSheet) {
                NavigationStack {
                    ScrollView {
                        Text(exportedUris.isEmpty ? "当前没有可导出的节点。" : exportedUris)
                            .font(.system(.caption, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding()
                            .textSelection(.enabled)
                    }
                    .navigationTitle("导出节点")
                    .toolbar {
                        #if os(iOS)
                        ToolbarItem(placement: .automatic) {
                            Button("复制全部") {
                                UIPasteboard.general.string = exportedUris
                            }
                            .disabled(exportedUris.isEmpty)
                        }
                        #endif
                        ToolbarItem(placement: .confirmationAction) {
                            Button("完成") { showExportSheet = false }
                        }
                    }
                }
            }
        }
    }
}

private struct ICloudBackupSubView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var passphrase = ""
    @State private var payload = ""
    @State private var showImportFile = false

    var body: some View {
        List {
            Section("零知识加密口令") {
                SecureField("输入加密口令（至少 4 位）", text: $passphrase)
            }

            Section("备份与恢复") {
                Button("生成加密备份并复制") {
                    if let blob = vm.exportEncryptedBackup(passphrase: passphrase) {
                        payload = blob
                        #if os(iOS)
                        UIPasteboard.general.string = blob
                        #endif
                    }
                }
                .disabled(passphrase.count < 4)

                Button("从 iCloud / 文件导入加密备份") {
                    showImportFile = true
                }
                .disabled(passphrase.count < 4)

                TextField("或粘贴加密备份文本后点恢复", text: $payload)
                    .font(.system(.caption2, design: .monospaced))

                Button("恢复备份") {
                    vm.importEncryptedBackup(passphrase: passphrase, payload: payload)
                }
                .disabled(passphrase.count < 4 || payload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            if let msg = vm.backupMessage {
                Section {
                    Text(msg).font(.caption).foregroundStyle(.green)
                }
            }
        }
        .navigationTitle("iCloud / 加密备份")
        .fileImporter(
            isPresented: $showImportFile,
            allowedContentTypes: [.plainText, .data],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let url = urls.first {
                let granted = url.startAccessingSecurityScopedResource()
                defer { if granted { url.stopAccessingSecurityScopedResource() } }
                if let text = try? String(contentsOf: url, encoding: .utf8) {
                    vm.importEncryptedBackup(passphrase: passphrase, payload: text)
                }
            }
        }
    }
}

private struct DnsLogSubView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var domain = "x.com"
    @State private var server = "223.5.5.5:53"

    var body: some View {
        List {
            Section("DNS 查询诊断") {
                HStack {
                    TextField("域名", text: $domain)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                    Button("查询") {
                        vm.runDnsLookup(domain: domain, server: server)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(vm.isBusy || domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                Picker("DNS 服务器", selection: $server) {
                    Text("AliDNS (223.5.5.5)").tag("223.5.5.5:53")
                    Text("Cloudflare (1.1.1.1)").tag("1.1.1.1:53")
                    Text("Google (8.8.8.8)").tag("8.8.8.8:53")
                }
                if let res = vm.dnsLookupResult {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(res.domain).font(.subheadline.weight(.semibold))
                            Spacer()
                            Text("\(res.elapsedMs) ms").font(.caption).foregroundStyle(.green)
                        }
                        Text(res.ips.isEmpty ? "无 A 记录" : res.ips.joined(separator: ", "))
                            .font(.footnote.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Section("最近解析的域名") {
                let hosts = Array(Set(vm.recentConnections.map(\.host))).sorted()
                if hosts.isEmpty {
                    Text("暂无最近 DNS/连接记录").font(.footnote).foregroundStyle(.secondary)
                } else {
                    ForEach(hosts.prefix(50), id: \.self) { h in
                        Text(h).font(.footnote.monospaced())
                    }
                }
            }
        }
        .navigationTitle("DNS 日志")
    }
}

private struct TrafficStatsSubView: View {
    @ObservedObject var vm: AetherViewModel

    var body: some View {
        List {
            Section("当前会话") {
                if let tick = vm.latestTick {
                    LabeledContent("总下载", value: formatBytes(tick.totalDownloadBytes))
                    LabeledContent("总上传", value: formatBytes(tick.totalUploadBytes))
                    LabeledContent("活跃连接", value: "\(tick.activeConnections)")
                } else {
                    Text("连接 VPN 后将在此实时统计上下行流量。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }

            Section("7 日流量记录") {
                if vm.dailyTraffic.isEmpty {
                    Text("暂无历史日流量记录。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(vm.dailyTraffic, id: \.dayKey) { d in
                        HStack {
                            Text(d.dayKey).font(.footnote.monospaced())
                            Spacer()
                            Text("↓ \(formatBytes(d.downloadBytes))  ↑ \(formatBytes(d.uploadBytes))")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle("统计")
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        if bytes >= 1_073_741_824 {
            return String(format: "%.2f GB", Double(bytes) / 1_073_741_824.0)
        } else if bytes >= 1_048_576 {
            return String(format: "%.1f MB", Double(bytes) / 1_048_576.0)
        } else if bytes >= 1024 {
            return String(format: "%.1f KB", Double(bytes) / 1024.0)
        }
        return "\(bytes) B"
    }
}

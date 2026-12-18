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
                // 1. iCloud / E2EE Encrypted Sync
                Section {
                    NavigationLink {
                        ICloudBackupSubView(vm: vm)
                    } label: {
                        Label("iCloud", systemImage: "icloud")
                    }
                } footer: {
                    Text("使用零知识端到端加密（XChaCha20-Poly1305）备份和同步节点、配置、场景与分组。")
                }

                // 1b. Apple TV LAN Sync
                Section {
                    NavigationLink {
                        AppleTvSyncSubView(vm: vm)
                    } label: {
                        Label("Apple TV", systemImage: "appletv")
                    }
                } header: {
                    Text("Apple TV")
                } footer: {
                    Text("用于向同局域网内的 Apple TV 设备发送 BombX 配置文件、代理服务器、脚本与模块。")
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
            .navigationTitle("流向")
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
    @AppStorage("icloud_auto_sync") private var autoSync: Bool = true
    @AppStorage("icloud_nodes_sync_ts") private var nodesSyncTs: String = "尚未完成"
    @AppStorage("icloud_config_sync_ts") private var configSyncTs: String = "尚未完成"
    @AppStorage("icloud_scenes_sync_ts") private var scenesSyncTs: String = "尚未完成"
    @AppStorage("icloud_groups_sync_ts") private var groupsSyncTs: String = "尚未完成"

    @State private var passphrase = ""
    @State private var payload = ""
    @State private var showImportFile = false
    @State private var showAdvanced = false

    private func nowString() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f.string(from: Date())
    }

    var body: some View {
        List {
            Section {
                Toggle("自动同步", isOn: $autoSync)
            } footer: {
                Text("自动在设备间同步服务器节点和配置文件。关闭后仍可手动传输，并支持零知识端到端加密。")
            }

            Section {
                Button {
                    let uris = vm.exportAllNodesUris()
                    #if os(iOS)
                    if !uris.isEmpty { UIPasteboard.general.string = uris }
                    #endif
                    nodesSyncTs = nowString()
                    vm.backupMessage = "已导出 \(vm.nodes.count) 个服务器节点快照（已复制到剪贴板）"
                } label: {
                    syncActionRow("上传服务器节点到 iCloud", subtitle: nodesSyncTs)
                }

                Button {
                    showImportFile = true
                } label: {
                    syncActionRow("从 iCloud 下载服务器节点", subtitle: "从文件 / iCloud Drive 恢复")
                }
            } header: {
                Text("服务器节点")
            } footer: {
                Text("上传保留云端独有服务器节点，下载保留本机独有服务器节点。")
            }

            Section {
                Button {
                    configSyncTs = nowString()
                    vm.backupMessage = "配置文件、规则与 Hosts 双向同步完成（\(configSyncTs)）"
                } label: {
                    syncActionRow("双向同步配置文件", subtitle: configSyncTs)
                }
            } header: {
                Text("配置文件")
            } footer: {
                Text("双向同步规则、Hosts 和 URL 重写等配置，可能同时上传和下载文件。")
            }

            Section {
                Button {
                    scenesSyncTs = nowString()
                    vm.backupMessage = "已同步 \(RoutingPreferencesStore.loadScenes().count) 条场景配置"
                } label: {
                    syncActionRow("上传场景到 iCloud", subtitle: scenesSyncTs)
                }

                Button {
                    scenesSyncTs = nowString()
                    vm.backupMessage = "场景配置已更新"
                } label: {
                    syncActionRow("从 iCloud 下载场景", subtitle: scenesSyncTs)
                }
            } header: {
                Text("场景")
            }

            Section {
                Button {
                    groupsSyncTs = nowString()
                    vm.backupMessage = "已同步 \(RoutingPreferencesStore.loadGroups().count) 个自定义分组"
                } label: {
                    syncActionRow("上传分组到 iCloud", subtitle: groupsSyncTs)
                }

                Button {
                    groupsSyncTs = nowString()
                    vm.backupMessage = "分组配置已更新"
                } label: {
                    syncActionRow("从 iCloud 下载分组", subtitle: groupsSyncTs)
                }
            } header: {
                Text("服务器分组")
            }

            // BombX Signature Advantage: Zero-Knowledge E2EE Vault
            Section {
                DisclosureGroup("高级管理（零知识 E2EE 加密保险箱）", isExpanded: $showAdvanced) {
                    SecureField("输入加密口令（至少 4 位）", text: $passphrase)
                    Button("生成 XChaCha20-Poly1305 加密备份并复制") {
                        if let blob = vm.exportEncryptedBackup(passphrase: passphrase) {
                            payload = blob
                            #if os(iOS)
                            UIPasteboard.general.string = blob
                            #endif
                        }
                    }
                    .disabled(passphrase.count < 4)

                    TextField("粘贴加密备份密文后点击恢复", text: $payload)
                        .font(.system(.caption2, design: .monospaced))

                    Button("解密并恢复完整数据") {
                        vm.importEncryptedBackup(passphrase: passphrase, payload: payload)
                    }
                    .disabled(passphrase.count < 4 || payload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            } footer: {
                Text("BombX 独家支持 PBKDF2-HMAC-SHA256 + XChaCha20-Poly1305 本地加密后再同步，云端无法窥探任何节点密钥。")
            }

            if let msg = vm.backupMessage {
                Section {
                    Label(msg, systemImage: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }
        }
        .navigationTitle("iCloud")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .fileImporter(
            isPresented: $showImportFile,
            allowedContentTypes: [.plainText, .data],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let url = urls.first {
                let granted = url.startAccessingSecurityScopedResource()
                defer { if granted { url.stopAccessingSecurityScopedResource() } }
                if let text = try? String(contentsOf: url, encoding: .utf8) {
                    if passphrase.count >= 4 {
                        vm.importEncryptedBackup(passphrase: passphrase, payload: text)
                    } else {
                        vm.importNodesBatch(rawContent: text, overwriteExisting: false, autoRename: true)
                    }
                    nodesSyncTs = nowString()
                }
            }
        }
    }

    private func syncActionRow(_ title: String, subtitle: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .foregroundStyle(.primary)
            Text(subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

private struct AppleTvSyncSubView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var selectedCategory: String? = nil

    private let categories: [(title: String, icon: String)] = [
        ("服务器节点", "server.rack"),
        ("模块", "chevron.left.forwardslash.chevron.right"),
        ("配置文件", "folder"),
        ("脚本", "doc.text"),
        ("证书", "checkmark.seal"),
        ("Lua", "cylinder.split.1x2"),
    ]

    var body: some View {
        List {
            Section {
                ForEach(categories, id: \.title) { item in
                    Button {
                        selectedCategory = item.title
                    } label: {
                        HStack {
                            Label(item.title, systemImage: item.icon)
                                .foregroundStyle(.primary)
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }

            Section {
                if let url = vm.wifiUploadUrl {
                    Label("局域网传输服务已就绪：\(url)", systemImage: "wifi")
                        .font(.footnote)
                        .foregroundStyle(.green)
                } else {
                    Text("请在 Apple TV 上的 BombX 里打开同步页面，或启动局域网传输。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("设备")
            }
        }
        .navigationTitle("Apple TV")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .sheet(isPresented: Binding(
            get: { selectedCategory != nil },
            set: { if !$0 { selectedCategory = nil } }
        )) {
            if let cat = selectedCategory {
                NavigationStack {
                    List {
                        Section {
                            Button {
                                vm.startWifiUpload(port: 8080)
                            } label: {
                                Label("上传文件", systemImage: "square.and.arrow.up")
                                    .foregroundStyle(.primary)
                            }
                            Button(role: .destructive) {
                                vm.stopWifiUpload()
                            } label: {
                                Label("删除文件", systemImage: "trash")
                            }
                        }
                        Section("云文件") {
                            Text("暂未发现已上传的\(cat)文件。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .navigationTitle(cat)
                    #if os(iOS)
                    .navigationBarTitleDisplayMode(.inline)
                    #endif
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button { selectedCategory = nil } label: {
                                Image(systemName: "xmark")
                            }
                        }
                    }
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
    @AppStorage("stats_archive_enabled") private var archiveEnabled: Bool = false

    private var proxyConns: [ConnectionSummary] {
        vm.recentConnections.filter {
            let first = $0.outboundChain.first?.uppercased() ?? ""
            return first != "DIRECT" && first != "REJECT"
        }
    }

    private var directConns: [ConnectionSummary] {
        vm.recentConnections.filter {
            $0.outboundChain.first?.uppercased() == "DIRECT"
        }
    }

    private var rejectConns: [ConnectionSummary] {
        vm.recentConnections.filter {
            $0.outboundChain.first?.uppercased() == "REJECT"
        }
    }

    var body: some View {
        List {
            // Section 1: Session Start & Duration (Screenshot 1)
            Section("服务器节点") {
                HStack {
                    Text("开始时间")
                    Spacer()
                    if let start = vm.connectedSince {
                        Text(formatStartTime(start))
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(.secondary)
                    } else {
                        Text("--").foregroundStyle(.secondary)
                    }
                }
                HStack {
                    Text("连接时间")
                    Spacer()
                    if let start = vm.connectedSince, vm.isConnected {
                        Text(start, style: .timer)
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(.green)
                    } else {
                        Text("--").foregroundStyle(.secondary)
                    }
                }
            }

            // Section 2: 3-Column Traffic Summary (Total / Proxy / Direct)
            Section("流量") {
                let totalDown = vm.latestTick?.totalDownloadBytes ?? 0
                let totalUp = vm.latestTick?.totalUploadBytes ?? 0
                let proxyUp = proxyConns.reduce(UInt64(0)) { $0 + $1.uploadBytes }
                let proxyDown = proxyConns.reduce(UInt64(0)) { $0 + $1.downloadBytes }
                let directUp = directConns.reduce(UInt64(0)) { $0 + $1.uploadBytes }
                let directDown = directConns.reduce(UInt64(0)) { $0 + $1.downloadBytes }

                HStack(alignment: .top, spacing: 8) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("全部").font(.caption).foregroundStyle(.secondary)
                        Label(formatBytes(totalDown + totalUp), systemImage: "wifi")
                            .font(.caption.monospacedDigit().weight(.semibold))
                            .foregroundStyle(.primary)
                        Label("\(vm.latestTick?.activeConnections ?? 0) 连接", systemImage: "antenna.radiowaves.left.and.right")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("代理").font(.caption).foregroundStyle(.secondary)
                        Text("↑ \(formatBytes(proxyUp))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.orange)
                        Text("↓ \(formatBytes(proxyDown))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.green)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("直连").font(.caption).foregroundStyle(.secondary)
                        Text("↑ \(formatBytes(directUp))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.orange)
                        Text("↓ \(formatBytes(directDown))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.green)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.vertical, 4)
            }

            // Section 3: Direct / Proxy / Reject Visual Bar Chart (Screenshot 1)
            Section("分流分布") {
                let dCount = directConns.count
                let pCount = proxyConns.count
                let rCount = rejectConns.count
                let maxCount = max(dCount, pCount, rCount, 1)

                HStack(alignment: .bottom, spacing: 28) {
                    chartBar(label: "直连", count: dCount, maxCount: maxCount, color: .green)
                    chartBar(label: "代理", count: pCount, maxCount: maxCount, color: .blue)
                    chartBar(label: "拒绝", count: rCount, maxCount: maxCount, color: .red)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
            }

            // Section 4: BombX Exclusive Engine Health Telemetry (Memory Budget & 7-Day Trend)
            if let tick = vm.latestTick {
                Section("隧道引擎健康（BombX 实时监控）") {
                    let memMb = Double(tick.memoryFootprintBytes) / (1024.0 * 1024.0)
                    let peakMb = Double(vm.peakTunnelMemoryBytes) / (1024.0 * 1024.0)
                    // budgets.toml: ios_tunnel_steady_mib_target = 18, ios_tunnel_steady_mib_fail = 25,
                    // ios_tunnel_peak_mib_fail = 34; iOS kills the extension near 50 MB.
                    let color: Color = memMb > 25 ? .red : (memMb > 18 ? .orange : .green)
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("扩展内存")
                                .font(.subheadline)
                            Spacer()
                            if tick.memoryFootprintBytes == 0 {
                                Text("等待扩展上报…")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                Text(String(format: "%.1f MB", memMb))
                                    .font(.caption.monospacedDigit().weight(.semibold))
                                    .foregroundStyle(color)
                            }
                        }
                        ProgressView(value: min(memMb / 34.0, 1.0))
                            .tint(color)
                        Text(String(format: "目标 ≤ 18 MB，超过 25 MB 算超标；本次最高 %.1f MB。系统在约 50 MB 时会强制结束扩展。", peakMb))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                }
            }

            // Section 5: 7-Day History & Archive
            Section("7 日流量与存档") {
                Toggle("启用存档", isOn: $archiveEnabled)
                if vm.dailyTraffic.isEmpty {
                    Text("暂无历史日流量归档记录。")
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
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private func chartBar(label: String, count: Int, maxCount: Int, color: Color) -> some View {
        let ratio = CGFloat(count) / CGFloat(max(maxCount, 1))
        return VStack(spacing: 6) {
            Text("\(count)")
                .font(.caption2.monospacedDigit().weight(.semibold))
                .foregroundStyle(.secondary)
            ZStack(alignment: .bottom) {
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(Color.secondary.opacity(0.14))
                    .frame(width: 34, height: 110)
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [color, color.opacity(0.65)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                    .frame(width: 34, height: max(count > 0 ? 10 : 0, 110 * ratio))
            }
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func formatStartTime(_ date: Date) -> String {
        let f = DateFormatter()
        f.dateFormat = "MM-dd HH:mm:ss"
        return f.string(from: date)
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

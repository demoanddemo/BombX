import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

// M4.16 T9: 引信（Fuse）设备互联界面 — 延续 ADR-0026「航线」设计语言。
// 零业务逻辑：全部密钥生成、签名校验、虚拟 IP 分配、规则编译均在 Rust 核心完成。

struct BXFuseView: View {
    @ObservedObject var vm: AetherViewModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var enabled = false
    @State private var displayName = ""
    @State private var role: FuseDeviceRole = .client
    @State private var listenPortText = "51821"
    @State private var allowLanAccess = false
    @State private var allowExitNode = false
    @State private var lanCidrsText = "192.168.0.0/16, 10.0.0.0/8"
    @State private var defaultRelayGroup: String = ""
    @State private var hydrated = false

    @State private var showQRScanner = false
    @State private var showPasteUriSheet = false
    @State private var pastedUri = ""
    @State private var exportedQrUri: String? = nil
    @State private var selectedPeer: FusePeerInfo? = nil
    @State private var showRotateConfirm = false
    @State private var showDeviceEdit = false

    private var emerald: Color {
        Color.bxDynamic(light: 0x15803D, dark: 0x22C55E)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BX.Metric.gap) {
                heroCard
                if role != .client {
                    hostPermissionsCard
                }
                peersSection
                pairingFooterHint
            }
            .padding(.horizontal, BX.Metric.pagePadding)
            .padding(.top, 12)
            .padding(.bottom, 24)
        }
        .background(BX.Palette.ink.ignoresSafeArea())
        .navigationTitle("引信 · 设备互联")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    BXHaptics.tap()
                    vm.refreshFuseState()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .accessibilityLabel("刷新引信状态")
            }
        }
        .onAppear {
            vm.refreshFuseState()
            hydrateFromSettings()
        }
        .onChange(of: vm.fuseSettings) { _ in
            if !hydrated { hydrateFromSettings() }
        }
        .sheet(isPresented: $showQRScanner) {
            QRCodeScannerView { code in
                _ = vm.importFuseQrUri(code)
            }
        }
        .sheet(isPresented: $showPasteUriSheet) {
            pasteUriSheet
        }
        .sheet(isPresented: Binding(
            get: { exportedQrUri != nil },
            set: { if !$0 { exportedQrUri = nil } }
        )) {
            if let uri = exportedQrUri {
                BXFuseQrExportSheet(
                    deviceName: displayName.isEmpty ? (vm.fuseSettings?.displayName ?? "我的设备") : displayName,
                    deviceDomain: vm.fuseSettings.map { "\($0.deviceId).fuse" } ?? "",
                    fingerprint: vm.fuseSettings?.fingerprint ?? "",
                    uri: uri
                )
            }
        }
        .sheet(item: $selectedPeer) { peer in
            BXFusePeerDetailSheet(vm: vm, initialPeer: peer, isLocalHost: role == .host)
        }
        .confirmationDialog(
            "轮换本机引信密钥？",
            isPresented: $showRotateConfirm,
            titleVisibility: .visible
        ) {
            Button("轮换密钥", role: .destructive) {
                _ = vm.rotateFuseKeypair()
                hydrateFromSettings()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("会生成新的 X25519 私钥并存入本机钥匙串。已配对的其他设备需要重新同步或扫码才能继续连接。")
        }
    }

    // MARK: - Hero Card

    private var heroCard: some View {
        BXCard {
            HStack(alignment: .center, spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(enabled ? BX.Palette.emberSoft : BX.Palette.raised)
                        .frame(width: 42, height: 42)
                    Image(systemName: "bolt.horizontal.circle.fill")
                        .font(.title3)
                        .foregroundStyle(enabled ? BX.Palette.ember : BX.Palette.text3)
                }
                .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 3) {
                    Text("引信 · Fuse")
                        .font(BX.Typo.headline)
                        .foregroundStyle(BX.Palette.text)
                    Text(enabled ? "端到端加密直连已就绪" : "关闭时不占用任何常驻内存")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                }
                Spacer(minLength: 8)
                Toggle("", isOn: Binding(
                    get: { enabled },
                    set: { newVal in
                        BXHaptics.tap()
                        enabled = newVal
                        commitSettings()
                    }
                ))
                .labelsHidden()
                .tint(BX.Palette.ember)
                .accessibilityLabel("启用引信设备互联")
            }

            Divider().overlay(BX.Palette.divider)

            // Local device identity
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(displayName.isEmpty ? "本机设备" : displayName)
                            .font(BX.Typo.rowTitle)
                            .foregroundStyle(BX.Palette.text)
                        if let s = vm.fuseSettings, !s.deviceId.isEmpty {
                            Text("\(s.deviceId).fuse · \(roleLabel(role))")
                                .font(BX.Typo.figureNote)
                                .foregroundStyle(BX.Palette.text2)
                        }
                    }
                    Spacer()
                    Button(showDeviceEdit ? "完成" : "编辑") {
                        BXHaptics.tap()
                        if showDeviceEdit {
                            commitSettings()
                        }
                        showDeviceEdit.toggle()
                    }
                    .font(BX.Typo.note.weight(.semibold))
                    .foregroundStyle(BX.Palette.ember)
                    .buttonStyle(.plain)
                }

                if showDeviceEdit {
                    VStack(alignment: .leading, spacing: 10) {
                        TextField("设备名称", text: $displayName)
                            .textFieldStyle(.roundedBorder)
                        #if os(macOS)
                        Picker("设备角色", selection: $role) {
                            Text("访问端（Client）").tag(FuseDeviceRole.client)
                            Text("被访问主机（Host）").tag(FuseDeviceRole.host)
                        }
                        .pickerStyle(.segmented)
                        #else
                        Text("iOS 当前版本作为访问端（Client）连接家里的 Mac，不占用后台常驻内存。")
                            .font(BX.Typo.note)
                            .foregroundStyle(BX.Palette.text3)
                        #endif
                        HStack {
                            Text("默认代理中转（可选）")
                                .font(BX.Typo.note)
                                .foregroundStyle(BX.Palette.text2)
                            Spacer()
                            Picker("默认中转", selection: $defaultRelayGroup) {
                                Text("关闭（仅直连）").tag("")
                                ForEach(vm.groups, id: \.name) { g in
                                    Text(g.name).tag(g.name)
                                }
                            }
                            .labelsHidden()
                        }
                    }
                    .padding(12)
                    .background(
                        RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                            .fill(BX.Palette.raised)
                    )
                }

                if let fp = vm.fuseSettings?.fingerprint, !fp.isEmpty {
                    HStack(spacing: 8) {
                        Image(systemName: "key.fill")
                            .font(.caption)
                            .foregroundStyle(BX.Palette.soft)
                        Text("密钥指纹 \(fp)")
                            .font(BX.Typo.figureNote)
                            .foregroundStyle(BX.Palette.text3)
                            .textSelection(.enabled)
                        Spacer()
                        Button("轮换") {
                            BXHaptics.tap()
                            showRotateConfirm = true
                        }
                        .font(BX.Typo.note.weight(.semibold))
                        .foregroundStyle(BX.Palette.text2)
                        .buttonStyle(.plain)
                    }
                }
            }

            // Action buttons: QR scan / Show QR / CloudKit sync
            HStack(spacing: 10) {
                #if os(iOS)
                Button {
                    BXHaptics.tap()
                    showQRScanner = true
                } label: {
                    Label("扫码配对", systemImage: "qrcode.viewfinder")
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .primary))
                #else
                Button {
                    BXHaptics.tap()
                    pastedUri = ""
                    showPasteUriSheet = true
                } label: {
                    Label("粘贴配对码", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .primary))
                #endif

                Button {
                    BXHaptics.tap()
                    if let uri = vm.exportFuseQrUri() {
                        exportedQrUri = uri
                    }
                } label: {
                    Label("本机二维码", systemImage: "qrcode")
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))
            }

            HStack(spacing: 10) {
                Button {
                    BXHaptics.tap()
                    vm.syncFuseWithCloudKit()
                } label: {
                    HStack(spacing: 6) {
                        if vm.isSyncingFuse {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "icloud.and.arrow.up")
                        }
                        Text(FuseCloudSync.isCloudKitEnabled ? "同步 iCloud 设备列表" : "iCloud 云同步（未开通）")
                    }
                    .font(BX.Typo.note.weight(.semibold))
                    .foregroundStyle(BX.Palette.text2)
                }
                .buttonStyle(.plain)
                .disabled(vm.isSyncingFuse)

                Spacer()

                #if os(iOS)
                Button {
                    BXHaptics.tap()
                    pastedUri = ""
                    showPasteUriSheet = true
                } label: {
                    Text("粘贴配对码")
                        .font(BX.Typo.note.weight(.semibold))
                        .foregroundStyle(BX.Palette.text2)
                }
                .buttonStyle(.plain)
                #endif
            }

            if let msg = vm.fuseSyncMessage {
                Text(msg)
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
            }
        }
    }

    // MARK: - Host Permissions (macOS Host / Both)

    private var hostPermissionsCard: some View {
        BXCard {
            Text("被访问主机权限")
                .font(BX.Typo.section)
                .foregroundStyle(BX.Palette.text)

            HStack {
                Text("UDP 监听端口")
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text)
                Spacer()
                TextField("51821", text: $listenPortText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 96)
                    .multilineTextAlignment(.trailing)
                    .onSubmit { commitSettings() }
            }

            Toggle(isOn: Binding(
                get: { allowLanAccess },
                set: { allowLanAccess = $0; commitSettings() }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("允许访问本机所在局域网")
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                    Text("开启后，其他设备可通过此主机访问 NAS、路由器等内网服务")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                }
            }
            .tint(BX.Palette.ember)

            if allowLanAccess {
                VStack(alignment: .leading, spacing: 4) {
                    Text("允许访问的内网网段（逗号分隔）")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                    TextField("192.168.0.0/16, 10.0.0.0/8", text: $lanCidrsText)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { commitSettings() }
                }
            }

            Toggle(isOn: Binding(
                get: { allowExitNode },
                set: { allowExitNode = $0; commitSettings() }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("允许作为出口节点（Exit Node）")
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                    Text("开启后，其他设备可将互联网流量经此主机发出")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                }
            }
            .tint(BX.Palette.ember)
        }
    }

    // MARK: - Paired Devices

    private var peersSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("已配对设备")
                    .font(BX.Typo.section)
                    .foregroundStyle(BX.Palette.text)
                Spacer()
                Text("\(vm.fusePeers.count) 台")
                    .font(BX.Typo.figureNote)
                    .foregroundStyle(BX.Palette.text3)
            }

            if vm.fusePeers.isEmpty {
                BXCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("还没有配对的设备")
                            .font(BX.Typo.rowTitle)
                            .foregroundStyle(BX.Palette.text)
                        Text("在另一台设备打开 BombX → 引信 → 展示「本机二维码」，然后在这里扫码即可 1 秒完成配对。无需注册账号，不经第三方服务器。")
                            .font(BX.Typo.note)
                            .foregroundStyle(BX.Palette.text2)
                    }
                }
            } else {
                ForEach(vm.fusePeers, id: \.deviceId) { peer in
                    BXFusePeerCard(
                        peer: peer,
                        isLocalHost: role == .host,
                        emerald: emerald,
                        reduceMotion: reduceMotion,
                        onPing: {
                            BXHaptics.tap()
                            _ = vm.pingFusePeer(deviceId: peer.deviceId)
                        },
                        onSelect: {
                            BXHaptics.tap()
                            selectedPeer = peer
                        }
                    )
                }
            }
        }
    }

    private var pairingFooterHint: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("路径色标说明")
                .font(BX.Typo.note.weight(.semibold))
                .foregroundStyle(BX.Palette.text2)
            Text("翠绿 · 局域网直连（L1）  /  琥珀金 · P2P 公网直连（L2）  /  雾蓝 · 代理 UDP 中转（L3，全程 WireGuard 端到端加密）")
                .font(BX.Typo.note)
                .foregroundStyle(BX.Palette.text3)
        }
        .padding(.horizontal, 4)
    }

    // MARK: - Paste URI Sheet

    private var pasteUriSheet: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                Text("粘贴 `bombx-fuse://pair?...` 配对链接")
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text2)
                TextEditor(text: $pastedUri)
                    .font(BX.Typo.figureNote)
                    .frame(minHeight: 120)
                    .padding(8)
                    .background(
                        RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                            .fill(BX.Palette.raised)
                    )
                Button("验证并配对") {
                    BXHaptics.tap()
                    if vm.importFuseQrUri(pastedUri) != nil {
                        showPasteUriSheet = false
                    }
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .primary))
                .disabled(pastedUri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Spacer()
            }
            .padding(20)
            .background(BX.Palette.ink.ignoresSafeArea())
            .navigationTitle("粘贴配对码")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showPasteUriSheet = false }
                }
            }
        }
    }

    // MARK: - Helpers

    private func hydrateFromSettings() {
        guard let s = vm.fuseSettings else { return }
        enabled = s.enabled
        displayName = s.displayName
        role = s.role
        listenPortText = s.listenPort > 0 ? "\(s.listenPort)" : "51821"
        allowLanAccess = s.allowLanAccess
        allowExitNode = s.allowExitNode
        lanCidrsText = s.lanCidrs.isEmpty ? "192.168.0.0/16, 10.0.0.0/8" : s.lanCidrs.joined(separator: ", ")
        defaultRelayGroup = s.defaultRelayGroup ?? ""
        hydrated = true
    }

    private func commitSettings() {
        let port = UInt16(listenPortText.trimmingCharacters(in: .whitespaces)) ?? 51821
        let cidrs = lanCidrsText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let relay = defaultRelayGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        _ = vm.saveFuseSettings(
            enabled: enabled,
            displayName: displayName.trimmingCharacters(in: .whitespacesAndNewlines),
            role: role,
            listenPort: port,
            allowLanAccess: allowLanAccess,
            allowExitNode: allowExitNode,
            lanCidrs: cidrs,
            defaultRelayGroup: relay.isEmpty ? nil : relay
        )
    }

    private func roleLabel(_ r: FuseDeviceRole) -> String {
        switch r {
        case .client: return "访问端"
        case .host: return "主机"
        }
    }
}

// MARK: - Device Card with Breathing Dot & Path Badge

private struct BXFusePeerCard: View {
    let peer: FusePeerInfo
    let isLocalHost: Bool
    let emerald: Color
    let reduceMotion: Bool
    let onPing: () -> Void
    let onSelect: () -> Void

    @State private var pulse = false

    private var pathInfo: (label: String, color: Color, active: Bool) {
        switch peer.pathKind {
        case "lan", "lan_direct":
            return ("局域网直连", emerald, true)
        case "p2p", "p2p_direct":
            return ("P2P 直连", BX.Palette.amber, true)
        case "relay", "proxy_relay":
            return ("代理中转", BX.Palette.tide, true)
        default:
            return ("离线 / 待唤醒", BX.Palette.text3, false)
        }
    }

    var body: some View {
        Button(action: onSelect) {
            BXCard(padding: 16) {
                HStack(alignment: .center, spacing: 12) {
                    ZStack {
                        if pathInfo.active && !reduceMotion {
                            Circle()
                                .fill(pathInfo.color.opacity(pulse ? 0.14 : 0.34))
                                .frame(width: pulse ? 24 : 14, height: pulse ? 24 : 14)
                        }
                        Circle()
                            .fill(pathInfo.color)
                            .frame(width: 10, height: 10)
                    }
                    .frame(width: 24, height: 24)
                    .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 8) {
                            Text(peer.displayName)
                                .font(BX.Typo.rowTitle)
                                .foregroundStyle(BX.Palette.text)
                                .lineLimit(1)
                            Text(pathInfo.label)
                                .font(BX.Typo.tab)
                                .foregroundStyle(pathInfo.color)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(
                                    Capsule().fill(pathInfo.color.opacity(0.14))
                                )
                        }
                        Text("\(peer.deviceId).fuse · \(peer.virtualIp)")
                            .font(BX.Typo.figureNote)
                            .foregroundStyle(BX.Palette.text2)
                    }

                    Spacer(minLength: 8)

                    VStack(alignment: .trailing, spacing: 4) {
                        if let rtt = peer.rttMs {
                            Text("\(rtt) ms")
                                .font(BX.Typo.figureNote.weight(.semibold))
                                .foregroundStyle(pathInfo.color)
                        } else {
                            Text("—")
                                .font(BX.Typo.figureNote)
                                .foregroundStyle(BX.Palette.text3)
                        }
                        if peer.rxBytes > 0 || peer.txBytes > 0 {
                            Text("↓\(BXFormat.bytes(peer.rxBytes)) ↑\(BXFormat.bytes(peer.txBytes))")
                                .font(BX.Typo.tab)
                                .foregroundStyle(BX.Palette.text3)
                        }
                    }
                }

                HStack(spacing: 10) {
                    if peer.allowLanAccess {
                        capabilityPill("可访内网", symbol: "house.fill")
                    }
                    if peer.allowExitNode {
                        capabilityPill("可作出口", symbol: "globe")
                    }
                    if let rg = peer.relayGroup, !rg.isEmpty {
                        capabilityPill("中转：\(rg)", symbol: "arrow.triangle.branch")
                    }
                    Spacer()
                    if isLocalHost {
                        Text(pathInfo.active ? "已接入" : "待手机接入")
                            .font(BX.Typo.note)
                            .foregroundStyle(pathInfo.active ? pathInfo.color : BX.Palette.text3)
                    } else {
                        Button("测速", action: onPing)
                            .font(BX.Typo.note.weight(.semibold))
                            .foregroundStyle(BX.Palette.ember)
                            .buttonStyle(.plain)
                    }
                }

                // M4.16 T15: why there is no direct path (worded in Rust).
                if let hint = peer.directHint, !hint.isEmpty {
                    BXFuseHintText(hint: hint)
                }
            }
        }
        .buttonStyle(.plain)
        .onAppear {
            guard pathInfo.active && !reduceMotion else { return }
            withAnimation(.easeInOut(duration: 1.8).repeatForever(autoreverses: true)) {
                pulse = true
            }
        }
    }

    private func capabilityPill(_ text: String, symbol: String) -> some View {
        Label(text, systemImage: symbol)
            .font(BX.Typo.tab)
            .foregroundStyle(BX.Palette.text2)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(Capsule().fill(BX.Palette.raised))
    }
}

/// Plain-language reason a peer has no direct path, with the next step.
private struct BXFuseHintText: View {
    let hint: String

    var body: some View {
        Label {
            Text(hint)
                .font(BX.Typo.note)
                .foregroundStyle(BX.Palette.text2)
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "info.circle")
                .foregroundStyle(BX.Palette.text3)
        }
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Peer Detail & 3 One-Tap Scene Controls

extension FusePeerInfo: Identifiable {
    public var id: String { deviceId }
}

private struct BXFuseQuickLink: Codable, Identifiable, Equatable {
    let id: String
    var title: String
    var symbol: String
    /// Scheme such as `"http"`, `"https"`, `"smb"`, `"vnc"`, `"ssh"`.
    var scheme: String
    /// Optional port (`nil` omits `:port`).
    var port: Int?
    /// Optional path starting with `"/"`.
    var path: String

    func resolvedURL(deviceId: String) -> URL? {
        let host = "\(deviceId).fuse"
        let portPart = port.map { ":\($0)" } ?? ""
        let cleanPath = path.isEmpty ? "" : (path.hasPrefix("/") ? path : "/\(path)")
        return URL(string: "\(scheme)://\(host)\(portPart)\(cleanPath)")
    }

    var subtitle: String {
        if let port {
            return "\(scheme) :\(port)"
        }
        return "\(scheme)://"
    }

    static func defaults() -> [BXFuseQuickLink] {
        [
            BXFuseQuickLink(id: "fuse-test", title: "连通测试页", symbol: "checkmark.shield.fill", scheme: "http", port: 8899, path: ""),
            BXFuseQuickLink(id: "web-80", title: "Web 主页", symbol: "safari.fill", scheme: "http", port: nil, path: ""),
            BXFuseQuickLink(id: "nas-5000", title: "NAS / 管理台", symbol: "externaldrive.connected.to.line.below.fill", scheme: "http", port: 5000, path: ""),
            BXFuseQuickLink(id: "smb", title: "文件共享 SMB", symbol: "folder.fill", scheme: "smb", port: nil, path: ""),
            BXFuseQuickLink(id: "vnc", title: "屏幕共享", symbol: "display", scheme: "vnc", port: nil, path: ""),
            BXFuseQuickLink(id: "ssh", title: "SSH 终端", symbol: "terminal.fill", scheme: "ssh", port: nil, path: "")
        ]
    }
}

private struct BXFusePeerDetailSheet: View {
    @ObservedObject var vm: AetherViewModel
    let initialPeer: FusePeerInfo
    let isLocalHost: Bool
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL

    @State private var selectedRelay: String = ""
    @State private var quickDomain: String = ""
    @State private var showRemoveConfirm = false
    @State private var pingResultText: String? = nil
    @State private var copiedDomain = false

    @State private var quickLinks: [BXFuseQuickLink] = []
    @State private var showAddLink = false
    @State private var newLinkTitle = ""
    @State private var newLinkScheme = "http"
    @State private var newLinkPort = ""

    private var peer: FusePeerInfo {
        vm.fusePeers.first(where: { $0.deviceId == initialPeer.deviceId }) ?? initialPeer
    }

    private var quickLinksStorageKey: String {
        "bx_fuse_quick_links_\(initialPeer.deviceId)"
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BX.Metric.gap) {
                    // Telemetry summary
                    BXCard {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(peer.displayName)
                                    .font(BX.Typo.headline)
                                    .foregroundStyle(BX.Palette.text)
                                Button {
                                    BXHaptics.tap()
                                    copyDomain("\(peer.deviceId).fuse")
                                    copiedDomain = true
                                } label: {
                                    HStack(spacing: 6) {
                                        Text("\(peer.deviceId).fuse · \(peer.virtualIp)")
                                            .font(BX.Typo.figureNote)
                                            .foregroundStyle(BX.Palette.text2)
                                        Text(copiedDomain ? "已复制" : "复制")
                                            .font(BX.Typo.tab)
                                            .foregroundStyle(BX.Palette.ember)
                                    }
                                }
                                .buttonStyle(.plain)
                            }
                            Spacer()
                            if !isLocalHost {
                                Button("立即测速") {
                                    BXHaptics.tap()
                                    if let res = vm.pingFusePeer(deviceId: peer.deviceId) {
                                        if let rtt = res.rttMs {
                                            let kindLabel: String
                                            switch res.pathKind {
                                            case "lan", "lan_direct": kindLabel = "局域网直连"
                                            case "p2p", "p2p_direct": kindLabel = "P2P 直连"
                                            case "relay", "proxy_relay": kindLabel = "代理中转"
                                            default: kindLabel = res.pathKind
                                            }
                                            pingResultText = "\(kindLabel) · \(rtt) ms"
                                        } else {
                                            pingResultText = "当前离线或隧道未启动"
                                        }
                                    }
                                }
                                .font(BX.Typo.note.weight(.semibold))
                                .foregroundStyle(BX.Palette.ember)
                                .buttonStyle(.plain)
                            }
                        }

                        if let ep = peer.activeEndpoint {
                            Text("当前端点：\(ep)")
                                .font(BX.Typo.figureNote)
                                .foregroundStyle(BX.Palette.text2)
                        }
                        Text("公钥指纹：\(peer.fingerprint)  ·  来源：\(peer.source == "cloudkit" ? "iCloud" : "扫码")")
                            .font(BX.Typo.figureNote)
                            .foregroundStyle(BX.Palette.text3)
                        if let pingResultText {
                            Text(pingResultText)
                                .font(BX.Typo.note)
                                .foregroundStyle(BX.Palette.ember)
                        }
                    }

                    // One-Tap Quick Service Launcher (no manual URL typing!)
                    if !isLocalHost {
                        BXCard {
                            HStack {
                                Text("一键直达服务")
                                    .font(BX.Typo.section)
                                    .foregroundStyle(BX.Palette.text)
                                Spacer()
                                Button(showAddLink ? "收起" : "+ 添加端口") {
                                    BXHaptics.tap()
                                    showAddLink.toggle()
                                }
                                .font(BX.Typo.note.weight(.semibold))
                                .foregroundStyle(BX.Palette.ember)
                                .buttonStyle(.plain)
                            }

                            LazyVGrid(
                                columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
                                spacing: 10
                            ) {
                                ForEach(quickLinks) { link in
                                    Button {
                                        BXHaptics.tap()
                                        if let url = link.resolvedURL(deviceId: peer.deviceId) {
                                            openURL(url)
                                        }
                                    } label: {
                                        HStack(spacing: 10) {
                                            Image(systemName: link.symbol)
                                                .font(.subheadline)
                                                .foregroundStyle(BX.Palette.ember)
                                                .frame(width: 24)
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(link.title)
                                                    .font(BX.Typo.rowTitle)
                                                    .foregroundStyle(BX.Palette.text)
                                                    .lineLimit(1)
                                                Text(link.subtitle)
                                                    .font(BX.Typo.figureNote)
                                                    .foregroundStyle(BX.Palette.text3)
                                                    .lineLimit(1)
                                            }
                                            Spacer(minLength: 0)
                                        }
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 10)
                                        .frame(maxWidth: .infinity, minHeight: 52)
                                        .background(
                                            RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                                                .fill(BX.Palette.raised)
                                        )
                                    }
                                    .buttonStyle(.plain)
                                    .contextMenu {
                                        Button("删除此入口", role: .destructive) {
                                            quickLinks.removeAll { $0.id == link.id }
                                            saveQuickLinks()
                                        }
                                    }
                                }
                            }

                            if showAddLink {
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack(spacing: 8) {
                                        TextField("名称（如 HomeAssistant）", text: $newLinkTitle)
                                            .textFieldStyle(.roundedBorder)
                                        Picker("协议", selection: $newLinkScheme) {
                                            Text("http").tag("http")
                                            Text("https").tag("https")
                                            Text("smb").tag("smb")
                                            Text("vnc").tag("vnc")
                                            Text("ssh").tag("ssh")
                                        }
                                        .labelsHidden()
                                    }
                                    HStack(spacing: 8) {
                                        TextField("端口（可选，如 8123）", text: $newLinkPort)
                                            .textFieldStyle(.roundedBorder)
                                            #if os(iOS)
                                            .keyboardType(.numberPad)
                                            #endif
                                        Button("保存") {
                                            BXHaptics.tap()
                                            let title = newLinkTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                                            guard !title.isEmpty else { return }
                                            let port = Int(newLinkPort.trimmingCharacters(in: .whitespacesAndNewlines))
                                            let item = BXFuseQuickLink(
                                                id: UUID().uuidString,
                                                title: title,
                                                symbol: newLinkScheme == "smb" ? "folder.fill" : (newLinkScheme == "ssh" ? "terminal.fill" : "safari.fill"),
                                                scheme: newLinkScheme,
                                                port: port,
                                                path: ""
                                            )
                                            quickLinks.append(item)
                                            saveQuickLinks()
                                            newLinkTitle = ""
                                            newLinkPort = ""
                                            showAddLink = false
                                        }
                                        .font(BX.Typo.rowTitle)
                                        .foregroundStyle(BX.Palette.ember)
                                        .buttonStyle(.plain)
                                        .disabled(newLinkTitle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                    }
                                }
                                .padding(12)
                                .background(
                                    RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                                        .fill(BX.Palette.raised)
                                )
                            }
                        }
                    }

                    // 3 One-Tap Scene Controls
                    BXCard {
                        Text("一键场景")
                            .font(BX.Typo.section)
                            .foregroundStyle(BX.Palette.text)

                        // Scene 1: Access home LAN
                        Button {
                            BXHaptics.tap()
                            let cidrs = peer.lanCidrs.isEmpty ? ["192.168.0.0/16"] : peer.lanCidrs
                            for cidr in cidrs {
                                _ = vm.addFuseQuickRule(
                                    deviceId: peer.deviceId,
                                    matchKind: .ipCidr,
                                    pattern: cidr
                                )
                            }
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: "house.fill")
                                    .foregroundStyle(BX.Palette.ember)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("访问家里内网")
                                        .font(BX.Typo.rowTitle)
                                        .foregroundStyle(BX.Palette.text)
                                    let cidrPreview = peer.lanCidrs.isEmpty ? "192.168.0.0/16" : peer.lanCidrs.joined(separator: ", ")
                                    Text("添加 IP-CIDR 规则：\(cidrPreview) → FUSE:\(peer.deviceId)")
                                        .font(BX.Typo.note)
                                        .foregroundStyle(BX.Palette.text2)
                                }
                                Spacer()
                                Image(systemName: "plus.circle.fill")
                                    .foregroundStyle(BX.Palette.ember)
                            }
                            .padding(12)
                            .background(
                                RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                                    .fill(BX.Palette.raised)
                            )
                        }
                        .buttonStyle(.plain)

                        // Scene 2: Pin a website to this device
                        VStack(alignment: .leading, spacing: 8) {
                            Text("固定单个网站走这台设备")
                                .font(BX.Typo.rowTitle)
                                .foregroundStyle(BX.Palette.text)
                            HStack(spacing: 8) {
                                TextField("例如 nas.home 或 example.com", text: $quickDomain)
                                    .textFieldStyle(.roundedBorder)
                                    #if os(iOS)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    #endif
                                Button("添加") {
                                    BXHaptics.tap()
                                    let trimmed = quickDomain.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard !trimmed.isEmpty else { return }
                                    if vm.addFuseQuickRule(
                                        deviceId: peer.deviceId,
                                        matchKind: .domainSuffix,
                                        pattern: trimmed
                                    ) != nil {
                                        quickDomain = ""
                                    }
                                }
                                .font(BX.Typo.rowTitle)
                                .foregroundStyle(BX.Palette.ember)
                                .buttonStyle(.plain)
                                .disabled(quickDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            }
                        }

                        Divider().overlay(BX.Palette.divider)

                        // Scene 3: Optional L3 UDP proxy relay group (Q50)
                        VStack(alignment: .leading, spacing: 6) {
                            if let hint = peer.directHint, !hint.isEmpty {
                                BXFuseHintText(hint: hint)
                            }
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("代理中转线路（对称 NAT 兜底）")
                                        .font(BX.Typo.rowTitle)
                                        .foregroundStyle(BX.Palette.text)
                                    Text("默认关闭；仅直连失败时经选定线路转发 WireGuard 密文")
                                        .font(BX.Typo.note)
                                        .foregroundStyle(BX.Palette.text2)
                                }
                                Spacer()
                                Picker("代理中转", selection: $selectedRelay) {
                                    Text("关闭（仅直连）").tag("")
                                    ForEach(vm.groups, id: \.name) { g in
                                        Text(g.name).tag(g.name)
                                    }
                                }
                                .labelsHidden()
                                .onChange(of: selectedRelay) { newVal in
                                    let trimmed = newVal.trimmingCharacters(in: .whitespacesAndNewlines)
                                    vm.setFusePeerRelayGroup(
                                        deviceId: peer.deviceId,
                                        relayGroup: trimmed.isEmpty ? nil : trimmed
                                    )
                                }
                            }
                        }
                    }

                    // Revoke
                    Button(role: .destructive) {
                        BXHaptics.tap()
                        showRemoveConfirm = true
                    } label: {
                        Text("吊销并移除这台设备")
                            .font(BX.Typo.rowTitle)
                            .frame(maxWidth: .infinity, minHeight: BX.Metric.minTap)
                            .background(
                                RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                                    .fill(BX.Palette.surface)
                            )
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.red)
                }
                .padding(BX.Metric.pagePadding)
            }
            .background(BX.Palette.ink.ignoresSafeArea())
            .navigationTitle(peer.displayName)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .onAppear {
                selectedRelay = peer.relayGroup ?? ""
                loadQuickLinks()
            }
            .confirmationDialog(
                "移除「\(peer.displayName)」？",
                isPresented: $showRemoveConfirm,
                titleVisibility: .visible
            ) {
                Button("移除并吊销", role: .destructive) {
                    vm.removeFusePeer(deviceId: peer.deviceId)
                    dismiss()
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将立即撤销该设备的引信访问授权。")
            }
        }
    }

    private func loadQuickLinks() {
        if let data = UserDefaults.standard.data(forKey: quickLinksStorageKey),
           let decoded = try? JSONDecoder().decode([BXFuseQuickLink].self, from: data),
           !decoded.isEmpty
        {
            quickLinks = decoded
        } else {
            quickLinks = BXFuseQuickLink.defaults()
        }
    }

    private func saveQuickLinks() {
        if let data = try? JSONEncoder().encode(quickLinks) {
            UserDefaults.standard.set(data, forKey: quickLinksStorageKey)
        }
    }

    private func copyDomain(_ text: String) {
        #if os(iOS)
        UIPasteboard.general.string = text
        #elseif os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }
}

// MARK: - QR Export Sheet

private struct BXFuseQrExportSheet: View {
    let deviceName: String
    let deviceDomain: String
    let fingerprint: String
    let uri: String
    @Environment(\.dismiss) private var dismiss
    @State private var copied = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 18) {
                Text(deviceName)
                    .font(BX.Typo.headline)
                    .foregroundStyle(BX.Palette.text)
                if !deviceDomain.isEmpty {
                    Text(deviceDomain)
                        .font(BX.Typo.figureNote)
                        .foregroundStyle(BX.Palette.text2)
                }

                if let qrImage = generateQrImage(from: uri) {
                    qrImage
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 220, height: 220)
                        .padding(16)
                        .background(Color.white, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                }

                Text("仅包含公钥与端点信息，绝不含私钥。另一台设备打开 BombX → 引信 → 扫码配对即可。")
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 12)

                if !fingerprint.isEmpty {
                    Text("指纹：\(fingerprint)")
                        .font(BX.Typo.figureNote)
                        .foregroundStyle(BX.Palette.text3)
                }

                Button(copied ? "已复制配对链接" : "复制配对链接") {
                    BXHaptics.tap()
                    copyToPasteboard(uri)
                    copied = true
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))

                Spacer()
            }
            .padding(24)
            .background(BX.Palette.ink.ignoresSafeArea())
            .navigationTitle("本机引信二维码")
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

    private func generateQrImage(from text: String) -> Image? {
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage,
              let cgImage = context.createCGImage(output, from: output.extent)
        else { return nil }
        #if os(iOS)
        return Image(uiImage: UIImage(cgImage: cgImage))
        #elseif os(macOS)
        return Image(nsImage: NSImage(cgImage: cgImage, size: NSSize(width: 220, height: 220)))
        #else
        return nil
        #endif
    }

    private func copyToPasteboard(_ text: String) {
        #if os(iOS)
        UIPasteboard.general.string = text
        #elseif os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }
}

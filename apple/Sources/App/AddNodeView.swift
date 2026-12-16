import SwiftUI
import AetherKit
import UniformTypeIdentifiers
#if os(iOS)
import UIKit
#endif

/// Tri-state toggle matching Shadowrocket's "默认 / 开启 / 关闭" picker.
enum TriStateOption: String, CaseIterable, Identifiable {
    case `default` = "默认"
    case enabled = "开启"
    case disabled = "关闭"

    var id: String { rawValue }

    var boolValue: Bool? {
        switch self {
        case .default: return nil
        case .enabled: return true
        case .disabled: return false
        }
    }
}

/// Node / Subscription types shown in the Shadowrocket-style Type Picker.
enum AddNodeType: String, CaseIterable, Identifiable {
    case subscribe = "Subscribe"
    case shadowsocks = "Shadowsocks"
    case shadowsocksR = "ShadowsocksR"
    case vmess = "Vmess"
    case vless = "VLESS"
    case relay = "Relay"
    case socks5 = "Socks5"
    case socks5OverTls = "Socks5 Over TLS"
    case http = "HTTP"
    case https = "HTTPS"
    case http2 = "HTTP2"
    case http3 = "HTTP3"
    case trojan = "Trojan"
    case hysteria = "Hysteria"
    case hysteria2 = "Hysteria2"
    case anytls = "AnyTLS"
    case sudoku = "Sudoku"
    case tuic = "TUIC"
    case juicity = "Juicity"
    case ssh = "SSH"
    case wireguard = "WireGuard"
    case openConnect = "OpenConnect"
    case trustTunnel = "TrustTunnel"
    case masque = "MASQUE"
    case snell = "Snell"
    case mieru = "Mieru"
    case brook = "Brook"
    case lua = "Lua"

    var id: String { rawValue }

    var subtitle: String? {
        switch self {
        case .subscribe: return "订阅 URL 或 Clash YAML URL"
        case .vmess: return "V2ray VMess 协议"
        case .vless: return "V2ray (4.27.0+) VLESS 协议"
        case .relay: return "GOST (2.11+) Relay 协议"
        case .https: return "HTTPS, NaiveProxy 协议"
        case .http2: return "HTTP2, NaiveProxy 协议"
        case .http3: return "HTTP3, NaiveProxy 协议"
        case .trojan: return "Trojan, Trojan-Go 协议"
        default: return nil
        }
    }

    /// Whether the BombX Rust engine natively implements this protocol.
    var isSupported: Bool {
        switch self {
        case .subscribe, .shadowsocks, .vmess, .vless, .socks5, .socks5OverTls,
             .http, .https, .trojan, .hysteria2, .anytls, .tuic, .wireguard:
            return true
        default:
            return false
        }
    }

    static var protocolTypes: [AddNodeType] {
        allCases.filter { $0 != .subscribe }
    }
}

/// Shadowrocket-style "添加节点" page opened directly from Home tab's `+` button.
struct AddNodeView: View {
    @ObservedObject var vm: AetherViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var selectedType: AddNodeType = .subscribe

    // Subscribe fields
    @State private var subUrl = ""
    @State private var udpRelay: TriStateOption = .default
    @State private var allowInsecure: TriStateOption = .default
    @State private var tcpFastOpen: TriStateOption = .default
    @State private var maxNodesText = ""
    @State private var userAgent = ""
    @State private var subPassword = ""
    @State private var showSubPassword = false
    @State private var filterPattern = ""
    @State private var remark = ""

    // Common manual node fields
    @State private var serverHost = ""
    @State private var serverPort = ""
    @State private var username = ""
    @State private var password = ""
    @State private var showNodePassword = false
    @State private var uuid = ""
    @State private var ssCipher = "aes-256-gcm"
    @State private var vmessCipher = "auto"
    @State private var vmessAlterId = "0"
    @State private var transportType = "tcp"
    @State private var transportPath = "/"
    @State private var transportHost = ""
    @State private var tlsEnabled = true
    @State private var sni = ""
    @State private var vlessFlow = ""
    @State private var vlessSecurity = "tls"
    @State private var realityPublicKey = ""
    @State private var realityShortId = ""
    @State private var hy2ObfsPassword = ""
    @State private var tuicCongestion = "bbr"
    @State private var wgPrivateKey = ""
    @State private var wgPeerPublicKey = ""
    @State private var wgLocalAddress = "10.0.0.2/32"
    @State private var wgMtu = "1280"
    @State private var wgReserved = ""

    // Sheets & alerts
    @State private var showQRScanner = false
    @State private var showRawImportSheet = false
    @State private var showFileImporter = false
    @State private var showMaxNodesInfo = false
    @State private var rawImportText = ""
    @State private var localValidationError: String? = nil

    private let ssCiphers = [
        "aes-256-gcm",
        "aes-128-gcm",
        "chacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    ]

    private var canSave: Bool {
        if selectedType == .subscribe {
            return !subUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        guard selectedType.isSupported else { return false }
        let hostOk = !serverHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let portOk = UInt16(serverPort.trimmingCharacters(in: .whitespacesAndNewlines)) != nil
        return hostOk && portOk
    }

    var body: some View {
        Form {
            // Section 1: Type selector
            Section {
                NavigationLink {
                    NodeTypePickerView(selectedType: $selectedType)
                } label: {
                    HStack {
                        Text("类型")
                        Spacer()
                        Text(selectedType.rawValue)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            // Section 2: Dynamic fields for Subscribe vs Proxy Protocol
            if selectedType == .subscribe {
                subscribeFormSection
            } else {
                manualProtocolFormSection
            }

            if let err = localValidationError {
                Section {
                    Label(err, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .font(.footnote)
                }
            }

            // Section 3: Quick actions (Scan QR / Import...)
            Section {
                #if os(iOS)
                Button {
                    showQRScanner = true
                } label: {
                    HStack {
                        Label("扫描二维码", systemImage: "qrcode.viewfinder")
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                #endif

                Button {
                    showRawImportSheet = true
                } label: {
                    HStack {
                        Label("导入...", systemImage: "externaldrive.badge.plus")
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
            }
        }
        .navigationTitle("添加节点")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("保存") {
                    handleSave()
                }
                .disabled(!canSave || vm.isBusy)
            }
        }
        .alert("最大值说明", isPresented: $showMaxNodesInfo) {
            Button("好", role: .cancel) {}
        } message: {
            Text("限制本次订阅最多导入的节点数量，留空表示不限制。")
        }
        .sheet(isPresented: $showQRScanner) {
            QRCodeScannerView { payload in
                vm.handleScannedPayload(payload)
                dismiss()
            }
        }
        .sheet(isPresented: $showRawImportSheet) {
            rawImportSheet
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.plainText, .yaml, .json, .data],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let url = urls.first {
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                if let content = try? String(contentsOf: url, encoding: .utf8) {
                    vm.importSubscription(rawContent: content, sourceUrl: nil)
                    dismiss()
                }
            }
        }
    }

    // MARK: - Subscribe Form Section

    private var subscribeFormSection: some View {
        Section {
            HStack {
                Text("URL")
                    .frame(width: 84, alignment: .leading)
                TextField("必填", text: $subUrl)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()
                #if os(iOS)
                if subUrl.isEmpty {
                    Button {
                        if let clip = UIPasteboard.general.string {
                            subUrl = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                    } label: {
                        Image(systemName: "doc.on.clipboard")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
                #endif
            }

            triStateRow(title: "UDP 转发", selection: $udpRelay)
            triStateRow(title: "允许不安全", selection: $allowInsecure)
            triStateRow(title: "TCP 快速打开", selection: $tcpFastOpen)

            HStack {
                Text("最大值")
                    .frame(width: 84, alignment: .leading)
                TextField("可选的", text: $maxNodesText)
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
                Button {
                    showMaxNodesInfo = true
                } label: {
                    Image(systemName: "info.circle")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            HStack {
                Text("用户代理")
                    .frame(width: 84, alignment: .leading)
                TextField("可选的", text: $userAgent)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
            }

            HStack {
                Text("密码")
                    .frame(width: 84, alignment: .leading)
                if showSubPassword {
                    TextField("可选，最大长度 128", text: $subPassword)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                } else {
                    SecureField("可选，最大长度 128", text: $subPassword)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                }
                Button {
                    showSubPassword.toggle()
                } label: {
                    Image(systemName: showSubPassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            NavigationLink {
                SubscriptionFilterEditorView(filterPattern: $filterPattern)
            } label: {
                HStack {
                    Text("过滤")
                    Spacer()
                    if !filterPattern.isEmpty {
                        Text(filterPattern)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }

            HStack {
                Text("备注")
                    .frame(width: 84, alignment: .leading)
                TextField("可选的", text: $remark)
            }
        } footer: {
            Text("BombX 只是一个代理工具，不提供任何代理服务器。如果服务器不可用或与服务器续费有关的问题，请与你的服务器提供商联系。")
        }
    }

    // MARK: - Manual Proxy Protocol Form Section

    private var manualProtocolFormSection: some View {
        Section {
            HStack {
                Text("地址")
                    .frame(width: 84, alignment: .leading)
                TextField("必填，域名或 IP", text: $serverHost)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.asciiCapable)
                    #endif
                    .autocorrectionDisabled()
            }

            HStack {
                Text("端口")
                    .frame(width: 84, alignment: .leading)
                TextField("必填，1-65535", text: $serverPort)
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
            }

            switch selectedType {
            case .shadowsocks:
                Picker("算法", selection: $ssCipher) {
                    ForEach(ssCiphers, id: \.self) { c in
                        Text(c).tag(c)
                    }
                }
                passwordRow(label: "密码", placeholder: "必填", text: $password)

            case .vmess:
                labeledField("UUID", placeholder: "必填", text: $uuid)
                Picker("算法", selection: $vmessCipher) {
                    Text("auto").tag("auto")
                    Text("aes-128-gcm").tag("aes-128-gcm")
                    Text("chacha20-poly1305").tag("chacha20-poly1305")
                    Text("none").tag("none")
                }
                labeledField("AlterId", placeholder: "0", text: $vmessAlterId)
                Picker("传输", selection: $transportType) {
                    Text("TCP").tag("tcp")
                    Text("WebSocket").tag("ws")
                    Text("gRPC").tag("grpc")
                }
                if transportType == "ws" || transportType == "grpc" {
                    labeledField("路径", placeholder: "/", text: $transportPath)
                    labeledField("Host", placeholder: "可选的", text: $transportHost)
                }
                Toggle("TLS", isOn: $tlsEnabled)
                if tlsEnabled {
                    labeledField("SNI", placeholder: "可选的", text: $sni)
                }

            case .vless:
                labeledField("UUID", placeholder: "必填", text: $uuid)
                Picker("流控", selection: $vlessFlow) {
                    Text("无").tag("")
                    Text("xtls-rprx-vision").tag("xtls-rprx-vision")
                }
                Picker("传输", selection: $transportType) {
                    Text("TCP").tag("tcp")
                    Text("WebSocket").tag("ws")
                    Text("gRPC").tag("grpc")
                }
                if transportType == "ws" || transportType == "grpc" {
                    labeledField("路径", placeholder: "/", text: $transportPath)
                    labeledField("Host", placeholder: "可选的", text: $transportHost)
                }
                Picker("安全", selection: $vlessSecurity) {
                    Text("TLS").tag("tls")
                    Text("Reality").tag("reality")
                    Text("None").tag("none")
                }
                if vlessSecurity != "none" {
                    labeledField("SNI", placeholder: "可选的", text: $sni)
                }
                if vlessSecurity == "reality" {
                    labeledField("公钥", placeholder: "PublicKey (pbk)", text: $realityPublicKey)
                    labeledField("ShortId", placeholder: "可选的 (sid)", text: $realityShortId)
                }

            case .trojan:
                passwordRow(label: "密码", placeholder: "必填", text: $password)
                labeledField("SNI", placeholder: "可选的", text: $sni)

            case .hysteria2:
                passwordRow(label: "密码", placeholder: "必填", text: $password)
                labeledField("SNI", placeholder: "可选的", text: $sni)
                labeledField("混淆密码", placeholder: "可选 (salamander)", text: $hy2ObfsPassword)

            case .tuic:
                labeledField("UUID", placeholder: "必填", text: $uuid)
                passwordRow(label: "密码", placeholder: "必填", text: $password)
                Picker("拥塞控制", selection: $tuicCongestion) {
                    Text("bbr").tag("bbr")
                    Text("cubic").tag("cubic")
                    Text("new_reno").tag("new_reno")
                }
                labeledField("SNI", placeholder: "可选的", text: $sni)

            case .anytls:
                passwordRow(label: "密码", placeholder: "必填", text: $password)
                labeledField("SNI", placeholder: "可选的", text: $sni)

            case .wireguard:
                passwordRow(label: "私钥", placeholder: "必填", text: $wgPrivateKey)
                labeledField("公钥", placeholder: "对端 PublicKey", text: $wgPeerPublicKey)
                labeledField("本地地址", placeholder: "10.0.0.2/32", text: $wgLocalAddress)
                labeledField("MTU", placeholder: "1280", text: $wgMtu)
                labeledField("Reserved", placeholder: "可选，如 1,2,3", text: $wgReserved)

            case .socks5, .socks5OverTls, .http, .https:
                labeledField("用户", placeholder: "可选的", text: $username)
                passwordRow(label: "密码", placeholder: "可选的", text: $password)
                if selectedType == .socks5OverTls || selectedType == .https {
                    labeledField("SNI", placeholder: "可选的", text: $sni)
                }

            default:
                EmptyView()
            }

            triStateRow(title: "UDP 转发", selection: $udpRelay)
            triStateRow(title: "允许不安全", selection: $allowInsecure)

            HStack {
                Text("备注")
                    .frame(width: 84, alignment: .leading)
                TextField("可选的", text: $remark)
            }
        } footer: {
            Text("BombX 只是一个代理工具，不提供任何代理服务器。如果服务器不可用或与服务器续费有关的问题，请与你的服务器提供商联系。")
        }
    }

    // MARK: - Raw Import Sheet ("导入...")

    private var rawImportSheet: some View {
        NavigationStack {
            VStack(spacing: 12) {
                HStack(spacing: 12) {
                    #if os(iOS)
                    Button {
                        if let clip = UIPasteboard.general.string {
                            rawImportText = clip
                        }
                    } label: {
                        Label("粘贴剪贴板", systemImage: "doc.on.clipboard")
                            .font(.subheadline)
                    }
                    .buttonStyle(.bordered)
                    #endif

                    Button {
                        showRawImportSheet = false
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                            showFileImporter = true
                        }
                    } label: {
                        Label("从文件导入", systemImage: "folder")
                            .font(.subheadline)
                    }
                    .buttonStyle(.bordered)

                    Spacer()
                }
                .padding(.horizontal)

                TextEditor(text: $rawImportText)
                    .font(.system(.footnote, design: .monospaced))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(Color.secondary.opacity(0.3), lineWidth: 1)
                    )
                    .padding(.horizontal)
            }
            .padding(.top, 8)
            .navigationTitle("导入节点 / 配置")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showRawImportSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        let trimmed = rawImportText.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmed.isEmpty else { return }
                        if !trimmed.contains("\n") && (trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://")) {
                            vm.addSubscriptionUrl(url: trimmed, name: nil, userAgent: nil)
                        } else if !trimmed.contains("\n") && trimmed.contains("://") {
                            vm.addManualNode(uri: trimmed)
                        } else {
                            vm.importSubscription(rawContent: trimmed, sourceUrl: nil)
                        }
                        rawImportText = ""
                        showRawImportSheet = false
                        dismiss()
                    }
                    .disabled(rawImportText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }

    // MARK: - Helpers

    private func triStateRow(title: String, selection: Binding<TriStateOption>) -> some View {
        Picker(title, selection: selection) {
            ForEach(TriStateOption.allCases) { opt in
                Text(opt.rawValue).tag(opt)
            }
        }
    }

    private func labeledField(_ label: String, placeholder: String, text: Binding<String>) -> some View {
        HStack {
            Text(label)
                .frame(width: 84, alignment: .leading)
            TextField(placeholder, text: text)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .autocorrectionDisabled()
        }
    }

    private func passwordRow(label: String, placeholder: String, text: Binding<String>) -> some View {
        HStack {
            Text(label)
                .frame(width: 84, alignment: .leading)
            if showNodePassword {
                TextField(placeholder, text: text)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
            } else {
                SecureField(placeholder, text: text)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
            }
            Button {
                showNodePassword.toggle()
            } label: {
                Image(systemName: showNodePassword ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
        }
    }

    private func handleSave() {
        localValidationError = nil
        if selectedType == .subscribe {
            let maxNodes = UInt32(maxNodesText.trimmingCharacters(in: .whitespacesAndNewlines))
            let options = SubscriptionImportOptions(
                url: subUrl,
                name: remark.isEmpty ? nil : remark,
                userAgent: userAgent.isEmpty ? nil : userAgent,
                maxNodes: maxNodes,
                filterPattern: filterPattern.isEmpty ? nil : filterPattern,
                allowInsecure: allowInsecure.boolValue,
                udpRelay: udpRelay.boolValue,
                tcpFastOpen: tcpFastOpen.boolValue
            )
            vm.addSubscriptionWithOptions(options)
            dismiss()
            return
        }

        guard let uri = buildManualNodeUri() else {
            return
        }
        vm.addManualNode(uri: uri)
        dismiss()
    }

    private func encodeComponent(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? s
    }

    private func buildManualNodeUri() -> String? {
        let host = serverHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let portStr = serverPort.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, let port = UInt16(portStr) else {
            localValidationError = "请填写有效的服务器地址和端口"
            return nil
        }
        let hostFormatted = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        let tag = remark.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "\(selectedType.rawValue)-\(host)"
            : remark.trimmingCharacters(in: .whitespacesAndNewlines)
        let encodedTag = encodeComponent(tag)
        let insecureVal = allowInsecure.boolValue == true ? "1" : nil

        switch selectedType {
        case .shadowsocks:
            guard !password.isEmpty else {
                localValidationError = "Shadowsocks 密码不能为空"
                return nil
            }
            let userInfo = "\(ssCipher):\(password)"
            let b64 = Data(userInfo.utf8).base64EncodedString()
            return "ss://\(b64)@\(hostFormatted):\(port)#\(encodedTag)"

        case .vmess:
            guard !uuid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                localValidationError = "VMess UUID 不能为空"
                return nil
            }
            let payload: [String: Any] = [
                "v": "2",
                "ps": tag,
                "add": host,
                "port": String(port),
                "id": uuid.trimmingCharacters(in: .whitespacesAndNewlines),
                "aid": vmessAlterId.isEmpty ? "0" : vmessAlterId,
                "scy": vmessCipher,
                "net": transportType,
                "type": "none",
                "host": transportHost,
                "path": transportPath,
                "tls": tlsEnabled ? "tls" : "",
                "sni": sni,
            ]
            guard let jsonData = try? JSONSerialization.data(withJSONObject: payload) else {
                localValidationError = "无法编码 VMess 配置"
                return nil
            }
            return "vmess://\(jsonData.base64EncodedString())"

        case .vless:
            let cleanUuid = uuid.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanUuid.isEmpty else {
                localValidationError = "VLESS UUID 不能为空"
                return nil
            }
            var params: [String] = ["encryption=none", "security=\(vlessSecurity)", "type=\(transportType)"]
            if !vlessFlow.isEmpty { params.append("flow=\(encodeComponent(vlessFlow))") }
            if !sni.isEmpty { params.append("sni=\(encodeComponent(sni))") }
            if !transportPath.isEmpty && transportType != "tcp" { params.append("path=\(encodeComponent(transportPath))") }
            if !transportHost.isEmpty && transportType != "tcp" { params.append("host=\(encodeComponent(transportHost))") }
            if vlessSecurity == "reality" {
                if !realityPublicKey.isEmpty { params.append("pbk=\(encodeComponent(realityPublicKey))") }
                if !realityShortId.isEmpty { params.append("sid=\(encodeComponent(realityShortId))") }
            }
            if let ins = insecureVal { params.append("allowInsecure=\(ins)") }
            return "vless://\(encodeComponent(cleanUuid))@\(hostFormatted):\(port)?\(params.joined(separator: "&"))#\(encodedTag)"

        case .trojan:
            guard !password.isEmpty else {
                localValidationError = "Trojan 密码不能为空"
                return nil
            }
            var params: [String] = []
            if !sni.isEmpty { params.append("sni=\(encodeComponent(sni))") }
            if let ins = insecureVal { params.append("allowInsecure=\(ins)") }
            let query = params.isEmpty ? "" : "?\(params.joined(separator: "&"))"
            return "trojan://\(encodeComponent(password))@\(hostFormatted):\(port)\(query)#\(encodedTag)"

        case .hysteria2:
            guard !password.isEmpty else {
                localValidationError = "Hysteria2 密码不能为空"
                return nil
            }
            var params: [String] = []
            if !sni.isEmpty { params.append("sni=\(encodeComponent(sni))") }
            if !hy2ObfsPassword.isEmpty {
                params.append("obfs=salamander")
                params.append("obfs-password=\(encodeComponent(hy2ObfsPassword))")
            }
            if let ins = insecureVal { params.append("insecure=\(ins)") }
            let query = params.isEmpty ? "" : "?\(params.joined(separator: "&"))"
            return "hysteria2://\(encodeComponent(password))@\(hostFormatted):\(port)\(query)#\(encodedTag)"

        case .tuic:
            let cleanUuid = uuid.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanUuid.isEmpty, !password.isEmpty else {
                localValidationError = "TUIC 需要填写 UUID 和密码"
                return nil
            }
            var params: [String] = ["congestion_control=\(tuicCongestion)"]
            if !sni.isEmpty { params.append("sni=\(encodeComponent(sni))") }
            if let ins = insecureVal { params.append("allow_insecure=\(ins)") }
            return "tuic://\(encodeComponent(cleanUuid)):\(encodeComponent(password))@\(hostFormatted):\(port)?\(params.joined(separator: "&"))#\(encodedTag)"

        case .anytls:
            guard !password.isEmpty else {
                localValidationError = "AnyTLS 密码不能为空"
                return nil
            }
            var params: [String] = []
            if !sni.isEmpty { params.append("sni=\(encodeComponent(sni))") }
            if let ins = insecureVal { params.append("insecure=\(ins)") }
            let query = params.isEmpty ? "" : "?\(params.joined(separator: "&"))"
            return "anytls://\(encodeComponent(password))@\(hostFormatted):\(port)\(query)#\(encodedTag)"

        case .wireguard:
            guard !wgPrivateKey.isEmpty, !wgPeerPublicKey.isEmpty else {
                localValidationError = "WireGuard 需要填写私钥和对端公钥"
                return nil
            }
            var params: [String] = ["publickey=\(encodeComponent(wgPeerPublicKey))"]
            if !wgLocalAddress.isEmpty { params.append("address=\(encodeComponent(wgLocalAddress))") }
            if !wgMtu.isEmpty { params.append("mtu=\(encodeComponent(wgMtu))") }
            if !wgReserved.isEmpty { params.append("reserved=\(encodeComponent(wgReserved))") }
            return "wireguard://\(encodeComponent(wgPrivateKey))@\(hostFormatted):\(port)?\(params.joined(separator: "&"))#\(encodedTag)"

        case .socks5, .socks5OverTls:
            let auth = username.isEmpty ? "" : "\(encodeComponent(username)):\(encodeComponent(password))@"
            var params: [String] = []
            if selectedType == .socks5OverTls {
                params.append("tls=1")
                if !sni.isEmpty { params.append("sni=\(encodeComponent(sni))") }
                if let ins = insecureVal { params.append("allowInsecure=\(ins)") }
            }
            let query = params.isEmpty ? "" : "?\(params.joined(separator: "&"))"
            return "socks5://\(auth)\(hostFormatted):\(port)\(query)#\(encodedTag)"

        case .http, .https:
            let scheme = selectedType == .https ? "https" : "http"
            let auth = username.isEmpty ? "" : "\(encodeComponent(username)):\(encodeComponent(password))@"
            var params: [String] = []
            if selectedType == .https {
                if !sni.isEmpty { params.append("sni=\(encodeComponent(sni))") }
                if let ins = insecureVal { params.append("allowInsecure=\(ins)") }
            }
            let query = params.isEmpty ? "" : "?\(params.joined(separator: "&"))"
            return "\(scheme)://\(auth)\(hostFormatted):\(port)\(query)#\(encodedTag)"

        default:
            localValidationError = "当前核心暂不支持 \(selectedType.rawValue) 协议"
            return nil
        }
    }
}

/// Shadowrocket-style "类型" protocol picker view (Screenshots 2 & 3).
struct NodeTypePickerView: View {
    @Binding var selectedType: AddNodeType
    @Environment(\.dismiss) private var dismiss
    @State private var unsupportedAlertType: AddNodeType? = nil

    var body: some View {
        List {
            // Standalone top card: Subscribe
            Section {
                typeRow(.subscribe)
            }

            // Section: 选择类型
            Section {
                ForEach(AddNodeType.protocolTypes) { item in
                    typeRow(item)
                }
            } header: {
                Text("选择类型")
            } footer: {
                Text("WireGuard® is registered trademarks of Jason A. Donenfeld. https://www.wireguard.com")
            }
        }
        .navigationTitle("类型")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .alert("暂未支持该协议", isPresented: Binding(
            get: { unsupportedAlertType != nil },
            set: { if !$0 { unsupportedAlertType = nil } }
        )) {
            Button("好", role: .cancel) {}
        } message: {
            if let t = unsupportedAlertType {
                Text("BombX 核心当前已内置 Shadowsocks、VMess、VLESS、Trojan、Hysteria2、TUIC、AnyTLS、WireGuard、Socks5、HTTP/HTTPS，\(t.rawValue) 将在后续版本中支持。")
            }
        }
    }

    private func typeRow(_ item: AddNodeType) -> some View {
        Button {
            if item.isSupported {
                selectedType = item
                dismiss()
            } else {
                unsupportedAlertType = item
            }
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.rawValue)
                        .foregroundStyle(item.isSupported ? .primary : .secondary)
                    if let sub = item.subtitle {
                        Text(sub)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if selectedType == item {
                    Image(systemName: "checkmark")
                        .foregroundStyle(Color.accentColor)
                        .fontWeight(.semibold)
                } else if !item.isSupported {
                    Text("即将支持")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.12))
                        .clipShape(Capsule())
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

/// Subscription node filter editor ("过滤").
struct SubscriptionFilterEditorView: View {
    @Binding var filterPattern: String

    var body: some View {
        Form {
            Section {
                TextField("例如：香港|日本|!过期|!剩余流量", text: $filterPattern)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
            } header: {
                Text("节点名称过滤规则")
            } footer: {
                Text("使用 | 或逗号分隔多个关键词。直接填写关键词表示仅保留匹配的节点；在关键词前加 ! 表示排除匹配节点（不区分大小写）。留空表示导入全部节点。")
            }

            if !filterPattern.isEmpty {
                Section {
                    Button("清空过滤规则", role: .destructive) {
                        filterPattern = ""
                    }
                }
            }
        }
        .navigationTitle("过滤")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

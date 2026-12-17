import SwiftUI
import Network
import Security
import UniformTypeIdentifiers
#if os(iOS)
import UIKit
#endif

// M4.15 T8 pages: MITM (CA, install guide, trust check, hosts, temporary
// bypass), HTTP rules (replaces the M4.5 rewrite list) and HTTP request
// records. Display and input only: cleaning, validation, matching, the rule
// tester and the CA itself all live in the core.

// MARK: - Helpers

private func formatMs(_ ms: UInt64) -> String {
    let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000)
    let f = DateFormatter()
    f.dateStyle = .medium
    f.timeStyle = .short
    return f.string(from: date)
}

private func formatClock(_ ms: UInt64) -> String {
    let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000)
    let f = DateFormatter()
    f.dateFormat = "HH:mm:ss"
    return f.string(from: date)
}

/// Colon-separated hex, in groups so a long fingerprint wraps cleanly.
private func shortFingerprint(_ hex: String) -> String {
    let clean = hex.replacingOccurrences(of: ":", with: "").uppercased()
    var parts: [String] = []
    var idx = clean.startIndex
    while idx < clean.endIndex {
        let next = clean.index(idx, offsetBy: 2, limitedBy: clean.endIndex) ?? clean.endIndex
        parts.append(String(clean[idx..<next]))
        idx = next
    }
    return parts.joined(separator: ":")
}

// MARK: - Trust check (system query only)

/// Asks the system whether a certificate signed by our CA is trusted for the
/// test host name. No anchors are set, so only the system trust store and the
/// user's trust settings count.
enum MitmTrustEvaluator {
    struct Outcome {
        let trusted: Bool
        let detail: String
    }

    static func evaluate(_ test: MitmTrustTest) -> Outcome {
        guard let leaf = SecCertificateCreateWithData(nil, test.leafDer as CFData) else {
            return Outcome(trusted: false, detail: "测试证书读不出来")
        }
        var certs: [SecCertificate] = [leaf]
        if let ca = SecCertificateCreateWithData(nil, test.caDer as CFData) {
            certs.append(ca)
        }
        let policy = SecPolicyCreateSSL(true, test.hostname as CFString)
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(certs as CFArray, policy, &trust)
        guard status == errSecSuccess, let trust else {
            return Outcome(trusted: false, detail: "系统没能建立信任检查（\(status)）")
        }
        // The test certificate has no revocation endpoint; don't go online.
        SecTrustSetNetworkFetchAllowed(trust, false)
        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) {
            return Outcome(trusted: true, detail: "系统信任这张证书签出的 \(test.hostname)")
        }
        let reason = error.map { CFErrorCopyDescription($0) as String } ?? "系统不信任"
        return Outcome(trusted: false, detail: reason)
    }
}

// MARK: - One-shot local profile server

/// Serves the CA profile on 127.0.0.1 so Safari can download it (iOS installs
/// configuration profiles from Safari). Each start uses a new random path;
/// the listener stops after the first download or after five minutes.
final class ProfileServer {
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "bombx.mitm-profile-server")
    private var data = Data()
    private var path = ""
    private var stopWork: DispatchWorkItem?

    deinit {
        listener?.cancel()
    }

    /// Calls `onReady` on the main queue with the download URL, or nil if the
    /// listener could not start.
    func start(serving data: Data, onReady: @escaping (URL?) -> Void) {
        stop()
        self.data = data
        self.path = "/" + UUID().uuidString.lowercased() + ".mobileconfig"
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        params.acceptLocalOnly = true
        let listener: NWListener
        do {
            listener = try NWListener(using: params)
        } catch {
            DispatchQueue.main.async { onReady(nil) }
            return
        }
        self.listener = listener
        var reported = false
        listener.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                guard !reported, let port = listener.port?.rawValue else { return }
                reported = true
                let url = URL(string: "http://127.0.0.1:\(port)\(self.path)")
                DispatchQueue.main.async { onReady(url) }
            case .failed, .cancelled:
                if !reported {
                    reported = true
                    DispatchQueue.main.async { onReady(nil) }
                }
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] conn in
            self?.handle(conn)
        }
        listener.start(queue: queue)
        scheduleStop(after: 300)
    }

    func stop() {
        stopWork?.cancel()
        stopWork = nil
        listener?.cancel()
        listener = nil
    }

    private func scheduleStop(after seconds: Double) {
        stopWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.listener?.cancel()
            self?.listener = nil
        }
        stopWork = work
        queue.asyncAfter(deadline: .now() + seconds, execute: work)
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        conn.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [weak self] content, _, _, _ in
            guard let self else {
                conn.cancel()
                return
            }
            let request = content.flatMap { String(data: $0, encoding: .utf8) } ?? ""
            let firstLine = request.components(separatedBy: "\r\n").first ?? ""
            let parts = firstLine.split(separator: " ")
            let isGet = parts.count >= 2 && (parts[0] == "GET" || parts[0] == "HEAD")
            let matches = isGet && String(parts[1]) == self.path
            if matches {
                let head = "HTTP/1.1 200 OK\r\n"
                    + "Content-Type: application/x-apple-aspen-config\r\n"
                    + "Content-Disposition: attachment; filename=\"BombX-MITM-CA.mobileconfig\"\r\n"
                    + "Content-Length: \(self.data.count)\r\n"
                    + "Cache-Control: no-store\r\n"
                    + "Connection: close\r\n\r\n"
                var payload = Data(head.utf8)
                if parts[0] == "GET" {
                    payload.append(self.data)
                }
                conn.send(content: payload, completion: .contentProcessed { _ in conn.cancel() })
                if parts[0] == "GET" {
                    // One download is enough; give Safari a moment, then close.
                    self.scheduleStop(after: 5)
                }
            } else {
                let body = "Not Found"
                let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                conn.send(content: Data(resp.utf8), completion: .contentProcessed { _ in conn.cancel() })
            }
        }
    }
}

// MARK: - MITM page

struct MitmView: View {
    @ObservedObject var vm: AetherViewModel
    @Environment(\.openURL) private var openURL

    @State private var newHosts = ""
    @State private var showRegenerateConfirm = false
    @State private var showDeleteConfirm = false
    @State private var showImporter = false
    @State private var pendingP12: Data?
    @State private var p12Passphrase = ""
    @State private var showPassphraseSheet = false
    @State private var showImportConfirm = false
    @State private var showSkipVerifyConfirm = false
    @State private var profileFileURL: URL?
    @State private var profileServer = ProfileServer()
    @State private var installNote: String?

    var body: some View {
        List {
            caSection
            if vm.mitmCaInfo != nil {
                installSection
                trustSection
            }
            settingsSection
            hostsSection
            statusSection
        }
        .navigationTitle("HTTPS 解密（MITM）")
        .onAppear { vm.refreshMitm() }
        .refreshable { vm.refreshMitm() }
        .onDisappear { profileServer.stop() }
        .alert("重新生成证书？", isPresented: $showRegenerateConfirm) {
            Button("取消", role: .cancel) {}
            Button("重新生成", role: .destructive) { vm.generateMitmCa() }
        } message: {
            Text("旧证书会立刻失效。已经装过旧证书的设备要删掉旧描述文件，再装新的并重新打开完全信任。")
        }
        .alert("删除证书？", isPresented: $showDeleteConfirm) {
            Button("取消", role: .cancel) {}
            Button("删除", role: .destructive) { vm.deleteMitmCa() }
        } message: {
            Text("删除后 HTTPS 解密停止工作，Keychain 里的私钥也会删掉。设备上装过的描述文件需要你在系统设置里自己移除。")
        }
        .alert("导入这把私钥？", isPresented: $showImportConfirm) {
            Button("取消", role: .cancel) {
                pendingP12 = nil
                p12Passphrase = ""
            }
            Button("导入", role: .destructive) {
                if let data = pendingP12 {
                    vm.importMitmCa(p12: data, passphrase: p12Passphrase)
                }
                pendingP12 = nil
                p12Passphrase = ""
            }
        } message: {
            Text("p12 里的私钥能解密经过 BombX 的 HTTPS 流量。只导入你自己生成、且确认没有外传的证书。导入后会替换当前证书。")
        }
        .alert("跳过上游证书校验？", isPresented: $showSkipVerifyConfirm) {
            Button("取消", role: .cancel) {}
            Button("跳过校验", role: .destructive) { vm.setMitmSkipVerify(true) }
        } message: {
            Text("打开后，BombX 不再检查解密域名的服务器证书，冒充的服务器也会被当成真的。只在调试自签名服务器时打开。")
        }
        .fileImporter(
            isPresented: $showImporter,
            allowedContentTypes: [.pkcs12, .data],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let url = urls.first {
                let granted = url.startAccessingSecurityScopedResource()
                defer { if granted { url.stopAccessingSecurityScopedResource() } }
                if let data = try? Data(contentsOf: url) {
                    pendingP12 = data
                    p12Passphrase = ""
                    showPassphraseSheet = true
                }
            }
        }
        .sheet(isPresented: $showPassphraseSheet) { passphraseSheet }
    }

    // MARK: CA

    private var caSection: some View {
        Section {
            if let ca = vm.mitmCaInfo {
                LabeledContent("名称", value: ca.commonName)
                LabeledContent("来源", value: ca.source == .generated ? "本机生成" : "导入")
                LabeledContent("有效期", value: "\(formatMs(ca.notBeforeMs)) 至 \(formatMs(ca.notAfterMs))")
                LabeledContent("算法", value: ca.keyAlgorithm)
                VStack(alignment: .leading, spacing: 4) {
                    Text("SHA-256 指纹")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(shortFingerprint(ca.fingerprintSha256))
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                }
                if !ca.privateKeyAvailable {
                    Label("Keychain 里找不到这张证书的私钥，解密不会工作。请重新生成或重新导入。", systemImage: "exclamationmark.triangle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
                Button("重新生成证书") { showRegenerateConfirm = true }
                Button("从 p12 文件导入") { showImporter = true }
                Button("删除证书", role: .destructive) { showDeleteConfirm = true }
            } else {
                Text("还没有证书。生成一张后装到设备上并打开完全信任，BombX 才能解密你指定的域名。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button("生成证书") { vm.generateMitmCa() }
                    .buttonStyle(.borderedProminent)
                Button("从 p12 文件导入") { showImporter = true }
            }
        } header: {
            Text("证书")
        } footer: {
            Text("私钥只存在本机 Keychain，不进配置、不进导出文件，也不会同步。")
        }
    }

    // MARK: Install guide

    private var installSection: some View {
        Section {
            #if os(iOS)
            Button {
                startSafariInstall()
            } label: {
                Label("用 Safari 下载描述文件", systemImage: "safari")
            }
            #else
            Button {
                openProfileOnMac()
            } label: {
                Label("打开描述文件", systemImage: "doc.badge.gearshape")
            }
            #endif
            if let url = profileFileURL {
                ShareLink(item: url) {
                    Label("存到文件或分享", systemImage: "square.and.arrow.up")
                }
            } else {
                Button {
                    profileFileURL = writeProfileFile()
                } label: {
                    Label("准备描述文件，存到文件或分享", systemImage: "doc")
                }
            }
            if let note = installNote {
                Text(note)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Array(installSteps.enumerated()), id: \.offset) { i, step in
                    Text("\(i + 1). \(step)")
                        .font(.footnote)
                }
            }
            .padding(.vertical, 2)
        } header: {
            Text("安装证书")
        }
    }

    private var installSteps: [String] {
        #if os(iOS)
        return [
            "点上面的按钮，Safari 会提示下载描述文件，点「允许」。",
            "打开「设置」，点顶部的「已下载描述文件」，按提示安装。",
            "到「设置 → 通用 → 关于本机 → 证书信任设置」，打开这张 BombX 证书的完全信任。",
            "回到这里点「检测信任」。",
        ]
        #else
        return [
            "点上面的按钮，系统会把描述文件交给「系统设置」。",
            "打开「系统设置 → 隐私与安全性 → 描述文件」（或「通用 → 设备管理」），安装 BombX 描述文件。",
            "如果检测仍未受信，在「钥匙串访问」里双击这张证书，把「使用此证书时」改成「始终信任」。",
            "回到这里点「检测信任」。",
        ]
        #endif
    }

    private func writeProfileFile() -> URL? {
        guard let data = vm.mitmCaProfile() else { return nil }
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("BombX-MITM-CA.mobileconfig")
        do {
            try data.write(to: url, options: .atomic)
            return url
        } catch {
            installNote = "描述文件写不进临时目录：\(error.localizedDescription)"
            return nil
        }
    }

    #if os(iOS)
    private func startSafariInstall() {
        guard let data = vm.mitmCaProfile() else { return }
        installNote = nil
        profileServer.start(serving: data) { url in
            guard let url else {
                installNote = "本机下载服务没能启动，可以改用「存到文件或分享」，再在「文件」里点开描述文件。"
                return
            }
            // Keep the listener alive while Safari fetches the file.
            var task: UIBackgroundTaskIdentifier = .invalid
            task = UIApplication.shared.beginBackgroundTask(withName: "mitm-profile") {
                UIApplication.shared.endBackgroundTask(task)
                task = .invalid
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 25) {
                if task != .invalid {
                    UIApplication.shared.endBackgroundTask(task)
                    task = .invalid
                }
            }
            openURL(url)
        }
    }
    #else
    private func openProfileOnMac() {
        guard let url = writeProfileFile() else { return }
        profileFileURL = url
        openURL(url)
        installNote = "已交给系统设置。装好后回来检测信任。"
    }
    #endif

    // MARK: Trust check

    private var trustSection: some View {
        Section {
            HStack {
                Button("检测信任") { vm.checkMitmTrust() }
                    .buttonStyle(.bordered)
                Spacer()
                switch vm.mitmTrusted {
                case .some(true):
                    Label("已受信", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                case .some(false):
                    Label("未受信", systemImage: "xmark.seal")
                        .foregroundStyle(.red)
                case .none:
                    Text("还没检测")
                        .foregroundStyle(.secondary)
                }
            }
            if let detail = vm.mitmTrustDetail {
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("信任检测")
        } footer: {
            Text("用这张证书签一张测试证书，让系统判断是否受信。未受信时，被解密的 App 会连不上。")
        }
    }

    // MARK: Settings

    private var settingsSection: some View {
        Section {
            Toggle("启用 HTTPS 解密", isOn: Binding(
                get: { vm.mitmSettings?.enabled ?? false },
                set: { vm.setMitmEnabled($0) }
            ))
            .disabled(vm.mitmSettings == nil)
            Toggle("跳过上游证书校验（高风险）", isOn: Binding(
                get: { vm.mitmSettings?.skipServerCertVerify ?? false },
                set: { newValue in
                    if newValue {
                        showSkipVerifyConfirm = true
                    } else {
                        vm.setMitmSkipVerify(false)
                    }
                }
            ))
            .disabled(vm.mitmSettings == nil)
        } header: {
            Text("开关")
        } footer: {
            Text("只解密下面列出的域名，规则选路不变。列表为空或没有证书时不会解密。下次连接或规则重新生效后起作用。")
        }
    }

    // MARK: Hosts

    private var hostsSection: some View {
        Section {
            HStack {
                TextField("例如 *.example.com 或 -pay.example.com", text: $newHosts)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()
                Button("添加") {
                    vm.addMitmHostnames(newHosts)
                    newHosts = ""
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(newHosts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            let hosts = vm.mitmSettings?.hostnames ?? []
            if hosts.isEmpty {
                Text("还没有要解密的域名。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(hosts, id: \.self) { host in
                    HStack {
                        Text(host)
                            .font(.footnote.monospaced())
                        Spacer()
                        if host.hasPrefix("-") {
                            Text("排除")
                                .font(.caption2.bold())
                                .foregroundStyle(.orange)
                        }
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                        Button(role: .destructive) {
                            vm.removeMitmHostname(host)
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                    .contextMenu {
                        Button(role: .destructive) {
                            vm.removeMitmHostname(host)
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }
            }
        } header: {
            Text("解密域名（\(vm.mitmSettings?.hostnames.count ?? 0)）")
        } footer: {
            Text("支持 * 和 ? 通配，前面加 - 表示排除（排除优先），也可以写 host:port。一次可以粘贴多个，用空格或逗号隔开。")
        }
    }

    // MARK: Status and temporary bypass

    private var statusSection: some View {
        Section {
            if let status = vm.mitmStatus {
                LabeledContent("隧道里的证书", value: status.caLoaded ? "已加载" : "未加载")
                LabeledContent("生效域名", value: "\(status.activeHosts)")
                LabeledContent("证书缓存", value: "\(status.leafCacheLen) 张")
                if status.bypass.isEmpty {
                    Text("没有临时放行的域名。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(status.bypass, id: \.host) { entry in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(entry.host)
                                    .font(.footnote.monospaced())
                                Spacer()
                                Button("恢复解密") { vm.clearMitmBypass(host: entry.host) }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                            }
                            Text("\(entry.reason)，放行到 \(formatClock(entry.untilMs))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Button("全部恢复解密") { vm.clearMitmBypass(host: nil) }
                }
            } else {
                Text("隧道没有运行，连上后这里会显示解密状态和临时放行的域名。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Button("刷新状态") { vm.refreshMitmStatus() }
        } header: {
            Text("运行状态与临时放行")
        } footer: {
            Text("某个 App 连续两次拒绝 BombX 的证书（多半是做了证书固定），这个域名会自动放行 1 小时，不再解密。")
        }
    }

    private var passphraseSheet: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("p12 密码（没有就留空）", text: $p12Passphrase)
                } footer: {
                    Text("密码只用于这次导入，不会保存。")
                }
            }
            .navigationTitle("导入证书")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        pendingP12 = nil
                        p12Passphrase = ""
                        showPassphraseSheet = false
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("下一步") {
                        showPassphraseSheet = false
                        // Ask separately once the sheet is gone (plan §2.2).
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                            showImportConfirm = true
                        }
                    }
                }
            }
        }
    }
}

// MARK: - HTTP rules page

private func kindTitle(_ kind: HttpRuleKind) -> String {
    switch kind {
    case .reject: return "拒绝"
    case .redirect: return "重定向"
    case .urlRewrite: return "改 URL"
    case .header: return "Header"
    case .body: return "Body"
    case .mapLocal: return "本地响应"
    }
}

private func rejectTitle(_ v: HttpRejectVariant) -> String {
    switch v {
    case .reject: return "reject（404）"
    case .reject200: return "reject-200（空 200）"
    case .rejectImg: return "reject-img（1×1 GIF）"
    case .rejectDict: return "reject-dict（{}）"
    case .rejectArray: return "reject-array（[]）"
    case .rejectVideo: return "reject-video（空视频）"
    case .rejectDrop: return "reject-drop（直接断开）"
    }
}

private func headerOpTitle(_ op: HttpHeaderOpKind) -> String {
    switch op {
    case .add: return "添加"
    case .delete: return "删除"
    case .replace: return "替换（有才改）"
    case .replaceRegex: return "正则替换"
    case .set: return "设置（没有就加）"
    }
}

private func phaseTitle(_ p: HttpRulePhase) -> String {
    p == .request ? "请求" : "响应"
}

/// One line describing what a rule does, from its fields.
private func ruleSummary(_ r: HttpRuleView) -> String {
    switch r.kind {
    case .reject:
        return rejectTitle(r.reject)
    case .redirect:
        return "\(r.status) → \(r.value)"
    case .urlRewrite:
        return "→ \(r.value)"
    case .header:
        switch r.headerOp {
        case .delete:
            return "\(phaseTitle(r.phase)) 删除 \(r.headerName)"
        case .replaceRegex:
            return "\(phaseTitle(r.phase)) \(r.headerName)：\(r.regex) → \(r.value)"
        default:
            return "\(phaseTitle(r.phase)) \(headerOpTitle(r.headerOp)) \(r.headerName): \(r.value)"
        }
    case .body:
        return "\(phaseTitle(r.phase)) Body：\(r.regex) → \(r.value)"
    case .mapLocal:
        let ct = r.contentType.isEmpty ? "" : " \(r.contentType)"
        return "\(r.status)\(ct)，\(r.value.utf8.count) 字节"
    }
}

private func emptyHttpRule() -> HttpRuleView {
    HttpRuleView(
        id: "",
        kind: .reject,
        pattern: "",
        enabled: true,
        reject: .reject,
        status: 0,
        phase: .request,
        headerOp: .add,
        headerName: "",
        regex: "",
        value: "",
        contentType: "",
        note: "",
        origin: ""
    )
}

private struct EditingRule: Identifiable {
    let id = UUID()
    var rule: HttpRuleView
}

struct HttpRulesView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var editing: EditingRule?
    @State private var showTester = false

    var body: some View {
        List {
            Section {
                NavigationLink {
                    MitmView(vm: vm)
                } label: {
                    HStack {
                        Label("HTTPS 解密", systemImage: "lock.open")
                        Spacer()
                        Text(mitmSummary)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Button {
                    showTester = true
                } label: {
                    Label("用样例请求测试规则", systemImage: "testtube.2")
                }
            } footer: {
                Text("HTTPS 网址的规则要先在「HTTPS 解密」里加上域名才会生效；HTTP 网址直接生效。")
            }

            Section {
                if vm.httpRules.isEmpty {
                    Text("还没有 HTTP 规则。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(vm.httpRules, id: \.id) { rule in
                        ruleRow(rule)
                    }
                    .onMove { source, destination in
                        guard let from = source.first, from < vm.httpRules.count else { return }
                        let id = vm.httpRules[from].id
                        let to = destination > from ? destination - 1 : destination
                        if to != from {
                            vm.moveHttpRule(ruleId: id, toIndex: to)
                        }
                    }
                    .onDelete { offsets in
                        for idx in offsets where idx < vm.httpRules.count {
                            vm.deleteHttpRule(ruleId: vm.httpRules[idx].id)
                        }
                    }
                }
            } header: {
                Text("规则（\(vm.httpRules.count)）")
            } footer: {
                Text("从上往下匹配：拒绝、重定向、改 URL、本地响应这几类第一条命中就停；Header 和 Body 规则按顺序依次生效。")
            }
        }
        .navigationTitle("HTTP 规则")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    editing = EditingRule(rule: emptyHttpRule())
                } label: {
                    Label("添加规则", systemImage: "plus")
                }
            }
            #if os(iOS)
            ToolbarItem(placement: .navigationBarLeading) {
                EditButton()
            }
            #endif
        }
        .onAppear {
            vm.refreshHttpRules()
            vm.refreshMitm()
        }
        .sheet(item: $editing) { item in
            HttpRuleEditorSheet(vm: vm, draft: item.rule) {
                editing = nil
            }
        }
        .sheet(isPresented: $showTester) {
            HttpRuleTesterSheet(vm: vm)
        }
    }

    private var mitmSummary: String {
        guard let s = vm.mitmSettings else { return "" }
        if vm.mitmCaInfo == nil { return "没有证书" }
        if !s.enabled { return "已关闭" }
        return "\(s.hostnames.count) 个域名"
    }

    @ViewBuilder
    private func ruleRow(_ rule: HttpRuleView) -> some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(kindTitle(rule.kind))
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.orange.opacity(0.15))
                        .foregroundStyle(.orange)
                        .clipShape(Capsule())
                    if !rule.origin.isEmpty {
                        Text(rule.origin)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                Text(rule.pattern)
                    .font(.footnote.monospaced())
                    .lineLimit(2)
                Text(ruleSummary(rule))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                if !rule.note.isEmpty {
                    Text(rule.note)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .opacity(rule.enabled ? 1 : 0.45)
            Spacer()
            Toggle("", isOn: Binding(
                get: { rule.enabled },
                set: { vm.setHttpRuleEnabled(rule, enabled: $0) }
            ))
            .labelsHidden()
        }
        .contentShape(Rectangle())
        .onTapGesture {
            editing = EditingRule(rule: rule)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
            Button(role: .destructive) {
                vm.deleteHttpRule(ruleId: rule.id)
            } label: {
                Label("删除", systemImage: "trash")
            }
        }
        .contextMenu {
            Button {
                editing = EditingRule(rule: rule)
            } label: {
                Label("编辑", systemImage: "pencil")
            }
            Button(role: .destructive) {
                vm.deleteHttpRule(ruleId: rule.id)
            } label: {
                Label("删除", systemImage: "trash")
            }
        }
    }
}

// MARK: - Rule editor

private struct HttpRuleEditorSheet: View {
    @ObservedObject var vm: AetherViewModel
    @State var draft: HttpRuleView
    let onClose: () -> Void

    private static let kinds: [HttpRuleKind] = [.reject, .redirect, .urlRewrite, .header, .body, .mapLocal]
    private static let rejects: [HttpRejectVariant] = [
        .reject, .reject200, .rejectImg, .rejectDict, .rejectArray, .rejectVideo, .rejectDrop,
    ]
    private static let headerOps: [HttpHeaderOpKind] = [.add, .delete, .replace, .replaceRegex, .set]

    var body: some View {
        NavigationStack {
            Form {
                if let err = vm.lastError {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
                Section {
                    Picker("类型", selection: $draft.kind) {
                        ForEach(Self.kinds, id: \.self) { k in
                            Text(kindTitle(k)).tag(k)
                        }
                    }
                    TextField("URL 匹配正则，例如 ^https?://ad\\.example\\.com/", text: $draft.pattern, axis: .vertical)
                        .font(.footnote.monospaced())
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                    Toggle("启用", isOn: $draft.enabled)
                } footer: {
                    Text("匹配写正则（不支持前瞻和反向引用）。")
                }

                kindFields

                Section("备注") {
                    TextField("可选", text: $draft.note)
                }
                if !draft.origin.isEmpty {
                    Section {
                        LabeledContent("来源", value: draft.origin)
                    }
                }
            }
            .navigationTitle(draft.id.isEmpty ? "添加 HTTP 规则" : "编辑 HTTP 规则")
            .onAppear { vm.lastError = nil }
            .onChange(of: draft.kind) { _ in
                // Status codes mean different things per kind; let the core
                // pick the default again.
                draft.status = 0
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { onClose() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        if vm.saveHttpRule(draft) {
                            onClose()
                        }
                    }
                    .disabled(draft.pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }

    @ViewBuilder
    private var kindFields: some View {
        switch draft.kind {
        case .reject:
            Section("怎么拒绝") {
                Picker("方式", selection: $draft.reject) {
                    ForEach(Self.rejects, id: \.self) { v in
                        Text(rejectTitle(v)).tag(v)
                    }
                }
            }
        case .redirect:
            Section {
                Picker("状态码", selection: redirectStatus) {
                    Text("302").tag(UInt16(302))
                    Text("307").tag(UInt16(307))
                }
                .pickerStyle(.segmented)
                urlField("重定向到，可用 $1 引用匹配组", text: $draft.value)
            } header: {
                Text("重定向")
            }
        case .urlRewrite:
            Section {
                urlField("新 URL，可用 $1 引用匹配组", text: $draft.value)
            } header: {
                Text("改 URL（不重定向）")
            } footer: {
                Text("请求悄悄发到新地址，App 看不到变化。")
            }
        case .header:
            Section("Header") {
                Picker("阶段", selection: $draft.phase) {
                    Text("请求").tag(HttpRulePhase.request)
                    Text("响应").tag(HttpRulePhase.response)
                }
                .pickerStyle(.segmented)
                Picker("操作", selection: $draft.headerOp) {
                    ForEach(Self.headerOps, id: \.self) { op in
                        Text(headerOpTitle(op)).tag(op)
                    }
                }
                plainField("Header 名称，例如 User-Agent", text: $draft.headerName)
                if draft.headerOp == .replaceRegex {
                    plainField("要替换的正则", text: $draft.regex)
                    plainField("替换成，可用 $1", text: $draft.value)
                } else if draft.headerOp != .delete {
                    plainField("值", text: $draft.value)
                }
            }
        case .body:
            Section {
                Picker("阶段", selection: $draft.phase) {
                    Text("请求").tag(HttpRulePhase.request)
                    Text("响应").tag(HttpRulePhase.response)
                }
                .pickerStyle(.segmented)
                plainField("要替换的正则", text: $draft.regex)
                TextField("替换成，可用 $1", text: $draft.value, axis: .vertical)
                    .font(.footnote.monospaced())
                    .lineLimit(1...6)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
            } header: {
                Text("Body 正则替换")
            } footer: {
                Text("只处理能解压的正文（gzip / deflate）；超过大小上限的正文原样放过。")
            }
        case .mapLocal:
            Section {
                TextField("状态码（默认 200）", text: mapStatusText)
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
                plainField("Content-Type，例如 application/json", text: $draft.contentType)
                TextField("返回内容", text: $draft.value, axis: .vertical)
                    .font(.footnote.monospaced())
                    .lineLimit(3...12)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
            } header: {
                Text("本地响应")
            } footer: {
                Text("命中后不连服务器，直接用这里的内容回答，最多 64 KiB。")
            }
        }
    }

    private var mapStatusText: Binding<String> {
        Binding(
            get: { draft.status == 0 ? "" : String(draft.status) },
            set: { draft.status = UInt16($0.filter(\.isNumber)) ?? 0 }
        )
    }

    private var redirectStatus: Binding<UInt16> {
        Binding(
            get: { draft.status == 307 ? 307 : 302 },
            set: { draft.status = $0 }
        )
    }

    private func urlField(_ title: String, text: Binding<String>) -> some View {
        TextField(title, text: text, axis: .vertical)
            .font(.footnote.monospaced())
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
            #endif
            .autocorrectionDisabled()
    }

    private func plainField(_ title: String, text: Binding<String>) -> some View {
        TextField(title, text: text)
            .font(.footnote.monospaced())
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .autocorrectionDisabled()
    }
}

// MARK: - Rule tester

/// "Name: value" per line into header fields. Lines without a colon are kept
/// as a name with an empty value so the core can report them.
private func headerFields(from text: String) -> [HttpHeaderField] {
    text.split(whereSeparator: \.isNewline).compactMap { line in
        let raw = String(line)
        if raw.trimmingCharacters(in: .whitespaces).isEmpty { return nil }
        if let colon = raw.firstIndex(of: ":") {
            let name = raw[..<colon].trimmingCharacters(in: .whitespaces)
            let value = raw[raw.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            return HttpHeaderField(name: name, value: value)
        }
        return HttpHeaderField(name: raw.trimmingCharacters(in: .whitespaces), value: "")
    }
}

private struct HttpRuleTesterSheet: View {
    @ObservedObject var vm: AetherViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var url = ""
    @State private var method = "GET"
    @State private var requestHeaders = ""
    @State private var requestBody = ""
    @State private var responseHeaders = ""
    @State private var responseBody = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("请求") {
                    TextField("https://example.com/path", text: $url)
                        .font(.footnote.monospaced())
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                    Picker("方法", selection: $method) {
                        ForEach(["GET", "POST", "PUT", "DELETE", "HEAD", "PATCH"], id: \.self) { m in
                            Text(m).tag(m)
                        }
                    }
                    multiline("请求头，每行一个 Name: value（可选）", text: $requestHeaders)
                    multiline("请求正文（可选）", text: $requestBody)
                }
                Section("样例响应（可选）") {
                    multiline("响应头，每行一个 Name: value", text: $responseHeaders)
                    multiline("响应正文", text: $responseBody)
                }
                Section {
                    Button("运行") {
                        vm.testHttpRules(HttpTestInput(
                            url: url.trimmingCharacters(in: .whitespacesAndNewlines),
                            method: method,
                            headers: headerFields(from: requestHeaders),
                            body: requestBody.isEmpty ? nil : requestBody,
                            responseHeaders: headerFields(from: responseHeaders),
                            responseBody: responseBody.isEmpty ? nil : responseBody
                        ))
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if let result = vm.httpTestResult {
                    resultSections(result)
                }
            }
            .navigationTitle("测试 HTTP 规则")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }

    @ViewBuilder
    private func resultSections(_ r: HttpTestResult) -> some View {
        Section("命中的规则") {
            if r.steps.isEmpty {
                Text("没有规则命中，请求原样发出。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(Array(r.steps.enumerated()), id: \.offset) { i, step in
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(i + 1). \(kindTitle(step.kind))（\(phaseTitle(step.phase))）\(step.origin)")
                            .font(.caption.weight(.semibold))
                        Text(step.effect)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        if let local = r.localResponse {
            Section("本地直接回答") {
                if local.closed {
                    Text("连接直接断开，不回任何内容。")
                        .font(.footnote)
                } else {
                    LabeledContent("状态码", value: "\(local.status)")
                    headerList(local.headers)
                    if !local.body.isEmpty {
                        Text(local.body)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                }
            }
        } else {
            Section("发出的请求") {
                Text(r.finalUrl)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                headerList(r.requestHeaders)
                if let body = r.requestBody, !body.isEmpty {
                    Text(body)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                }
            }
            if !r.responseHeaders.isEmpty || r.responseBody != nil {
                Section("改过的响应") {
                    headerList(r.responseHeaders)
                    if let body = r.responseBody, !body.isEmpty {
                        Text(body)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                }
            }
        }
        if !r.skipped.isEmpty {
            Section("跳过的规则") {
                ForEach(r.skipped, id: \.self) { line in
                    Text(line)
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
        }
    }

    @ViewBuilder
    private func headerList(_ headers: [HttpHeaderField]) -> some View {
        ForEach(Array(headers.enumerated()), id: \.offset) { _, h in
            Text("\(h.name): \(h.value)")
                .font(.caption2.monospaced())
                .textSelection(.enabled)
        }
    }

    private func multiline(_ title: String, text: Binding<String>) -> some View {
        TextField(title, text: text, axis: .vertical)
            .font(.footnote.monospaced())
            .lineLimit(1...6)
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .autocorrectionDisabled()
    }
}

// MARK: - HTTP request records (Inspector)

struct HttpRecordRow: View {
    let record: HttpRecordView

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(record.method)
                    .font(.caption2.weight(.bold))
                Text(record.status.map { "\($0)" } ?? "—")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(statusColor)
                if record.decrypted {
                    Image(systemName: "lock.open.fill")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                }
                Spacer()
                Text(formatClock(record.startedAtMs))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Text(record.url)
                .font(.caption.monospaced())
                .lineLimit(2)
            if !record.rewrites.isEmpty {
                Text(record.rewrites.joined(separator: "，"))
                    .font(.caption2)
                    .foregroundStyle(.orange)
                    .lineLimit(2)
            }
            ForEach(Array(record.scripts.enumerated()), id: \.offset) { _, run in
                Text("脚本 \(run.scriptName)（\(run.phase)）\(run.outcome)，\(run.elapsedMs) ms\(run.error.map { "：\($0)" } ?? "")")
                    .font(.caption2)
                    .foregroundStyle(run.error == nil ? Color.secondary : Color.red)
                    .lineLimit(2)
            }
        }
    }

    private var statusColor: Color {
        guard let s = record.status else { return .secondary }
        if s >= 400 { return .red }
        if s >= 300 { return .orange }
        return .green
    }
}

/// HTTP requests of one connection, shown in the connection sheet.
struct ConnectionHttpRecordsSection: View {
    @ObservedObject var vm: AetherViewModel
    let connId: UInt64

    var body: some View {
        let records = vm.httpRecords.filter { $0.connId == connId }
        if !records.isEmpty {
            Section("HTTP 请求（\(records.count)）") {
                ForEach(Array(records.enumerated()), id: \.offset) { _, r in
                    HttpRecordRow(record: r)
                }
            }
        }
    }
}

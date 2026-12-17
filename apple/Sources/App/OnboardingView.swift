import SwiftUI

/// Three-step first run: import → review what was imported → connect and
/// check. Ships no nodes, subscriptions or rule-set links (SPEC §5.4); every
/// decision is made by the core, this view only drives existing actions.
struct OnboardingView: View {
    @ObservedObject var vm: AetherViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var step = 1
    @AppStorage(InterfaceMode.key, store: InterfaceMode.store) private var isBeginnerMode: Bool = true
    @State private var input = ""
    @State private var showScanner = false
    @State private var submitted = false
    @State private var startedCheck = false

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                StepHeader(step: step)
                switch step {
                case 1: importStep
                case 2: reviewStep
                default: connectStep
                }
                Spacer(minLength: 0)
            }
            .padding()
            .navigationTitle("三步上手")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(step == 3 ? "完成" : "稍后") { finish() }
                }
            }
            #if os(iOS)
            .sheet(isPresented: $showScanner) {
                QRCodeScannerView { payload in
                    input = payload
                    submit()
                }
            }
            #endif
        }
    }

    // MARK: Step 1

    private var importStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("粘贴订阅链接或节点")
                .font(.title3.weight(.semibold))
            Text("支持订阅网址、节点链接（vless:// ss:// 等），以及 Clash、Surge / Shadowrocket、sing-box 配置内容，格式会自动识别。BombX 不内置任何节点或订阅。")
                .font(.footnote)
                .foregroundStyle(.secondary)
            TextEditor(text: $input)
                .font(.callout.monospaced())
                .frame(minHeight: 110, maxHeight: 180)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.secondary.opacity(0.3)))
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .autocorrectionDisabled()
            HStack {
                #if os(iOS)
                Button {
                    if let s = UIPasteboard.general.string { input = s }
                } label: {
                    Label("粘贴", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(.bordered)
                Button {
                    showScanner = true
                } label: {
                    Label("扫码", systemImage: "qrcode.viewfinder")
                }
                .buttonStyle(.bordered)
                #endif
                Spacer()
                Button {
                    submit()
                } label: {
                    if vm.isBusy { ProgressView() } else { Text("导入") }
                }
                .buttonStyle(.borderedProminent)
                .disabled(input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || vm.isBusy)
            }
            if submitted, !vm.isBusy, let err = vm.lastError {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote)
                    .foregroundStyle(.red)
            }
        }
        .onChange(of: vm.isBusy) { busy in
            if !busy, submitted, vm.lastError == nil, !vm.nodes.isEmpty { advanceToReview() }
        }
        .onChange(of: vm.nodes.count) { n in
            if submitted, !vm.isBusy, n > 0, vm.lastError == nil { advanceToReview() }
        }
    }

    private func submit() {
        submitted = true
        vm.lastError = nil
        vm.handleScannedPayload(input)
    }

    private func advanceToReview() {
        if let pid = vm.activeProfileId { vm.loadSubscriptionReport(profileId: pid) }
        withAnimation { step = 2 }
    }

    // MARK: Step 2

    private var reviewStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("看看导入了什么")
                .font(.title3.weight(.semibold))
            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    row("节点", "\(vm.nodes.count) 个")
                    row("策略组", vm.groups.isEmpty ? "无（直接使用节点）" : "\(vm.groups.count) 个")
                    row("规则", vm.rules.isEmpty ? "无（按路由模式处理）" : "\(vm.rules.count) 条")
                    if let r = vm.subscriptionReport {
                        if r.duplicatesSkipped > 0 { row("跳过的重复节点", "\(r.duplicatesSkipped) 个") }
                        if !r.warnings.isEmpty { row("提示", "\(r.warnings.count) 条，可在订阅卡片里查看") }
                    }
                    if let ir = vm.lastImportReport,
                       !ir.skippedSections.isEmpty || ir.remoteListsTotal > 0
                    {
                        Divider()
                        ImportReportSummary(report: ir)
                    }
                }
            }
            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    Text("你更想要哪种界面？")
                        .font(.subheadline.weight(.semibold))
                    Picker("界面", selection: $isBeginnerMode) {
                        Text("新手").tag(true)
                        Text("专家").tag(false)
                    }
                    .pickerStyle(.segmented)
                    Text(isBeginnerMode
                         ? "只留下开关、节点和订阅，以及智能选路。随时可以在设置里切换。"
                         : "显示全部页面：规则、配置文件、DNS、Tailscale、日志等。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            if !vm.smartUpgradeCandidates.isEmpty {
                GroupBox {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("这些测速组可以升级为智能组：按真实连接记住每个站点用哪个节点，失败时当场换节点。")
                            .font(.footnote)
                        ForEach(vm.smartUpgradeCandidates, id: \.self) { name in
                            HStack {
                                Text(name)
                                Spacer()
                                Button("升级") { vm.upgradeGroupToSmart(name) }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                            }
                        }
                    }
                }
            }
            Button {
                withAnimation { step = 3 }
            } label: {
                Text("下一步").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
        }
    }

    private func row(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).foregroundStyle(.secondary)
            Spacer()
            Text(v)
        }
        .font(.callout)
    }

    // MARK: Step 3

    private var connectStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("选择分流方式并连接")
                .font(.title3.weight(.semibold))
            Picker("路由模式", selection: Binding(get: { vm.routingMode }, set: { vm.setRoutingMode($0) })) {
                Text("规则（推荐）").tag(RoutingMode.rule)
                Text("全局代理").tag(RoutingMode.global)
                Text("全部直连").tag(RoutingMode.direct)
            }
            .pickerStyle(.segmented)
            Text(modeHint)
                .font(.footnote)
                .foregroundStyle(.secondary)
            Button {
                if !vm.isConnected { vm.toggleTunnel() }
            } label: {
                Label(vm.isConnected ? "已连接" : "连接", systemImage: "power")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(vm.isConnected ? .green : .accentColor)
            .disabled(vm.isConnected)

            if vm.isConnected {
                GroupBox("连通性体检") {
                    if vm.isCheckingUnlock {
                        HStack { ProgressView(); Text("正在检查出口…").foregroundStyle(.secondary) }
                    } else if let r = vm.unlockReport {
                        VStack(alignment: .leading, spacing: 4) {
                            Label("出口 \(r.exitIp)（\(r.countryCode)），延迟 \(r.exitLatencyMs) ms", systemImage: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                            Text("更多检查在首页 › 网络实验室。").font(.caption).foregroundStyle(.secondary)
                        }
                    } else {
                        Button("开始检查") { vm.runUnlockCheck() }
                    }
                }
            }
        }
        .onChange(of: vm.isConnected) { on in
            if on && !startedCheck {
                startedCheck = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { vm.runUnlockCheck() }
            }
        }
    }

    private var modeHint: String {
        switch vm.routingMode {
        case .global: return "所有流量都走代理节点。"
        case .direct: return "所有流量都不走代理，用于排查问题。"
        default: return vm.rules.isEmpty
            ? "导入的配置里没有规则，规则模式下等同于全局代理。规则集链接可以之后在配置页添加。"
            : "按导入的规则分流，国内直连、其余走代理（取决于你的规则）。"
        }
    }

    private func finish() {
        UserDefaults.standard.set(true, forKey: "onboarding_done")
        dismiss()
    }
}

private struct StepHeader: View {
    let step: Int
    private let titles = ["导入", "确认", "连接"]

    var body: some View {
        HStack(spacing: 8) {
            ForEach(1...3, id: \.self) { i in
                HStack(spacing: 4) {
                    Image(systemName: i < step ? "checkmark.circle.fill" : (i == step ? "\(i).circle.fill" : "\(i).circle"))
                        .foregroundStyle(i <= step ? Color.accentColor : .secondary)
                    Text(titles[i - 1])
                        .font(.caption.weight(i == step ? .semibold : .regular))
                        .foregroundStyle(i <= step ? .primary : .secondary)
                }
                if i < 3 {
                    Rectangle().fill(Color.secondary.opacity(0.3)).frame(height: 1)
                }
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("第 \(step) 步，共 3 步")
    }
}

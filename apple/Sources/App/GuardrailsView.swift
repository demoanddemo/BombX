import SwiftUI
import AetherKit

/// M4.13 update guardrails (ADR-0018): protected services, held updates
/// and config history. Display only: every verdict comes from the Rust core.

// MARK: - Shared pieces

/// Verdict as icon + text (never colour alone).
struct ProtectionStatusBadge: View {
    let status: ProtectionStatus

    var body: some View {
        Label(Self.title(status), systemImage: Self.icon(status))
            .font(.caption.weight(.semibold))
            .foregroundStyle(Self.tint(status))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(Self.tint(status).opacity(0.12))
            .clipShape(Capsule())
            .accessibilityLabel("结论：\(Self.title(status))")
    }

    static func title(_ s: ProtectionStatus) -> String {
        switch s {
        case .block: return "阻止"
        case .unknown: return "待验证"
        case .changed: return "有变化"
        case .unchanged: return "无变化"
        }
    }

    static func icon(_ s: ProtectionStatus) -> String {
        switch s {
        case .block: return "xmark.octagon.fill"
        case .unknown: return "questionmark.diamond.fill"
        case .changed: return "arrow.triangle.swap"
        case .unchanged: return "checkmark.seal.fill"
        }
    }

    static func tint(_ s: ProtectionStatus) -> Color {
        switch s {
        case .block: return .red
        case .unknown: return .orange
        case .changed: return .blue
        case .unchanged: return .green
        }
    }

    static func explain(_ s: ProtectionStatus) -> String {
        switch s {
        case .block: return "新版本会让受保护的服务走不允许的出口、节点或域名解析。"
        case .unknown: return "没有发现违规，但缺少判断所需的信息，无法确认新版本是否安全。"
        case .changed: return "出口、节点或域名解析会变，但都在允许的范围内。"
        case .unchanged: return "受保护的服务走法不变。"
        }
    }
}

private extension View {
    /// No auto-capitalisation or correction (addresses, ports, server names).
    @ViewBuilder
    func plainEntry() -> some View {
        #if os(iOS)
        self.textInputAutocapitalization(.never).autocorrectionDisabled()
        #else
        self.autocorrectionDisabled()
        #endif
    }
}

private func formatTime(_ ms: UInt64) -> String {
    let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000)
    let f = DateFormatter()
    f.locale = Locale(identifier: "zh_CN")
    f.dateFormat = "M月d日 HH:mm"
    return f.string(from: date)
}

/// One service's old → new outcome, conclusion first, evidence below.
struct ProtectionItemView: View {
    let item: ProtectionItem
    var showBefore: Bool = true
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(item.serviceName).font(.body.weight(.medium))
                Spacer()
                ProtectionStatusBadge(status: item.status)
            }
            ForEach(item.reasons, id: \.self) { r in
                Label(r, systemImage: "info.circle")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            ForEach(item.missing, id: \.self) { m in
                Label("缺少：\(m)", systemImage: "questionmark.circle")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            DisclosureGroup("命中依据", isExpanded: $expanded) {
                VStack(alignment: .leading, spacing: 8) {
                    if showBefore {
                        outcome("现在", item.before)
                    }
                    outcome(showBefore ? "更新后" : "当前", item.after)
                }
                .padding(.top, 4)
            }
            .font(.caption)
        }
        .padding(.vertical, 2)
    }

    private func outcome(_ title: String, _ o: RouteOutcome) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption.weight(.semibold))
            Text("出口：\(o.target ?? "未知")")
            Text("节点：\(o.node ?? "无")")
            Text("域名解析：\(o.dns ?? "未知")")
            Text("规则：\(o.rule ?? "未知")")
                .foregroundStyle(.secondary)
        }
        .font(.caption)
    }
}

// MARK: - Protected services

struct ProtectedServicesView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var editing: ProtectedService? = nil

    var body: some View {
        List {
            if let report = vm.protectionReport, !report.items.isEmpty {
                Section {
                    HStack {
                        Text("当前配置自查")
                        Spacer()
                        ProtectionStatusBadge(status: report.overall)
                    }
                    ForEach(report.items, id: \.serviceId) { item in
                        ProtectionItemView(item: item, showBefore: false)
                    }
                } footer: {
                    Text(ProtectionStatusBadge.explain(report.overall))
                }
            }

            Section {
                if vm.protectedServices.isEmpty {
                    Text("还没有保护项。加上公司网站、家里的 NAS 这类不能随便换线路的服务后，订阅更新、改配置或 AI 改规则前都会先检查它们会不会受影响。")
                        .foregroundStyle(.secondary)
                }
                ForEach(vm.protectedServices, id: \.id) { svc in
                    Button {
                        editing = svc
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(svc.name).font(.body.weight(.medium)).foregroundStyle(.primary)
                            Text(svc.target).font(.caption.monospaced()).foregroundStyle(.secondary)
                            Text(summary(svc)).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                    .swipeActions {
                        Button("删除", role: .destructive) { vm.deleteProtectedService(id: svc.id) }
                    }
                }
            } header: {
                Text("保护清单（\(vm.protectedServices.count) / 50）")
            }
        }
        .navigationTitle("保护清单")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    editing = ProtectedService(
                        id: "", name: "", target: "", ip: nil, port: nil, udp: false,
                        allowedTargets: [], pinnedNode: nil, allowedDns: []
                    )
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("添加保护项")
            }
        }
        .sheet(item: Binding(
            get: { editing.map(EditingBox.init) },
            set: { editing = $0?.service }
        )) { box in
            ProtectedServiceEditor(vm: vm, service: box.service) { editing = nil }
        }
        .onAppear { vm.refreshGuardrails() }
    }

    private func summary(_ s: ProtectedService) -> String {
        var parts: [String] = []
        parts.append(s.allowedTargets.isEmpty ? "出口不限" : "出口：\(s.allowedTargets.joined(separator: "、"))")
        if let pin = s.pinnedNode { parts.append("固定节点：\(pin.nodeName)") }
        if !s.allowedDns.isEmpty { parts.append("解析：\(s.allowedDns.joined(separator: "、"))") }
        return parts.joined(separator: " · ")
    }
}

private struct EditingBox: Identifiable {
    let service: ProtectedService
    var id: String { service.id.isEmpty ? "new" : service.id }
}

struct ProtectedServiceEditor: View {
    @ObservedObject var vm: AetherViewModel
    let service: ProtectedService
    let onDone: () -> Void

    @State private var name = ""
    @State private var target = ""
    @State private var ip = ""
    @State private var port = ""
    @State private var udp = false
    @State private var allowed: Set<String> = []
    @State private var pinnedNodeName: String = ""
    @State private var dnsText = ""
    @State private var error: String? = nil

    private var targetChoices: [String] {
        vm.groups.map(\.name).filter { !$0.hasPrefix("__") } + ["DIRECT", "REJECT"]
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("服务") {
                    TextField("名称，例如 公司网站", text: $name)
                    TextField("网址或域名，例如 https://oa.example.com", text: $target)
                        .plainEntry()
                    TextField("已知 IP（可选）", text: $ip)
                        .plainEntry()
                    TextField("端口（可选，默认 443 / http 为 80）", text: $port)
                        .plainEntry()
                    Toggle("UDP", isOn: $udp)
                }
                Section {
                    ForEach(targetChoices, id: \.self) { t in
                        Button {
                            if allowed.contains(t) { allowed.remove(t) } else { allowed.insert(t) }
                        } label: {
                            HStack {
                                Text(t).foregroundStyle(.primary)
                                Spacer()
                                if allowed.contains(t) {
                                    Image(systemName: "checkmark").accessibilityLabel("已选")
                                }
                            }
                        }
                    }
                } header: {
                    Text("允许的出口")
                } footer: {
                    Text("不选表示出口不限。更新后走了没选的出口会被拦下。")
                }
                Section {
                    Picker("固定节点", selection: $pinnedNodeName) {
                        Text("不固定").tag("")
                        ForEach(vm.nodes, id: \.id) { n in
                            Text(n.name).tag(n.name)
                        }
                    }
                } footer: {
                    Text("固定后，更新让它换成别的节点（包括另一个订阅里的同名节点）会被拦下。智能组每次连接自己挑节点，只能判定为待验证。")
                }
                Section {
                    TextField("允许的解析上游，逗号分隔（可选）", text: $dnsText)
                        .plainEntry()
                } footer: {
                    Text("按配置里的写法填，例如 10.0.0.53、hosts、default。不填表示不限。")
                }
                if let error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle(service.id.isEmpty ? "添加保护项" : "编辑保护项")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { onDone() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") { save() }
                }
            }
            .onAppear(perform: load)
        }
    }

    private func load() {
        name = service.name
        target = service.target
        ip = service.ip ?? ""
        port = service.port.map(String.init) ?? ""
        udp = service.udp
        allowed = Set(service.allowedTargets)
        pinnedNodeName = service.pinnedNode?.nodeName ?? ""
        dnsText = service.allowedDns.joined(separator: ", ")
    }

    private func save() {
        let portValue = UInt16(port.trimmingCharacters(in: .whitespaces))
        if !port.trimmingCharacters(in: .whitespaces).isEmpty && portValue == nil {
            error = "端口必须是 1 到 65535 之间的数字"
            return
        }
        var pin: NodeRef? = nil
        if !pinnedNodeName.isEmpty {
            let profile = service.pinnedNode?.nodeName == pinnedNodeName
                ? (service.pinnedNode?.profileId ?? vm.activeProfileId ?? "")
                : (vm.activeProfileId ?? "")
            pin = NodeRef(profileId: profile, nodeName: pinnedNodeName)
        }
        let svc = ProtectedService(
            id: service.id,
            name: name,
            target: target,
            ip: ip.trimmingCharacters(in: .whitespaces).isEmpty ? nil : ip,
            port: portValue,
            udp: udp,
            allowedTargets: targetChoices.filter { allowed.contains($0) }
                + allowed.filter { !targetChoices.contains($0) }.sorted(),
            pinnedNode: pin,
            allowedDns: dnsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        )
        if let msg = vm.saveProtectedService(svc) {
            error = msg
        } else {
            onDone()
        }
    }
}

// MARK: - Held updates

struct PendingUpdatesView: View {
    @ObservedObject var vm: AetherViewModel

    var body: some View {
        List {
            if let msg = vm.guardMessage {
                Section {
                    Label(msg, systemImage: "checkmark.circle")
                }
            }
            if vm.pendingUpdates.isEmpty {
                Section {
                    Text("没有待处理的更新。")
                        .foregroundStyle(.secondary)
                }
            }
            ForEach(vm.pendingUpdates, id: \.id) { p in
                NavigationLink {
                    PendingUpdateDetailView(vm: vm, pending: p)
                } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(p.sourceName).font(.body.weight(.medium))
                            Spacer()
                            ProtectionStatusBadge(status: p.report.overall)
                        }
                        Text("\(Self.kind(p.sourceKind)) · \(formatTime(p.createdAtMs))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .navigationTitle("待处理更新")
        .onAppear { vm.refreshGuardrails() }
        .onDisappear { vm.guardMessage = nil }
    }

    static func kind(_ k: String) -> String {
        switch k {
        case "subscription": return "订阅更新"
        case "config": return "配置文件"
        case "ai": return "AI 改规则"
        case "smart": return "智能组"
        default: return k
        }
    }
}

struct PendingUpdateDetailView: View {
    @ObservedObject var vm: AetherViewModel
    let pending: PendingUpdate
    @Environment(\.dismiss) private var dismiss
    @State private var confirmApply = false
    @State private var confirmOverride = false
    @State private var error: String? = nil

    private var affected: [ProtectionItem] {
        pending.report.items.filter { $0.status == .block || $0.status == .unknown }
    }

    var body: some View {
        List {
            Section {
                HStack {
                    Text("结论")
                    Spacer()
                    ProtectionStatusBadge(status: pending.report.overall)
                }
                Text(ProtectionStatusBadge.explain(pending.report.overall))
                    .font(.callout)
                LabeledContent("来源", value: PendingUpdatesView.kind(pending.sourceKind) + " · " + pending.sourceName)
                LabeledContent("时间", value: formatTime(pending.createdAtMs))
            } footer: {
                Text("这次更新还没有生效，当前配置保持不变。")
            }

            if !affected.isEmpty {
                Section {
                    ForEach(affected, id: \.serviceId) { ProtectionItemView(item: $0) }
                } header: {
                    Text("受影响的服务（\(affected.count)）")
                } footer: {
                    // Beginners can't see the protected list or the rules it
                    // points at; offer the switch instead of a dead end.
                    SwitchToExpertButton()
                }
            }
            let others = pending.report.items.filter { $0.status != .block && $0.status != .unknown }
            if !others.isEmpty {
                Section("其他保护项") {
                    ForEach(others, id: \.serviceId) { ProtectionItemView(item: $0) }
                }
            }

            if let error {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                }
            }

            Section {
                Button("放弃这次更新", role: .destructive) {
                    vm.discardPendingUpdate(id: pending.id)
                    dismiss()
                }
                NavigationLink("修改保护项") { ProtectedServicesView(vm: vm) }
                Button("仍然应用…") { confirmApply = true }
            } footer: {
                Text(pending.report.overall == .block
                     ? "阻止的更新需要确认两次才能应用。"
                     : "确认后立即生效，可以在「配置历史」里回退。")
            }
        }
        .navigationTitle("更新预览")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .confirmationDialog("确定应用这次更新？", isPresented: $confirmApply, titleVisibility: .visible) {
            Button(pending.report.overall == .block ? "继续" : "应用") {
                if pending.report.overall == .block {
                    confirmOverride = true
                } else {
                    apply(override: false)
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text(ProtectionStatusBadge.explain(pending.report.overall))
        }
        .alert("再次确认", isPresented: $confirmOverride) {
            Button("仍然应用", role: .destructive) { apply(override: true) }
            Button("取消", role: .cancel) {}
        } message: {
            Text("应用后，受保护的服务会走不允许的线路。确定要这样做吗？")
        }
    }

    private func apply(override: Bool) {
        if let msg = vm.applyPendingUpdate(id: pending.id, overrideBlock: override) {
            error = msg
        } else {
            dismiss()
        }
    }
}

// MARK: - Config history

struct ConfigHistoryView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var restoreTarget: ConfigVersionView? = nil
    @State private var error: String? = nil

    var body: some View {
        List {
            if let msg = vm.guardMessage {
                Section { Label(msg, systemImage: "checkmark.circle") }
            }
            if let error {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                }
            }
            Section {
                if vm.configVersions.isEmpty {
                    Text("还没有历史版本。每次订阅更新、改配置或改规则生效后都会记一版。")
                        .foregroundStyle(.secondary)
                }
                ForEach(vm.configVersions, id: \.id) { v in
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(Self.reason(v.reason)).font(.body.weight(.medium))
                                if v.isActive {
                                    Label("正在使用", systemImage: "checkmark.circle.fill")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.green)
                                }
                            }
                            Text(formatTime(v.createdAtMs)).font(.caption).foregroundStyle(.secondary)
                            Text(v.summary).font(.caption2).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if !v.isActive {
                            Button("恢复") { restoreTarget = v }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                        }
                    }
                }
            } footer: {
                Text("保留最近 10 版（最多 8 MB），正在使用的一版不会被删。恢复不需要网络。")
            }
        }
        .navigationTitle("配置历史")
        .onAppear { vm.refreshGuardrails() }
        .onDisappear { vm.guardMessage = nil }
        .confirmationDialog(
            "恢复到这一版？",
            isPresented: Binding(get: { restoreTarget != nil }, set: { if !$0 { restoreTarget = nil } }),
            titleVisibility: .visible
        ) {
            Button("恢复") {
                if let t = restoreTarget { error = vm.restoreConfigVersion(id: t.id) }
                restoreTarget = nil
            }
            Button("取消", role: .cancel) { restoreTarget = nil }
        } message: {
            Text("订阅、配置文件、自定义规则、模块和节点选择会回到 \(restoreTarget.map { formatTime($0.createdAtMs) } ?? "") 的样子，之后会重新检查保护项。")
        }
    }

    static func reason(_ r: String) -> String {
        switch r {
        case "subscription": return "订阅更新"
        case "config": return "编辑配置"
        case "ai": return "AI 改规则"
        case "smart": return "智能组"
        case "rules": return "改规则"
        case "selection": return "切换节点"
        case "restore": return "恢复"
        default: return "其他"
        }
    }
}

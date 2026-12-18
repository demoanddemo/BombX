import SwiftUI
import AetherKit

// 请求详情 (redesign step 5): why one request went where it went, and what
// to do about it next time. Every step comes from the core's decision chain
// (get_connection_trace); this view only relabels and lays it out. The
// "以后" buttons call the existing create_rule_from_connection, and undo
// calls delete_user_rule.

/// One row of the "为什么走这里" route.
private struct BXRouteStep {
    let title: String
    let detail: String
    let figure: String?
    let highlight: Bool
}

/// What the user chose under "以后 <domain>".
private enum BXPinChoice: Equatable {
    case line(String)
    case fuse(deviceId: String, name: String)
    case direct
    case block

    var buttonTitle: String {
        switch self {
        case .line(let name): return "固定走线路「\(name)」"
        case .fuse(_, let name): return "固定走引信设备「\(name)」"
        case .direct: return "改走直连"
        case .block: return "拦截"
        }
    }

    var shortText: String {
        switch self {
        case .line(let name): return "走线路「\(name)」"
        case .fuse(_, let name): return "走引信设备「\(name)」"
        case .direct: return "直连"
        case .block: return "拦截"
        }
    }

    var action: RuleAction {
        switch self {
        case .line(let name): return .proxyGroup(groupId: name)
        case .fuse(let deviceId, _): return .proxyGroup(groupId: "FUSE:\(deviceId)")
        case .direct: return .direct
        case .block: return .reject
        }
    }

    var destination: BXDestination {
        switch self {
        case .line, .fuse: return .proxy
        case .direct: return .direct
        case .block: return .blocked
        }
    }
}

private struct BXAddedRule: Equatable {
    let id: String
    let text: String
}

struct BXRequestDetailView: View {
    @ObservedObject var vm: AetherViewModel
    let conn: ConnectionSummary

    @State private var pendingChoice: BXPinChoice?
    @State private var addedRule: BXAddedRule?
    @State private var ruleNote: String?
    @State private var confirmDecrypt = false
    @State private var decryptNote: String?

    /// The newest copy of this request (bytes and state keep changing).
    private var live: ConnectionSummary {
        vm.recentConnections.first(where: { $0.connId == conn.connId }) ?? conn
    }

    private var trace: ConnectionTrace? {
        guard let t = vm.connectionTrace, t.connection.connId == conn.connId else { return nil }
        return t
    }

    private var records: [HttpRecordView] {
        vm.httpRecords.filter { $0.connId == conn.connId }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BX.Metric.gap) {
                titleBlock
                factsGrid
                routeCard
                pinCard
                contentCard
                debugLink
            }
            .padding(.horizontal, BX.Metric.pagePadding)
            .padding(.top, 8)
            .padding(.bottom, 16)
        }
        .background(BX.Palette.ink.ignoresSafeArea())
        .navigationTitle("请求详情")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .onAppear {
            vm.loadConnectionTrace(connId: conn.connId)
            vm.refreshHttpRecords()
            vm.refreshMitm()
        }
        .confirmationDialog(
            pendingChoice.map { "以后 \(live.bxHostLabel) \($0.shortText)？" } ?? "",
            isPresented: Binding(
                get: { pendingChoice != nil },
                set: { if !$0 { pendingChoice = nil } }
            ),
            titleVisibility: .visible,
            presenting: pendingChoice
        ) { choice in
            Button("加这条规则") { apply(choice) }
            Button("取消", role: .cancel) {}
        } message: { _ in
            Text("会加一条规则并立刻生效，以后的新连接都按它走。加完可以撤销，也能在 策略 › 规则 里删掉。")
        }
        .confirmationDialog(
            "为 \(live.host) 开 HTTPS 解密？",
            isPresented: $confirmDecrypt,
            titleVisibility: .visible
        ) {
            Button("开启") { enableDecrypt() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("以后这个域名的新连接会被解密，能看到请求和响应。可以在 HTTPS 解密 的域名列表里移除。")
        }
    }

    // MARK: Title and facts

    private var titleBlock: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                BXRouteGlyph(destination: live.bxDestination, size: 12)
                Text(live.bxDestination.spokenName)
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
                if !records.filter({ $0.decrypted }).isEmpty {
                    BXDecryptedTag()
                }
            }
            Text(live.bxHostLabel)
                .font(BX.Typo.headline)
                .foregroundStyle(BX.Palette.text)
                .lineLimit(3)
                .minimumScaleFactor(0.7)
                .textSelection(.enabled)
                .accessibilityAddTraits(.isHeader)
            if let ip = live.dstIp, !ip.isEmpty, ip != live.host {
                Text("\(ip):\(live.dstPort)")
                    .font(BX.Typo.figureNote)
                    .foregroundStyle(BX.Palette.text3)
            }
        }
        .padding(.top, 4)
    }

    private var resultText: String {
        if let error = live.errorReason { return "失败：\(error)" }
        return live.isActive ? "进行中" : "已结束"
    }

    private var factsGrid: some View {
        LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
            BXFigureTile(label: "时间", value: BXFormat.clock(ms: live.startedAtMs))
            BXFigureTile(label: "大小", value: BXFormat.bytes(live.uploadBytes + live.downloadBytes))
            BXFigureTile(label: "协议", value: live.bxTransportLabel)
            BXFigureTile(label: "结果", value: resultText)
        }
    }

    // MARK: Why it went here

    private var routeCard: some View {
        BXCard {
            Text("为什么走这里")
                .font(BX.Typo.section)
                .foregroundStyle(BX.Palette.text)
                .accessibilityAddTraits(.isHeader)
            if let trace {
                let steps = routeSteps(trace)
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
                        routeRow(step, isLast: index == steps.count - 1)
                    }
                }
                if trace.skippedTotal > 0 {
                    skippedRules(trace)
                }
                Text(trace.simulatorNote)
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text3)
            } else if let error = vm.connectionTraceError {
                Text("读不到这条请求的决策过程：\(error)")
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text2)
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func routeSteps(_ trace: ConnectionTrace) -> [BXRouteStep] {
        trace.steps.map { step in
            switch step.stage {
            case .hostSource:
                return BXRouteStep(title: "发起连接", detail: step.title, figure: live.bxTransportLabel, highlight: false)
            case .dns:
                let detail = step.title == "未解析" ? step.detail : "\(step.title)\n\(step.detail)"
                return BXRouteStep(title: "解析域名", detail: detail, figure: step.elapsedMs.map { "\($0) ms" }, highlight: false)
            case .routeOverride:
                return BXRouteStep(title: step.title, detail: step.detail, figure: nil, highlight: true)
            case .rule:
                let title = trace.matchedIndex.map { "命中第 \($0 + 1) 条规则" } ?? "没有规则命中"
                let source = trace.matchedSource.isEmpty ? "" : "\n来源：\(trace.matchedSource)"
                return BXRouteStep(title: title, detail: trace.matchedRule + source, figure: nil, highlight: true)
            case .policyGroup:
                let lines = trace.policyGroups.joined(separator: " → ")
                let title = step.title.hasPrefix("智能选路") ? "智能选路 \(lines)" : "线路 \(lines)"
                return BXRouteStep(title: title, detail: step.detail, figure: nil, highlight: false)
            case .node:
                return BXRouteStep(title: "出口 \(live.bxExitName)", detail: step.detail, figure: step.elapsedMs.map { "握手 \($0) ms" }, highlight: false)
            case .mitm, .outcome:
                return BXRouteStep(title: step.title, detail: step.detail, figure: nil, highlight: false)
            }
        }
    }

    private func routeRow(_ step: BXRouteStep, isLast: Bool) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 0) {
                Circle()
                    .fill(step.highlight ? BX.Palette.ember : BX.Palette.surface)
                    .overlay(Circle().strokeBorder(step.highlight ? BX.Palette.ember : BX.Palette.line, lineWidth: 2))
                    .frame(width: 12, height: 12)
                    .padding(.top, 3)
                if !isLast {
                    Rectangle()
                        .fill(BX.Palette.line)
                        .frame(width: 2)
                        .frame(maxHeight: .infinity)
                }
            }
            .frame(width: 14)
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline) {
                    Text(step.title)
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(step.highlight ? BX.Palette.ember : BX.Palette.text)
                    Spacer(minLength: 8)
                    if let figure = step.figure {
                        Text(figure)
                            .font(BX.Typo.figureNote)
                            .foregroundStyle(BX.Palette.text2)
                    }
                }
                if !step.detail.isEmpty {
                    Text(step.detail)
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                        .textSelection(.enabled)
                }
            }
            .padding(.bottom, isLast ? 0 : 16)
            .accessibilityElement(children: .combine)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func skippedRules(_ trace: ConnectionTrace) -> some View {
        DisclosureGroup {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(trace.skippedRules, id: \.self) { line in
                    Text(line)
                        .font(BX.Typo.figureNote)
                        .foregroundStyle(BX.Palette.text2)
                }
                if trace.skippedTotal > UInt32(trace.skippedRules.count) {
                    Text("还有 \(trace.skippedTotal - UInt32(trace.skippedRules.count)) 条没有列出")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text3)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 6)
        } label: {
            Text("命中前跳过的 \(trace.skippedTotal) 条规则")
                .font(BX.Typo.body)
                .foregroundStyle(BX.Palette.text2)
        }
        .tint(BX.Palette.soft)
    }

    // MARK: Next time

    /// The line to pin to: the one this request went through, else the
    /// first line. Rules can only point at a line (or 直连 / 拦截), not at a
    /// single exit, so the button names the line honestly.
    private var pinLine: String? {
        if let first = trace?.policyGroups.first, !first.isEmpty { return first }
        return vm.groups.first?.name
    }

    private var pinChoices: [BXPinChoice] {
        var list: [BXPinChoice] = []
        if let line = pinLine { list.append(.line(line)) }
        for peer in vm.fusePeers.prefix(3) {
            list.append(.fuse(deviceId: peer.deviceId, name: peer.displayName))
        }
        list.append(.direct)
        list.append(.block)
        return list
    }

    @ViewBuilder
    private var pinCard: some View {
        if !live.host.isEmpty || live.dstIp != nil {
            BXCard {
                Text("以后 \(live.bxHostLabel)")
                    .font(BX.Typo.section)
                    .foregroundStyle(BX.Palette.text)
                    .lineLimit(2)
                    .accessibilityAddTraits(.isHeader)
                VStack(spacing: 8) {
                    ForEach(pinChoices, id: \.buttonTitle) { choice in
                        pinButton(choice)
                    }
                }
                if let addedRule {
                    HStack(spacing: 10) {
                        Text("已加规则：以后\(addedRule.text)")
                            .font(BX.Typo.body)
                            .foregroundStyle(BX.Palette.text)
                        Spacer(minLength: 8)
                        Button("撤销") { undo(addedRule) }
                            .font(BX.Typo.rowTitle)
                            .foregroundStyle(BX.Palette.ember)
                            .frame(minHeight: BX.Metric.minTap)
                    }
                } else if let ruleNote {
                    Text(ruleNote)
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                }
            }
        }
    }

    private func pinButton(_ choice: BXPinChoice) -> some View {
        Button {
            BXHaptics.tap()
            pendingChoice = choice
        } label: {
            HStack(spacing: 10) {
                BXRouteGlyph(destination: choice.destination, size: 10)
                Text(choice.buttonTitle)
                    .font(BX.Typo.rowTitle)
                    .foregroundStyle(BX.Palette.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14)
            .frame(maxWidth: .infinity, minHeight: BX.Metric.minTap)
            .background(
                RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                    .fill(BX.Palette.raised)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(addedRule != nil)
    }

    private func apply(_ choice: BXPinChoice) {
        let kind: RuleMatchKind = live.host.isEmpty ? .ipCidr : .domainSuffix
        if let id = vm.createRuleFromConnection(connId: conn.connId, matchKind: kind, action: choice.action) {
            addedRule = BXAddedRule(id: id, text: choice.shortText)
            ruleNote = nil
        } else {
            ruleNote = "没加上：\(vm.lastError ?? "这条请求已经不在记录里了，换一条新的再试")"
        }
    }

    private func undo(_ rule: BXAddedRule) {
        BXHaptics.tap()
        vm.deleteUserRule(ruleId: rule.id)
        if vm.lastError == nil {
            addedRule = nil
            ruleNote = "已撤销，这个域名回到原来的规则。"
        } else {
            ruleNote = "没撤销成功：\(vm.lastError ?? "")，可以去 策略 › 规则 里删掉。"
        }
    }

    // MARK: Content

    private var isTls: Bool { live.dstPort == 443 }

    private var mitmReady: Bool {
        vm.mitmCaInfo != nil && vm.mitmSettings?.enabled == true
    }

    private var hostAlreadyListed: Bool {
        vm.mitmSettings?.hostnames.contains(where: { $0.caseInsensitiveCompare(live.host) == .orderedSame }) ?? false
    }

    @ViewBuilder
    private var contentCard: some View {
        if !records.isEmpty {
            BXCard {
                Text("请求内容（\(records.count)）")
                    .font(BX.Typo.section)
                    .foregroundStyle(BX.Palette.text)
                    .accessibilityAddTraits(.isHeader)
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(Array(records.enumerated()), id: \.offset) { _, record in
                        HttpRecordRow(record: record)
                    }
                }
            }
        } else if isTls && !live.host.isEmpty {
            BXCard {
                Text("内容没有解密")
                    .font(BX.Typo.section)
                    .foregroundStyle(BX.Palette.text)
                    .accessibilityAddTraits(.isHeader)
                Text(decryptNote ?? decryptHint)
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text2)
                decryptAction
            }
        }
    }

    private var decryptHint: String {
        if hostAlreadyListed {
            return "这个域名已经在解密名单里，之后的新连接会被解密。"
        }
        return "为这个域名开 HTTPS 解密，就能看请求和响应。"
    }

    @ViewBuilder
    private var decryptAction: some View {
        if hostAlreadyListed || decryptNote != nil {
            EmptyView()
        } else if mitmReady {
            Button("开启") {
                BXHaptics.tap()
                confirmDecrypt = true
            }
            .buttonStyle(BXCapsuleButtonStyle(tone: .primary))
        } else {
            NavigationLink {
                MitmView(vm: vm)
            } label: {
                Text("先设置 HTTPS 解密")
            }
            .buttonStyle(BXCapsuleButtonStyle(tone: .quiet))
        }
    }

    private func enableDecrypt() {
        vm.addMitmHostnames(live.host)
        if let error = vm.lastError {
            decryptNote = "没开成：\(error)"
        } else {
            decryptNote = "已加入解密名单。之后这个域名的新连接会被解密，再打开一次就能看到内容。"
        }
    }

    // MARK: Debug

    private var debugLink: some View {
        NavigationLink {
            RuleDebuggerView(vm: vm, initialTarget: live.bxHostLabel, initialPort: live.dstPort)
        } label: {
            HStack(spacing: 10) {
                Image(systemName: "point.topleft.down.curvedto.point.bottomright.up")
                    .foregroundStyle(BX.Palette.soft)
                    .accessibilityHidden(true)
                Text("用这条请求调试规则")
                    .font(BX.Typo.rowTitle)
                    .foregroundStyle(BX.Palette.text)
                Spacer(minLength: 0)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(BX.Palette.text3)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 16)
            .frame(maxWidth: .infinity, minHeight: 52)
            .background(
                RoundedRectangle(cornerRadius: BX.Metric.cardRadius, style: .continuous)
                    .fill(BX.Palette.surface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: BX.Metric.cardRadius, style: .continuous)
                    .strokeBorder(BX.Palette.stroke, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }
}

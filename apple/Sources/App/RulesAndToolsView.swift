import SwiftUI
import AetherKit

/// Phase B (M3.6): Rule Manager, Live Domain Rule Tester, Remote RULE-SET fetch,
/// Custom `[Host]` mappings, DNS Diagnostic Toolbox, and 7-Day Traffic Chart.
struct RulesAndToolsView: View {
    @ObservedObject var vm: AetherViewModel

    @State private var testDomain = ""
    @State private var dnsDomain = "x.com"
    @State private var dnsServer = "223.5.5.5:53"

    @State private var showAddRuleSheet = false
    @State private var newRuleKind: RuleMatchKind = .domainSuffix
    @State private var newRulePattern = ""
    @State private var newRuleActionIdx = 0 // 0=Proxy, 1=DIRECT, 2=REJECT

    @State private var showRulesetSheet = false
    @State private var rulesetName = ""
    @State private var rulesetUrl = ""

    @State private var fakeIpRangeDraft = ""
    @State private var showAddHostSheet = false
    @State private var newHostDomain = ""
    @State private var newHostIp = ""


    var body: some View {
        NavigationStack {
            List {
                // 1. Live Domain Rule-Match Tester
                Section("规则匹配测试") {
                    HStack {
                        TextField("例如 x.com 或 baidu.com", text: $testDomain)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                        Button("测试") {
                            vm.testDomainRule(domain: testDomain)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(testDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if let res = vm.ruleTestResult {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(res.domain)
                                    .font(.subheadline.weight(.semibold))
                                Text("Matched: \(res.matchedRule)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(res.action)
                                .font(.caption.weight(.bold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(actionColor(res.action).opacity(0.15))
                                .foregroundStyle(actionColor(res.action))
                                .clipShape(Capsule())
                        }
                    }
                }

                // 2. Rules List (User overrides + Subscription rules)
                Section {
                    if vm.rules.isEmpty {
                        Text("没有自定义规则，流量按当前路由模式处理。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(vm.rules.prefix(60), id: \.id) { rule in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(rule.matchKind)
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(rule.isUserOverride ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.12))
                                            .clipShape(Capsule())
                                        if rule.isUserOverride {
                                            Text("自定义")
                                                .font(.caption2.bold())
                                                .foregroundStyle(Color.accentColor)
                                        }
                                    }
                                    Text(rule.pattern)
                                        .font(.footnote.monospaced())
                                        .lineLimit(1)
                                }
                                Spacer()
                                Text(rule.target)
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(actionColor(rule.target))
                            }
                            .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                if rule.isUserOverride {
                                    Button(role: .destructive) {
                                        vm.deleteUserRule(ruleId: rule.id)
                                    } label: {
                                        Label("删除", systemImage: "trash")
                                    }
                                }
                            }
                        }
                    }
                } header: {
                    HStack {
                        Text("Rules (\(vm.rules.count))")
                        Spacer()
                        Button("RULE-SET") { showRulesetSheet = true }
                            .font(.caption)
                        Button("+ 规则") { showAddRuleSheet = true }
                            .font(.caption)
                    }
                }

                // 3. DNS Diagnostic Toolbox
                Section("DNS 工具") {
                    HStack {
                        TextField("域名", text: $dnsDomain)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                        Button("查询") {
                            vm.runDnsLookup(domain: dnsDomain, server: dnsServer)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(vm.isBusy || dnsDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                    Picker("DNS 服务器", selection: $dnsServer) {
                        Text("AliDNS (223.5.5.5)").tag("223.5.5.5:53")
                        Text("Cloudflare (1.1.1.1)").tag("1.1.1.1:53")
                        Text("Google (8.8.8.8)").tag("8.8.8.8:53")
                    }
                    if let dns = vm.dnsLookupResult {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text("\(dns.domain) via \(dns.server)")
                                    .font(.caption.weight(.semibold))
                                Spacer()
                                Text("\(dns.elapsedMs) ms")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.green)
                            }
                            Text(dns.ips.isEmpty ? "No A records returned" : dns.ips.joined(separator: ", "))
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                // 4. Custom [Host] Mappings
                Section {
                    if vm.hostMappings.isEmpty {
                        Text("没有自定义 [Host] 映射。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(vm.hostMappings, id: \.domain) { item in
                            HStack {
                                Text(item.domain).font(.footnote.monospaced())
                                Spacer()
                                Text(item.ip).font(.footnote.monospaced()).foregroundStyle(.secondary)
                            }
                            .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                Button(role: .destructive) {
                                    vm.deleteHostMapping(domain: item.domain)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                        }
                    }
                } header: {
                    HStack {
                        Text("自定义 [Host]")
                        Spacer()
                        Button("+ Host") { showAddHostSheet = true }
                            .font(.caption)
                    }
                } footer: {
                    Text("域名写法：example.com 仅本身，+.example.com 含子域，*.example.com 仅子域。优先于配置文件里的 hosts，下次连接生效。")
                }

                // 4b. Fake-IP range (M4.10)
                Section {
                    HStack {
                        TextField("198.18.0.0/15", text: $fakeIpRangeDraft)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.numbersAndPunctuation)
                            #endif
                            .autocorrectionDisabled()
                            .font(.footnote.monospaced())
                        Button("保存") { vm.setFakeIpRange(fakeIpRangeDraft) }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                    .onAppear { fakeIpRangeDraft = vm.fakeIpRange }
                } header: {
                    Text("Fake-IP 网段")
                } footer: {
                    Text("留空则用配置文件里的网段，默认 198.18.0.0/15。如果上游软路由也在用 198.18.0.0/15 做 Fake-IP，可以改成例如 28.0.0.0/8。下次连接生效。")
                }

                // 5. HTTP rules and HTTPS decryption (M4.15, replaces the
                //    M4.5 URL / header rewrite list; old rules were migrated)
                Section {
                    NavigationLink {
                        HttpRulesView(vm: vm)
                    } label: {
                        HStack {
                            Label("HTTP 规则", systemImage: "arrow.triangle.swap")
                            Spacer()
                            Text("\(vm.httpRules.count) 条")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    NavigationLink {
                        MitmView(vm: vm)
                    } label: {
                        Label("HTTPS 解密（MITM）", systemImage: "lock.open")
                    }
                } header: {
                    Text("网址、请求头与正文改写")
                } footer: {
                    Text("拒绝广告请求、重定向、改请求头和正文、本地响应。HTTPS 网址需要先装证书并加上域名。")
                }

                // 6. 7-Day Traffic History Bar Chart
                Section("近 7 天流量") {
                    if vm.dailyTraffic.isEmpty {
                        Text("使用隧道后这里会显示流量统计。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        DailyTrafficChart(days: vm.dailyTraffic)
                            .frame(height: 120)
                            .padding(.vertical, 4)
                    }
                }
            }
            .navigationTitle("规则与工具")
            .sheet(isPresented: $showAddRuleSheet) { addRuleSheet }
            .sheet(isPresented: $showRulesetSheet) { rulesetSheet }
            .sheet(isPresented: $showAddHostSheet) { addHostSheet }
        }
    }

    private var addRuleSheet: some View {
        NavigationStack {
            Form {
                Picker("匹配类型", selection: $newRuleKind) {
                    Text("DOMAIN-SUFFIX").tag(RuleMatchKind.domainSuffix)
                    Text("DOMAIN").tag(RuleMatchKind.domainExact)
                    Text("DOMAIN-KEYWORD").tag(RuleMatchKind.domainKeyword)
                    Text("IP-CIDR").tag(RuleMatchKind.ipCidr)
                }
                TextField("匹配内容（例如 google.com）", text: $newRulePattern)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
                Picker("动作", selection: $newRuleActionIdx) {
                    Text("Proxy (\(vm.defaultGroupId))").tag(0)
                    Text("DIRECT").tag(1)
                    Text("REJECT").tag(2)
                }
            }
            .navigationTitle("添加自定义规则")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showAddRuleSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let action: RuleAction = switch newRuleActionIdx {
                        case 1: .direct
                        case 2: .reject
                        default: .proxyGroup(groupId: vm.defaultGroupId)
                        }
                        vm.addUserRule(matchKind: newRuleKind, pattern: newRulePattern, action: action)
                        newRulePattern = ""
                        showAddRuleSheet = false
                    }
                    .disabled(newRulePattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }

    private var rulesetSheet: some View {
        NavigationStack {
            Form {
                TextField("规则集名称（例如 Social）", text: $rulesetName)
                TextField("https://example.com/ruleset.yaml", text: $rulesetUrl)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled()
            }
            .navigationTitle("下载远程 RULE-SET")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showRulesetSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("下载") {
                        vm.fetchRemoteRuleset(url: rulesetUrl, name: rulesetName)
                        rulesetName = ""
                        rulesetUrl = ""
                        showRulesetSheet = false
                    }
                    .disabled(
                        rulesetName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || rulesetUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
                }
            }
        }
    }

    private var addHostSheet: some View {
        NavigationStack {
            Form {
                TextField("域名（例如 nas.local）", text: $newHostDomain)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
                TextField("IP 地址（例如 192.168.1.10）", text: $newHostIp)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .autocorrectionDisabled()
            }
            .navigationTitle("添加 [Host] 映射")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showAddHostSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        vm.setHostMapping(domain: newHostDomain, ip: newHostIp)
                        newHostDomain = ""
                        newHostIp = ""
                        showAddHostSheet = false
                    }
                    .disabled(
                        newHostDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || newHostIp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
                }
            }
        }
    }

    private func actionColor(_ action: String) -> Color {
        let up = action.uppercased()
        if up == "DIRECT" { return .green }
        if up.contains("REJECT") { return .red }
        return .accentColor
    }
}

private struct DailyTrafficChart: View {
    let days: [DailyTrafficView]

    var body: some View {
        let maxBytes = max(days.map { $0.uploadBytes + $0.downloadBytes }.max() ?? 1, 1)
        HStack(alignment: .bottom, spacing: 8) {
            ForEach(days, id: \.dayKey) { day in
                let total = day.uploadBytes + day.downloadBytes
                let frac = CGFloat(Double(total) / Double(maxBytes))
                VStack(spacing: 4) {
                    Spacer(minLength: 0)
                    RoundedRectangle(cornerRadius: 4)
                        .fill(Color.accentColor.opacity(0.8))
                        .frame(height: max(6, frac * 80))
                    Text(String(day.dayKey.suffix(5)))
                        .font(.system(size: 9).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
            }
        }
    }
}

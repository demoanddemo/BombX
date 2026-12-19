import SwiftUI

/// Track 2: Live connection waterfall Inspector, latency breakdown (DNS / handshake),
/// and one-click rule creation -> recompile -> hot-reload.
struct InspectorView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var searchText = ""
    @State private var selectedConnection: ConnectionSummary?
    @State private var showHttp = false

    private var filteredHttpRecords: [HttpRecordView] {
        if searchText.isEmpty { return vm.httpRecords }
        return vm.httpRecords.filter {
            $0.url.localizedCaseInsensitiveContains(searchText)
                || $0.rewrites.contains { $0.localizedCaseInsensitiveContains(searchText) }
        }
    }

    private var filteredConnections: [ConnectionSummary] {
        if searchText.isEmpty { return vm.recentConnections }
        return vm.recentConnections.filter {
            $0.host.localizedCaseInsensitiveContains(searchText)
                || $0.matchedRule.localizedCaseInsensitiveContains(searchText)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("显示", selection: $showHttp) {
                        Text("连接").tag(false)
                        Text("HTTP 请求").tag(true)
                    }
                    .pickerStyle(.segmented)
                }
                if showHttp {
                    httpRecordRows
                } else {
                    connectionStateRow
                    ForEach(filteredConnections, id: \.connId) { conn in
                        Button {
                            selectedConnection = conn
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(conn.host.isEmpty ? (conn.dstIp ?? "unknown") : conn.host)
                                        .font(.headline)
                                        .lineLimit(1)
                                    Spacer()
                                    Text(String(describing: conn.network))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                HStack(spacing: 12) {
                                    Text("DNS \(conn.dnsMs)ms")
                                    Text("HS \(conn.handshakeMs)ms")
                                    Text(conn.outboundChain.joined(separator: " → "))
                                        .lineLimit(1)
                                }
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .searchable(text: $searchText, prompt: "Filter host or rule")
            .navigationTitle("连接检查")
            .refreshable {
                vm.refreshConnectionsFromDecisionLog()
                vm.refreshHttpRecords()
            }
            .onAppear {
                vm.refreshConnectionsFromDecisionLog()
                vm.refreshHttpRecords()
            }
            .sheet(item: $selectedConnection) { conn in
                ConnectionRuleSheet(vm: vm, conn: conn, groups: vm.groups) { kind, action in
                    vm.createRuleFromConnection(connId: conn.connId, matchKind: kind, action: action)
                    selectedConnection = nil
                }
            }
        }
    }
}

private extension InspectorView {
    /// Says why the list is empty instead of showing nothing.
    @ViewBuilder
    var connectionStateRow: some View {
        if let error = vm.connectionsError {
            Text("读不到隧道的连接记录：\(error)")
                .font(.footnote)
                .foregroundStyle(.secondary)
        } else if vm.recentConnections.isEmpty {
            Text("还没有连接记录。隧道连上后，经过它的连接会出现在这里，下拉可以刷新。")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    var httpRecordRows: some View {
        if !vm.httpRecordsAvailable {
            Text("读不到隧道的请求记录。隧道连上后，HTTP 请求和已解密的 HTTPS 请求会出现在这里。")
                .font(.footnote)
                .foregroundStyle(.secondary)
        } else if filteredHttpRecords.isEmpty {
            Text("还没有请求记录。打开 HTTPS 解密（MITM）或添加 HTTP 规则后，HTTP 请求和已解密的 HTTPS 请求会出现在这里，下拉可以刷新。")
                .font(.footnote)
                .foregroundStyle(.secondary)
        } else {
            ForEach(Array(filteredHttpRecords.enumerated()), id: \.offset) { _, record in
                HttpRecordRow(record: record)
            }
        }
    }
}

extension ConnectionSummary: Identifiable {
    public var id: UInt64 { connId }
}

private struct ConnectionRuleSheet: View {
    @ObservedObject var vm: AetherViewModel
    let conn: ConnectionSummary
    let groups: [GroupView]
    let onCreate: (RuleMatchKind, RuleAction) -> Void

    @State private var matchKind: RuleMatchKind = .domainExact
    @State private var actionChoice: String = "DIRECT"

    var body: some View {
        NavigationStack {
            Form {
                ConnectionTraceSections(vm: vm, connId: conn.connId)
                ConnectionHttpRecordsSection(vm: vm, connId: conn.connId)

                Section("连接耗时分解") {
                    LabeledContent("Host", value: conn.host)
                    LabeledContent("Destination IP", value: conn.dstIp ?? "—")
                    LabeledContent("DNS Latency", value: "\(conn.dnsMs) ms")
                    LabeledContent("Handshake Latency", value: "\(conn.handshakeMs) ms")
                    LabeledContent("Matched Rule", value: conn.matchedRule)
                    LabeledContent("Chain", value: conn.outboundChain.joined(separator: " → "))
                }

                Section("一键添加覆盖规则") {
                    Picker("匹配方式", selection: $matchKind) {
                        Text("完整域名").tag(RuleMatchKind.domainExact)
                        Text("域名后缀").tag(RuleMatchKind.domainSuffix)
                        Text("域名关键词").tag(RuleMatchKind.domainKeyword)
                        Text("IP CIDR").tag(RuleMatchKind.ipCidr)
                    }

                    Picker("动作", selection: $actionChoice) {
                        Text("DIRECT").tag("DIRECT")
                        Text("REJECT").tag("REJECT")
                        Text("REJECT-DROP").tag("REJECT-DROP")
                        ForEach(groups, id: \.id) { g in
                            Text("Group: \(g.name)").tag("GROUP:\(g.name)")
                        }
                    }

                    Button("应用规则并立即生效") {
                        let action: RuleAction
                        if actionChoice == "DIRECT" {
                            action = .direct
                        } else if actionChoice == "REJECT" {
                            action = .reject
                        } else if actionChoice == "REJECT-DROP" {
                            action = .rejectDrop
                        } else {
                            let name = String(actionChoice.dropFirst("GROUP:".count))
                            action = .proxyGroup(groupId: name)
                        }
                        onCreate(matchKind, action)
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .navigationTitle("Connection #\(conn.connId)")
        }
    }
}

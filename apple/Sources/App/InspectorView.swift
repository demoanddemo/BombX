import SwiftUI

/// Track 2: Live connection waterfall Inspector, latency breakdown (DNS / handshake),
/// and one-click rule creation -> recompile -> hot-reload.
struct InspectorView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var searchText = ""
    @State private var selectedConnection: ConnectionSummary?

    private var filteredConnections: [ConnectionSummary] {
        if searchText.isEmpty { return vm.recentConnections }
        return vm.recentConnections.filter {
            $0.host.localizedCaseInsensitiveContains(searchText)
                || $0.matchedRule.localizedCaseInsensitiveContains(searchText)
        }
    }

    var body: some View {
        NavigationStack {
            List(filteredConnections, id: \.connId) { conn in
                Button {
                    selectedConnection = conn
                } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(conn.host.isEmpty ? (conn.dstIp ?? "unknown") : conn.host)
                                .font(.headline)
                                .lineLimit(1)
                            Spacer()
                            Text("\(conn.network)")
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
            .searchable(text: $searchText, prompt: "Filter host or rule")
            .navigationTitle("Inspector")
            .refreshable { vm.refreshConnectionsFromDecisionLog() }
            .onAppear { vm.refreshConnectionsFromDecisionLog() }
            .sheet(item: $selectedConnection) { conn in
                ConnectionRuleSheet(vm: vm, conn: conn, groups: vm.groups) { kind, action in
                    vm.createRuleFromConnection(connId: conn.connId, matchKind: kind, action: action)
                    selectedConnection = nil
                }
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

                Section("Connection Timing Breakdown") {
                    LabeledContent("Host", value: conn.host)
                    LabeledContent("Destination IP", value: conn.dstIp ?? "—")
                    LabeledContent("DNS Latency", value: "\(conn.dnsMs) ms")
                    LabeledContent("Handshake Latency", value: "\(conn.handshakeMs) ms")
                    LabeledContent("Matched Rule", value: conn.matchedRule)
                    LabeledContent("Chain", value: conn.outboundChain.joined(separator: " → "))
                }

                Section("One-Click Override Rule") {
                    Picker("Match", selection: $matchKind) {
                        Text("Domain Exact").tag(RuleMatchKind.domainExact)
                        Text("Domain Suffix").tag(RuleMatchKind.domainSuffix)
                        Text("Domain Keyword").tag(RuleMatchKind.domainKeyword)
                        Text("IP CIDR").tag(RuleMatchKind.ipCidr)
                    }

                    Picker("Action", selection: $actionChoice) {
                        Text("DIRECT").tag("DIRECT")
                        Text("REJECT").tag("REJECT")
                        Text("REJECT-DROP").tag("REJECT-DROP")
                        ForEach(groups, id: \.id) { g in
                            Text("Group: \(g.name)").tag("GROUP:\(g.name)")
                        }
                    }

                    Button("Apply Rule & Hot Reload") {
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

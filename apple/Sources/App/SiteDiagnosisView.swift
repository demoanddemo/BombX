import SwiftUI
#if os(macOS)
import AppKit
#endif

/// "Why is this site slow or not opening": one page with the rule, the node
/// and why, DNS, a real connection test and a verdict, all from the core.
struct SiteDiagnosisView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var input = ""
    @State private var copied = false

    var body: some View {
        List {
            Section {
                HStack {
                    TextField("网址或域名，如 claude.ai", text: $input)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                        .onSubmit { run() }
                    Button {
                        run()
                    } label: {
                        if vm.isDiagnosingSite { ProgressView() } else { Text("诊断") }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(input.trimmingCharacters(in: .whitespaces).isEmpty || vm.isDiagnosingSite)
                }
            } footer: {
                Text("测试连接从这台设备发出；隧道开着时，它和你平时的流量走同一条路。")
            }

            if let err = vm.siteDiagnosisError {
                Section {
                    Label(err, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                }
            }

            if let d = vm.siteDiagnosis {
                Section("结论") {
                    Label(d.verdict, systemImage: d.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                        .foregroundStyle(d.ok ? .green : .red)
                }
                Section("路线") {
                    LabeledRow(title: "隧道", value: d.tunnelConnected ? "已连接" : "未连接")
                    if !d.matchedRule.isEmpty {
                        LabeledRow(title: "命中规则", value: "\(d.matchedRule) → \(d.action)")
                    }
                    LabeledRow(title: "出口", value: d.node)
                    if !d.routeReason.isEmpty {
                        Text(d.routeReason).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Section("实测") {
                    LabeledRow(title: "DNS", value: d.resolvedIps.isEmpty ? "-" : d.resolvedIps.prefix(3).joined(separator: ", ") + (d.fakeIp ? "（Fake-IP）" : ""))
                    LabeledRow(title: "解析", value: msText(d.dnsMs, failed: d.failedAt == "dns"))
                    LabeledRow(title: "连接", value: msText(d.connectMs, failed: d.failedAt == "connect"))
                    if d.port == 443 {
                        LabeledRow(title: "TLS 握手", value: msText(d.tlsMs, failed: d.failedAt == "tls"))
                    }
                    LabeledRow(title: "首字节", value: msText(d.ttfbMs, failed: d.failedAt == "request" || d.failedAt == "response"))
                    if let code = d.httpStatus {
                        LabeledRow(title: "HTTP 状态", value: "\(code)")
                    }
                    if let e = d.error {
                        Text(e).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
                Section {
                    Button {
                        copyReport(d.reportText)
                    } label: {
                        Label(copied ? "已复制" : "复制诊断结果", systemImage: copied ? "checkmark" : "doc.on.doc")
                    }
                } footer: {
                    Text("复制的内容只有上面这些字段，不含订阅地址或节点密码。")
                }
            }
        }
        .navigationTitle("网站诊断")
    }

    private func run() {
        copied = false
        vm.diagnoseSite(input)
    }

    private func msText(_ v: UInt32?, failed: Bool) -> String {
        if failed { return "失败" }
        return v.map { "\($0) ms" } ?? "-"
    }

    private func copyReport(_ text: String) {
        #if os(iOS)
        UIPasteboard.general.string = text
        #elseif os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
        copied = true
    }
}

private struct LabeledRow: View {
    let title: String
    let value: String
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title).foregroundStyle(.secondary)
            Spacer()
            Text(value).multilineTextAlignment(.trailing)
        }
        .font(.callout)
    }
}

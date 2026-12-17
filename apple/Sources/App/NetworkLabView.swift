import SwiftUI
import AetherKit
#if os(iOS)
import UIKit
#endif

/// BombX Exclusive "网络实验室" (Network Intelligence Lab):
/// 1. Real Exit IP + Concurrent AI & Streaming Unlock Detector (ChatGPT, Claude, Gemini, Netflix, YouTube, Disney+)
/// 2. Real 5 MB HTTPS Edge Download Throughput Speedtest (Mbps / MB/s + TTFB + Quality Grade)
/// 3. 1-Tap Smart Routing Presets (AI+Dev, Streaming+Social, Privacy AdBlock Module — zero bundled nodes)
struct NetworkLabView: View {
    @ObservedObject var vm: AetherViewModel
    @State private var presetBanner: String? = nil
    @State private var appliedPresets: Set<String> = []
    @State private var showPresetAlert: Bool = false
    @State private var presetAlertTitle: String = ""
    @State private var presetAlertMessage: String = ""

    private let columns = [
        GridItem(.flexible(), spacing: 10),
        GridItem(.flexible(), spacing: 10),
    ]

    var body: some View {
        List {
            if let msg = presetBanner {
                Section {
                    Label(msg, systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.footnote)
                }
            }

            // 1. AI & Streaming Unlock + Exit IP Intelligence
            Section {
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("出口 IP 与 AI / 流媒体解锁")
                                .font(.headline)
                            Text("并发穿透实测当前出口的真实解锁能力")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            vm.runUnlockCheck()
                        } label: {
                            if vm.isCheckingUnlock {
                                ProgressView().controlSize(.small)
                            } else {
                                Label("开始检测", systemImage: "sparkles")
                                    .font(.caption.weight(.semibold))
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(vm.isCheckingUnlock)
                    }

                    if let report = vm.unlockReport {
                        // Exit IP card
                        HStack(spacing: 12) {
                            Text(flagForCountry(report.countryCode))
                                .font(.largeTitle)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(report.exitIp)
                                    .font(.subheadline.monospaced().weight(.semibold))
                                Text("地区 \(report.countryCode) • 边缘节点 \(report.colo) • \(report.exitLatencyMs) ms")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            #if os(iOS)
                            Button {
                                UIPasteboard.general.string = formatReportText(report)
                                presetBanner = "已复制解锁检测报告到剪贴板"
                            } label: {
                                Image(systemName: "doc.on.doc")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            #endif
                        }
                        .padding(10)
                        .background(Color.secondary.opacity(0.08))
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

                        // 2-column Unlock Status Grid
                        LazyVGrid(columns: columns, spacing: 10) {
                            ForEach(report.services, id: \.service) { item in
                                unlockTile(item)
                            }
                        }
                    } else if !vm.isCheckingUnlock {
                        Text("点击「开始检测」，一键实测 ChatGPT、Claude、Gemini、Netflix、YouTube 与 Disney+ 解锁状态。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
            }

            // 2. Real Throughput Speedtest
            Section {
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("真带宽极速测速")
                                .font(.headline)
                            Text("穿透当前链路下载 5 MB Cloudflare 边缘样本")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            vm.runThroughputSpeedtest()
                        } label: {
                            if vm.isRunningSpeedtest {
                                ProgressView().controlSize(.small)
                            } else {
                                Label("测速", systemImage: "gauge.with.needle.fill")
                                    .font(.caption.weight(.semibold))
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                        .controlSize(.small)
                        .disabled(vm.isRunningSpeedtest)
                    }

                    if let res = vm.speedtestResult {
                        let mbPerSec = res.downloadMbps / 8.0
                        let grade = speedGrade(mbps: res.downloadMbps)
                        HStack(alignment: .firstTextBaseline, spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(alignment: .firstTextBaseline, spacing: 4) {
                                    Text(String(format: "%.1f", res.downloadMbps))
                                        .font(.system(size: 34, weight: .bold, design: .rounded).monospacedDigit())
                                        .foregroundStyle(grade.color)
                                    Text("Mbps")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                }
                                Text(String(format: "约 %.2f MB/s • TTFB %d ms • 耗时 %.1fs", mbPerSec, res.ttfbMs, Double(res.elapsedMs) / 1000.0))
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(grade.label)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(grade.color)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(grade.color.opacity(0.14))
                                .clipShape(Capsule())
                        }
                        .padding(12)
                        .background(grade.color.opacity(0.06))
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        Label(speedRouteText(res), systemImage: "arrow.triangle.branch")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else if let err = vm.speedtestError, !vm.isRunningSpeedtest {
                        Label("测速失败：\(err)", systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    } else if !vm.isRunningSpeedtest {
                        Text("延迟低不代表带宽高。实测真实下载吞吐量，避免拥堵节点。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
            }

            // 3. 1-Tap Smart Routing Presets (Zero bundled nodes; pure rules/modules)
            Section {
                Button {
                    applyAiDevPreset()
                } label: {
                    presetRow(
                        icon: "cpu.fill",
                        tint: .purple,
                        title: "AI + 开发者极速分流",
                        subtitle: "ChatGPT / Claude / Gemini / GitHub 走代理，国内与局域网直连",
                        applied: appliedPresets.contains("ai_dev")
                    )
                }
                .buttonStyle(.plain)

                Button {
                    applyStreamingPreset()
                } label: {
                    presetRow(
                        icon: "play.tv.fill",
                        tint: .red,
                        title: "流媒体 + 社交全开分流",
                        subtitle: "YouTube / Netflix / Disney+ / Spotify / X / Telegram 走代理",
                        applied: appliedPresets.contains("streaming")
                    )
                }
                .buttonStyle(.plain)

                Button {
                    applyAdBlockModule()
                } label: {
                    presetRow(
                        icon: "hand.raised.fill",
                        tint: .orange,
                        title: "隐私去广告强化模块",
                        subtitle: "一键安装可随时开关的广告与追踪拦截模块（不影响原配置）",
                        applied: appliedPresets.contains("adblock")
                    )
                }
                .buttonStyle(.plain)
            } header: {
                Text("一键智能分流预设")
            } footer: {
                Text("所有预设均不含任何内置节点，应用后自动保留您首页的全部订阅与节点。")
            }
        }
        .navigationTitle("网络实验室")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .alert(presetAlertTitle, isPresented: $showPresetAlert) {
            Button("好", role: .cancel) {}
        } message: {
            Text(presetAlertMessage)
        }
    }

    private func unlockTile(_ item: UnlockServiceResult) -> some View {
        let color: Color
        let badge: String
        switch item.status {
        case "unlocked":
            color = .green
            badge = "已解锁"
        case "limited":
            color = .orange
            badge = "受限"
        case "blocked":
            color = .red
            badge = "未解锁"
        default:
            color = .secondary
            badge = "超时"
        }
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(item.service)
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(badge)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(color)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(color.opacity(0.14))
                    .clipShape(Capsule())
            }
            Text(item.detail)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            HStack {
                if item.region != "--" && !item.region.isEmpty {
                    Text(item.region)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if item.latencyMs > 0 {
                    Text("\(item.latencyMs) ms")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(10)
        .background(Color.secondary.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func presetRow(icon: String, tint: Color, title: String, subtitle: String, applied: Bool) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundStyle(tint)
                .frame(width: 34, height: 34)
                .background(tint.opacity(0.13))
                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if applied {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                    .font(.title3)
            } else {
                Image(systemName: "plus.circle")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
            }
        }
        .padding(.vertical, 2)
        .contentShape(Rectangle())
    }

    private func speedRouteText(_ res: SpeedtestResult) -> String {
        let server = "测速服务器：\(res.serverName)"
        guard vm.isConnected else { return "\(server)；隧道未连接，走本机网络" }
        if res.route.isEmpty { return server }
        return "\(server)；经过 \(res.route)"
    }

    private func speedGrade(mbps: Double) -> (label: String, color: Color) {
        if mbps >= 80 { return ("4K 极速", .green) }
        if mbps >= 25 { return ("高清流畅", .mint) }
        if mbps >= 8 { return ("日常可用", .orange) }
        return ("偏慢/拥堵", .red)
    }

    private func flagForCountry(_ code: String) -> String {
        let upper = code.uppercased()
        guard upper.count == 2 else { return "🌐" }
        let scalars = upper.unicodeScalars.compactMap { s -> UnicodeScalar? in
            let v = s.value
            guard v >= 65 && v <= 90 else { return nil }
            return UnicodeScalar(0x1F1E6 + (v - 65))
        }
        guard scalars.count == 2 else { return "🌐" }
        return String(String.UnicodeScalarView(scalars))
    }

    private func formatReportText(_ r: UnlockCheckReport) -> String {
        var lines = ["BombX 解锁体检报告", "出口 IP: \(r.exitIp) (\(r.countryCode) / \(r.colo), \(r.exitLatencyMs)ms)"]
        for s in r.services {
            lines.append("- \(s.service): \(s.detail) [\(s.region)] \(s.latencyMs)ms")
        }
        return lines.joined(separator: "\n")
    }

    private func applyAiDevPreset() {
        let conf = """
        [General]
        bypass-system = true
        skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local
        dns-server = 223.5.5.5, 119.29.29.29, 1.1.1.1, 8.8.8.8

        [Rule]
        DOMAIN-SUFFIX,openai.com,PROXY
        DOMAIN-SUFFIX,chatgpt.com,PROXY
        DOMAIN-SUFFIX,oaistatic.com,PROXY
        DOMAIN-SUFFIX,oaiusercontent.com,PROXY
        DOMAIN-SUFFIX,claude.ai,PROXY
        DOMAIN-SUFFIX,anthropic.com,PROXY
        DOMAIN-SUFFIX,gemini.google.com,PROXY
        DOMAIN-SUFFIX,googleapis.com,PROXY
        DOMAIN-SUFFIX,github.com,PROXY
        DOMAIN-SUFFIX,githubusercontent.com,PROXY
        DOMAIN-SUFFIX,stackoverflow.com,PROXY
        DOMAIN-SUFFIX,npmjs.org,PROXY
        DOMAIN-SUFFIX,pypi.org,PROXY
        DOMAIN-SUFFIX,crates.io,PROXY
        DOMAIN-SUFFIX,cn,DIRECT
        DOMAIN-SUFFIX,baidu.com,DIRECT
        DOMAIN-SUFFIX,qq.com,DIRECT
        DOMAIN-SUFFIX,weixin.qq.com,DIRECT
        DOMAIN-SUFFIX,taobao.com,DIRECT
        DOMAIN-SUFFIX,jd.com,DIRECT
        DOMAIN-SUFFIX,bilibili.com,DIRECT
        DOMAIN-SUFFIX,apple.com,DIRECT
        DOMAIN-SUFFIX,icloud.com,DIRECT
        IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
        IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
        IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
        IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
        FINAL,PROXY
        """
        let ok = vm.importSubscription(rawContent: conf, sourceUrl: "ai_dev_preset.conf")
        #if os(iOS)
        UINotificationFeedbackGenerator().notificationOccurred(ok ? .success : .error)
        #endif
        if ok {
            appliedPresets.insert("ai_dev")
            presetBanner = "已应用「AI + 开发者极速分流」配置"
            presetAlertTitle = "预设已生效"
            presetAlertMessage = "已成功生成并激活 ai_dev_preset.conf（ChatGPT / Claude / Gemini / GitHub 走代理，国内直连），您首页的全部节点已完整保留。"
        } else {
            presetAlertTitle = "应用失败"
            presetAlertMessage = vm.lastError ?? "未知错误"
        }
        showPresetAlert = true
    }

    private func applyStreamingPreset() {
        let conf = """
        [General]
        bypass-system = true
        skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local
        dns-server = 223.5.5.5, 119.29.29.29, 1.1.1.1, 8.8.8.8

        [Rule]
        DOMAIN-SUFFIX,youtube.com,PROXY
        DOMAIN-SUFFIX,googlevideo.com,PROXY
        DOMAIN-SUFFIX,ytimg.com,PROXY
        DOMAIN-SUFFIX,netflix.com,PROXY
        DOMAIN-SUFFIX,nflxvideo.net,PROXY
        DOMAIN-SUFFIX,disneyplus.com,PROXY
        DOMAIN-SUFFIX,spotify.com,PROXY
        DOMAIN-SUFFIX,x.com,PROXY
        DOMAIN-SUFFIX,twitter.com,PROXY
        DOMAIN-SUFFIX,twimg.com,PROXY
        DOMAIN-SUFFIX,t.me,PROXY
        DOMAIN-SUFFIX,telegram.org,PROXY
        DOMAIN-SUFFIX,instagram.com,PROXY
        DOMAIN-SUFFIX,tiktok.com,PROXY
        DOMAIN-SUFFIX,cn,DIRECT
        DOMAIN-SUFFIX,baidu.com,DIRECT
        DOMAIN-SUFFIX,qq.com,DIRECT
        DOMAIN-SUFFIX,weixin.qq.com,DIRECT
        DOMAIN-SUFFIX,bilibili.com,DIRECT
        DOMAIN-SUFFIX,apple.com,DIRECT
        IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
        IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
        IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
        FINAL,PROXY
        """
        let ok = vm.importSubscription(rawContent: conf, sourceUrl: "streaming_preset.conf")
        #if os(iOS)
        UINotificationFeedbackGenerator().notificationOccurred(ok ? .success : .error)
        #endif
        if ok {
            appliedPresets.insert("streaming")
            presetBanner = "已应用「流媒体 + 社交全开分流」配置"
            presetAlertTitle = "预设已生效"
            presetAlertMessage = "已成功生成并激活 streaming_preset.conf（YouTube / Netflix / Disney+ / X / Telegram 走代理，国内直连），您首页的全部节点已完整保留。"
        } else {
            presetAlertTitle = "应用失败"
            presetAlertMessage = vm.lastError ?? "未知错误"
        }
        showPresetAlert = true
    }

    private func applyAdBlockModule() {
        let moduleText = """
        #!name=BombX 隐私与广告拦截
        #!desc=拦截常见广告联盟与追踪域名（可随时在配置→模块中关闭）

        [Rule]
        DOMAIN-SUFFIX,doubleclick.net,REJECT
        DOMAIN-SUFFIX,googlesyndication.com,REJECT
        DOMAIN-SUFFIX,googleadservices.com,REJECT
        DOMAIN-SUFFIX,adservice.google.com,REJECT
        DOMAIN-SUFFIX,app-measurement.com,REJECT
        DOMAIN-SUFFIX,ads.twitter.com,REJECT
        DOMAIN-SUFFIX,adnxs.com,REJECT
        DOMAIN-SUFFIX,umeng.com,REJECT
        DOMAIN-SUFFIX,pangolin-sdk-toutiao.com,REJECT
        """
        vm.saveModule(name: "BombX 隐私与广告拦截", rawContent: moduleText, sourceUrl: nil)
        #if os(iOS)
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        #endif
        appliedPresets.insert("adblock")
        presetBanner = "已安装并启用「BombX 隐私与广告拦截」模块"
        presetAlertTitle = "模块已启用"
        presetAlertMessage = "「BombX 隐私与广告拦截」模块已安装并生效，您随时可以在「配置 → 模块」中一键开关。"
        showPresetAlert = true
    }
}

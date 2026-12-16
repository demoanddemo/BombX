import SwiftUI
import AetherKit

/// Shadowrocket-style "设置" tab (matching Screenshots 6, 8, and 9):
/// Language, Latency Test Method (TCP / HTTP 204), Widgets/Shortcuts, Diagnostics, Appearance,
/// On Demand (NEOnDemandRule), Tunnel (IPv6 / MTU / Routes), Proxy (LAN Share), TCP/UDP,
/// Clipboard Auto-Detect, Update All, Misc toggles, Reset, and About.
struct SettingsTabView: View {
    @ObservedObject var vm: AetherViewModel

    @AppStorage("app_language") private var language: String = "zh-Hans"
    @AppStorage("app_appearance") private var appearance: Int = 0 // 0=System, 1=Light, 2=Dark
    @AppStorage("app_haptics") private var hapticsEnabled: Bool = true
    @AppStorage("clipboard_auto_detect") private var clipboardAutoDetect: Bool = true
    @AppStorage("vpn_alert_enabled") private var vpnAlertEnabled: Bool = false
    @AppStorage("mild_policy_enabled") private var mildPolicyEnabled: Bool = true
    @AppStorage("auto_rotate_enabled") private var autoRotateEnabled: Bool = false

    @AppStorage("tunnel_ipv6_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var ipv6Enabled: Bool = false
    @AppStorage("tunnel_udp_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var udpEnabled: Bool = true
    @AppStorage("tunnel_exclude_0_0_0_0_31", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var excludeRoute031: Bool = false
    @AppStorage("tunnel_include_10_7_0_1_32", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var includeRoute107: Bool = false
    @AppStorage("tunnel_mtu", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var customMtu: Int = 0

    @State private var showResetConfirm = false

    var body: some View {
        NavigationStack {
            List {
                // 1. Language
                Section {
                    Picker(selection: $language) {
                        Text("中文简体").tag("zh-Hans")
                        Text("English").tag("en")
                    } label: {
                        Label("语言", systemImage: "globe")
                    }
                }

                // 2. Advanced
                Section("高级") {
                    Picker(
                        selection: Binding(
                            get: { vm.probeMethod },
                            set: { vm.setProbeMethod($0) }
                        )
                    ) {
                        Text("TCP").tag("tcp")
                        Text("HTTP 204 (URL-Test)").tag("http204")
                    } label: {
                        Label("延迟测试方法", systemImage: "signpost.right")
                    }

                    NavigationLink {
                        DetourAndDiagnosticsView(vm: vm)
                    } label: {
                        Label("诊断与链式代理", systemImage: "ladybug")
                    }

                    Picker(selection: $appearance) {
                        Text("跟随系统").tag(0)
                        Text("浅色").tag(1)
                        Text("深色").tag(2)
                    } label: {
                        Label("外观", systemImage: "square.grid.2x2")
                    }
                }

                // 3. Tunnel
                Section("隧道") {
                    NavigationLink {
                        OnDemandSettingsSubView(vm: vm)
                    } label: {
                        Label("按需求连接", systemImage: "antenna.radiowaves.left.and.right")
                    }

                    NavigationLink {
                        TunnelAdvancedSubView(
                            ipv6Enabled: $ipv6Enabled,
                            udpEnabled: $udpEnabled,
                            customMtu: $customMtu
                        )
                    } label: {
                        Label("隧道 (IPv6 / MTU / UDP)", systemImage: "circle.lefthalf.filled")
                    }

                    NavigationLink {
                        DetourAndDiagnosticsView(vm: vm)
                    } label: {
                        HStack {
                            Label("代理 (HTTP / SOCKS5 局域网共享)", systemImage: "square.stack.3d.up")
                            Spacer()
                            Text(vm.localProxyConfig.enabled ? "开启" : "关闭")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    NavigationLink {
                        TailscaleSettingsSubView()
                    } label: {
                        Label("Tailscale", systemImage: "point.3.connected.trianglepath.dotted")
                    }
                }

                // 4. Permissions
                Section("权限") {
                    Toggle(isOn: $clipboardAutoDetect) {
                        Label("剪贴板", systemImage: "doc.on.clipboard")
                    }
                }

                // 5. Updates
                Section("更新") {
                    Button {
                        vm.refreshAllSubscriptions()
                    } label: {
                        HStack {
                            Label("更新全部订阅", systemImage: "link")
                                .foregroundStyle(.primary)
                            Spacer()
                            if vm.isBusy {
                                ProgressView().controlSize(.small)
                            }
                        }
                    }
                    .disabled(vm.isBusy)

                    NavigationLink {
                        ModulesSubView(vm: vm)
                    } label: {
                        Label("模块", systemImage: "chevron.left.forwardslash.chevron.right")
                    }
                }

                // 6. Misc (matching Screenshot 9)
                Section("其它") {
                    Toggle(isOn: $vpnAlertEnabled) {
                        Label("VPN 提醒", systemImage: "arrow.right.square")
                    }
                    Toggle(isOn: $mildPolicyEnabled) {
                        Label("温和策略机制", systemImage: "shuffle")
                    }
                    Toggle(isOn: $autoRotateEnabled) {
                        Label("自动旋转", systemImage: "link")
                    }
                    Toggle(isOn: $excludeRoute031) {
                        Label("排除路由 0.0.0.0/31", systemImage: "arrow.triangle.turn.up.right.diamond")
                    }
                    Toggle(isOn: $includeRoute107) {
                        Label("包含路由 10.7.0.1/32", systemImage: "arrow.triangle.branch")
                    }
                    Toggle(isOn: $hapticsEnabled) {
                        Label("触感反馈", systemImage: "hand.tap")
                    }
                }

                // 7. Reset
                Section("重置") {
                    Button(role: .destructive) {
                        showResetConfirm = true
                    } label: {
                        Label("重置", systemImage: "arrow.counterclockwise")
                    }
                }

                // 8. About
                Section("关于") {
                    let shortVer = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.0"
                    let buildVer = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "23"
                    LabeledContent("应用名称", value: AetherSharedConstants.appName)
                    LabeledContent("版本", value: "\(shortVer) (Build \(buildVer))")
                    LabeledContent("内核引擎", value: "Project Aether Pure-Rust")
                    LabeledContent("全量协议", value: "VLESS / Trojan / SS / VMess / Hy2 / TUIC / WG / AnyTLS / S5 / HTTP")
                }

                if let msg = vm.backupMessage {
                    Section {
                        Text(msg).font(.caption).foregroundStyle(.green)
                    }
                }
            }
            .navigationTitle("设置")
            .alert("重置应用配置", isPresented: $showResetConfirm) {
                Button("取消", role: .cancel) {}
                Button("确认重置", role: .destructive) {
                    vm.resetAllData()
                }
            } message: {
                Text("将清空当前所有节点并恢复为干净的 default.conf 规则模板。")
            }
        }
    }
}

private struct OnDemandSettingsSubView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("ondemand_enabled") private var enabled: Bool = false
    @AppStorage("ondemand_wifi") private var wifi: Bool = true
    @AppStorage("ondemand_cellular") private var cellular: Bool = true
    @AppStorage("ondemand_excluded_ssids") private var excludedSsids: String = ""

    var body: some View {
        Form {
            Section {
                Toggle("启用按需求连接 (On Demand)", isOn: $enabled)
            } footer: {
                Text("开启后，iOS 系统会在符合条件时自动拉起 BombX 隧道并在断网恢复时自动重连。")
            }

            if enabled {
                Section("触发网络") {
                    Toggle("Wi-Fi 自动连接", isOn: $wifi)
                    Toggle("蜂窝网络自动连接", isOn: $cellular)
                }

                Section("排除的 Wi-Fi SSID（逗号分隔）") {
                    TextField("例如: HomeWiFi, Office-5G", text: $excludedSsids)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                }
            }

            Section {
                Button("应用到系统 VPN 配置") {
                    vm.applyOnDemandRules(
                        enabled: enabled,
                        wifi: wifi,
                        cellular: cellular,
                        excludedSsidsRaw: excludedSsids
                    )
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .navigationTitle("按需求连接")
    }
}

private struct TunnelAdvancedSubView: View {
    @Binding var ipv6Enabled: Bool
    @Binding var udpEnabled: Bool
    @Binding var customMtu: Int

    var body: some View {
        Form {
            Section("协议栈") {
                Toggle("启用 IPv6 隧道", isOn: $ipv6Enabled)
                Toggle("启用 UDP 转发", isOn: $udpEnabled)
            }
            Section("MTU") {
                Picker("MTU 大小", selection: $customMtu) {
                    Text("自动 (Wi-Fi 1500 / 蜂窝 1400)").tag(0)
                    Text("1280").tag(1280)
                    Text("1400").tag(1400)
                    Text("1500").tag(1500)
                }
            }
            Section {
                Text("修改后重新开关 VPN 隧道即刻生效。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("隧道设置")
    }
}

private struct TailscaleSettingsSubView: View {
    @AppStorage("ts_enabled", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var enabled: Bool = false
    @AppStorage("ts_low_power", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var lowPowerMode: Bool = true
    @AppStorage("ts_auth_key", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var authKey: String = ""
    @AppStorage("ts_control_url", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var controlUrl: String = ""
    @AppStorage("ts_exit_node", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var exitNode: String = ""
    @AppStorage("ts_always_derp", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var alwaysDerp: Bool = false
    @AppStorage("ts_use_subnets", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var useSubnets: Bool = true
    @AppStorage("ts_device_id", store: UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier))
    private var deviceId: String = UUID().uuidString

    @State private var showKey = false
    @State private var showResetAlert = false

    var body: some View {
        Form {
            Section {
                Toggle("启用", isOn: $enabled)
            } footer: {
                Text("启用 Tailscale 作为处理 tailnet 流量的全局模块。当设置变更时，数据包 tunnel 将重新加载此模块。")
            }

            Section {
                Toggle("低电量模式", isOn: $lowPowerMode)
            } footer: {
                Text("首次网络同步后，在空闲时释放 Tailscale 网络资源并根据需要重新连接。空闲期间不会刷新网络变更。")
            }

            Section {
                HStack {
                    Text("认证密钥")
                    if showKey {
                        TextField("tskey-auth-", text: $authKey)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                    } else {
                        SecureField("tskey-auth-", text: $authKey)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                    }
                    Button {
                        showKey.toggle()
                    } label: {
                        Image(systemName: showKey ? "eye.slash" : "eye")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            } footer: {
                Text("使用来自 Tailscale 管理控制台的可复用或临时认证密钥。")
            }

            Section {
                HStack {
                    Text("控制服务器 URL")
                    TextField("https://controlplane.tailscale.com", text: $controlUrl)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                }
            } footer: {
                Text("留空则使用默认的 Tailscale 控制服务器。")
            }

            Section {
                HStack {
                    Text("出口节点")
                    TextField("可选的", text: $exitNode)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                }
            } footer: {
                Text("留空则仅处理 tailnet 流量，不使用出口节点。")
            }

            Section {
                Toggle("始终使用 DERP", isOn: $alwaysDerp)
            } footer: {
                Text("强制通过 DERP 中继服务器转发 Tailscale 流量，并禁用直接 UDP 通道。")
            }

            Section {
                Toggle("使用 Tailscale 子网", isOn: $useSubnets)
            } footer: {
                Text("根据您的网络规则路由流量。某些网络需要启用此项才能访问不以 100.x.y.z 开头的 IP 地址。")
            }

            Section {
                Button {
                    showResetAlert = true
                } label: {
                    HStack {
                        Text("重置 Tailscale 标识")
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
            } footer: {
                VStack(alignment: .leading, spacing: 10) {
                    Text("为当前 Auth Key 创建新的 Tailscale 设备标识。如果在切换账号后仍显示先前的 tailnet，请使用此选项。")
                    Text("Tailscale 是 Tailscale, Inc. 的注册商标。本项目为独立实现，与 Tailscale, Inc. 无任何关联、赞助或认可关系。")
                        .frame(maxWidth: .infinity, alignment: .center)
                        .multilineTextAlignment(.center)
                }
            }
        }
        .navigationTitle("Tailscale")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .alert("重置 Tailscale 标识", isPresented: $showResetAlert) {
            Button("取消", role: .cancel) {}
            Button("重置", role: .destructive) {
                deviceId = UUID().uuidString
            }
        } message: {
            Text("已为当前设备生成新的 Tailscale 标识（\(deviceId.prefix(8))...）。")
        }
    }
}

import SwiftUI
import AetherKit

/// Shadowrocket-style "设置" tab:
/// Appearance, Haptics, Local Proxy (LAN Share), Detour Chains, E2EE Backup, Diagnostics, About.
struct SettingsTabView: View {
    @ObservedObject var vm: AetherViewModel
    @AppStorage("app_appearance") private var appearance: Int = 0 // 0=System, 1=Light, 2=Dark
    @AppStorage("app_haptics") private var hapticsEnabled: Bool = true

    var body: some View {
        NavigationStack {
            List {
                Section("外观与交互") {
                    Picker("外观", selection: $appearance) {
                        Text("跟随系统").tag(0)
                        Text("浅色").tag(1)
                        Text("深色").tag(2)
                    }
                    Toggle("触感反馈", isOn: $hapticsEnabled)
                }

                Section("隧道与代理") {
                    NavigationLink {
                        DetourAndDiagnosticsView(vm: vm)
                    } label: {
                        Label("代理 / 链式代理 / 局域网共享 / 备份", systemImage: "network")
                    }

                    NavigationLink {
                        RulesAndToolsView(vm: vm)
                    } label: {
                        Label("DNS 诊断与 [Host] 工具箱", systemImage: "stethoscope")
                    }
                }

                Section("关于") {
                    LabeledContent("应用名称", value: AetherSharedConstants.appName)
                    LabeledContent("核心引擎", value: "Project Aether Pure-Rust Core")
                    LabeledContent("支持协议", value: "10 协议全量 (VLESS/Trojan/SS/VMess/Hy2/TUIC/WG/AnyTLS/S5/HTTP)")
                }
            }
            .navigationTitle("设置")
        }
    }
}

import SwiftUI

/// A page that shows every building block of the 「航线」 redesign with
/// sample values, so the look can be checked on the phone before the real
/// screens move over. Reached from 设置 › 关于 › 新界面样式预览; it goes away
/// when the settings are reorganised (redesign step 7).
struct DesignPreviewView: View {
    @State private var connected = true
    @State private var mode = 0
    @State private var chip = 0
    @State private var tab: BXTab = .now

    private let chips = ["全部", "代理", "直连", "拦截", "已解密"]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BX.Metric.gap) {
                Group {
                HStack {
                    Text("此刻").font(BX.Typo.pageTitle).foregroundStyle(BX.Palette.text)
                    Spacer()
                    BXRoundIconButton(kind: .ask, label: "问 BombX", tint: BX.Palette.ember) {}
                    BXRoundIconButton(kind: .settings, label: "设置") {}
                }

                Text("下面都是示例数据，只用来看样式。")
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)

                BXCard {
                    HStack(alignment: .bottom) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(connected ? "流量正经过 BombX" : "流量没有经过 BombX")
                                .font(BX.Typo.note).foregroundStyle(BX.Palette.text2)
                            Text(connected ? "已连接" : "未连接")
                                .font(BX.Typo.headline).foregroundStyle(BX.Palette.text)
                        }
                        Spacer()
                        Text(connected ? "02:14:37" : "--:--:--")
                            .font(BX.Typo.figureNote).foregroundStyle(BX.Palette.text2)
                    }

                    BXRouteLine(
                        isConnected: connected,
                        accessibilitySummary: connected ? "已连接，出口香港 03，延迟 42 毫秒" : "未连接",
                        deviceLabel: "这台 iPhone",
                        exitLabel: "出口 · 香港 03"
                    )

                    HStack(spacing: 12) {
                        BXRegionBadge(code: "HK", isCurrent: true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("香港 03").font(BX.Typo.rowTitle).foregroundStyle(BX.Palette.text)
                            HStack(spacing: 0) {
                                Text("智能选优 · ")
                                Text("42 ms").font(BX.Typo.figureNote)
                                Text(" · 解锁 4/5")
                            }
                            .font(BX.Typo.note)
                            .foregroundStyle(BX.Palette.text2)
                        }
                        Spacer()
                        Text("换出口").font(BX.Typo.rowTitle).foregroundStyle(BX.Palette.text)
                    }

                    Button(connected ? "断开" : "连接") {
                        BXHaptics.tap()
                        withAnimation { connected.toggle() }
                    }
                    .buttonStyle(BXCapsuleButtonStyle(tone: connected ? .quiet : .primary))
                }

                BXSegmented(
                    options: [(0, "智能分流"), (1, "全程代理"), (2, "直连")],
                    selection: $mode,
                    accessibilityTitle: "分流方式"
                )

                HStack(spacing: 8) {
                    BXFigureTile(label: "下行", value: connected ? "8.4" : "0", unit: "MB/s")
                    BXFigureTile(label: "上行", value: connected ? "1.2" : "0", unit: "MB/s")
                    BXFigureTile(label: "今天", value: "3.2", unit: "GB")
                }

                }

                Group {
                Text("去向").font(BX.Typo.section).foregroundStyle(BX.Palette.text)
                BXCard(padding: 14) {
                    sampleRow("api.openai.com", "AI", "美国 05", .proxy)
                    sampleRow("g.alicdn.com", "国内", "直连", .direct)
                    sampleRow("ads.example.com", "广告", "拦截", .blocked)
                    sampleRow("slow.example.net", "测速", "超时", .attention)
                }

                Text("筛选").font(BX.Typo.section).foregroundStyle(BX.Palette.text)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(chips.indices, id: \.self) { i in
                            BXChip(title: chips[i], isSelected: chip == i) { chip = i }
                        }
                    }
                }

                Text("地区徽章").font(BX.Typo.section).foregroundStyle(BX.Palette.text)
                HStack(spacing: 8) {
                    BXRegionBadge(code: "HK", isCurrent: true, size: 40)
                    BXRegionBadge(code: "JP", size: 40)
                    BXRegionBadge(code: "SG", size: 40)
                    BXRegionBadge(code: "US", size: 40)
                    BXRegionBadge(code: nil, size: 40)
                }

                }

                Group {
                Text("图标").font(BX.Typo.section).foregroundStyle(BX.Palette.text)
                HStack(spacing: 18) {
                    ForEach(BXIconKind.allCases, id: \.self) { kind in
                        BXIcon(kind: kind, size: 26)
                            .foregroundStyle(kind == .ask ? BX.Palette.ember : BX.Palette.soft)
                    }
                }

                Text("颜色").font(BX.Typo.section).foregroundStyle(BX.Palette.text)
                HStack(spacing: 8) {
                    swatch(BX.Palette.ink, "墨")
                    swatch(BX.Palette.surface, "面")
                    swatch(BX.Palette.ember, "代理")
                    swatch(BX.Palette.tide, "直连")
                    swatch(BX.Palette.amber, "留意")
                }

                Text("底部导航").font(BX.Typo.section).foregroundStyle(BX.Palette.text)
                BXTabBar(selection: $tab)
                    .padding(.horizontal, -16)
                }
            }
            .padding(.horizontal, BX.Metric.pagePadding)
            .padding(.vertical, 12)
        }
        .background(BX.Palette.ink.ignoresSafeArea())
        .navigationTitle("新界面样式预览")
    }

    private func sampleRow(_ host: String, _ line: String, _ exit: String, _ dest: BXDestination) -> some View {
        HStack(spacing: 10) {
            Text(host).font(BX.Typo.body).foregroundStyle(BX.Palette.text).lineLimit(1)
            Spacer(minLength: 8)
            Text("\(line) ›").font(BX.Typo.note).foregroundStyle(BX.Palette.text2)
            HStack(spacing: 5) {
                BXRouteGlyph(destination: dest, size: 9)
                Text(exit).font(BX.Typo.note.weight(.semibold)).foregroundStyle(dest.color)
            }
        }
        .frame(minHeight: BX.Metric.minTap)
        .accessibilityElement(children: .combine)
    }

    private func swatch(_ color: Color, _ name: String) -> some View {
        VStack(spacing: 4) {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(color)
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(BX.Palette.line, lineWidth: 1))
                .frame(height: 40)
            Text(name).font(BX.Typo.note).foregroundStyle(BX.Palette.text2)
        }
        .frame(maxWidth: .infinity)
    }
}

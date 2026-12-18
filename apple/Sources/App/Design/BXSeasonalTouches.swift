import SwiftUI

// Seasonal Touches（节气与节日微动效）— 极客而克制的「航线」季节氛围层。
// 纯 SwiftUI 展示层：零网络、零外部依赖、零后台耗电；遵循 Reduce Motion 与动态字体，
// 并可在「设置 → 界面与体验」中随时开关或切换预览主题。

enum BXSeasonalKeys {
    static let enabled = "bx_seasonal_touches"
    static let overrideTheme = "bx_seasonal_override"
}

enum BXSeasonTheme: String, CaseIterable, Identifiable {
    case auto
    case winter
    case christmas
    case newYear
    case lunarNewYear
    case spring
    case summer
    case midAutumn
    case autumn
    case coderDay

    var id: String { rawValue }

    /// Label shown in Settings picker.
    var menuLabel: String {
        switch self {
        case .auto: return "跟随日期（自动）"
        case .winter: return "冬日微雪"
        case .christmas: return "圣诞极光"
        case .newYear: return "新年星火"
        case .lunarNewYear: return "新春暖灯"
        case .spring: return "春日微风"
        case .summer: return "夏夜萤火"
        case .midAutumn: return "中秋明月"
        case .autumn: return "秋夜清朗"
        case .coderDay: return "1024 程序员节"
        }
    }

    /// Resolves `.auto` to a concrete theme based on the current Gregorian + Chinese lunar date.
    static func resolve(overrideRaw: String, date: Date = Date()) -> BXSeasonTheme {
        if let explicit = BXSeasonTheme(rawValue: overrideRaw), explicit != .auto {
            return explicit
        }
        let greg = Calendar(identifier: .gregorian)
        let m = greg.component(.month, from: date)
        let d = greg.component(.day, from: date)

        // Specific solar holidays first.
        if m == 12 && (24...26).contains(d) { return .christmas }
        if (m == 12 && d == 31) || (m == 1 && (1...2).contains(d)) { return .newYear }
        if m == 10 && d == 24 { return .coderDay }

        // Chinese lunar holidays (Spring Festival & Mid-Autumn).
        let lunar = Calendar(identifier: .chinese)
        let lm = lunar.component(.month, from: date)
        let ld = lunar.component(.day, from: date)
        let isLeap = lunar.dateComponents([.month], from: date).isLeapMonth ?? false
        if !isLeap && lm == 1 && (1...15).contains(ld) { return .lunarNewYear }
        if !isLeap && lm == 8 && (14...16).contains(ld) { return .midAutumn }

        // Meteorological seasons.
        switch m {
        case 3, 4, 5: return .spring
        case 6, 7, 8: return .summer
        case 9, 10, 11: return .autumn
        default: return .winter
        }
    }

    var symbol: String {
        switch self {
        case .auto, .winter: return "snowflake"
        case .christmas: return "sparkles"
        case .newYear: return "sparkle"
        case .lunarNewYear: return "flame.fill"
        case .spring: return "leaf.fill"
        case .summer: return "moon.stars.fill"
        case .midAutumn: return "moon.fill"
        case .autumn: return "wind"
        case .coderDay: return "chevron.left.forwardslash.chevron.right"
        }
    }

    var tag: String {
        switch self {
        case .auto, .winter: return "冬夜"
        case .christmas: return "圣诞"
        case .newYear: return "新年"
        case .lunarNewYear: return "新春"
        case .spring: return "春日"
        case .summer: return "夏夜"
        case .midAutumn: return "中秋"
        case .autumn: return "秋夜"
        case .coderDay: return "1024"
        }
    }

    var accent: Color {
        switch self {
        case .auto, .winter:
            return Color.bxDynamic(light: 0x2B6CB0, dark: 0x93C5FD)
        case .christmas:
            return Color.bxDynamic(light: 0x15803D, dark: 0x4ADE80)
        case .newYear, .lunarNewYear:
            return BX.Palette.ember
        case .spring:
            return Color.bxDynamic(light: 0xBE185D, dark: 0xF9A8D4)
        case .summer:
            return Color.bxDynamic(light: 0x0E7490, dark: 0x67E8F9)
        case .midAutumn, .autumn:
            return BX.Palette.amber
        case .coderDay:
            return Color.bxDynamic(light: 0x4338CA, dark: 0xA5B4FC)
        }
    }

    /// Geek-warm whispers shown on 此刻; tapping cycles through them.
    var whispers: [String] {
        switch self {
        case .auto, .winter:
            return [
                "0% 丢包，100% 温暖抵达",
                "窗外微冷，路由和茶都热着",
                "冬夜航线通畅，愿你此刻从容",
                "TTL 满格，记得添衣早点休息"
            ]
        case .christmas:
            return [
                "圣诞快乐 · 今晚不调路由，留给热红酒",
                "星光与握手同步完成，祝你平安喜乐",
                "Merry Christmas · 愿每个请求都如期而至"
            ]
        case .newYear:
            return [
                "新年启航 · 愿新的一年低延迟、零丢包",
                "ACK 已收到，祝你全年一路顺风",
                "Happy New Year · 下一程航线已就绪"
            ]
        case .lunarNewYear:
            return [
                "新春大吉 · 万里航线，一路顺风",
                "灯火可亲，信号满格，岁岁平安",
                "辞旧迎新 · 愿你连接世界，也温暖归家"
            ]
        case .spring:
            return [
                "轻风正好，世界触手可及",
                "春日航线已铺开，延迟轻如花瓣",
                "万物复苏，愿你的灵感顺畅抵达"
            ]
        case .summer:
            return [
                "晚风与低延迟一样温柔",
                "夏夜萤火微亮，线路安静在线",
                "保持清凉，保持连接，保持好奇"
            ]
        case .midAutumn:
            return [
                "天涯共此时，信号满格月更圆",
                "明月照航线，愿远方近在咫尺",
                "中秋快乐 · 今夜的 RTT 比月色还温柔"
            ]
        case .autumn:
            return [
                "秋夜清朗，航线通透，心亦从容",
                "落叶知秋，愿你的每一次握手都干脆利落",
                "风轻云淡，一切恰到好处"
            ]
        case .coderDay:
            return [
                "致敬每一个与优雅代码同行的人",
                "愿你今日无 Bug，所有单测一遍绿",
                "0x400 · 写给热爱技术与生活细节的你"
            ]
        }
    }

    var particleStyle: BXParticleStyle {
        switch self {
        case .auto, .winter: return .snow
        case .christmas: return .auroraStars
        case .newYear, .lunarNewYear: return .risingEmbers
        case .spring: return .petals
        case .summer: return .fireflies
        case .midAutumn, .autumn: return .autumnGlow
        case .coderDay: return .binaryBits
        }
    }
}

enum BXParticleStyle {
    case snow
    case auroraStars
    case risingEmbers
    case petals
    case fireflies
    case autumnGlow
    case binaryBits
}

// MARK: - Subtle Ambient Backdrop

/// Ultra-lightweight Canvas ambient layer placed behind the top of `BXNowView`.
/// Pauses automatically when `accessibilityReduceMotion` is on or app is inactive.
struct BXSeasonalBackdrop: View {
    @AppStorage(BXSeasonalKeys.enabled) private var enabled: Bool = true
    @AppStorage(BXSeasonalKeys.overrideTheme) private var overrideRaw: String = BXSeasonTheme.auto.rawValue
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var colorScheme

    private let particleCount = 18

    var body: some View {
        if enabled {
            let theme = BXSeasonTheme.resolve(overrideRaw: overrideRaw)
            let animate = !reduceMotion && scenePhase == .active
            ZStack(alignment: .top) {
                // Soft top radial atmosphere wash (barely perceptible, never harms contrast).
                RadialGradient(
                    colors: [
                        theme.accent.opacity(colorScheme == .dark ? 0.14 : 0.10),
                        Color.clear
                    ],
                    center: .topTrailing,
                    startRadius: 10,
                    endRadius: 260
                )
                .frame(height: 260)

                if animate {
                    TimelineView(.periodic(from: .now, by: 1.0 / 24.0)) { timeline in
                        particleCanvas(
                            theme: theme,
                            time: timeline.date.timeIntervalSinceReferenceDate
                        )
                    }
                    .frame(height: 260)
                } else {
                    particleCanvas(theme: theme, time: 12.0)
                        .frame(height: 260)
                }
            }
            .mask(
                LinearGradient(
                    colors: [.white, .white.opacity(0.65), .clear],
                    startPoint: .top,
                    endPoint: .bottom
                )
            )
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        }
    }

    private func particleCanvas(theme: BXSeasonTheme, time: TimeInterval) -> some View {
        let baseOpacity: Double = colorScheme == .dark ? 0.34 : 0.28
        return Canvas { ctx, size in
            guard size.width > 0, size.height > 0 else { return }
            let style = theme.particleStyle
            for i in 0..<particleCount {
                let seed = Double(i) * 1.61803398875
                let fracX = (seed * 7.13).truncatingRemainder(dividingBy: 1.0)
                let speed = 0.025 + (seed * 3.7).truncatingRemainder(dividingBy: 0.035)
                let phase = (seed * 11.3).truncatingRemainder(dividingBy: 1.0)
                let radius = 1.6 + (seed * 2.3).truncatingRemainder(dividingBy: 2.2)

                let x: Double
                let y: Double
                let alpha: Double

                switch style {
                case .snow, .petals, .autumnGlow:
                    let progress = (phase + time * speed).truncatingRemainder(dividingBy: 1.0)
                    let sway = sin(time * 0.9 + seed * 6.0) * (style == .snow ? 10.0 : 16.0)
                    x = fracX * size.width + sway
                    y = progress * size.height
                    alpha = baseOpacity * sin(progress * .pi)
                case .risingEmbers:
                    let progress = (phase + time * speed * 1.15).truncatingRemainder(dividingBy: 1.0)
                    let sway = cos(time * 1.1 + seed * 5.0) * 8.0
                    x = fracX * size.width + sway
                    y = (1.0 - progress) * size.height
                    alpha = baseOpacity * 1.1 * sin(progress * .pi)
                case .auroraStars, .fireflies:
                    let driftX = sin(time * 0.35 + seed * 4.0) * 14.0
                    let driftY = cos(time * 0.28 + seed * 5.0) * 10.0
                    x = fracX * size.width + driftX
                    y = ((seed * 4.91).truncatingRemainder(dividingBy: 0.85) + 0.05) * size.height + driftY
                    let twinkle = 0.35 + 0.65 * (0.5 + 0.5 * sin(time * 1.6 + seed * 8.0))
                    alpha = baseOpacity * twinkle
                case .binaryBits:
                    let progress = (phase + time * speed * 0.9).truncatingRemainder(dividingBy: 1.0)
                    x = fracX * size.width
                    y = progress * size.height
                    alpha = baseOpacity * 0.9 * sin(progress * .pi)
                }

                let color = theme.accent.opacity(max(0, min(1, alpha)))
                switch style {
                case .binaryBits:
                    let bit = (i % 2 == 0) ? "0" : "1"
                    ctx.draw(
                        Text(bit)
                            .font(.system(size: 10, weight: .medium, design: .monospaced))
                            .foregroundColor(color),
                        at: CGPoint(x: x, y: y)
                    )
                case .petals:
                    let rect = CGRect(x: x - radius, y: y - radius * 0.65, width: radius * 2.2, height: radius * 1.3)
                    ctx.fill(Path(ellipseIn: rect), with: .color(color))
                default:
                    let rect = CGRect(x: x - radius, y: y - radius, width: radius * 2, height: radius * 2)
                    ctx.fill(Path(ellipseIn: rect), with: .color(color))
                }
            }
        }
    }
}

// MARK: - Geek-Warm Whisper Pill

/// Compact, tappable seasonal whisper on `BXNowView`.
/// Tapping cycles to another warm geeky fortune with a soft haptic.
struct BXSeasonalWhisper: View {
    @AppStorage(BXSeasonalKeys.enabled) private var enabled: Bool = true
    @AppStorage(BXSeasonalKeys.overrideTheme) private var overrideRaw: String = BXSeasonTheme.auto.rawValue
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var index: Int = Calendar.current.component(.day, from: Date())

    var body: some View {
        if enabled {
            let theme = BXSeasonTheme.resolve(overrideRaw: overrideRaw)
            let lines = theme.whispers
            let line = lines[abs(index) % max(1, lines.count)]

            Button {
                BXHaptics.tap()
                BXMotion.run(reduceMotion: reduceMotion) {
                    index += 1
                }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: theme.symbol)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.accent)
                        .accessibilityHidden(true)
                    Text(theme.tag)
                        .font(BX.Typo.tab)
                        .foregroundStyle(theme.accent)
                    Text("·")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text3)
                        .accessibilityHidden(true)
                    Text(line)
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(BX.Palette.surface.opacity(0.88))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(theme.accent.opacity(0.22), lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(theme.tag)：\(line)")
            .accessibilityHint("轻点换一句寄语")
        }
    }
}

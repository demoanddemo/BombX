import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Visual language of the 「航线」 redesign (owner approved 2026-12-18).
///
/// Every new screen takes its colours, type, shapes and spacing from here so
/// light and dark mode, Dynamic Type and the route motif stay consistent.
/// Dark is the reference look; light mode keeps the same structure with
/// lighter surfaces and darker accents so text still passes WCAG AA.
enum BX {
    // MARK: Colours

    enum Palette {
        /// Page background (墨).
        static let ink = Color.bxDynamic(light: 0xF4F5F7, dark: 0x0E0F12)
        /// Card surface (面).
        static let surface = Color.bxDynamic(light: 0xFFFFFF, dark: 0x17191E)
        /// Raised control on a card (selected segment, secondary button).
        static let raised = Color.bxDynamic(light: 0xE9EBEF, dark: 0x262A31)
        /// Card outline.
        static let stroke = Color.bxDynamic(light: 0xDDE0E6, dark: 0x23262D)
        /// Row separators and the route line when idle.
        static let divider = Color.bxDynamic(light: 0xE6E8EC, dark: 0x1F2228)
        static let line = Color.bxDynamic(light: 0xC9CDD4, dark: 0x2A2E36)
        /// Floating tab bar fill.
        static let bar = Color.bxDynamic(light: 0xFFFFFF, dark: 0x1C1F25, lightAlpha: 0.96, darkAlpha: 0.94)
        /// Soft shadow under the floating tab bar (lighter in light mode).
        static let barShadow = Color.bxDynamic(light: 0x14161A, dark: 0x000000, lightAlpha: 0.08, darkAlpha: 0.28)

        /// Text levels.
        static let text = Color.bxDynamic(light: 0x14161A, dark: 0xF2F3F5)
        static let text2 = Color.bxDynamic(light: 0x545B67, dark: 0x9BA1AC)
        static let text3 = Color.bxDynamic(light: 0x646B77, dark: 0x7D8490)
        /// Route end points and soft icons.
        static let soft = Color.bxDynamic(light: 0x3E444E, dark: 0xC9CDD4)

        /// Brand and proxied traffic (余烬橙). Darker in light mode for contrast.
        static let ember = Color.bxDynamic(light: 0xC8461A, dark: 0xFF6A3D)
        /// Text on an ember-filled button. Never white: white on #FF6A3D fails AA.
        static let onEmber = Color.bxDynamic(light: 0xFFFFFF, dark: 0x14100E)
        /// Tinted badge background for the current exit.
        static let emberSoft = Color.bxDynamic(light: 0xFBE4DA, dark: 0x2A1A14)
        /// Direct traffic (潮汐蓝), always with a hollow square.
        static let tide = Color.bxDynamic(light: 0x0B6E9E, dark: 0x4CC3FF)
        /// Blocked traffic, always with a cross.
        static let blocked = Color.bxDynamic(light: 0x646B77, dark: 0x9BA1AC)
        /// Needs a look: time-outs and changes waiting for approval only.
        static let amber = Color.bxDynamic(light: 0x9A520F, dark: 0xE0873A)
        /// Neutral badge background.
        static let badge = Color.bxDynamic(light: 0xE9EBEF, dark: 0x23262D)
    }

    // MARK: Type (all Dynamic Type text styles, never fixed sizes)

    enum Typo {
        /// Page title, ~30 pt bold.
        static let pageTitle = Font.system(.title, design: .default).weight(.bold)
        /// Card headline such as 已连接.
        static let headline = Font.system(.title2, design: .default).weight(.bold)
        /// Section title such as 此刻在发生.
        static let section = Font.system(.subheadline, design: .default).weight(.bold)
        /// Row title, ~15 pt semibold.
        static let rowTitle = Font.system(.subheadline, design: .default).weight(.semibold)
        /// Body text in rows.
        static let body = Font.system(.subheadline, design: .default)
        /// Notes under rows, ~12 pt.
        static let note = Font.system(.caption, design: .default)
        /// Tab bar labels.
        static let tab = Font.system(.caption2, design: .default).weight(.semibold)
        /// Big figures (latency, speed); monospaced so they don't jump.
        static let figure = Font.system(.title3, design: .monospaced).weight(.semibold)
        /// Small figures inside notes.
        static let figureNote = Font.system(.caption, design: .monospaced)
        /// Region letter badge.
        static let badge = Font.system(.footnote, design: .monospaced).weight(.bold)
    }

    // MARK: Shape and spacing

    enum Metric {
        static let cardRadius: CGFloat = 22
        static let tileRadius: CGFloat = 16
        static let segmentRadius: CGFloat = 14
        static let badgeRadius: CGFloat = 10
        static let pagePadding: CGFloat = 20
        static let cardPadding: CGFloat = 18
        static let gap: CGFloat = 14
        /// Smallest tap target (HIG / WCAG).
        static let minTap: CGFloat = 44
        static let primaryButtonHeight: CGFloat = 54
        static let tabBarHeight: CGFloat = 64
    }
}

extension Color {
    /// A colour that follows light / dark mode without asset-catalog entries.
    static func bxDynamic(light: UInt32, dark: UInt32, lightAlpha: Double = 1, darkAlpha: Double = 1) -> Color {
        #if os(iOS)
        return Color(UIColor { traits in
            traits.userInterfaceStyle == .dark
                ? UIColor(bxHex: dark, alpha: darkAlpha)
                : UIColor(bxHex: light, alpha: lightAlpha)
        })
        #elseif os(macOS)
        return Color(NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return isDark ? NSColor(bxHex: dark, alpha: darkAlpha) : NSColor(bxHex: light, alpha: lightAlpha)
        })
        #else
        return Color(bxHex: dark)
        #endif
    }

    init(bxHex hex: UInt32, alpha: Double = 1) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255,
            opacity: alpha
        )
    }
}

#if os(iOS)
extension UIColor {
    convenience init(bxHex hex: UInt32, alpha: Double) {
        self.init(
            red: CGFloat((hex >> 16) & 0xFF) / 255,
            green: CGFloat((hex >> 8) & 0xFF) / 255,
            blue: CGFloat(hex & 0xFF) / 255,
            alpha: CGFloat(alpha)
        )
    }
}
#elseif os(macOS)
extension NSColor {
    convenience init(bxHex hex: UInt32, alpha: Double) {
        self.init(
            srgbRed: CGFloat((hex >> 16) & 0xFF) / 255,
            green: CGFloat((hex >> 8) & 0xFF) / 255,
            blue: CGFloat(hex & 0xFF) / 255,
            alpha: CGFloat(alpha)
        )
    }
}
#endif

/// Light tap feedback for the new controls, following the 触感反馈 switch
/// in settings (`app_haptics`).
enum BXHaptics {
    static func tap() {
        #if os(iOS)
        let enabled = UserDefaults.standard.object(forKey: "app_haptics") as? Bool ?? true
        guard enabled else { return }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        #endif
    }
}

/// Runs a state change with animation unless Reduce Motion is enabled.
enum BXMotion {
    static func run(reduceMotion: Bool, _ animation: Animation = .easeInOut(duration: 0.2), _ body: () -> Void) {
        if reduceMotion {
            body()
        } else {
            withAnimation(animation, body)
        }
    }
}

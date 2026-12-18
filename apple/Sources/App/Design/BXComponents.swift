import SwiftUI

// Building blocks of the 「航线」 redesign. Presentation only: every value
// shown comes from the view model, nothing here decides routing.

// MARK: - Card

/// A rounded surface with a hairline outline, the base of every block.
struct BXCard<Content: View>: View {
    var padding: CGFloat = BX.Metric.cardPadding
    var radius: CGFloat = BX.Metric.cardRadius
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: BX.Metric.gap) {
            content()
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: radius, style: .continuous)
                .fill(BX.Palette.surface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: radius, style: .continuous)
                .strokeBorder(BX.Palette.stroke, lineWidth: 1)
        )
    }
}

// MARK: - Buttons

/// Full-width capsule button: ember when it starts something (连接),
/// quiet when it stops it (断开). Never a toggle switch.
struct BXCapsuleButtonStyle: ButtonStyle {
    enum Tone { case primary, quiet }
    var tone: Tone = .primary

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(.headline, design: .default).weight(.semibold))
            .foregroundStyle(tone == .primary ? BX.Palette.onEmber : BX.Palette.text)
            .frame(maxWidth: .infinity, minHeight: BX.Metric.primaryButtonHeight)
            .background(
                Capsule(style: .continuous)
                    .fill(tone == .primary ? BX.Palette.ember : BX.Palette.raised)
            )
            .opacity(configuration.isPressed ? 0.82 : 1)
            .contentShape(Capsule(style: .continuous))
    }
}

/// Round 44 pt icon button used at the top right of a page.
struct BXRoundIconButton: View {
    let kind: BXIconKind
    let label: String
    var tint: Color = BX.Palette.soft
    let action: () -> Void

    var body: some View {
        Button {
            BXHaptics.tap()
            action()
        } label: {
            BXIcon(kind: kind, size: 20)
                .foregroundStyle(tint)
                .frame(width: BX.Metric.minTap, height: BX.Metric.minTap)
                .background(Circle().fill(BX.Palette.surface))
                .overlay(Circle().strokeBorder(BX.Palette.stroke, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }
}

// MARK: - Chips and segments

/// A capsule filter chip (全部 / 代理 / 直连 …).
struct BXChip: View {
    let title: String
    var count: Int? = nil
    let isSelected: Bool
    let action: () -> Void

    var body: some View {
        Button {
            BXHaptics.tap()
            action()
        } label: {
            HStack(spacing: 4) {
                Text(title)
                if let count {
                    Text("\(count)").font(BX.Typo.figureNote)
                }
            }
            .font(BX.Typo.rowTitle)
            .lineLimit(1)
            .foregroundStyle(isSelected ? BX.Palette.onEmber : BX.Palette.text2)
            .padding(.horizontal, 14)
            .frame(minHeight: 36)
            .background(Capsule(style: .continuous).fill(isSelected ? BX.Palette.ember : BX.Palette.surface))
            .overlay(Capsule(style: .continuous).strokeBorder(isSelected ? Color.clear : BX.Palette.stroke, lineWidth: 1))
            .frame(minHeight: BX.Metric.minTap)
            .fixedSize(horizontal: true, vertical: false)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}

/// Three-way segmented control in the new style (智能分流 / 全程代理 / 直连).
struct BXSegmented<Value: Hashable>: View {
    let options: [(value: Value, title: String)]
    @Binding var selection: Value
    var accessibilityTitle: String = ""

    var body: some View {
        HStack(spacing: 4) {
            ForEach(options.indices, id: \.self) { i in
                let option = options[i]
                let selected = option.value == selection
                Button {
                    guard !selected else { return }
                    BXHaptics.tap()
                    selection = option.value
                } label: {
                    Text(option.title)
                        .font(BX.Typo.rowTitle)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                        .padding(.horizontal, 6)
                        .foregroundStyle(selected ? BX.Palette.text : BX.Palette.text2)
                        .frame(maxWidth: .infinity, minHeight: 40)
                        .background(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .fill(selected ? BX.Palette.raised : Color.clear)
                        )
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(4)
        .background(
            RoundedRectangle(cornerRadius: BX.Metric.segmentRadius, style: .continuous)
                .fill(BX.Palette.surface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: BX.Metric.segmentRadius, style: .continuous)
                .strokeBorder(BX.Palette.stroke, lineWidth: 1)
        )
        .accessibilityElement(children: .contain)
        .accessibilityLabel(accessibilityTitle)
    }
}

// MARK: - Region badge

/// Two-letter region badge (HK, JP …) in place of flag emoji.
struct BXRegionBadge: View {
    /// Region letters, or nil when the region is unknown.
    let code: String?
    var isCurrent: Bool = false
    var size: CGFloat = 36

    var body: some View {
        Text(code ?? "··")
            .font(BX.Typo.badge)
            .lineLimit(1)
            .minimumScaleFactor(0.6)
            .foregroundStyle(isCurrent ? BX.Palette.ember : BX.Palette.soft)
            .frame(width: size, height: size)
            .background(
                RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                    .fill(isCurrent ? BX.Palette.emberSoft : BX.Palette.badge)
            )
            .accessibilityLabel(code.map { "地区 \($0)" } ?? "地区未知")
    }
}

// MARK: - Where traffic goes

/// Where a request went. Always drawn with a shape and a colour so it reads
/// without colour vision too.
enum BXDestination {
    case proxy, direct, blocked, attention

    var color: Color {
        switch self {
        case .proxy: return BX.Palette.ember
        case .direct: return BX.Palette.tide
        case .blocked: return BX.Palette.blocked
        case .attention: return BX.Palette.amber
        }
    }

    var spokenName: String {
        switch self {
        case .proxy: return "代理"
        case .direct: return "直连"
        case .blocked: return "拦截"
        case .attention: return "需要你看"
        }
    }
}

/// Filled dot = proxy, hollow square = direct, cross = blocked,
/// triangle = needs a look.
struct BXRouteGlyph: View {
    let destination: BXDestination
    var size: CGFloat = 10

    var body: some View {
        Group {
            switch destination {
            case .proxy:
                Circle().fill(destination.color)
            case .direct:
                RoundedRectangle(cornerRadius: size * 0.22, style: .continuous)
                    .strokeBorder(destination.color, lineWidth: max(1.5, size * 0.18))
            case .blocked:
                BXCrossShape()
                    .stroke(destination.color, style: StrokeStyle(lineWidth: max(1.5, size * 0.2), lineCap: .round))
            case .attention:
                BXTriangleShape().fill(destination.color)
            }
        }
        .frame(width: size, height: size)
        .accessibilityLabel(destination.spokenName)
    }
}

struct BXCrossShape: Shape {
    func path(in rect: CGRect) -> Path {
        var p = Path()
        let i = rect.width * 0.15
        p.move(to: CGPoint(x: rect.minX + i, y: rect.minY + i))
        p.addLine(to: CGPoint(x: rect.maxX - i, y: rect.maxY - i))
        p.move(to: CGPoint(x: rect.maxX - i, y: rect.minY + i))
        p.addLine(to: CGPoint(x: rect.minX + i, y: rect.maxY - i))
        return p
    }
}

struct BXTriangleShape: Shape {
    func path(in rect: CGRect) -> Path {
        var p = Path()
        p.move(to: CGPoint(x: rect.midX, y: rect.minY))
        p.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        p.addLine(to: CGPoint(x: rect.minX, y: rect.maxY))
        p.closeSubpath()
        return p
    }
}

// MARK: - Route line

/// 设备 → 出口 → 互联网. Dashed ember line that flows while connected, grey
/// dotted line when not. Still when Reduce Motion is on.
struct BXRouteLine: View {
    let isConnected: Bool
    /// Spoken summary such as 已连接，出口香港 03，延迟 42 毫秒.
    var accessibilitySummary: String
    var deviceLabel: String = "这台设备"
    var exitLabel: String = "出口"
    var internetLabel: String = "互联网"

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(spacing: 6) {
            Group {
                if isConnected && !reduceMotion {
                    TimelineView(.animation) { context in
                        let t = context.date.timeIntervalSinceReferenceDate
                        BXRouteLineCanvas(isConnected: true, phase: CGFloat(t.truncatingRemainder(dividingBy: 1)) * -10)
                    }
                } else {
                    BXRouteLineCanvas(isConnected: isConnected, phase: 0)
                }
            }
            .frame(height: 28)

            HStack {
                Text(deviceLabel).foregroundStyle(BX.Palette.text2)
                Spacer(minLength: 8)
                Text(exitLabel)
                    .font(BX.Typo.note.weight(.semibold))
                    .foregroundStyle(BX.Palette.text)
                    .lineLimit(1)
                Spacer(minLength: 8)
                Text(internetLabel).foregroundStyle(BX.Palette.text2)
            }
            .font(BX.Typo.note)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilitySummary)
    }
}

private struct BXRouteLineCanvas: View {
    let isConnected: Bool
    let phase: CGFloat

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let y = geo.size.height / 2
            let lineColor = isConnected ? BX.Palette.ember : BX.Palette.line
            let dash: [CGFloat] = isConnected ? [6, 4] : [2, 6]
            ZStack {
                Path { p in
                    p.move(to: CGPoint(x: 10, y: y))
                    p.addLine(to: CGPoint(x: max(10, w - 10), y: y))
                }
                .stroke(lineColor, style: StrokeStyle(lineWidth: 2.5, lineCap: .butt, dash: dash, dashPhase: phase))

                endPoint.position(x: 10, y: y)
                ZStack {
                    Circle().fill(lineColor).frame(width: 20, height: 20)
                    Circle().fill(BX.Palette.ink).frame(width: 8, height: 8)
                }
                .position(x: w / 2, y: y)
                endPoint.position(x: max(10, w - 10), y: y)
            }
        }
    }

    private var endPoint: some View {
        Circle()
            .fill(BX.Palette.ink)
            .overlay(Circle().strokeBorder(BX.Palette.soft, lineWidth: 2))
            .frame(width: 12, height: 12)
    }
}

// MARK: - Floating tab bar

/// The four places of the new app.
enum BXTab: String, CaseIterable, Identifiable {
    case now, exits, flow, playbook

    var id: String { rawValue }

    var title: String {
        switch self {
        case .now: return "此刻"
        case .exits: return "出口"
        case .flow: return "流向"
        case .playbook: return "策略"
        }
    }

    var icon: BXIconKind {
        switch self {
        case .now: return .now
        case .exits: return .exits
        case .flow: return .flow
        case .playbook: return .playbook
        }
    }
}

/// Floating capsule navigation with one button per place.
struct BXTabBar: View {
    @Binding var selection: BXTab
    /// Places to show, in order (beginner mode shows fewer).
    var tabs: [BXTab] = BXTab.allCases

    var body: some View {
        HStack(spacing: 0) {
            ForEach(tabs) { tab in
                let selected = tab == selection
                Button {
                    guard !selected else { return }
                    BXHaptics.tap()
                    selection = tab
                } label: {
                    VStack(spacing: 3) {
                        BXIcon(kind: tab.icon, size: 22)
                        Text(tab.title)
                            .font(BX.Typo.tab)
                            .lineLimit(1)
                            .minimumScaleFactor(0.75)
                    }
                    .foregroundStyle(selected ? BX.Palette.ember : BX.Palette.text2)
                    .padding(.vertical, 4)
                    .frame(maxWidth: .infinity, minHeight: BX.Metric.minTap)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(tab.title)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(.horizontal, 6)
        .frame(minHeight: BX.Metric.tabBarHeight)
        .background(Capsule(style: .continuous).fill(BX.Palette.bar))
        .overlay(Capsule(style: .continuous).strokeBorder(BX.Palette.line, lineWidth: 1))
        .shadow(color: BX.Palette.barShadow, radius: 12, y: 4)
        .padding(.horizontal, 16)
    }
}

// MARK: - Small figures

/// A label above a monospaced figure with its unit (下行 8.4 MB/s).
struct BXFigureTile: View {
    let label: String
    let value: String
    var unit: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(BX.Typo.note).foregroundStyle(BX.Palette.text2)
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(value).font(BX.Typo.figure).foregroundStyle(BX.Palette.text)
                if !unit.isEmpty {
                    Text(unit).font(BX.Typo.figureNote).foregroundStyle(BX.Palette.text2)
                }
            }
            .lineLimit(1)
            .minimumScaleFactor(0.7)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: BX.Metric.tileRadius, style: .continuous)
                .fill(BX.Palette.surface)
        )
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Region letters for a node

extension NodeDisplayHelper {
    /// Two region letters for a node (HK, JP …), or "LAN" for private/local
    /// servers, read from `regionTag` first then the flag lookup; nil when
    /// the region is unknown.
    static func regionCode(for node: NodeView) -> String? {
        if let tag = node.regionTag?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
           !tag.isEmpty
        {
            if tag == "LAN" { return "LAN" }
            if tag.count == 2 && tag.unicodeScalars.allSatisfy({ $0.value >= 65 && $0.value <= 90 }) {
                return tag
            }
        }
        let flag = flagEmoji(for: node)
        let letters = flag.unicodeScalars.compactMap { scalar -> Character? in
            guard scalar.value >= 0x1F1E6 && scalar.value <= 0x1F1FF else { return nil }
            return Character(UnicodeScalar(scalar.value - 0x1F1E6 + 65) ?? "?")
        }
        return letters.count == 2 ? String(letters) : nil
    }

    /// Regional indicator flag emoji for a 2-letter ISO code (e.g. "US" -> "🇺🇸").
    /// Returns nil for "LAN" or unknown codes.
    static func flag(forRegionCode code: String?) -> String? {
        guard let code = code?.uppercased(), code.count == 2 else { return nil }
        let scalars = code.unicodeScalars.compactMap { scalar -> UnicodeScalar? in
            let v = scalar.value
            guard v >= 65 && v <= 90 else { return nil }
            return UnicodeScalar(0x1F1E6 + (v - 65))
        }
        guard scalars.count == 2 else { return nil }
        return String(String.UnicodeScalarView(scalars))
    }
}

/// Refined region flag emblem for the 「此刻」 connection card: crisp flag
/// inside a soft rounded tile, subtle ember halo when connected, and a compact
/// ISO code pill at the corner.
struct BXRegionFlagBadge: View {
    let code: String?
    var isConnected: Bool = false
    var size: CGFloat = 44

    private var flag: String? {
        NodeDisplayHelper.flag(forRegionCode: code)
    }

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            ZStack {
                RoundedRectangle(cornerRadius: size * 0.30, style: .continuous)
                    .fill(isConnected ? BX.Palette.emberSoft : BX.Palette.badge)
                RoundedRectangle(cornerRadius: size * 0.30, style: .continuous)
                    .strokeBorder(
                        isConnected ? BX.Palette.ember.opacity(0.45) : BX.Palette.stroke,
                        lineWidth: isConnected ? 1.25 : 1
                    )
                if let flag {
                    Text(flag)
                        .font(.system(size: size * 0.54))
                } else if code == "LAN" {
                    Image(systemName: "network")
                        .font(.system(size: size * 0.40, weight: .semibold))
                        .foregroundStyle(isConnected ? BX.Palette.ember : BX.Palette.soft)
                } else {
                    Image(systemName: "globe")
                        .font(.system(size: size * 0.40, weight: .semibold))
                        .foregroundStyle(BX.Palette.text3)
                }
            }
            .frame(width: size, height: size)

            if let code, !code.isEmpty {
                Text(code)
                    .font(.system(size: 9, weight: .bold, design: .monospaced))
                    .foregroundStyle(isConnected ? BX.Palette.onEmber : BX.Palette.text)
                    .padding(.horizontal, 4)
                    .padding(.vertical, 1)
                    .background(
                        Capsule(style: .continuous)
                            .fill(isConnected ? BX.Palette.ember : BX.Palette.raised)
                    )
                    .overlay(
                        Capsule(style: .continuous)
                            .strokeBorder(BX.Palette.surface, lineWidth: 1.5)
                    )
                    .offset(x: 4, y: 3)
            }
        }
        .accessibilityHidden(true)
    }
}

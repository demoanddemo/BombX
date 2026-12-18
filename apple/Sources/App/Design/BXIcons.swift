import SwiftUI

/// The six line icons of the redesign, drawn from the mockup's 24×24 paths
/// so they need no image assets. They stroke with the current foreground
/// style and scale with the frame they get.
enum BXIconKind: CaseIterable {
    /// 此刻: a centre point with two pairs of arcs.
    case now
    /// 出口: two points joined by a bent line.
    case exits
    /// 流向: three lines, two with arrow heads.
    case flow
    /// 策略: three stacked diamonds.
    case playbook
    /// 问 BombX: a four-pointed star.
    case ask
    /// 设置: two sliders.
    case settings
}

struct BXIcon: View {
    let kind: BXIconKind
    var size: CGFloat = 22

    var body: some View {
        BXIconShape(kind: kind)
            .stroke(style: StrokeStyle(lineWidth: 1.8 * size / 24, lineCap: .round, lineJoin: .round))
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

struct BXIconShape: Shape {
    let kind: BXIconKind

    func path(in rect: CGRect) -> Path {
        let s = min(rect.width, rect.height) / 24
        let ox = rect.midX - 12 * s
        let oy = rect.midY - 12 * s
        func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: ox + x * s, y: oy + y * s) }
        func circle(_ path: inout Path, _ cx: CGFloat, _ cy: CGFloat, _ r: CGFloat) {
            path.addEllipse(in: CGRect(x: ox + (cx - r) * s, y: oy + (cy - r) * s, width: 2 * r * s, height: 2 * r * s))
        }
        func line(_ path: inout Path, _ pts: [(CGFloat, CGFloat)]) {
            guard let first = pts.first else { return }
            path.move(to: p(first.0, first.1))
            for pt in pts.dropFirst() { path.addLine(to: p(pt.0, pt.1)) }
        }

        var path = Path()
        switch kind {
        case .now:
            circle(&path, 12, 12, 2.5)
            BXArc.add(to: &path, center: p(12, 12), radius: 9 * s, fromDegrees: 225, toDegrees: 135)
            BXArc.add(to: &path, center: p(12, 12), radius: 9 * s, fromDegrees: -45, toDegrees: 45)
            BXArc.add(to: &path, center: p(12, 12), radius: 5 * s, fromDegrees: 225, toDegrees: 135)
            BXArc.add(to: &path, center: p(12, 12), radius: 5 * s, fromDegrees: -45, toDegrees: 45)
        case .exits:
            circle(&path, 5, 18, 2.5)
            circle(&path, 19, 6, 2.5)
            path.move(to: p(7.5, 18))
            path.addLine(to: p(11, 18))
            path.addQuadCurve(to: p(14, 15), control: p(14, 18))
            path.addLine(to: p(14, 9))
            path.addQuadCurve(to: p(16.5, 6), control: p(14, 6))
        case .flow:
            line(&path, [(4, 7), (18, 7)])
            line(&path, [(15, 4), (18, 7), (15, 10)])
            line(&path, [(4, 12), (13, 12)])
            line(&path, [(4, 17), (18, 17)])
            line(&path, [(15, 14), (18, 17), (15, 20)])
        case .playbook:
            line(&path, [(12, 3), (3, 8), (12, 13), (21, 8), (12, 3)])
            path.closeSubpath()
            line(&path, [(3, 12.5), (12, 17.5), (21, 12.5)])
            line(&path, [(3, 17), (12, 22), (21, 17)])
        case .ask:
            path.move(to: p(12, 3))
            path.addCurve(to: p(19, 10), control1: p(12.6, 7.2), control2: p(14.8, 9.4))
            path.addCurve(to: p(12, 17), control1: p(14.8, 10.6), control2: p(12.6, 12.8))
            path.addCurve(to: p(5, 10), control1: p(11.4, 12.8), control2: p(9.2, 10.6))
            path.addCurve(to: p(12, 3), control1: p(9.2, 9.4), control2: p(11.4, 7.2))
            path.closeSubpath()
        case .settings:
            line(&path, [(4, 7), (14, 7)])
            line(&path, [(18, 7), (20, 7)])
            line(&path, [(4, 17), (6, 17)])
            line(&path, [(10, 17), (20, 17)])
            circle(&path, 16, 7, 2)
            circle(&path, 8, 17, 2)
        }
        return path
    }
}

/// A circular arc as one cubic Bézier, computed directly so the direction
/// never depends on SwiftUI's flipped `clockwise` flag. Angles are in
/// degrees in screen space (0° = right, 90° = down); sweeps up to 90°.
enum BXArc {
    static func add(to path: inout Path, center: CGPoint, radius r: CGFloat, fromDegrees a0: Double, toDegrees a1: Double) {
        let t0 = a0 * .pi / 180
        let t1 = a1 * .pi / 180
        let sweep = t1 - t0
        let sign: CGFloat = sweep >= 0 ? 1 : -1
        let k = CGFloat(4.0 / 3.0 * tan(abs(sweep) / 4)) * r
        let p0 = CGPoint(x: center.x + r * CGFloat(cos(t0)), y: center.y + r * CGFloat(sin(t0)))
        let p3 = CGPoint(x: center.x + r * CGFloat(cos(t1)), y: center.y + r * CGFloat(sin(t1)))
        let c1 = CGPoint(x: p0.x - sign * k * CGFloat(sin(t0)), y: p0.y + sign * k * CGFloat(cos(t0)))
        let c2 = CGPoint(x: p3.x + sign * k * CGFloat(sin(t1)), y: p3.y - sign * k * CGFloat(cos(t1)))
        path.move(to: p0)
        path.addCurve(to: p3, control1: c1, control2: c2)
    }
}

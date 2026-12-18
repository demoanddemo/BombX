import SwiftUI
import AetherKit

/// How exits and policy groups are laid out on 出口: a plain list, or cards
/// at full size or compact. Saved per device.
enum BXLayoutStyle: String, CaseIterable {
    case list, cardFull, cardCompact

    var title: String {
        switch self {
        case .list: return "列表"
        case .cardFull: return "卡片 · 完整"
        case .cardCompact: return "卡片 · 紧凑"
        }
    }

    var symbol: String {
        switch self {
        case .list: return "list.bullet"
        case .cardFull: return "rectangle.grid.2x2"
        case .cardCompact: return "square.grid.3x3"
        }
    }

    /// Saved choice for the 策略组 section (default 列表).
    static let groupsKey = "bx_groups_layout_style"
    /// Saved choice for the exit pool (default 卡片 · 紧凑).
    static let exitsKey = "bx_exits_layout_style"
}

/// Small icon at the right of a section title that opens the
/// 列表 / 卡片 · 完整 / 卡片 · 紧凑 choice.
struct BXLayoutMenu: View {
    @Binding var style: BXLayoutStyle
    let sectionName: String

    var body: some View {
        Menu {
            Picker("显示方式", selection: $style) {
                ForEach(BXLayoutStyle.allCases, id: \.self) { option in
                    Label(option.title, systemImage: option.symbol).tag(option)
                }
            }
        } label: {
            Image(systemName: style.symbol)
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(BX.Palette.text2)
                .frame(width: BX.Metric.minTap, height: BX.Metric.minTap)
                .contentShape(Rectangle())
        }
        .accessibilityLabel("\(sectionName)的显示方式，现在是\(style.title)")
    }
}

/// One member of a policy group as shown on screen: an exit, another group,
/// or a built-in target such as DIRECT.
struct BXGroupMember: Identifiable {
    let id: String
    let name: String
    let regionCode: String?
    let rttMs: UInt32?
    /// Another policy group used as a member.
    let isGroup: Bool
    /// One of the exits in the pool (not a group or a built-in target).
    let isExit: Bool
}

/// 线路 (policy groups): every group with its type, current exit and members, so a
/// member can be picked right here. Picking a member, or opening a group,
/// makes it the group the exit pool below follows. Tested together with all
/// exits (the engine tests everything at once).
struct BXPolicyGroupsSection: View {
    @ObservedObject var vm: AetherViewModel
    let probedThisSession: Bool
    @Binding var focusedGroupId: String?

    @AppStorage(BXLayoutStyle.groupsKey) private var styleRaw: String = BXLayoutStyle.list.rawValue
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var expanded: Set<String> = []

    private var style: BXLayoutStyle {
        BXLayoutStyle(rawValue: styleRaw) ?? .list
    }

    private var styleBinding: Binding<BXLayoutStyle> {
        Binding(get: { style }, set: { newValue in
            BXMotion.run(reduceMotion: reduceMotion) { styleRaw = newValue.rawValue }
        })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 6) {
                Text("线路 · 谁走哪个出口")
                    .font(BX.Typo.section)
                    .foregroundStyle(BX.Palette.text)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                Text("\(vm.groups.count) 条线路")
                    .font(BX.Typo.figureNote)
                    .foregroundStyle(BX.Palette.text2)
                BXLayoutMenu(style: styleBinding, sectionName: "线路")
            }
            .padding(.leading, 4)

            ForEach(vm.groups, id: \.id) { group in
                groupBlock(group)
            }

            HStack(spacing: 10) {
                linkChip(title: "智能选路", note: vm.smartUpgradeCandidates.isEmpty ? nil : "\(vm.smartUpgradeCandidates.count) 个可升级") {
                    SmartGroupsView(vm: vm)
                }
                linkChip(title: "线路设置", note: nil) {
                    GroupsSettingsView(vm: vm)
                }
            }
        }
    }

    // MARK: - One group

    private func members(of group: GroupView) -> [BXGroupMember] {
        group.memberIds.map { id in
            if let node = vm.nodes.first(where: { $0.id == id }) {
                return BXGroupMember(
                    id: id, name: node.name,
                    regionCode: NodeDisplayHelper.regionCode(for: node),
                    rttMs: node.rttMs, isGroup: false, isExit: true
                )
            }
            if let sub = vm.groups.first(where: { $0.id == id || $0.name == id }) {
                let current = sub.activeNodeId.flatMap { nid in vm.nodes.first(where: { $0.id == nid }) }
                return BXGroupMember(
                    id: id, name: sub.name, regionCode: nil,
                    rttMs: current?.rttMs, isGroup: true, isExit: false
                )
            }
            return BXGroupMember(id: id, name: id, regionCode: nil, rttMs: nil, isGroup: false, isExit: false)
        }
    }

    private func currentName(_ group: GroupView) -> String {
        guard let id = group.activeNodeId else { return "未选" }
        return members(of: group).first(where: { $0.id == id })?.name ?? id
    }

    private func currentRtt(_ group: GroupView) -> UInt32? {
        guard let id = group.activeNodeId else { return nil }
        return members(of: group).first(where: { $0.id == id })?.rttMs
    }

    @ViewBuilder
    private func groupBlock(_ group: GroupView) -> some View {
        switch style {
        case .list:
            listGroup(group)
        case .cardFull, .cardCompact:
            cardGroup(group, compact: style == .cardCompact)
        }
    }

    /// List: one row per group; tap the row to show its members as rows.
    private func listGroup(_ group: GroupView) -> some View {
        let isOpen = expanded.contains(group.id)
        return BXCard(padding: 6) {
            groupHeader(group, isOpen: isOpen) {
                BXMotion.run(reduceMotion: reduceMotion) {
                    if isOpen { expanded.remove(group.id) } else { expanded.insert(group.id) }
                }
                if !isOpen { focusedGroupId = group.id }
            }
            .padding(.leading, 10)
            .frame(minHeight: 52)

            if isOpen {
                VStack(spacing: 0) {
                    ForEach(members(of: group)) { member in
                        memberRow(member, in: group)
                    }
                }
            }
        }
    }

    /// Cards: the group's header with its members always visible, as
    /// two-column tiles (完整) or small three-column tiles (紧凑).
    private func cardGroup(_ group: GroupView, compact: Bool) -> some View {
        let columnCount = dynamicTypeSize.isAccessibilitySize ? (compact ? 2 : 1) : (compact ? 3 : 2)
        return BXCard(padding: 12) {
            groupHeader(group, isOpen: nil, onToggle: nil)
            LazyVGrid(
                columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: columnCount),
                spacing: 8
            ) {
                ForEach(members(of: group)) { member in
                    memberTile(member, in: group, compact: compact)
                }
            }
            if group.strategy == .smart {
                NavigationLink {
                    BXLineDetailView(vm: vm, groupId: group.id)
                } label: {
                    Text("看智能选路记住了什么")
                        .font(BX.Typo.note.weight(.semibold))
                        .foregroundStyle(BX.Palette.ember)
                        .frame(minHeight: BX.Metric.minTap)
                }
                .buttonStyle(.plain)
            }
        }
    }

    /// Same rule as the exit pool: follow the chosen group if it holds
    /// exits directly, otherwise the first group.
    private var focusId: String? {
        if let id = focusedGroupId,
           let group = vm.groups.first(where: { $0.id == id }),
           group.memberIds.contains(where: { member in vm.nodes.contains { $0.id == member } }) {
            return id
        }
        return vm.groups.first?.id
    }

    /// Name, type, current exit and latency. In the list, this part opens
    /// and closes the group; the 测速 button stays separate so the two
    /// never share a tap.
    private func groupHeader(_ group: GroupView, isOpen: Bool?, onToggle: (() -> Void)?) -> some View {
        HStack(spacing: 6) {
            if let onToggle {
                Button {
                    BXHaptics.tap()
                    onToggle()
                } label: {
                    HStack(spacing: 8) {
                        groupInfo(group)
                        Spacer(minLength: 4)
                        Image(systemName: isOpen == true ? "chevron.up" : "chevron.down")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(BX.Palette.text3)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityHint(isOpen == true ? "收起成员" : "展开，选择这条线路用哪个出口")
            } else {
                groupInfo(group)
                Spacer(minLength: 4)
            }
            probeButton
        }
    }

    private func groupInfo(_ group: GroupView) -> some View {
        let followed = vm.groups.count > 1 && focusId == group.id
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                if followed {
                    Circle()
                        .fill(BX.Palette.ember)
                        .frame(width: 6, height: 6)
                }
                Text(group.name)
                    .font(BX.Typo.rowTitle)
                    .foregroundStyle(BX.Palette.text)
                    .lineLimit(1)
                Text(BXExitsView.strategyNote(group.strategy))
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
                    .lineLimit(1)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(BX.Palette.badge))
            }
            HStack(spacing: 6) {
                Text(currentName(group))
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.ember)
                    .lineLimit(1)
                if let ms = currentRtt(group) {
                    Text("\(ms) ms")
                        .font(BX.Typo.figureNote)
                        .foregroundStyle(BX.Palette.text2)
                }
                Text("· \(group.memberIds.count) 个成员")
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text3)
                    .lineLimit(1)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityValue(followed ? "下方出口池跟着这条线路" : "")
    }

    private var probeButton: some View {
        Button {
            BXHaptics.tap()
            vm.probeAllNodes()
        } label: {
            Group {
                if vm.isProbing {
                    ProgressView()
                } else {
                    Image(systemName: "speedometer")
                        .font(.system(size: 15, weight: .semibold))
                }
            }
            .foregroundStyle(BX.Palette.soft)
            .frame(width: BX.Metric.minTap, height: BX.Metric.minTap)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(vm.isProbing)
        .accessibilityLabel("测速")
        .accessibilityHint("测一遍所有出口的延迟")
    }

    @ViewBuilder
    private func memberBadge(_ member: BXGroupMember, selected: Bool, size: CGFloat) -> some View {
        if member.isExit {
            BXRegionBadge(code: member.regionCode, isCurrent: selected, size: size)
        } else {
            Image(systemName: member.isGroup ? "square.stack.3d.up" : "arrow.right")
                .font(.system(size: size * 0.42, weight: .semibold))
                .foregroundStyle(selected ? BX.Palette.ember : BX.Palette.soft)
                .frame(width: size, height: size)
                .background(
                    RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                        .fill(selected ? BX.Palette.emberSoft : BX.Palette.badge)
                )
                .accessibilityHidden(true)
        }
    }

    // MARK: - Members

    private func latencyText(_ member: BXGroupMember) -> String {
        if let ms = member.rttMs { return "\(ms)" }
        if member.isExit { return probedThisSession ? "超时" : "—" }
        return member.isGroup ? "线路" : ""
    }

    private func isTimedOut(_ member: BXGroupMember) -> Bool {
        member.rttMs == nil && member.isExit && probedThisSession
    }

    private func memberRow(_ member: BXGroupMember, in group: GroupView) -> some View {
        let selected = group.activeNodeId == member.id
        return Button {
            BXHaptics.tap()
            focusedGroupId = group.id
            vm.selectNode(groupId: group.id, nodeId: member.id)
        } label: {
            HStack(spacing: 10) {
                memberBadge(member, selected: selected, size: 28)
                Text(member.name)
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text)
                    .lineLimit(1)
                Spacer(minLength: 8)
                Text(latencyText(member))
                    .font(BX.Typo.figureNote)
                    .foregroundStyle(isTimedOut(member) ? BX.Palette.amber : BX.Palette.text2)
                Image(systemName: "checkmark")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(BX.Palette.ember)
                    .opacity(selected ? 1 : 0)
            }
            .padding(.horizontal, 10)
            .frame(minHeight: 46)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(memberSpoken(member, selected: selected))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func memberTile(_ member: BXGroupMember, in group: GroupView, compact: Bool) -> some View {
        let selected = group.activeNodeId == member.id
        return Button {
            BXHaptics.tap()
            focusedGroupId = group.id
            vm.selectNode(groupId: group.id, nodeId: member.id)
        } label: {
            VStack(alignment: .leading, spacing: compact ? 4 : 6) {
                if compact {
                    Text(member.name)
                        .font(BX.Typo.note.weight(.semibold))
                        .foregroundStyle(BX.Palette.text)
                        .lineLimit(1)
                } else {
                    HStack(spacing: 6) {
                        memberBadge(member, selected: selected, size: 24)
                        Text(member.name)
                            .font(BX.Typo.note.weight(.semibold))
                            .foregroundStyle(BX.Palette.text)
                            .lineLimit(2)
                            .multilineTextAlignment(.leading)
                    }
                    BXLatencyBar(rttMs: member.rttMs, isCurrent: selected)
                }
                Text(latencyText(member))
                    .font(BX.Typo.figureNote)
                    .foregroundStyle(isTimedOut(member) ? BX.Palette.amber : BX.Palette.text2)
            }
            .padding(compact ? 8 : 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(selected ? BX.Palette.emberSoft : BX.Palette.raised.opacity(0.5))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(selected ? BX.Palette.ember : Color.clear, lineWidth: 1.5)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(memberSpoken(member, selected: selected))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func memberSpoken(_ member: BXGroupMember, selected: Bool) -> String {
        var parts = [member.name]
        if member.isGroup { parts.append("线路") }
        if let ms = member.rttMs { parts.append("延迟 \(ms) 毫秒") }
        if selected { parts.append("正在使用") }
        return parts.joined(separator: "，")
    }

    private func linkChip<Destination: View>(
        title: String,
        note: String?,
        @ViewBuilder destination: @escaping () -> Destination
    ) -> some View {
        NavigationLink {
            destination()
        } label: {
            HStack(spacing: 4) {
                Text(title)
                if let note {
                    Text(note).foregroundStyle(BX.Palette.amber)
                }
                Image(systemName: "chevron.right").font(.caption2.weight(.semibold))
            }
            .font(BX.Typo.note.weight(.semibold))
            .foregroundStyle(BX.Palette.text2)
            .padding(.horizontal, 12)
            .frame(minHeight: BX.Metric.minTap)
            .background(Capsule().fill(BX.Palette.surface))
            .overlay(Capsule().strokeBorder(BX.Palette.stroke, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }
}

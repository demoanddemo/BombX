import SwiftUI
import WidgetKit
import AppIntents
import NetworkExtension

@main
struct BombXWidgetBundle: WidgetBundle {
    @WidgetBundleBuilder
    var body: some Widget {
        BombXStatusWidget()
        BombXLiveActivityWidget()
        if #available(iOSApplicationExtension 18.0, *) {
            BombXTunnelControl()
        }
    }
}

// MARK: - Status widget (Home Screen and Lock Screen)

struct StatusEntry: TimelineEntry {
    let date: Date
    let connected: Bool
    let snapshot: WidgetSnapshot
}

struct StatusProvider: TimelineProvider {
    func placeholder(in context: Context) -> StatusEntry {
        StatusEntry(date: Date(), connected: true, snapshot: WidgetSnapshot(nodeName: "香港 01", modeLabel: "规则", todayUploadBytes: 12_000_000, todayDownloadBytes: 340_000_000, updatedAt: Date()))
    }

    func getSnapshot(in context: Context, completion: @escaping (StatusEntry) -> Void) {
        Task { completion(await current()) }
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<StatusEntry>) -> Void) {
        Task {
            let entry = await current()
            // The app reloads timelines when something changes; this is only a fallback.
            completion(Timeline(entries: [entry], policy: .after(Date().addingTimeInterval(30 * 60))))
        }
    }

    private func current() async -> StatusEntry {
        StatusEntry(date: Date(), connected: await TunnelControl.isOn(), snapshot: WidgetSnapshot.load())
    }
}

struct BombXStatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "BombXStatus", provider: StatusProvider()) { entry in
            StatusWidgetView(entry: entry)
        }
        .configurationDisplayName("BombX 状态")
        .description("连接状态、当前节点和今日流量。")
        .supportedFamilies([.systemSmall, .systemMedium, .accessoryRectangular, .accessoryCircular, .accessoryInline])
    }
}

struct StatusWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: StatusEntry

    private var stateText: String { entry.connected ? "已连接" : "未连接" }
    private var stateColor: Color { entry.connected ? .green : .secondary }
    private var traffic: String {
        "↑\(WidgetSnapshot.formatBytes(entry.snapshot.todayUploadBytes)) ↓\(WidgetSnapshot.formatBytes(entry.snapshot.todayDownloadBytes))"
    }

    var body: some View {
        content
            .widgetURL(URL(string: "bombx://open"))
            .modifier(WidgetBackground())
    }

    @ViewBuilder private var content: some View {
        switch family {
        case .accessoryInline:
            Text("BombX \(stateText) · \(entry.snapshot.nodeName)")
        case .accessoryCircular:
            ZStack {
                AccessoryWidgetBackground()
                Image(systemName: entry.connected ? "bolt.shield.fill" : "bolt.shield")
                    .font(.title2)
            }
            .accessibilityLabel("BombX \(stateText)")
        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 2) {
                Label("BombX \(stateText)", systemImage: entry.connected ? "bolt.shield.fill" : "bolt.shield")
                    .font(.headline)
                Text(entry.snapshot.nodeName).lineLimit(1)
                Text(traffic).font(.caption2).lineLimit(1)
            }
        case .systemMedium:
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 6) {
                    header
                    Text(entry.snapshot.nodeName).font(.title3.weight(.semibold)).lineLimit(1)
                    Text("模式：\(entry.snapshot.modeLabel)").font(.caption).foregroundStyle(.secondary)
                    Spacer(minLength: 0)
                    Text("今日 \(traffic)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
                Spacer()
                toggleButton
            }
        default:
            VStack(alignment: .leading, spacing: 6) {
                header
                Text(entry.snapshot.nodeName).font(.headline).lineLimit(2)
                Spacer(minLength: 0)
                toggleButton
            }
        }
    }

    private var header: some View {
        HStack(spacing: 6) {
            Circle().fill(stateColor).frame(width: 8, height: 8)
            Text(stateText).font(.caption.weight(.semibold)).foregroundStyle(stateColor)
        }
    }

    @ViewBuilder private var toggleButton: some View {
        if #available(iOSApplicationExtension 17.0, *) {
            Button(intent: ToggleBombXIntent()) {
                Label(entry.connected ? "断开" : "连接", systemImage: "power")
                    .font(.caption.weight(.semibold))
            }
            .tint(entry.connected ? .red : .green)
        } else {
            Link(destination: URL(string: "bombx://toggle")!) {
                Label(entry.connected ? "断开" : "连接", systemImage: "power")
                    .font(.caption.weight(.semibold))
            }
        }
    }
}

private struct WidgetBackground: ViewModifier {
    func body(content: Content) -> some View {
        if #available(iOSApplicationExtension 17.0, *) {
            content.containerBackground(.fill.tertiary, for: .widget)
        } else {
            content.padding()
        }
    }
}

// MARK: - Control Center toggle (iOS 18+)

@available(iOSApplicationExtension 18.0, *)
struct BombXTunnelControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        AppIntentControlConfiguration(kind: "BombXTunnelToggle", provider: TunnelValueProvider()) { isOn in
            ControlWidgetToggle("BombX", isOn: isOn, action: ToggleBombXTunnelIntent()) { on in
                Label(on ? "已连接" : "未连接", systemImage: on ? "bolt.shield.fill" : "bolt.shield")
            }
        }
        .displayName("BombX 开关")
        .description("在控制中心或锁屏上开关 BombX。")
    }
}

@available(iOSApplicationExtension 18.0, *)
struct TunnelValueProvider: AppIntentControlValueProvider {
    func previewValue(configuration: EmptyControlConfiguration) -> Bool { false }
    func currentValue(configuration: EmptyControlConfiguration) async throws -> Bool {
        await TunnelControl.isOn()
    }
}

@available(iOSApplicationExtension 18.0, *)
struct EmptyControlConfiguration: ControlConfigurationIntent {
    static let title: LocalizedStringResource = "BombX 开关"
}

// MARK: - Live Activity / Dynamic Island (off by default; started from the app)

struct BombXLiveActivityWidget: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: BombXLiveActivityAttributes.self) { context in
            HStack {
                Image(systemName: "bolt.shield.fill").foregroundStyle(.green)
                VStack(alignment: .leading) {
                    Text(context.state.nodeName).font(.headline).lineLimit(1)
                    Text("模式：\(context.state.modeLabel)").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Text(timerInterval: context.state.connectedSince...Date.distantFuture, countsDown: false)
                    .font(.caption.monospacedDigit())
                    .frame(maxWidth: 70, alignment: .trailing)
            }
            .padding()
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label("BombX", systemImage: "bolt.shield.fill").foregroundStyle(.green)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(timerInterval: context.state.connectedSince...Date.distantFuture, countsDown: false)
                        .font(.caption.monospacedDigit())
                        .frame(maxWidth: 70)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    Text("\(context.state.nodeName) · \(context.state.modeLabel)").lineLimit(1)
                }
            } compactLeading: {
                Image(systemName: "bolt.shield.fill").foregroundStyle(.green)
            } compactTrailing: {
                Text(context.state.nodeName).lineLimit(1).frame(maxWidth: 60)
            } minimal: {
                Image(systemName: "bolt.shield.fill").foregroundStyle(.green)
            }
        }
    }
}

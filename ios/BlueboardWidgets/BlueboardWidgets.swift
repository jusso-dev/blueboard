import SwiftUI
import WidgetKit

/// Home Screen and Lock Screen widgets from the snapshot the app writes after each refresh (no network, no tokens in
/// the extension). Taps deep-link into the app.
@main
struct BlueboardWidgetBundle: WidgetBundle {
    var body: some Widget {
        QueueWidget()
        ApprovalsWidget()
    }
}

struct SnapshotEntry: TimelineEntry {
    var date: Date
    var snapshot: BoardSnapshot?
}

struct SnapshotProvider: TimelineProvider {
    func placeholder(in context: Context) -> SnapshotEntry { .init(date: .now, snapshot: .placeholder) }

    /// The board, only while someone is signed in: a snapshot left behind (or written by a refresh that finished after
    /// sign-out) never shows on a signed-out phone.
    static func current() -> BoardSnapshot? { SignedInFlag.isSignedIn ? BoardSnapshot.load() : nil }

    func getSnapshot(in context: Context, completion: @escaping (SnapshotEntry) -> Void) {
        completion(.init(date: .now, snapshot: context.isPreview ? .placeholder : Self.current()))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<SnapshotEntry>) -> Void) {
        // The app reloads timelines when the numbers change; this is the fallback.
        completion(Timeline(entries: [.init(date: .now, snapshot: Self.current())], policy: .after(.now.addingTimeInterval(30 * 60))))
    }
}

struct QueueWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "dev.jusso.blueboard.queue", provider: SnapshotProvider()) { entry in
            QueueWidgetView(entry: entry).containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Incident queue")
        .description("Incidents that need a person, and approvals waiting.")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge, .accessoryRectangular])
    }
}

struct ApprovalsWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "dev.jusso.blueboard.approvals", provider: SnapshotProvider()) { entry in
            ApprovalsGaugeView(entry: entry).containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Approvals")
        .description("How many approvals are waiting for you.")
        .supportedFamilies([.accessoryCircular, .accessoryInline, .systemSmall])
    }
}

struct QueueWidgetView: View {
    let entry: SnapshotEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        if let s = entry.snapshot {
            switch family {
            case .accessoryRectangular:
                VStack(alignment: .leading) {
                    Label("\(s.pendingApprovals) to approve", systemImage: "checkmark.shield")
                    Label("\(s.needsHuman) need a person", systemImage: "person.fill.questionmark")
                }
                .font(.caption)
                .widgetURL(URL(string: "blueboard://approvals"))
            case .systemSmall:
                VStack(alignment: .leading, spacing: 6) {
                    Label("Blueboard", systemImage: "square.grid.3x3.square.fill").font(.caption.weight(.semibold)).foregroundStyle(.tint)
                    Spacer()
                    Text("\(s.needsHuman)").font(.system(size: 40, weight: .bold, design: .rounded)).contentTransition(.numericText())
                    Text("need a person").font(.caption).foregroundStyle(.secondary)
                    if s.pendingApprovals > 0 {
                        Label("\(s.pendingApprovals) to approve", systemImage: "checkmark.shield").font(.caption2.weight(.semibold)).foregroundStyle(.orange)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .widgetURL(URL(string: "blueboard://incidents"))
            default:
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Label("Queue", systemImage: "square.grid.3x3.square.fill").font(.headline).foregroundStyle(.tint)
                        Spacer()
                        if s.pendingApprovals > 0 {
                            Link(destination: URL(string: "blueboard://approvals")!) {
                                Label("\(s.pendingApprovals)", systemImage: "checkmark.shield").font(.caption.weight(.semibold)).foregroundStyle(.orange)
                            }
                        }
                    }
                    ForEach(s.top.prefix(family == .systemLarge ? 5 : 2)) { item in
                        Link(destination: URL(string: "blueboard://incident/\(item.id)")!) {
                            HStack(spacing: 8) {
                                Image(systemName: Severity(item.severity).symbol).foregroundStyle(Severity(item.severity).color)
                                VStack(alignment: .leading, spacing: 0) {
                                    Text(item.title).font(.subheadline.weight(item.needsHuman ? .semibold : .regular)).lineLimit(1)
                                    Text("INC \(item.graphId) · \(Severity(item.severity).rawValue)").font(.caption2).foregroundStyle(.secondary)
                                }
                                Spacer(minLength: 0)
                            }
                        }
                    }
                    if s.top.isEmpty { Text("No open incidents").font(.subheadline).foregroundStyle(.secondary) }
                    Spacer(minLength: 0)
                    Text("Updated \(s.updatedAt, style: .relative) ago").font(.caption2).foregroundStyle(.tertiary)
                }
            }
        } else {
            VStack(spacing: 6) {
                Image(systemName: "square.grid.3x3.square").font(.title)
                Text("Open Blueboard to sign in").font(.caption).multilineTextAlignment(.center)
            }
            .foregroundStyle(.secondary)
        }
    }
}

struct ApprovalsGaugeView: View {
    let entry: SnapshotEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        let n = entry.snapshot?.pendingApprovals ?? 0
        Group {
            switch family {
            case .accessoryInline:
                Label("\(n) approvals waiting", systemImage: "checkmark.shield")
            case .accessoryCircular:
                ZStack {
                    AccessoryWidgetBackground()
                    VStack(spacing: 0) {
                        Image(systemName: "checkmark.shield").font(.caption)
                        Text("\(n)").font(.title3.weight(.bold)).contentTransition(.numericText())
                    }
                }
                .accessibilityLabel("\(n) approvals waiting")
            default:
                VStack(alignment: .leading) {
                    Image(systemName: "checkmark.shield.fill").font(.title2).foregroundStyle(n > 0 ? .orange : .green)
                    Spacer()
                    Text("\(n)").font(.system(size: 44, weight: .bold, design: .rounded))
                    Text(n == 1 ? "approval waiting" : "approvals waiting").font(.caption).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .widgetURL(URL(string: "blueboard://approvals"))
    }
}

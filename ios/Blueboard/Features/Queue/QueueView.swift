import SwiftUI

enum QueueFilter: String, CaseIterable, Identifiable {
    case approval, unverdicted, high, mine
    var id: String { rawValue }

    var label: LocalizedStringKey {
        switch self {
        case .approval: "Needs approval"
        case .unverdicted: "Unverdicted"
        case .high: "High and above"
        case .mine: "Mine"
        }
    }

    func matches(_ r: QueueRow) -> Bool {
        switch self {
        case .approval: r.pendingActions > 0
        case .unverdicted: r.verdict == nil
        case .high: Severity(r.severity).rank >= Severity.high.rank
        case .mine: r.mine
        }
    }
}

/// Home: one row per open incident, the board's order (needs a person first, then severity, then recent activity).
struct QueueView: View {
    @Environment(BoardStore.self) private var store
    @State private var filters: Set<QueueFilter> = []
    @State private var search = ""

    private var rows: [QueueRow] {
        store.queue.filter { r in
            filters.allSatisfy { $0.matches(r) }
                && (search.isEmpty || r.displayName.localizedCaseInsensitiveContains(search) || r.graphId.contains(search))
        }
    }

    var body: some View {
        List {
            StatusBanner()
            NotificationNudge()
            Section {
                ForEach(rows) { row in
                    NavigationLink(value: AppRoute.incident(row.id)) { QueueRowView(row: row) }
                }
            } header: {
                FilterChips(selection: $filters)
                    .textCase(nil)
                    .listRowInsets(.init(top: 4, leading: 0, bottom: 8, trailing: 0))
            }
        }
        .listStyle(.plain)
        .overlay {
            if !store.loadedOnce && store.error == nil {
                ProgressView()
            } else if rows.isEmpty {
                if store.queue.isEmpty {
                    ContentUnavailableView("No open incidents", systemImage: "checkmark.seal",
                                           description: Text("New Defender XDR incidents appear here as the board ingests them."))
                } else {
                    ContentUnavailableView.search
                }
            }
        }
        .searchable(text: $search, prompt: "Incident title or ID")
        .refreshable { await store.refresh() }
        .navigationTitle("Queue")
        .toolbar {
            ToolbarItem(placement: .status) { LastUpdated() }
        }
    }
}

struct FilterChips: View {
    @Binding var selection: Set<QueueFilter>

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(QueueFilter.allCases) { f in
                    let on = selection.contains(f)
                    Button {
                        if on { selection.remove(f) } else { selection.insert(f) }
                    } label: {
                        Text(f.label)
                            .font(.subheadline.weight(.medium))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .foregroundStyle(on ? Color.white : .primary)
                            .background(on ? AnyShapeStyle(.tint) : AnyShapeStyle(.fill.tertiary), in: .capsule)
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(on ? .isSelected : [])
                }
            }
            .padding(.horizontal, 16)
        }
        .sensoryFeedback(.selection, trigger: selection)
    }
}

struct QueueRowView: View {
    let row: QueueRow

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                SeverityTag(row.severity, compact: true)
                Text(verbatim: "INC \(row.graphId)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                Spacer()
                Text(row.lastActivityAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Text(row.displayName)
                .font(.body.weight(row.needsHuman ? .semibold : .regular))
                .lineLimit(2)
            HStack(spacing: 8) {
                if row.pendingActions > 0 {
                    Tag(text: "\(row.pendingActions) to approve", tone: .orange, symbol: "checkmark.shield")
                }
                if row.humanAsks > 0 {
                    Tag(text: "\(row.humanAsks) asking you", tone: .blue, symbol: "questionmark.bubble")
                }
                let (label, tone, symbol) = Tone.verdict(row.verdict)
                Tag(text: label, tone: row.verdict == nil ? .secondary : tone, symbol: symbol)
                if row.mine { Tag(text: "Mine", symbol: "person.fill") }
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
        .accessibilityHint(row.needsHuman ? Text("Needs a person") : Text(""))
    }
}

/// Critical and warning board conditions (paused broker, dry run, missing policy, held actions), one line each.
struct StatusBanner: View {
    @Environment(BoardStore.self) private var store

    var body: some View {
        let lines = conditions
        if !lines.isEmpty || store.offline {
            Section {
                if store.offline {
                    Label {
                        Text("Can't reach the board. Showing the last update.")
                    } icon: {
                        Image(systemName: "wifi.exclamationmark").foregroundStyle(.orange)
                    }
                    .font(.subheadline)
                }
                ForEach(lines, id: \.0) { text, critical in
                    Label {
                        Text(text)
                    } icon: {
                        Image(systemName: critical ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(critical ? .red : .orange)
                    }
                    .font(.subheadline)
                }
            }
        }
    }

    private var conditions: [(String, Bool)] {
        guard let s = store.status else { return [] }
        var out: [(String, Bool)] = []
        if s.broker == "paused" { out.append((String(localized: "Broker paused\(s.pausedBy.map { " by @\($0)" } ?? ""). No actions run."), true)) }
        if s.policy == "missing" { out.append((String(localized: "No policy loaded. Every action is refused."), true)) }
        if s.broker == "dry_run" { out.append((String(localized: "Dry run. Approved actions are recorded, not executed."), false)) }
        if s.held > 0 { out.append((String(localized: "\(s.held) approved actions are held until the broker resumes."), false)) }
        if s.policy == "default" { out.append((String(localized: "Running on the default policy."), false)) }
        if s.automationPaused == true { out.append((String(localized: "Automation paused. Every automatic action waits for a person."), false)) }
        return out
    }
}

/// Asks for notification permission in context, once, with the reason first (HIG): only while undetermined, dismissible.
struct NotificationNudge: View {
    @Environment(BoardStore.self) private var store
    @State private var push = PushRegistrar.shared
    @AppStorage("nudge.notifications.dismissed") private var dismissed = false

    var body: some View {
        if push.authorization == .notDetermined && !dismissed {
            Section {
                VStack(alignment: .leading, spacing: 10) {
                    Label(store.me.canApprove ? "Know when an approval needs you" : "Know when an agent needs you", systemImage: "bell.badge.fill")
                        .font(.headline)
                    Text("Blueboard can notify you about approvals, questions and mentions, and high-severity incidents. You choose which in Settings.")
                        .font(.subheadline).foregroundStyle(.secondary)
                    HStack {
                        Button("Turn On Notifications") { Task { await push.requestPermission() } }
                            .buttonStyle(.borderedProminent)
                        Button("Not Now") { dismissed = true }
                            .buttonStyle(.borderless)
                    }
                }
                .padding(.vertical, 6)
            }
        }
    }
}

struct LastUpdated: View {
    @Environment(BoardStore.self) private var store

    var body: some View {
        if let at = store.lastUpdated {
            TimelineView(.periodic(from: .now, by: 30)) { _ in
                Text("Updated \(at, format: .relative(presentation: .named))").font(.caption2).foregroundStyle(.secondary)
            }
        }
    }
}

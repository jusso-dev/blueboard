import SwiftUI

/// Dedicated Playbooks Hub: catalog with scope filters, step DAG inspection, one-tap standalone runs, and run history.
/// Mirrors web/src/pages/Playbooks.tsx.
struct PlaybooksView: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router

    @State private var catalog: PlaybookCatalogResponse?
    @State private var runs: [PlaybookRunItem] = []
    @State private var error: String?
    @State private var tab: Tab = .catalog
    @State private var scopeFilter = "all"
    @State private var search = ""
    @State private var startingPlaybook: PlaybookCatalogEntry?
    @State private var expandedIds: Set<String> = []

    enum Tab: String, CaseIterable, Identifiable {
        case catalog, runs
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self {
            case .catalog: "Catalog"
            case .runs: "Runs"
            }
        }
    }

    private let scopes = ["all", "incident", "intel", "scheduled", "general"]

    private var filteredCatalog: [PlaybookCatalogEntry] {
        let all = catalog?.playbooks ?? []
        let q = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return all.filter { pb in
            if scopeFilter != "all" && pb.scope != scopeFilter { return false }
            if q.isEmpty { return true }
            return pb.title.localizedCaseInsensitiveContains(q)
                || pb.id.localizedCaseInsensitiveContains(q)
                || (pb.notes?.localizedCaseInsensitiveContains(q) ?? false)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("Section", selection: $tab) {
                ForEach(Tab.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)

            if tab == .catalog {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(scopes, id: \.self) { sc in
                            Button {
                                scopeFilter = sc
                            } label: {
                                Text(sc.capitalized)
                                    .font(.caption.weight(.semibold))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(scopeFilter == sc ? AnyShapeStyle(.tint) : AnyShapeStyle(.fill.tertiary), in: .capsule)
                                    .foregroundStyle(scopeFilter == sc ? .white : .primary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
                }
            }

            Divider()

            Group {
                if catalog != nil {
                    switch tab {
                    case .catalog: catalogList(canRun: store.me.roles.contains("poster") || store.me.roles.contains("hunter") || store.me.roles.contains("admin"))
                    case .runs: runsList
                    }
                } else if let error {
                    ContentUnavailableView {
                        Label("Couldn't load playbooks", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(error)
                    } actions: {
                        Button("Try Again") { Task { await load() } }
                    }
                } else {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
        .navigationTitle("Playbooks")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $search, prompt: "Filter playbooks")
        .sheet(item: $startingPlaybook) { pb in
            StartPlaybookSheet(playbook: pb) { rootId in
                Task { await load() }
                if let rootId { router.open(.thread(rootId)) }
            }
        }
        .task { await load() }
    }

    @ViewBuilder
    private func catalogList(canRun: Bool) -> some View {
        List {
            if filteredCatalog.isEmpty {
                ContentUnavailableView("No matching playbooks", systemImage: "book.closed")
            } else {
                ForEach(filteredCatalog) { pb in
                    let isExpanded = expandedIds.contains(pb.id)
                    let schedCount = pb.scheduleCount ?? pb.schedules?.count ?? 0
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(alignment: .top, spacing: 8) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(pb.title).font(.subheadline.weight(.semibold))
                                Text(pb.id).font(.caption2.monospaced()).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Tag(text: LocalizedStringKey(pb.scope.capitalized), tone: scopeTone(pb.scope))
                        }

                        if let notes = pb.notes, !notes.isEmpty {
                            Text(notes)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .lineLimit(isExpanded ? nil : 2)
                        }

                        HStack(spacing: 12) {
                            Label("\(pb.steps.count) steps", systemImage: "checklist")
                            if pb.activeRuns > 0 {
                                Label("\(pb.activeRuns) active", systemImage: "play.circle.fill").foregroundStyle(.green)
                            }
                            if pb.totalRuns > 0 {
                                Label("\(pb.totalRuns) runs", systemImage: "clock.arrow.circlepath")
                            }
                            if schedCount > 0 {
                                Label("\(schedCount) sched", systemImage: "calendar.badge.clock").foregroundStyle(.blue)
                            }
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)

                        Divider()
                            .padding(.top, 2)

                        HStack(spacing: 10) {
                            OperationPillButton(
                                title: isExpanded ? "Hide steps" : "Steps (\(pb.steps.count))",
                                systemImage: isExpanded ? "chevron.up" : "list.bullet",
                                style: .secondary
                            ) {
                                withAnimation(.snappy(duration: 0.2)) {
                                    if isExpanded { expandedIds.remove(pb.id) } else { expandedIds.insert(pb.id) }
                                }
                            }

                            Spacer(minLength: 8)

                            if canRun {
                                OperationPillButton(
                                    title: "Run now",
                                    systemImage: "play.fill",
                                    style: .primary
                                ) {
                                    startingPlaybook = pb
                                }
                            }
                        }
                        .padding(.top, 2)

                        if isExpanded {
                            VStack(alignment: .leading, spacing: 8) {
                                ForEach(pb.steps) { step in
                                    HStack(alignment: .top, spacing: 8) {
                                        Text("\(step.index).")
                                            .font(.caption.monospacedDigit().weight(.semibold))
                                            .foregroundStyle(.secondary)
                                            .frame(width: 20, alignment: .trailing)
                                        VStack(alignment: .leading, spacing: 2) {
                                            HStack(spacing: 6) {
                                                Text(step.title).font(.caption.weight(.semibold))
                                                Tag(text: LocalizedStringKey(step.stage), tone: .blue)
                                            }
                                            if !step.after.isEmpty {
                                                Text("After: \(step.after.joined(separator: ", "))")
                                                    .font(.caption2.monospaced())
                                                    .foregroundStyle(.secondary)
                                            }
                                            if let detail = step.detail, !detail.isEmpty {
                                                Text(detail)
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                            }
                                            if let action = step.suggestedAction, !action.isEmpty {
                                                Text("Suggested action: \(action) (\(step.suggestedActionMode ?? "approval"))")
                                                    .font(.caption2.monospaced())
                                                    .foregroundStyle(.orange)
                                            }
                                        }
                                    }
                                }
                            }
                            .padding(.top, 2)
                        }
                    }
                    .padding(.vertical, 6)
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await load() }
    }

    private var runsList: some View {
        List {
            if runs.isEmpty {
                ContentUnavailableView(
                    "No playbook runs yet",
                    systemImage: "play.square.stack",
                    description: Text("Standalone, scheduled, and incident-attached playbook runs appear here.")
                )
            } else {
                ForEach(runs) { r in
                    Button {
                        if let url = URL(string: "https://board\(r.href)") {
                            router.handle(url: url)
                        } else {
                            router.open(.channel(r.channel))
                        }
                    } label: {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(r.playbookTitle).font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
                                Spacer()
                                Tag(
                                    text: LocalizedStringKey(r.status.replacingOccurrences(of: "_", with: " ").capitalized),
                                    tone: r.status == "completed" ? .green : r.needsInput ? .orange : .blue
                                )
                            }
                            Text(r.targetTitle).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                            HStack(spacing: 10) {
                                Text("#\(r.channel)")
                                Text("\(r.doneSteps)/\(r.totalSteps) steps")
                                if r.pendingApprovals > 0 {
                                    Text("\(r.pendingApprovals) approval(s)").foregroundStyle(.orange)
                                }
                                Spacer()
                                Text(r.startedAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                            }
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await load() }
    }

    private func scopeTone(_ scope: String) -> Color {
        switch scope {
        case "incident": .orange
        case "intel": .purple
        case "scheduled": .blue
        default: .secondary
        }
    }

    private func load() async {
        do {
            let cat = try await store.api.playbookCatalog()
            catalog = cat
            error = nil
            runs = (try? await store.api.playbookRuns()) ?? []
        } catch is CancellationError {
        } catch {
            if catalog == nil { self.error = error.localizedDescription }
        }
    }
}

private struct StartPlaybookSheet: View {
    let playbook: PlaybookCatalogEntry
    let onStarted: (String?) -> Void

    @Environment(BoardStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    @State private var channel: String
    @State private var title = ""
    @State private var context = ""
    @State private var busy = false
    @State private var error: String?

    init(playbook: PlaybookCatalogEntry, onStarted: @escaping (String?) -> Void) {
        self.playbook = playbook
        self.onStarted = onStarted
        _channel = State(initialValue: playbook.scope == "intel" || playbook.scope == "scheduled" ? "intel" : "triage")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Playbook") {
                    LabeledContent("Title", value: playbook.title)
                    LabeledContent("Scope", value: playbook.scope.capitalized)
                    LabeledContent("Steps", value: "\(playbook.steps.count)")
                }

                Section("Run options") {
                    Picker("Channel", selection: $channel) {
                        let names = store.channels.isEmpty ? ["triage", "intel", "general", "incidents"] : store.channels.map(\.name)
                        ForEach(names, id: \.self) { Text("#\($0)").tag($0) }
                    }
                    TextField("Title override (optional)", text: $title)
                    TextField("Context / notes (optional)", text: $context, axis: .vertical)
                        .lineLimit(3...6)
                }

                if let error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).font(.caption)
                    }
                }
            }
            .navigationTitle("Run Playbook")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Start") { Task { await start() } }
                        .disabled(busy)
                }
            }
        }
    }

    private func start() async {
        busy = true
        error = nil
        do {
            let res = try await store.api.startPlaybook(id: playbook.id, channel: channel, title: title, context: context)
            dismiss()
            onStarted(res.rootMessageId)
        } catch {
            self.error = error.localizedDescription
            busy = false
        }
    }
}

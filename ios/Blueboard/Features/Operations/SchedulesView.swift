import SwiftUI

/// Schedules Hub: recurring SOC schedules (playbooks, KQL hunts, watchlist syncs, daytime agent briefs),
/// pending follow-ups and scheduled auto-reverts, and built-in platform timers.
/// Mirrors web/src/pages/Schedules.tsx.
struct SchedulesView: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router

    @State private var overview: SchedulesOverview?
    @State private var playbooks: [PlaybookCatalogEntry] = []
    @State private var watchlists: [WatchlistSummary] = []
    @State private var error: String?
    @State private var actionError: String?
    @State private var tab: Tab = .recurring
    @State private var busyId: String?
    @State private var showCreate = false
    @State private var editingSchedule: ScheduleRow?
    @State private var historySchedule: ScheduleRow?
    /// The revert whose target the board asked to have typed back, and what's typed so far.
    @State private var confirmingRevert: String?
    @State private var confirmText = ""

    enum Tab: String, CaseIterable, Identifiable {
        case recurring, upcoming, system
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self {
            case .recurring: "Recurring"
            case .upcoming: "Upcoming"
            case .system: "System"
            }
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

            Divider()

            Group {
                if let overview {
                    switch tab {
                    case .recurring: recurringList(overview)
                    case .upcoming: upcomingList(overview)
                    case .system: systemList(overview.systemJobs)
                    }
                } else if let error {
                    ContentUnavailableView {
                        Label("Couldn't load schedules", systemImage: "exclamationmark.triangle")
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
        .navigationTitle("Schedules")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if overview?.canEdit == true {
                ToolbarItem(placement: .primaryAction) {
                    Button { showCreate = true } label: {
                        Label("New Schedule", systemImage: "plus")
                    }
                }
            }
        }
        .sheet(isPresented: $showCreate) {
            ScheduleEditorSheet(existing: nil, playbooks: playbooks, watchlists: watchlists) {
                Task { await load() }
            }
        }
        .sheet(item: $editingSchedule) { sched in
            ScheduleEditorSheet(existing: sched, playbooks: playbooks, watchlists: watchlists) {
                Task { await load() }
            }
        }
        .sheet(item: $historySchedule) { sched in
            ScheduleHistorySheet(schedule: sched)
        }
        .task { await load() }
    }

    @ViewBuilder
    private func recurringList(_ ov: SchedulesOverview) -> some View {
        List {
            if let actionError {
                Label(actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.red)
            }

            if ov.schedules.isEmpty {
                ContentUnavailableView(
                    "No schedules yet",
                    systemImage: "calendar.badge.clock",
                    description: Text("Schedule daytime agent briefs, playbooks, KQL hunts, or Sentinel watchlist syncs.")
                )
            } else {
                ForEach(ov.schedules) { s in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(alignment: .top, spacing: 8) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(s.name)
                                    .font(.headline)
                                    .foregroundStyle(s.enabled ? .primary : .secondary)
                                Text("\(s.cronDescription) · #\(s.channel)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 6)
                            Tag(text: LocalizedStringKey(s.kindLabel), tone: kindTone(s.kind))
                        }

                        Text(s.configSummary)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)

                        HStack(spacing: 10) {
                            if s.enabled, let next = s.nextRunAt {
                                Label {
                                    Text("Next \(next, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))")
                                } icon: {
                                    Image(systemName: "clock")
                                }
                            } else {
                                Label("Paused", systemImage: "pause.circle").foregroundStyle(.orange)
                            }
                            if let st = s.lastStatus {
                                Tag(text: LocalizedStringKey(st), tone: st == "ok" ? .green : st == "error" ? .red : .secondary)
                            }
                            Spacer()
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)

                        if let err = s.lastError, !err.isEmpty {
                            Text(err).font(.caption).foregroundStyle(.red).lineLimit(2)
                        }

                        Divider()
                            .padding(.top, 2)

                        HStack(spacing: 10) {
                            if ov.canEdit {
                                OperationPillButton(
                                    title: "Run now",
                                    systemImage: "play.fill",
                                    style: .primary,
                                    loading: busyId == "run:\(s.id)",
                                    disabled: busyId != nil && busyId != "run:\(s.id)"
                                ) {
                                    Task { await runNow(s) }
                                }
                            }

                            OperationPillButton(
                                title: "History",
                                systemImage: "clock.arrow.circlepath",
                                style: .secondary
                            ) {
                                historySchedule = s
                            }

                            Spacer(minLength: 4)

                            if ov.canEdit || s.lastMessageId != nil {
                                OperationMenuButton {
                                    if ov.canEdit {
                                        Button {
                                            editingSchedule = s
                                        } label: {
                                            Label("Edit schedule", systemImage: "pencil")
                                        }

                                        Button {
                                            Task { await toggleEnabled(s) }
                                        } label: {
                                            Label(s.enabled ? "Pause schedule" : "Enable schedule", systemImage: s.enabled ? "pause.circle" : "play.circle")
                                        }
                                    }

                                    if let msg = s.lastMessageId {
                                        Button {
                                            router.open(.thread(msg))
                                        } label: {
                                            Label("Open last run thread", systemImage: "bubble.left.and.bubble.right")
                                        }
                                    }

                                    if ov.canEdit {
                                        Divider()
                                        Button(role: .destructive) {
                                            Task { await deleteSchedule(s) }
                                        } label: {
                                            Label("Delete schedule", systemImage: "trash")
                                        }
                                    }
                                }
                            }
                        }
                        .padding(.top, 2)
                    }
                    .padding(.vertical, 6)
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        if ov.canEdit {
                            Button("Delete", role: .destructive) {
                                Task { await deleteSchedule(s) }
                            }
                            Button(s.enabled ? "Pause" : "Enable") {
                                Task { await toggleEnabled(s) }
                            }
                            .tint(s.enabled ? .orange : .green)
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await load() }
    }

    @ViewBuilder
    private func upcomingList(_ ov: SchedulesOverview) -> some View {
        List {
            if let actionError {
                Label(actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.red)
            }

            Section("Scheduled auto-reverts (\(ov.reverts.count))") {
                if ov.reverts.isEmpty {
                    Text("No automatic reverts scheduled.").font(.footnote).foregroundStyle(.secondary)
                } else {
                    ForEach(ov.reverts) { rv in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Tag(text: LocalizedStringKey(rv.kind), tone: .orange)
                                Text(rv.targetSummary).font(.caption.monospaced()).lineLimit(1)
                                Spacer()
                            }
                            Text("Reverts \(rv.revertAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated)) · @\(rv.requestedBy)")
                                .font(.caption).foregroundStyle(.secondary)
                            if ov.canApprove {
                                if confirmingRevert == rv.actionId {
                                    TextField("Type the target to confirm", text: $confirmText)
                                        .font(.callout.monospaced())
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                }
                                HStack(spacing: 10) {
                                    OperationPillButton(
                                        title: "Keep",
                                        systemImage: "checkmark",
                                        style: .secondary,
                                        loading: busyId == "keep:\(rv.actionId)"
                                    ) {
                                        Task { await revert(rv, op: .keep) }
                                    }
                                    OperationPillButton(
                                        title: "Revert now",
                                        systemImage: "arrow.uturn.backward",
                                        style: .destructive,
                                        loading: busyId == "rev:\(rv.actionId)",
                                        disabled: confirmingRevert == rv.actionId && confirmText.trimmingCharacters(in: .whitespaces).isEmpty
                                    ) {
                                        Task { await revert(rv, op: .now) }
                                    }
                                }
                                .padding(.top, 2)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }

            Section("Pending follow-ups (\(ov.followups.count))") {
                if ov.followups.isEmpty {
                    Text("No pending follow-ups.").font(.footnote).foregroundStyle(.secondary)
                } else {
                    ForEach(ov.followups) { f in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(f.note).font(.subheadline)
                            HStack {
                                Text("@\(f.principal) · #\(f.channel)")
                                Spacer()
                                Text(f.dueAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                            }
                            .font(.caption).foregroundStyle(.secondary)
                        }
                        .contentShape(.rect)
                        .onTapGesture {
                            if let inc = f.incidentId { router.open(.incident(inc)) }
                            else { router.open(.thread(f.messageId)) }
                        }
                        .swipeActions(edge: .trailing) {
                            Button("Cancel", role: .destructive) {
                                Task { await cancelFollowup(f.id) }
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await load() }
    }

    private func systemList(_ jobs: [SystemJobStatusRow]) -> some View {
        List {
            ForEach(jobs) { j in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(j.name).font(.subheadline.weight(.semibold))
                        Spacer()
                        Tag(
                            text: LocalizedStringKey(!j.enabled ? "Off" : j.lastStatus == "error" ? "Error" : "On"),
                            tone: !j.enabled ? .secondary : j.lastStatus == "error" ? .red : .green
                        )
                    }
                    Text(j.description).font(.caption).foregroundStyle(.secondary)
                    HStack(spacing: 10) {
                        Text(j.cadence).font(.caption2.monospaced())
                        if let run = j.lastRunAt {
                            Text("Last \(run, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))")
                        }
                        if let ms = j.lastDurationMs {
                            Text("\(ms) ms")
                        }
                    }
                    .font(.caption2).foregroundStyle(.secondary)
                    if let err = j.lastError, !err.isEmpty {
                        Text(err).font(.caption2).foregroundStyle(.red)
                    } else if let sum = j.lastSummary, !sum.isEmpty {
                        Text(sum).font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 2)
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await load() }
    }

    private func kindTone(_ kind: String) -> Color {
        switch kind {
        case "playbook": .purple
        case "kql_hunt": .orange
        case "watchlist_sync": .teal
        case "agent_prompt": .blue
        default: .secondary
        }
    }

    private func load() async {
        do {
            overview = try await store.api.schedules()
            error = nil
            playbooks = (try? await store.api.playbookCatalog().playbooks) ?? []
            watchlists = (try? await store.api.watchlists()) ?? []
        } catch is CancellationError {
        } catch {
            if overview == nil { self.error = error.localizedDescription }
        }
    }

    private func runNow(_ s: ScheduleRow) async {
        busyId = "run:\(s.id)"; actionError = nil
        defer { busyId = nil }
        do {
            let run = try await store.api.runScheduleNow(id: s.id)
            await load()
            if let msg = run.messageId { router.open(.thread(msg)) }
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func toggleEnabled(_ s: ScheduleRow) async {
        busyId = "tog:\(s.id)"; actionError = nil
        defer { busyId = nil }
        do {
            _ = try await store.api.setScheduleEnabled(id: s.id, enabled: !s.enabled)
            await load()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func deleteSchedule(_ s: ScheduleRow) async {
        busyId = "del:\(s.id)"; actionError = nil
        defer { busyId = nil }
        do {
            try await store.api.deleteSchedule(id: s.id)
            await load()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func cancelFollowup(_ id: String) async {
        busyId = "fup:\(id)"; actionError = nil
        defer { busyId = nil }
        do {
            try await store.api.cancelFollowup(id: id)
            await load()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func revert(_ rv: ScheduledRevertItem, op: BoardAPI.RevertOp) async {
        guard busyId == nil else { return }
        busyId = "\(op == .keep ? "keep" : "rev"):\(rv.actionId)"; actionError = nil
        defer { busyId = nil }
        // Revert now is this person's approval of the reverse action, so it needs the device owner, as approving does.
        if op == .now, await !AppLock.authenticate(reason: String(localized: "Revert \(ActionText.title(rv.kind))")) {
            actionError = AppLock.hasPasscode
                ? String(localized: "Reverting needs Face ID, Touch ID or your passcode.")
                : String(localized: "Set a passcode on this iPhone to revert actions.")
            return
        }
        do {
            _ = try await store.api.revertAction(id: rv.actionId, op: op, note: "From Blueboard iOS Schedules",
                                                 confirm: op == .now && confirmingRevert == rv.actionId ? confirmText : nil)
            confirmingRevert = nil
            await load()
        } catch {
            // The reverse action is in policy's confirm_target: ask for the target, as the web does.
            if op == .now, confirmingRevert != rv.actionId, error.localizedDescription.contains("to confirm Revert now") {
                confirmingRevert = rv.actionId
                confirmText = ""
            }
            actionError = error.localizedDescription
        }
    }
}

private struct ScheduleHistorySheet: View {
    let schedule: ScheduleRow
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(\.dismiss) private var dismiss

    @State private var runs: [ScheduleRunRow] = []
    @State private var loading = true

    var body: some View {
        NavigationStack {
            List {
                if loading && runs.isEmpty {
                    ProgressView()
                } else if runs.isEmpty {
                    ContentUnavailableView("No runs yet", systemImage: "clock")
                } else {
                    ForEach(runs) { r in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Tag(text: LocalizedStringKey(r.status), tone: r.status == "ok" ? .green : r.status == "error" ? .red : .secondary)
                                Text(r.triggeredBy).font(.caption.monospaced()).foregroundStyle(.secondary)
                                Spacer()
                                Text(r.startedAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                    .font(.caption2).foregroundStyle(.secondary)
                            }
                            if let s = r.summary ?? r.error {
                                Text(s).font(.caption).foregroundStyle(r.error != nil ? .red : .primary)
                            }
                        }
                        .contentShape(.rect)
                        .onTapGesture {
                            if let msg = r.messageId {
                                dismiss()
                                router.open(.thread(msg))
                            }
                        }
                    }
                }
            }
            .navigationTitle(schedule.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
            .task {
                runs = (try? await store.api.scheduleRuns(id: schedule.id)) ?? []
                loading = false
            }
        }
    }
}

/// Starting points for a new schedule. The board runs a cron expression in the schedule's own time zone, so these are
/// local times in `timezone`, the same as the web's templates.
struct ScheduleTemplate: Identifiable, Sendable {
    static let timezone = "Australia/Sydney"

    let title: LocalizedStringResource
    let name: String
    let kind: String
    let cronExpr: String
    let channel: String
    var prompt: String?
    var playbookId: String?
    var id: String { name }

    static let all: [ScheduleTemplate] = [
        .init(title: "Morning news & emerging threats (weekdays)", name: "Morning news & emerging threats sweep",
              kind: "agent_prompt", cronExpr: "0 8 * * 1-5", channel: "intel",
              prompt: "Check the last 24h of threat intel findings, CISA KEV additions, and our configured tech-stack watches. For any CVE or active campaign overlapping our environment, run exposure checks and post a concise morning brief."),
        .init(title: "Midday environment & exposure check", name: "Midday environment & exposure check",
              kind: "agent_prompt", cronExpr: "0 12 * * 1-5", channel: "triage",
              prompt: "Review open incidents, check VIP/HighValueAssets watchlist overlaps, and sweep Defender/Sentinel for unusual sign-ins or exposure changes over the last 6 hours."),
        .init(title: "End-of-day SOC handover", name: "End-of-day SOC handover",
              kind: "agent_prompt", cronExpr: "0 17 * * 1-5", channel: "general",
              prompt: "Post a concise end-of-day handover covering the last 12 hours: incidents triaged, open work, pending human approvals, and emerging threats to watch."),
        .init(title: "Daily threat brief playbook", name: "Daily threat brief playbook",
              kind: "playbook", cronExpr: "0 7 * * *", channel: "intel", playbookId: "scheduled-threat-brief"),
    ]
}

private struct ScheduleEditorSheet: View {
    let existing: ScheduleRow?
    let playbooks: [PlaybookCatalogEntry]
    let watchlists: [WatchlistSummary]
    let onSaved: () -> Void

    @Environment(BoardStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    @State private var name: String
    @State private var description: String
    @State private var kind: String
    @State private var cronExpr: String
    @State private var timezone: String
    @State private var channel: String
    @State private var enabled: Bool
    @State private var playbookId: String
    @State private var watchlistAlias: String
    @State private var huntTarget: String
    @State private var huntQuery: String
    /// Kept as loaded: the editor has no fields for these, so saving must not reset them to the defaults.
    private let huntTimespan: String
    private let huntPostOnlyIfHits: Bool
    @State private var prompt: String
    @State private var mentions: String
    @State private var busy = false
    @State private var error: String?

    init(existing: ScheduleRow?, playbooks: [PlaybookCatalogEntry], watchlists: [WatchlistSummary], onSaved: @escaping () -> Void) {
        self.existing = existing
        self.playbooks = playbooks
        self.watchlists = watchlists
        self.onSaved = onSaved

        _name = State(initialValue: existing?.name ?? "Morning news & emerging threats sweep")
        _description = State(initialValue: existing?.description ?? "")
        _kind = State(initialValue: existing?.kind ?? "agent_prompt")
        _cronExpr = State(initialValue: existing?.cronExpr ?? "0 8 * * 1-5")
        _timezone = State(initialValue: existing?.timezone ?? ScheduleTemplate.timezone)
        _channel = State(initialValue: existing?.channel ?? "intel")
        _enabled = State(initialValue: existing?.enabled ?? true)
        _playbookId = State(initialValue: existing?.config?["playbook_id"]?.string ?? "scheduled-threat-brief")
        _watchlistAlias = State(initialValue: existing?.config?["alias"]?.string ?? "")
        _huntTarget = State(initialValue: existing?.config?["target"]?.string ?? "defender")
        _huntQuery = State(initialValue: existing?.config?["query"]?.string ?? "DeviceProcessEvents | where ProcessCommandLine has_any ('-enc', 'FromBase64String') | take 25")
        huntTimespan = existing?.config?["timespan"]?.string ?? "P1D"
        if case .bool(let only)? = existing?.config?["post_only_if_hits"] { huntPostOnlyIfHits = only } else { huntPostOnlyIfHits = true }
        _prompt = State(initialValue: existing?.config?["prompt"]?.string ?? "Check the last 24h of threat intel findings, CISA KEV additions, and our configured tech-stack watches. For any CVE or campaign overlapping our environment, check exposure and post a concise morning threat picture.")
        let existingMentions = existing?.config?["mentions"]?.array?.compactMap(\.string).joined(separator: ", ")
        _mentions = State(initialValue: existingMentions ?? "enrichment-agent")
    }

    var body: some View {
        NavigationStack {
            Form {
                if existing == nil {
                    Section("Daytime SOC templates") {
                        ForEach(ScheduleTemplate.all) { t in
                            Button {
                                name = t.name
                                kind = t.kind
                                cronExpr = t.cronExpr
                                timezone = ScheduleTemplate.timezone
                                channel = t.channel
                                if let p = t.prompt { prompt = p; mentions = "enrichment-agent" }
                                if let id = t.playbookId { playbookId = id }
                            } label: { Text(t.title) }
                        }
                    }
                }

                Section("Schedule") {
                    TextField("Name", text: $name)
                    TextField("Description (optional)", text: $description)
                    Picker("Kind", selection: $kind) {
                        Text("Agent task").tag("agent_prompt")
                        Text("Playbook").tag("playbook")
                        Text("KQL hunt").tag("kql_hunt")
                        Text("Watchlist sync").tag("watchlist_sync")
                    }
                    TextField("Cron (5 fields, in the time zone below)", text: $cronExpr)
                        .font(.callout.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    LabeledContent("Time zone") {
                        TextField("UTC or Australia/Sydney", text: $timezone)
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    Picker("Channel", selection: $channel) {
                        let names = store.channels.isEmpty ? ["intel", "triage", "general", "incidents"] : store.channels.map(\.name)
                        ForEach(names, id: \.self) { Text("#\($0)").tag($0) }
                    }
                    Toggle("Enabled", isOn: $enabled)
                }

                Section("Action") {
                    if kind == "agent_prompt" {
                        TextField("Agent handles (comma-separated)", text: $mentions)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Prompt", text: $prompt, axis: .vertical).lineLimit(4...8)
                    } else if kind == "playbook" {
                        Picker("Playbook", selection: $playbookId) {
                            let ids = playbooks.isEmpty ? ["scheduled-threat-brief", "post-incident-hardening"] : playbooks.map(\.id)
                            ForEach(ids, id: \.self) { Text($0).tag($0) }
                        }
                    } else if kind == "watchlist_sync" {
                        let sentinelLists = watchlists.filter(\.isSentinel)
                        if sentinelLists.isEmpty {
                            TextField("Watchlist alias", text: $watchlistAlias)
                        } else {
                            Picker("Watchlist", selection: $watchlistAlias) {
                                ForEach(sentinelLists) { Text($0.name).tag($0.alias) }
                            }
                            .onAppear { if watchlistAlias.isEmpty { watchlistAlias = sentinelLists[0].alias } }
                        }
                    } else {
                        Picker("Target", selection: $huntTarget) {
                            Text("Defender XDR").tag("defender")
                            Text("Sentinel").tag("sentinel")
                        }
                        TextField("KQL query", text: $huntQuery, axis: .vertical)
                            .font(.caption.monospaced())
                            .lineLimit(3...6)
                    }
                }

                if let error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).font(.caption)
                    }
                }
            }
            .navigationTitle(existing == nil ? "New Schedule" : "Edit Schedule")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(existing == nil ? "Create" : "Save") { Task { await save() } }
                        .disabled(busy || name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }

    private func save() async {
        busy = true; error = nil
        let cfg: JSONValue
        switch kind {
        case "playbook":
            cfg = .object(["playbook_id": .string(playbookId)])
        case "watchlist_sync":
            cfg = .object(["alias": .string(watchlistAlias), "post_summary": .bool(true)])
        case "kql_hunt":
            cfg = .object(["target": .string(huntTarget), "timespan": .string(huntTimespan), "query": .string(huntQuery), "post_only_if_hits": .bool(huntPostOnlyIfHits)])
        default:
            let handles = mentions.split(whereSeparator: { $0 == "," || $0 == " " || $0 == ";" })
                .map { String($0).trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "@", with: "") }
                .filter { !$0.isEmpty }
            cfg = .object([
                "prompt": .string(prompt.trimmingCharacters(in: .whitespacesAndNewlines)),
                "mentions": .array(handles.map(JSONValue.string)),
            ])
        }
        let input = BoardAPI.ScheduleUpsertInput(
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            description: Optional(description).nonEmpty,
            kind: kind,
            cronExpr: cronExpr.trimmingCharacters(in: .whitespacesAndNewlines),
            timezone: Optional(timezone).nonEmpty ?? "UTC",
            channel: channel,
            config: cfg,
            enabled: enabled
        )
        do {
            if let existing {
                _ = try await store.api.updateSchedule(id: existing.id, input)
            } else {
                _ = try await store.api.createSchedule(input)
            }
            dismiss()
            onSaved()
        } catch {
            self.error = error.localizedDescription
            busy = false
        }
    }
}

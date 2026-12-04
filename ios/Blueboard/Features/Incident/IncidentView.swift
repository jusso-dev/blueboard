import SwiftUI

/// One incident: summary (verdict, approvals, open asks, playbook, entities), then the conversation.
struct IncidentView: View {
    let incidentId: String
    @Environment(BoardStore.self) private var store
    @Environment(\.openURL) private var openURL
    @State private var detail: IncidentDetail?
    @State private var error: String?
    @State private var section: Section = .summary

    enum Section: String, CaseIterable, Identifiable {
        case summary, conversation, timeline
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self {
            case .summary: "Summary"
            case .conversation: "Conversation"
            case .timeline: "Timeline"
            }
        }
    }

    var body: some View {
        Group {
            if let detail {
                content(detail)
            } else if let error {
                ContentUnavailableView {
                    Label("Couldn't load incident", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(error)
                } actions: {
                    Button("Try Again") { Task { await load() } }
                }
            } else {
                ProgressView()
            }
        }
        .navigationTitle(detail.map { "INC \($0.graphId)" } ?? "Incident")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let detail {
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        if let url = detail.webUrl.flatMap(URL.init(string:)) {
                            Button("Open in Defender", systemImage: "arrow.up.right.square") { openURL(url) }
                        }
                        ShareLink(item: "INC \(detail.graphId): \(detail.displayName)")
                        Button("Copy Incident ID", systemImage: "doc.on.doc") { UIPasteboard.general.string = detail.graphId }
                    } label: {
                        Label("More", systemImage: "ellipsis.circle")
                    }
                }
            }
        }
        .task(id: incidentId) { await load() }
        .userActivity("dev.jusso.blueboard.incident", isActive: detail != nil) { activity in
            guard let detail else { return }
            activity.title = "INC \(detail.graphId): \(detail.displayName)"
            activity.isEligibleForSearch = true
            activity.isEligibleForHandoff = false
            activity.targetContentIdentifier = "incident/\(detail.id)"
            activity.userInfo = ["incident": detail.id]
        }
    }

    @ViewBuilder
    private func content(_ d: IncidentDetail) -> some View {
        VStack(spacing: 0) {
            Picker("Section", selection: $section) {
                ForEach(Section.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            .padding(.vertical, 8)

            switch section {
            case .summary: IncidentSummaryView(detail: d, reload: load)
            case .conversation: FeedView(scope: .incident(d.id, channel: "incidents"))
            case .timeline: IncidentTimelineView(incidentId: d.id)
            }
        }
    }

    private func load() async {
        do {
            detail = try await store.api.incident(incidentId)
            error = nil
        } catch is CancellationError {
        } catch {
            if detail == nil { self.error = error.localizedDescription }
        }
    }
}

struct IncidentSummaryView: View {
    let detail: IncidentDetail
    let reload: () async -> Void
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        SeverityTag(detail.severity)
                        Tag(text: LocalizedStringKey(statusWords(detail.status)))
                        Spacer()
                        if store.me.canRequest {
                            Button {
                                router.requestingAction = ActionRequestContext(
                                    targets: IOCParser.actionTargets(for: detail),
                                    incident: detail.id
                                )
                            } label: {
                                Label("Act", systemImage: "bolt.shield")
                                    .font(.caption.weight(.semibold))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    Text(detail.displayName).font(.title3.weight(.semibold))
                    if let a = detail.assignedTo, !a.isEmpty {
                        Label(a, systemImage: "person").font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
            }

            if let matches = detail.watchlistMatches, !matches.isEmpty {
                Section("Watchlist matches (\(matches.count))") {
                    ForEach(matches) { m in
                        HStack(spacing: 8) {
                            Tag(text: LocalizedStringKey(m.watchlistName), tone: m.alias.lowercased().contains("vip") || m.alias.lowercased().contains("terminated") || m.alias.lowercased().contains("high") ? .orange : .blue)
                            Text(m.matchedValue)
                                .font(.caption.monospaced())
                                .lineLimit(1)
                            Spacer()
                            Text(m.entityKind)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            if let s = detail.summary {
                verdictSection(s)
                approvalsSection(s)
                asksSection(s)
                iocsSection(s)
                playbookSection(s)
            }
            entitiesSection
            alertsSection
        }
        .listStyle(.insetGrouped)
        .refreshable { await reload() }
    }

    @ViewBuilder private func verdictSection(_ s: IncidentSummary) -> some View {
        Section("Verdict") {
            if let v = s.verdict {
                let (label, tone, symbol) = Tone.verdict(v.classification)
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Label(label, systemImage: symbol).foregroundStyle(tone).font(.headline)
                        Spacer()
                        Gauge(value: v.confidence) { Text("Confidence") } currentValueLabel: {
                            Text(v.confidence, format: .percent.precision(.fractionLength(0)))
                        }
                        .gaugeStyle(.accessoryCircularCapacity)
                        .tint(tone)
                        .scaleEffect(0.7)
                        .frame(width: 44, height: 44)
                    }
                    Text("by \(v.authorName) · \(v.at, format: .relative(presentation: .named))").font(.caption).foregroundStyle(.secondary)
                    if s.verdictsDisagree {
                        Label("Agents disagree. Read every verdict before acting.", systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote).foregroundStyle(.orange)
                    }
                    if !v.notInEvidence.isEmpty {
                        Label("Cites \(v.notInEvidence.count) items not in the incident's evidence.", systemImage: "questionmark.circle")
                            .font(.footnote).foregroundStyle(.orange)
                    }
                }
                NavigationLink("Open verdict thread", value: AppRoute.thread(v.threadId))
                    .font(.subheadline)
            } else {
                Text("No verdict yet").foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func approvalsSection(_ s: IncidentSummary) -> some View {
        if !s.actions.isEmpty {
            Section("Actions") {
                ForEach(s.actions) { a in
                    Button {
                        router.reviewingAction = a.id
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(a.title).foregroundStyle(Color.primary)
                                Text("@\(a.requestedBy) · \(a.createdAt, format: .relative(presentation: .named))").font(.caption).foregroundStyle(Color.secondary)
                            }
                            Spacer()
                            Tag(text: LocalizedStringKey(a.statusText), tone: Tone.actionStatus(a.status), symbol: Tone.actionSymbol(a.status))
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private func asksSection(_ s: IncidentSummary) -> some View {
        if !s.openAsks.isEmpty {
            Section("Open questions") {
                ForEach(s.openAsks, id: \.messageId) { ask in
                    NavigationLink(value: AppRoute.thread(ask.threadId)) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(ask.excerpt).lineLimit(3)
                            Text("@\(ask.author) · \(ask.createdAt, format: .relative(presentation: .named))").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private func iocsSection(_ s: IncidentSummary) -> some View {
        if !s.iocs.isEmpty {
            Section("Indicators (\(s.iocs.count))") {
                ForEach(s.iocs, id: \.value) { ioc in
                    let verdict = IOCVerdict(rawValue: ioc.verdict.lowercased()) ?? .unknown
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(ioc.kind.uppercased())
                                    .font(.caption2.weight(.bold).monospaced())
                                    .foregroundStyle(.secondary)
                                Tag(text: LocalizedStringKey(verdict.label), tone: verdict.color, symbol: verdict.symbol)
                                if ioc.notInEvidence {
                                    Tag(text: "Unverified", tone: .orange)
                                }
                            }
                            Text(ioc.value)
                                .font(.callout.monospaced())
                                .textSelection(.enabled)
                                .lineLimit(2)
                        }
                        Spacer(minLength: 4)
                        if ["ip", "domain", "url", "sha256", "sha1", "md5", "cve"].contains(ioc.kind.lowercased()) {
                            Button {
                                router.inspectingIntelKey = ioc.value
                            } label: {
                                Image(systemName: "magnifyingglass.circle")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Threat Intel lookup for \(ioc.value)")
                        }
                        if store.me.canRequest, let target = IOCParser.actionTarget(for: ioc.kind, value: ioc.value) {
                            Button("Act") {
                                router.requestingAction = ActionRequestContext(targets: [target], incident: detail.id)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                    .contextMenu {
                        Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = ioc.value }
                        Button("Open thread", systemImage: "bubble.left.and.bubble.right") {
                            router.homePath.append(AppRoute.thread(ioc.threadId))
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private func playbookSection(_ s: IncidentSummary) -> some View {
        if let p = s.playbook {
            Section {
                ProgressView(value: Double(p.done), total: Double(max(p.total, 1))) {
                    Text(p.title).font(.subheadline.weight(.semibold))
                } currentValueLabel: {
                    Text("\(p.done) of \(p.total) steps done")
                }
                ForEach(p.steps.filter { $0.state != "hidden" }) { step in
                    PlaybookStepRow(step: step, reload: reload)
                }
            } header: {
                Text("Playbook")
            }
        }
    }

    @ViewBuilder private var entitiesSection: some View {
        let e = detail.entities
        let users = (e?.users ?? []).compactMap { $0.upn ?? $0.name }
        let devices = (e?.devices ?? []).compactMap { $0.name ?? $0.mdeDeviceId }
        let indicators = (e?.ips ?? []) + (e?.domains ?? []) + (e?.urls ?? [])
        let files = (e?.files ?? []).compactMap { $0.name ?? $0.sha256 }
        if !(users.isEmpty && devices.isEmpty && indicators.isEmpty && files.isEmpty) {
            Section("Entities") {
                EntityGroup(title: "Users", symbol: "person", values: users)
                EntityGroup(title: "Devices", symbol: "laptopcomputer", values: devices)
                EntityGroup(title: "Indicators", symbol: "network", values: indicators)
                EntityGroup(title: "Files", symbol: "doc", values: files)
                if let mitre = e?.mitre, !mitre.isEmpty {
                    EntityGroup(title: "MITRE ATT&CK", symbol: "target", values: mitre)
                }
            }
        }
    }

    @ViewBuilder private var alertsSection: some View {
        if let alerts = detail.alerts, !alerts.isEmpty {
            Section("Alerts (\(alerts.count))") {
                ForEach(alerts) { a in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            if let s = a.severity { SeverityTag(s, compact: true) }
                            Text(a.serviceSource ?? "").font(.caption).foregroundStyle(.secondary)
                        }
                        Text(a.title ?? a.id)
                        if let d = a.description, !d.isEmpty {
                            Text(d).font(.footnote).foregroundStyle(.secondary).lineLimit(3)
                        }
                    }
                }
            }
        }
    }
}

struct EntityGroup: View {
    let title: LocalizedStringKey
    let symbol: String
    let values: [String]

    var body: some View {
        if !values.isEmpty {
            DisclosureGroup {
                ForEach(values, id: \.self) { v in
                    Text(v).font(.callout.monospaced()).textSelection(.enabled)
                        .contextMenu {
                            Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = v }
                        }
                }
            } label: {
                Label { Text(title) + Text(verbatim: " (\(values.count))").foregroundStyle(.secondary) } icon: { Image(systemName: symbol) }
            }
        }
    }
}

struct PlaybookStepRow: View {
    let step: IncidentSummary.Step
    let reload: () async -> Void
    @Environment(BoardStore.self) private var store
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: step.state == "done" ? "checkmark.circle.fill" : step.state == "claimed" ? "circle.lefthalf.filled" : "circle")
                .foregroundStyle(step.state == "done" ? .green : step.state == "claimed" ? .blue : .secondary)
                .imageScale(.large)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(step.title).strikethrough(step.state == "done", color: .secondary)
                Text(stepCaption).font(.caption).foregroundStyle(.secondary)
                if let error { Text(error).font(.caption).foregroundStyle(.red) }
            }
            Spacer()
            if let id = step.messageId, step.state != "done" {
                Menu {
                    if step.state == "open" { Button("Claim", systemImage: "hand.raised") { run(id, "claim") } }
                    if step.claimedBy == store.me.handle {
                        Button("Mark Done", systemImage: "checkmark") { run(id, "done") }
                        Button("Release", systemImage: "arrow.uturn.backward") { run(id, "release") }
                    }
                } label: {
                    if busy { ProgressView() } else { Image(systemName: "ellipsis.circle").imageScale(.large) }
                }
                .accessibilityLabel("Step actions")
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityValue(Text(step.state == "done" ? "Done" : step.state == "claimed" ? "Claimed" : "Open"))
    }

    private var stepCaption: String {
        var s = step.stage.capitalized
        if let by = step.claimedBy { s += " · @\(by)" }
        return s
    }

    private func run(_ id: String, _ op: String) {
        busy = true
        error = nil
        Task {
            do {
                // Done needs a claim first.
                if op == "done" && step.state == "open" { _ = try await store.api.claim(id, op: "claim") }
                _ = try await store.api.claim(id, op: op)
                await reload()
            } catch {
                self.error = error.localizedDescription
            }
            busy = false
        }
    }
}

struct IncidentTimelineView: View {
    let incidentId: String
    @Environment(BoardStore.self) private var store
    @State private var timeline: Timeline?
    @State private var error: String?

    var body: some View {
        List {
            if let t = timeline {
                ForEach(t.events) { e in
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: symbol(e.lane)).foregroundStyle(color(e.lane)).frame(width: 20)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(e.action)
                            Text("\(e.ts, format: .dateTime.day().month().hour().minute()) · \(e.source)")
                                .font(.caption).foregroundStyle(.secondary)
                            if !e.entities.isEmpty {
                                Text(e.entities.joined(separator: ", ")).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(2)
                            }
                        }
                    }
                    .accessibilityElement(children: .combine)
                }
                if t.truncated { Text("Showing the first \(t.events.count) of \(t.total) events.").font(.footnote).foregroundStyle(.secondary) }
            }
        }
        .overlay {
            if timeline == nil && error == nil { ProgressView() }
            else if let error { ContentUnavailableView("Timeline unavailable", systemImage: "clock.badge.exclamationmark", description: Text(error)) }
            else if timeline?.events.isEmpty == true { ContentUnavailableView("No events yet", systemImage: "clock") }
        }
        .task {
            do { timeline = try await store.api.timeline(incidentId) } catch { self.error = error.localizedDescription }
        }
    }

    private func symbol(_ lane: String) -> String {
        switch lane { case "attack": "flame"; case "detection": "eye"; case "response": "shield.lefthalf.filled"; default: "circle" }
    }

    private func color(_ lane: String) -> Color {
        switch lane { case "attack": .red; case "detection": .orange; case "response": .blue; default: .secondary }
    }
}

/// Defender status words: "inProgress" → "In progress".
func statusWords(_ s: String) -> String {
    var out = ""
    for c in s { if c.isUppercase { out += " " }; out.append(c) }
    return out.prefix(1).uppercased() + out.dropFirst().lowercased()
}

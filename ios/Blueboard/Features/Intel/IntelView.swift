import SwiftUI

/// Threat Intel mobile view: indicator/CVE lookup bar, Findings with triage status updates,
/// Recent external feed items, Tech-stack & IOC Watches management, and Source health.
/// Mirrors web/src/pages/Intel.tsx.
struct IntelView: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router

    @State private var index: IntelIndex?
    @State private var error: String?
    @State private var section: SectionTab = .findings
    @State private var lookupKey = ""
    @State private var showAddWatch = false
    @State private var selectedPwnItem: IntelRecent?
    @State private var busyId: String?
    @State private var actionError: String?

    enum SectionTab: String, CaseIterable, Identifiable {
        case findings, recent, watches, sources
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self {
            case .findings: "Findings"
            case .recent: "Feeds"
            case .watches: "Watches"
            case .sources: "Sources"
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                    TextField("CVE, IP, domain, or hash…", text: $lookupKey)
                        .font(.callout.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.search)
                        .onSubmit { triggerLookup() }
                    if !lookupKey.isEmpty {
                        Button { lookupKey = "" } label: {
                            Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(.fill.tertiary, in: .rect(cornerRadius: 10))

                Button("Look up") { triggerLookup() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(lookupKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 6)

            Picker("Section", selection: $section) {
                ForEach(SectionTab.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, 16)
            .padding(.bottom, 8)

            Divider()

            Group {
                if let index {
                    switch section {
                    case .findings: findingsList(index.findings ?? [])
                    case .recent: recentList(index.recent)
                    case .watches: watchesList(index.watches, canEdit: index.canHunt)
                    case .sources: sourcesList(index.sources)
                    }
                } else if let error {
                    ContentUnavailableView {
                        Label("Couldn't load Threat Intel", systemImage: "exclamationmark.triangle")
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
        .navigationTitle("Threat Intel")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if index?.canHunt == true {
                ToolbarItem(placement: .primaryAction) {
                    Button { showAddWatch = true } label: {
                        Label("Add Watch", systemImage: "plus")
                    }
                }
            }
        }
        .sheet(isPresented: $showAddWatch) {
            AddIntelWatchSheet { await load() }
        }
        .sheet(item: $selectedPwnItem) { item in
            PwnBriefSheet(item: item)
        }
        .task { await load() }
    }

    @ViewBuilder
    private func findingsList(_ findings: [IntelFinding]) -> some View {
        List {
            if let actionError {
                Label(actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.red)
            }
            if findings.isEmpty {
                ContentUnavailableView(
                    "No findings yet",
                    systemImage: "shield.lefthalf.filled",
                    description: Text("Tech-stack threat intel findings posted by bots and analysts appear here.")
                )
            } else {
                ForEach(findings) { f in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            SeverityTag(f.severity, compact: true)
                            Tag(text: LocalizedStringKey(f.status.capitalized), tone: findingStatusTone(f.status))
                            Spacer()
                            Text(f.createdAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Text(f.title).font(.subheadline.weight(.semibold))
                        Text(f.summary).font(.footnote).foregroundStyle(.secondary).lineLimit(3)

                        if !f.cves.isEmpty {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(f.cves, id: \.self) { cve in
                                        Button {
                                            router.inspectingIntelKey = cve
                                        } label: {
                                            Text(cve)
                                                .font(.caption2.monospaced().weight(.semibold))
                                                .padding(.horizontal, 7)
                                                .padding(.vertical, 3)
                                                .background(.tint.opacity(0.14), in: .capsule)
                                                .foregroundStyle(.tint)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }

                        HStack(spacing: 10) {
                            Menu {
                                ForEach(["new", "reviewing", "mitigated", "dismissed"], id: \.self) { st in
                                    Button(st.capitalized) { Task { await setFindingStatus(f.id, status: st) } }
                                }
                            } label: {
                                Label("Status: \(f.status.capitalized)", systemImage: "line.3.horizontal.decrease.circle")
                                    .font(.caption.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                            .disabled(busyId == f.id)

                            if let msgId = f.messageId {
                                Button {
                                    router.open(.thread(msgId))
                                } label: {
                                    Label("Thread", systemImage: "bubble.left.and.bubble.right")
                                        .font(.caption.weight(.medium))
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .listStyle(.plain)
        .refreshable { await load() }
    }

    @ViewBuilder
    private func recentList(_ recent: [IntelRecent]) -> some View {
        List {
            if recent.isEmpty {
                ContentUnavailableView(
                    "No recent feed records",
                    systemImage: "newspaper",
                    description: Text("Enable Threat Intel sources on the board to pull KEV, EPSS, and advisory feeds.")
                )
            } else {
                ForEach(recent) { r in
                    Button {
                        if r.source == "pwn.watch" {
                            selectedPwnItem = r
                        } else {
                            router.inspectingIntelKey = r.cveIds?.first ?? r.key
                        }
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(r.cveIds?.first ?? r.key).font(.subheadline.monospaced().weight(.semibold)).foregroundStyle(.primary)
                                if let sev = r.severity, !sev.isEmpty { SeverityTag(sev, compact: true) }
                                Spacer()
                                Text(r.source).font(.caption).foregroundStyle(.secondary)
                            }
                            if let title = r.title, !title.isEmpty {
                                Text(title).font(.footnote).foregroundStyle(.secondary).lineLimit(2)
                            }
                            if let watches = r.watches, !watches.isEmpty {
                                Text("Matched: \(watches.joined(separator: ", "))")
                                    .font(.caption2).foregroundStyle(.tint)
                            }
                        }
                        .padding(.vertical, 3)
                    }
                }
            }
        }
        .listStyle(.plain)
        .refreshable { await load() }
    }

    @ViewBuilder
    private func watchesList(_ watches: [IntelWatch], canEdit: Bool) -> some View {
        List {
            if let actionError {
                Label(actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.red)
            }
            if watches.isEmpty {
                ContentUnavailableView {
                    Label("No watches configured", systemImage: "eye")
                } description: {
                    Text("Add tech stack products, vendors, or CVEs to highlight matching threat intel.")
                } actions: {
                    if canEdit {
                        Button("Add Watch") { showAddWatch = true }.buttonStyle(.borderedProminent)
                    }
                }
            } else {
                ForEach(watches) { w in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(w.kind.uppercased())
                                    .font(.caption2.weight(.bold).monospaced())
                                    .foregroundStyle(.secondary)
                                Text(w.value)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(w.enabled ? .primary : .secondary)
                            }
                            if let label = w.label, !label.isEmpty {
                                Text(label).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        if canEdit {
                            Toggle("", isOn: Binding(
                                get: { w.enabled },
                                set: { enabled in Task { await toggleWatch(w.id, enabled: enabled) } }
                            ))
                            .labelsHidden()
                            .disabled(busyId == w.id)
                        } else {
                            Tag(text: w.enabled ? "On" : "Off", tone: w.enabled ? .green : .secondary)
                        }
                    }
                    .swipeActions(edge: .trailing) {
                        if canEdit {
                            Button("Delete", role: .destructive) {
                                Task { await deleteWatch(w.id) }
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.plain)
        .refreshable { await load() }
    }

    @ViewBuilder
    private func sourcesList(_ sources: [IntelSource]) -> some View {
        List(sources) { s in
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(s.name).font(.subheadline.weight(.semibold))
                    Spacer()
                    Tag(text: LocalizedStringKey(s.state.capitalized), tone: sourceStateTone(s.state))
                }
                if let at = s.lastFetchAt {
                    Text("Last updated \(at, format: .relative(presentation: .named))")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let err = s.lastError, !err.isEmpty {
                    Text(err).font(.caption).foregroundStyle(s.state == "failing" ? .red : .secondary).lineLimit(3)
                }
            }
            .padding(.vertical, 3)
        }
        .listStyle(.plain)
        .refreshable { await load() }
    }

    private func triggerLookup() {
        let trimmed = lookupKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        router.inspectingIntelKey = IOCParser.refang(trimmed)
    }

    private func load() async {
        do {
            index = try await store.api.intelIndex()
            error = nil
        } catch is CancellationError {
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func setFindingStatus(_ id: String, status: String) async {
        busyId = id
        actionError = nil
        defer { busyId = nil }
        do {
            _ = try await store.api.updateIntelFindingStatus(id: id, status: status)
            await load()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func toggleWatch(_ id: String, enabled: Bool) async {
        busyId = id
        actionError = nil
        defer { busyId = nil }
        do {
            _ = try await store.api.setIntelWatch(id: id, enabled: enabled)
            await load()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func deleteWatch(_ id: String) async {
        busyId = id
        actionError = nil
        defer { busyId = nil }
        do {
            try await store.api.deleteIntelWatch(id: id)
            await load()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func findingStatusTone(_ st: String) -> Color {
        switch st {
        case "new": .orange
        case "reviewing": .blue
        case "mitigated": .green
        default: .secondary
        }
    }

    private func sourceStateTone(_ st: String) -> Color {
        switch st {
        case "ok": .green
        case "failing": .red
        case "not run yet": .orange
        default: .secondary
        }
    }
}

struct AddIntelWatchSheet: View {
    let onAdded: () async -> Void
    @Environment(BoardStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    @State private var kind = "stack"
    @State private var value = ""
    @State private var label = ""
    @State private var busy = false
    @State private var error: String?

    private var currentMeta: (id: String, label: String, placeholder: String) {
        IntelWatchPresets.watchKinds.first { $0.id == kind } ?? IntelWatchPresets.watchKinds[0]
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Watch") {
                    Picker("Kind", selection: $kind) {
                        ForEach(IntelWatchPresets.watchKinds, id: \.id) { k in
                            Text(k.label).tag(k.id)
                        }
                    }
                    TextField(currentMeta.placeholder, text: $value)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Label (optional)", text: $label)
                }

                if kind == "stack" {
                    Section("Quick Tech-Stack Presets") {
                        ForEach(IntelWatchPresets.stack, id: \.value) { preset in
                            Button {
                                value = preset.value
                                label = preset.label
                            } label: {
                                HStack {
                                    Text(preset.value).foregroundStyle(.primary)
                                    Spacer()
                                    Text(preset.label).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }

                if let error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Add Watch")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task { await save() }
                    } label: {
                        if busy { ProgressView() } else { Text("Add").fontWeight(.semibold) }
                    }
                    .disabled(value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || busy)
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func save() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            _ = try await store.api.addIntelWatch(
                kind: kind,
                value: value.trimmingCharacters(in: .whitespacesAndNewlines),
                label: label
            )
            await onAdded()
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

private struct PwnBriefSheet: View {
    let item: IntelRecent
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL

    @State private var brief: PwnBriefResponse?
    @State private var error: String?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if let title = item.title, !title.isEmpty {
                        Text(title).font(.headline)
                    }
                    HStack(spacing: 8) {
                        if let sev = item.severity, !sev.isEmpty { SeverityTag(sev, compact: true) }
                        Tag(text: "pwn.watch", tone: .blue)
                        if let ps = item.patchStatus, !ps.isEmpty {
                            Tag(text: LocalizedStringKey(ps), tone: .secondary)
                        }
                    }
                    if let urlStr = brief?.url ?? item.url, let url = URL(string: urlStr) {
                        Button { openURL(url) } label: {
                            Label("Open on pwn.watch", systemImage: "arrow.up.right.square")
                        }
                    }
                }

                if let cves = item.cveIds, !cves.isEmpty {
                    Section("Related CVEs") {
                        ForEach(cves, id: \.self) { cve in
                            Button {
                                dismiss()
                                Task { @MainActor in
                                    try? await Task.sleep(for: .milliseconds(150))
                                    router.inspectingIntelKey = cve
                                }
                            } label: {
                                Label(cve, systemImage: "magnifyingglass")
                                    .font(.callout.monospaced())
                            }
                        }
                    }
                }

                Section("Remediation brief (untrusted external data)") {
                    if let text = brief?.brief, !text.isEmpty {
                        Text(text).font(.footnote)
                    } else if let error {
                        Label(error, systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.secondary)
                    } else {
                        ProgressView("Fetching pwn.watch brief…")
                    }
                }
            }
            .navigationTitle(item.key)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } }
            }
            .task {
                do {
                    brief = try await store.api.pwnBrief(slug: item.key)
                } catch {
                    self.error = error.localizedDescription
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }
}

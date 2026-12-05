import SwiftUI

/// Sentinel-style Watchlists Hub: manage local + Sentinel-synced watchlists, pull new watchlists from Sentinel
/// (ARM API + Log Analytics KQL), or spin up starter templates (VIPUsers, HighValueAssets, etc.).
/// Mirrors web/src/pages/Watchlists.tsx.
struct WatchlistsView: View {
    @Environment(BoardStore.self) private var store

    @State private var lists: [WatchlistSummary] = []
    @State private var templates: [WatchlistTemplateSpec] = []
    @State private var discovery: WatchlistDiscoveryResponse?
    @State private var discovering = false
    @State private var loaded = false
    @State private var error: String?
    @State private var actionError: String?
    @State private var busyAlias: String?
    @State private var tab: Tab = .lists
    @State private var showCreate = false

    enum Tab: String, CaseIterable, Identifiable {
        case lists, sentinel, templates
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self {
            case .lists: "Watchlists"
            case .sentinel: "Pull Sentinel"
            case .templates: "Templates"
            }
        }
    }

    private var canEdit: Bool { store.me.roles.contains("hunter") || store.me.roles.contains("admin") }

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
                if !loaded && error == nil {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if let error, lists.isEmpty {
                    ContentUnavailableView {
                        Label("Couldn't load watchlists", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(error)
                    } actions: {
                        Button("Try Again") { Task { await load() } }
                    }
                } else {
                    switch tab {
                    case .lists: watchlistsList
                    case .sentinel: sentinelDiscoverList
                    case .templates: templatesList
                    }
                }
            }
        }
        .navigationTitle("Watchlists")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if canEdit {
                ToolbarItem(placement: .primaryAction) {
                    Button { showCreate = true } label: {
                        Label("New Watchlist", systemImage: "plus")
                    }
                }
            }
        }
        .sheet(isPresented: $showCreate) {
            CreateWatchlistSheet { Task { await load() } }
        }
        .task { await load() }
        .onChange(of: tab) { _, newTab in
            if newTab == .sentinel && discovery == nil && !discovering {
                Task { await discoverSentinel() }
            }
        }
    }

    private var watchlistsList: some View {
        List {
            if let actionError {
                Label(actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.red)
            }
            if lists.isEmpty {
                ContentUnavailableView(
                    "No watchlists yet",
                    systemImage: "list.bullet.clipboard",
                    description: Text("Pull existing watchlists from Microsoft Sentinel, start from a template, or create one manually.")
                )
            } else {
                ForEach(lists) { wl in
                    NavigationLink {
                        WatchlistDetailView(alias: wl.alias) { Task { await load() } }
                    } label: {
                        VStack(alignment: .leading, spacing: 5) {
                            HStack(spacing: 6) {
                                Text(wl.name).font(.subheadline.weight(.semibold))
                                Spacer()
                                Tag(text: LocalizedStringKey(wl.sourceLabel), tone: wl.isSentinel ? .blue : .secondary)
                            }
                            HStack(spacing: 8) {
                                Text(wl.alias).font(.caption.monospaced())
                                Tag(text: LocalizedStringKey(wl.entityKind), tone: .purple)
                                Text("\(wl.rowCount) rows").font(.caption)
                                Spacer()
                                if let synced = wl.lastSyncedAt {
                                    Text(synced, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                        .font(.caption2)
                                }
                            }
                            .foregroundStyle(.secondary)
                            if let err = wl.lastSyncError, !err.isEmpty {
                                Text(err).font(.caption2).foregroundStyle(.red).lineLimit(1)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        if canEdit {
                            Button("Delete", role: .destructive) {
                                Task { await deleteWatchlist(wl.alias) }
                            }
                            if wl.isSentinel {
                                Button("Sync") {
                                    Task { await syncWatchlist(wl.alias) }
                                }
                                .tint(.blue)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await load() }
    }

    private var sentinelDiscoverList: some View {
        List {
            if let actionError {
                Label(actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.red)
            }
            Section {
                Button {
                    Task { await discoverSentinel() }
                } label: {
                    HStack {
                        Label("Discover Sentinel Watchlists", systemImage: "arrow.triangle.2.circlepath")
                        Spacer()
                        if discovering { ProgressView() }
                    }
                }
                .disabled(discovering)
            } footer: {
                if let d = discovery {
                    if let note = d.note, !note.isEmpty {
                        Text(note)
                    } else if d.configured {
                        Text("Connected via \(d.method ?? "Sentinel").")
                    } else {
                        Text("Configure SENTINEL_WORKSPACE_ID or SENTINEL_ARM_WORKSPACE_ID on the board to pull from Microsoft Sentinel.")
                    }
                }
            }

            if let items = discovery?.watchlists, !items.isEmpty {
                Section("Available in Sentinel (\(items.count))") {
                    ForEach(items) { item in
                        HStack(alignment: .top, spacing: 10) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(item.displayName).font(.subheadline.weight(.semibold))
                                HStack(spacing: 6) {
                                    Text(item.sentinelAlias).font(.caption.monospaced()).foregroundStyle(.secondary)
                                    if let sk = item.searchKey, !sk.isEmpty {
                                        Text("key: \(sk)").font(.caption2).foregroundStyle(.secondary)
                                    }
                                }
                                if let desc = item.description, !desc.isEmpty {
                                    Text(desc).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                                }
                            }
                            Spacer()
                            if item.alreadyImported {
                                Tag(text: "Imported", tone: .green)
                            } else {
                                OperationPillButton(
                                    title: "Pull",
                                    systemImage: "arrow.down.circle.fill",
                                    style: .primary,
                                    loading: busyAlias == item.sentinelAlias
                                ) {
                                    Task { await importSentinel(item) }
                                }
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await discoverSentinel() }
    }

    private var templatesList: some View {
        List {
            if let actionError {
                Label(actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.red)
            }
            ForEach(templates) { tpl in
                let exists = lists.contains(where: { $0.alias.caseInsensitiveCompare(tpl.alias) == .orderedSame })
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(tpl.name).font(.subheadline.weight(.semibold))
                        Spacer()
                        Tag(text: LocalizedStringKey(tpl.entityKind), tone: .purple)
                    }
                    Text(tpl.description).font(.caption).foregroundStyle(.secondary)
                    HStack {
                        Text("key: \(tpl.searchKey)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                        Spacer()
                        if exists {
                            Tag(text: "Added", tone: .green)
                        } else if canEdit {
                            OperationPillButton(
                                title: "Add starter",
                                systemImage: "plus",
                                style: .primary,
                                loading: busyAlias == tpl.alias
                            ) {
                                Task { await createFromTemplate(tpl) }
                            }
                        }
                    }
                }
                .padding(.vertical, 3)
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await load() }
    }

    private func load() async {
        do {
            lists = try await store.api.watchlists()
            templates = (try? await store.api.watchlistTemplates()) ?? []
            loaded = true
            error = nil
        } catch is CancellationError {
        } catch {
            self.error = error.localizedDescription
            loaded = true
        }
    }

    private func discoverSentinel() async {
        discovering = true; actionError = nil
        defer { discovering = false }
        do {
            discovery = try await store.api.discoverSentinelWatchlists()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func importSentinel(_ item: SentinelWatchlistRemote) async {
        busyAlias = item.sentinelAlias; actionError = nil
        defer { busyAlias = nil }
        do {
            _ = try await store.api.importSentinelWatchlist(.init(
                sentinelAlias: item.sentinelAlias,
                alias: nil,
                name: item.displayName,
                entityKind: guessEntityKind(item.sentinelAlias, item.searchKey ?? ""),
                searchKey: item.searchKey,
                sourceMode: item.method == "sentinel_kql" ? "kql" : "auto",
                syncCron: nil
            ))
            await load()
            await discoverSentinel()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func createFromTemplate(_ tpl: WatchlistTemplateSpec) async {
        busyAlias = tpl.alias; actionError = nil
        defer { busyAlias = nil }
        do {
            _ = try await store.api.createWatchlist(.init(
                alias: tpl.alias,
                name: tpl.name,
                description: tpl.description,
                entityKind: tpl.entityKind,
                searchKey: tpl.searchKey,
                columns: tpl.columns,
                templateId: tpl.id,
                includeSampleRows: true
            ))
            await load()
            tab = .lists
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func syncWatchlist(_ alias: String) async {
        busyAlias = alias; actionError = nil
        defer { busyAlias = nil }
        do {
            _ = try await store.api.syncWatchlist(alias: alias)
            await load()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func deleteWatchlist(_ alias: String) async {
        busyAlias = alias; actionError = nil
        defer { busyAlias = nil }
        do {
            try await store.api.deleteWatchlist(alias: alias)
            await load()
        } catch {
            actionError = error.localizedDescription
        }
    }

    private func guessEntityKind(_ alias: String, _ searchKey: String) -> String {
        let s = "\(alias) \(searchKey)".lowercased()
        if s.contains("agent") || s.contains("app") || s.contains("principal") { return "app" }
        if s.contains("user") || s.contains("upn") || s.contains("vip") || s.contains("employee") || s.contains("email") { return "user" }
        if s.contains("host") || s.contains("device") || s.contains("asset") || s.contains("server") { return "device" }
        if s.contains("cidr") || s.contains("egress") || s.contains("ipaddress") || s.contains("ip_address") { return "ip" }
        if s.contains("domain") || s.contains("fqdn") { return "domain" }
        if s.contains("cve") { return "cve" }
        if s.contains("stack") || s.contains("vendor") { return "stack" }
        return "generic"
    }
}

struct WatchlistDetailView: View {
    let alias: String
    let onChanged: () -> Void

    @Environment(BoardStore.self) private var store
    @State private var detail: WatchlistDetail?
    @State private var query = ""
    @State private var error: String?
    @State private var showAdd = false
    @State private var syncing = false

    private var canEdit: Bool { store.me.roles.contains("hunter") || store.me.roles.contains("admin") }

    var body: some View {
        Group {
            if let detail {
                List {
                    Section {
                        LabeledContent("Alias", value: detail.watchlist.alias)
                        LabeledContent("Source", value: detail.watchlist.sourceLabel)
                        LabeledContent("Entity kind", value: detail.watchlist.entityKind)
                        LabeledContent("Search key", value: detail.watchlist.searchKey)
                        LabeledContent("Rows", value: "\(detail.watchlist.rowCount)")
                        if let synced = detail.watchlist.lastSyncedAt {
                            LabeledContent("Last synced") {
                                Text(synced, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                            }
                        }
                    }

                    Section("Entries (\(detail.items.count))") {
                        if detail.items.isEmpty {
                            Text("No matching entries.").font(.footnote).foregroundStyle(.secondary)
                        } else {
                            ForEach(detail.items) { item in
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.searchKeyRaw).font(.subheadline.monospaced())
                                    let extras = item.data
                                        .filter { $0.key.caseInsensitiveCompare(detail.watchlist.searchKey) != .orderedSame && !$0.value.isEmpty }
                                        .sorted { $0.key < $1.key }
                                    if !extras.isEmpty {
                                        let preview = extras.prefix(3).map { "\($0.key): \($0.value)" }.joined(separator: " · ")
                                        Text(preview).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                                    }
                                }
                                .padding(.vertical, 2)
                                .swipeActions(edge: .trailing) {
                                    if canEdit {
                                        Button("Delete", role: .destructive) {
                                            Task { await deleteItem(item.id) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                .listStyle(.insetGrouped)
                .refreshable { await load() }
            } else if let error {
                ContentUnavailableView("Couldn't load watchlist", systemImage: "exclamationmark.triangle", description: Text(error))
            } else {
                ProgressView()
            }
        }
        .navigationTitle(detail?.watchlist.name ?? alias)
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $query, prompt: "Search entries")
        .toolbar {
            if let d = detail, canEdit {
                if d.watchlist.isSentinel {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button { Task { await syncNow() } } label: {
                            if syncing { ProgressView() } else { Image(systemName: "arrow.triangle.2.circlepath") }
                        }
                        .disabled(syncing)
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button { showAdd = true } label: { Image(systemName: "plus") }
                }
            }
        }
        .sheet(isPresented: $showAdd) {
            AddWatchlistItemSheet(alias: alias, searchKey: detail?.watchlist.searchKey ?? "value") {
                Task { await load(); onChanged() }
            }
        }
        .task(id: query) {
            if !query.isEmpty { try? await Task.sleep(for: .milliseconds(250)) }
            await load()
        }
    }

    private func load() async {
        do {
            detail = try await store.api.watchlist(alias: alias, query: query, limit: 200)
            error = nil
        } catch is CancellationError {
        } catch {
            if detail == nil { self.error = error.localizedDescription }
        }
    }

    private func syncNow() async {
        syncing = true
        defer { syncing = false }
        _ = try? await store.api.syncWatchlist(alias: alias)
        await load()
        onChanged()
    }

    private func deleteItem(_ itemId: String) async {
        try? await store.api.deleteWatchlistItem(alias: alias, itemId: itemId)
        await load()
        onChanged()
    }
}

private struct AddWatchlistItemSheet: View {
    let alias: String
    let searchKey: String
    let onAdded: () -> Void

    @Environment(BoardStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    @State private var value = ""
    @State private var notes = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Entry") {
                    TextField(searchKey, text: $value)
                        .font(.callout.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Notes (optional)", text: $notes)
                }
                if let error {
                    Section { Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).font(.caption) }
                }
            }
            .navigationTitle("Add Entry")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") { Task { await add() } }
                        .disabled(busy || value.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }

    private func add() async {
        busy = true; error = nil
        var data: [String: String?] = [searchKey: value.trimmingCharacters(in: .whitespacesAndNewlines)]
        if let n = Optional(notes).nonEmpty { data["notes"] = n }
        do {
            _ = try await store.api.addWatchlistItem(alias: alias, data: data)
            dismiss()
            onAdded()
        } catch {
            self.error = error.localizedDescription
            busy = false
        }
    }
}

private struct CreateWatchlistSheet: View {
    let onCreated: () -> Void

    @Environment(BoardStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    @State private var alias = ""
    @State private var name = ""
    @State private var entityKind = "user"
    @State private var searchKey = "upn"
    @State private var csv = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Watchlist") {
                    TextField("Alias (lowercase, e.g. vip-users)", text: $alias)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Display name", text: $name)
                    Picker("Entity kind", selection: $entityKind) {
                        ForEach(["user", "device", "ip", "domain", "app", "cve", "stack", "generic"], id: \.self) {
                            Text($0.capitalized).tag($0)
                        }
                    }
                    TextField("Search key column", text: $searchKey)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                Section("Optional CSV rows") {
                    TextField("Paste CSV with header row…", text: $csv, axis: .vertical)
                        .font(.caption.monospaced())
                        .lineLimit(4...8)
                }

                if let error {
                    Section { Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).font(.caption) }
                }
            }
            .navigationTitle("New Watchlist")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") { Task { await create() } }
                        .disabled(busy || alias.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }

    private func create() async {
        busy = true; error = nil
        let slug = alias.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            .replacingOccurrences(of: " ", with: "-")
        let display = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let sk = searchKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedCsv = csv.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            _ = try await store.api.createWatchlist(.init(
                alias: slug,
                name: display.isEmpty ? slug : display,
                description: nil,
                entityKind: entityKind,
                searchKey: sk.isEmpty ? "value" : sk,
                columns: nil,
                templateId: nil,
                includeSampleRows: false
            ))
            if !trimmedCsv.isEmpty {
                _ = try await store.api.importWatchlistRows(alias: slug, format: "csv", content: trimmedCsv, mode: "replace", searchKey: sk)
            }
            dismiss()
            onCreated()
        } catch {
            self.error = error.localizedDescription
            busy = false
        }
    }
}

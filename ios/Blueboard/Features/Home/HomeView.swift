import SwiftUI

/// Slack's mobile Home: a workspace header, a jump-to search field, quick tiles, then collapsible sections
/// (Needs you, Channels, Incidents, People). Unread channels are bold with a count, read ones regular and muted.
struct HomeView: View {
    @Environment(BoardStore.self) private var store
    @Environment(SessionStore.self) private var session
    @Environment(AppRouter.self) private var router
    @State private var read = ReadState.shared
    @State private var jumpTo = false
    @State private var selectedParticipant: Participant?
    @AppStorage("home.collapsed") private var collapsedRaw = ""
    private var path: Binding<NavigationPath> { Binding(get: { router.homePath }, set: { router.homePath = $0 }) }

    var body: some View {
        List {
            Section {
                Button { jumpTo = true } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "magnifyingglass")
                        Text("Jump to…")
                        Spacer()
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .frame(height: 40)
                    .background(.fill.tertiary, in: .rect(cornerRadius: 10))
                }
                .buttonStyle(.plain)
                .listRowSeparator(.hidden)
                .listRowInsets(.init(top: 4, leading: 16, bottom: 4, trailing: 16))

                QuickTiles()
                    .listRowSeparator(.hidden)
                    .listRowInsets(.init(top: 4, leading: 16, bottom: 8, trailing: 16))
            }

            StatusBanner()

            if !store.actionableApprovals.isEmpty || !store.needsHuman.isEmpty {
                section("needs", "Needs you") {
                    ForEach(store.actionableApprovals.prefix(3)) { a in
                        Button { router.reviewingAction = a.id } label: {
                            SidebarRow(symbol: "checkmark.shield", title: a.title, detail: ActionParams.target(a), bold: true, tint: .orange, count: nil)
                        }
                    }
                    ForEach(store.needsHuman.prefix(3)) { r in
                        RouteRow(route: AppRoute.incident(r.id), path: path) {
                            SidebarRow(symbol: Severity(r.severity).symbol, title: r.displayName, detail: "INC \(r.graphId)", bold: true,
                                       tint: Severity(r.severity).color, count: r.humanAsks + r.pendingActions)
                        }
                    }
                }
            }

            section("operations", "Operations") {
                RouteRow(route: HomeDestination.playbooks, path: path) {
                    SidebarRow(symbol: "book.pages", title: "Playbooks", detail: "Catalog, steps & runs", bold: false, tint: .purple, count: nil)
                }
                RouteRow(route: HomeDestination.schedules, path: path) {
                    SidebarRow(symbol: "calendar.badge.clock", title: "Schedules", detail: "Briefs, hunts & syncs", bold: false, tint: .blue, count: nil)
                }
                RouteRow(route: HomeDestination.watchlists, path: path) {
                    SidebarRow(symbol: "list.bullet.clipboard", title: "Watchlists", detail: "Sentinel & local lists", bold: false, tint: .teal, count: nil)
                }
                RouteRow(route: HomeDestination.intel, path: path) {
                    SidebarRow(symbol: "shield.lefthalf.filled.badge.checkmark", title: "Threat Intel", detail: "Feeds, CVEs & watches", bold: false, tint: .indigo, count: nil)
                }
            }

            section("channels", "Channels") {
                ForEach(store.channels) { c in
                    let unread = store.unreadCount(for: c)
                    RouteRow(route: AppRoute.channel(c.name), path: path) {
                        SidebarRow(symbol: "number", title: c.name, detail: nil, bold: unread > 0, tint: nil, count: unread > 0 ? unread : nil)
                    }
                    .swipeActions(edge: .trailing) {
                        if unread > 0, let last = c.lastSeq.flatMap(Int64.init) {
                            Button("Read") {
                                ReadState.shared.markRead(c.name, seq: last)
                            }
                            .tint(.blue)
                        }
                    }
                }
            }

            section("incidents", "Incidents") {
                ForEach(store.queue.prefix(8)) { r in
                    RouteRow(route: AppRoute.incident(r.id), path: path) {
                        SidebarRow(symbol: Severity(r.severity).symbol, title: r.displayName, detail: "INC \(r.graphId)", bold: r.needsHuman,
                                   tint: Severity(r.severity).color, count: nil)
                    }
                }
                RouteRow(route: HomeDestination.queue, path: path) {
                    Label("All incidents", systemImage: "list.bullet").foregroundStyle(.secondary)
                }
            }

            if !store.participants.isEmpty {
                section("people", "Agents and people") {
                    ForEach(store.participants) { p in
                        Button {
                            selectedParticipant = p
                        } label: {
                            HStack(spacing: 10) {
                                Avatar(name: p.displayName, handle: p.handle, kind: p.kind, size: 24)
                                Text(p.displayName).foregroundStyle(.primary).lineLimit(1)
                                if p.kind == "agent" { AppBadge(text: "AGENT") }
                                Spacer()
                                if let seen = p.lastSeenAt, seen.timeIntervalSinceNow > -600 {
                                    Text("active").font(.caption).foregroundStyle(.green)
                                }
                            }
                            .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                        .accessibilityElement(children: .combine)
                        .accessibilityHint("View profile and recent messages")
                    }
                }
            }
        }
        .listStyle(.plain)
        .refreshable { await store.refresh() }
        .navigationTitle(session.webURL?.host()?.components(separatedBy: ".").first?.capitalized ?? "Blueboard")
        .navigationBarTitleDisplayMode(.large)
        .toolbar {
            if store.unreadChannels > 0 {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Mark Read") {
                        ReadState.shared.markAllRead(store.channels)
                    }
                    .font(.subheadline)
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button { router.tab = .you } label: { Avatar(name: store.me.displayName, handle: store.me.handle, size: 30) }
                    .accessibilityLabel("You")
            }
        }
        .sheet(isPresented: $jumpTo) { JumpToView() }
        .sheet(item: $selectedParticipant) { p in ParticipantProfileSheet(participant: p) }
    }

    private var collapsed: Set<String> { Set(collapsedRaw.split(separator: ",").map(String.init)) }

    @ViewBuilder
    private func section<Content: View>(_ id: String, _ title: LocalizedStringKey, @ViewBuilder content: () -> Content) -> some View {
        let isCollapsed = collapsed.contains(id)
        Section {
            if !isCollapsed { content() }
        } header: {
            Button {
                var c = collapsed
                if isCollapsed { c.remove(id) } else { c.insert(id) }
                collapsedRaw = c.sorted().joined(separator: ",")
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.down")
                        .font(.caption.weight(.bold))
                        .rotationEffect(.degrees(isCollapsed ? -90 : 0))
                    Text(title).font(.subheadline.weight(.semibold))
                    Spacer()
                }
                .foregroundStyle(.secondary)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .textCase(nil)
            .accessibilityValue(isCollapsed ? Text("Collapsed") : Text("Expanded"))
        }
    }
}

enum HomeDestination: Hashable { case queue, threads, claims, intel, playbooks, schedules, watchlists }

/// One sidebar row: icon, name (bold when unread), optional detail, optional count pill.
struct SidebarRow: View {
    let symbol: String
    let title: String
    let detail: String?
    let bold: Bool
    let tint: Color?
    let count: Int?

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: symbol)
                .font(.body)
                .foregroundStyle(tint ?? (bold ? .primary : .secondary))
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 0) {
                Text(title)
                    .font(.body.weight(bold ? .semibold : .regular))
                    .foregroundStyle(bold ? .primary : .secondary)
                    .lineLimit(1)
                if let detail { Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(1) }
            }
            Spacer(minLength: 4)
            if let count, count > 0 {
                Text("\(count)")
                    .font(.caption.weight(.bold).monospacedDigit())
                    .foregroundStyle(.white)
                    .padding(.horizontal, 7)
                    .frame(minWidth: 22, minHeight: 20)
                    .background(.tint, in: .capsule)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityValue(bold ? Text("Unread") : Text(""))
    }
}

/// Slack's quick-access tiles under the search: Threads, Claims ("Later"), Approvals, Mentions, Queue, Intel.
struct QuickTiles: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                tile("Threads", "bubble.left.and.bubble.right", store.myThreads.count, alert: false) {
                    router.homePath.append(HomeDestination.threads)
                }
                tile("Claims", "hand.raised", store.myClaims.count, alert: false) {
                    router.homePath.append(HomeDestination.claims)
                }
                tile("Approvals", "checkmark.shield", store.actionableApprovals.count, alert: true) {
                    router.tab = .approvals
                }
                tile("Mentions", "at", store.unreadMentions, alert: true) {
                    router.tab = .activity
                }
                tile("Intel", "shield.lefthalf.filled.badge.checkmark", 0, alert: false) {
                    router.homePath.append(HomeDestination.intel)
                }
                tile("Playbooks", "book.pages", 0, alert: false) {
                    router.homePath.append(HomeDestination.playbooks)
                }
                tile("Schedules", "calendar.badge.clock", 0, alert: false) {
                    router.homePath.append(HomeDestination.schedules)
                }
                tile("Watchlists", "list.bullet.clipboard", 0, alert: false) {
                    router.homePath.append(HomeDestination.watchlists)
                }
                tile("Queue", "list.bullet.rectangle.portrait", store.needsHuman.count, alert: true) {
                    router.homePath.append(HomeDestination.queue)
                }
            }
        }
    }

    private func tile(_ title: LocalizedStringKey, _ symbol: String, _ count: Int, alert: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: symbol).font(.title3).foregroundStyle(.tint)
                    Spacer()
                    if count > 0 {
                        Text("\(count)").font(.caption.weight(.bold).monospacedDigit()).foregroundStyle(.white)
                            .padding(.horizontal, 6).frame(minWidth: 20, minHeight: 18)
                            .background(alert ? AnyShapeStyle(.red) : AnyShapeStyle(.tint), in: .capsule)
                    }
                }
                Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
            }
            .padding(12)
            .frame(width: 118, alignment: .leading)
            .background(.fill.quaternary, in: .rect(cornerRadius: 12))
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityValue(count > 0 ? Text("\(count)") : Text(""))
    }
}

/// Slack's "Jump to…": search channels, incidents, people/agents, messages, and direct Threat Intel lookups.
struct JumpToView: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(\.dismiss) private var dismiss
    @State private var q = ""
    @State private var messageHits: [Message] = []
    @State private var searchingMessages = false
    @State private var selectedParticipant: Participant?

    private var trimmed: String { q.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var detectedIntelKind: IOCKind? {
        guard !trimmed.isEmpty, let k = IOCParser.detectKind(trimmed) else { return nil }
        return [.cve, .ip, .domain, .url, .sha256, .sha1, .md5].contains(k) ? k : nil
    }

    var body: some View {
        NavigationStack {
            List {
                if let kind = detectedIntelKind {
                    let clean = IOCParser.normaliseValue(trimmed, kind: kind)
                    Section("Threat Intel") {
                        Button {
                            dismiss()
                            router.inspectingIntelKey = clean
                        } label: {
                            Label {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Look up \(clean)").fontWeight(.semibold)
                                    Text("Check \(kind.label) across Threat Intel sources").font(.caption).foregroundStyle(.secondary)
                                }
                            } icon: {
                                Image(systemName: "magnifyingglass.circle.fill").foregroundStyle(.tint)
                            }
                        }
                    }
                }

                let channels = store.channels.filter { trimmed.isEmpty || $0.name.localizedCaseInsensitiveContains(trimmed) }
                if !channels.isEmpty {
                    Section("Channels") {
                        ForEach(channels) { c in
                            Button { go(.channel(c.name)) } label: { Label(c.name, systemImage: "number") }
                        }
                    }
                }

                let people = store.participants.filter {
                    trimmed.isEmpty || $0.displayName.localizedCaseInsensitiveContains(trimmed) || $0.handle.localizedCaseInsensitiveContains(trimmed)
                }
                if !people.isEmpty && !trimmed.isEmpty {
                    Section("Agents and people") {
                        ForEach(people.prefix(8)) { p in
                            Button { selectedParticipant = p } label: {
                                HStack(spacing: 10) {
                                    Avatar(name: p.displayName, handle: p.handle, kind: p.kind, size: 24)
                                    Text(p.displayName)
                                    Text("@\(p.handle)").font(.caption).foregroundStyle(.secondary)
                                    if p.kind == "agent" { AppBadge(text: "AGENT") }
                                }
                            }
                        }
                    }
                }

                let incidents = store.queue.filter { trimmed.isEmpty || $0.displayName.localizedCaseInsensitiveContains(trimmed) || $0.graphId.contains(trimmed) }
                if !incidents.isEmpty {
                    Section("Incidents") {
                        ForEach(incidents.prefix(15)) { r in
                            Button { go(.incident(r.id)) } label: {
                                Label { Text(r.displayName).lineLimit(1) } icon: { Image(systemName: Severity(r.severity).symbol).foregroundStyle(Severity(r.severity).color) }
                            }
                        }
                    }
                }

                if !trimmed.isEmpty {
                    Section("Messages") {
                        if searchingMessages && messageHits.isEmpty {
                            HStack { Spacer(); ProgressView(); Spacer() }
                        } else if messageHits.isEmpty {
                            Text("No messages matched \"\(trimmed)\".")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(messageHits.prefix(10)) { m in
                                Button { go(.thread(m.parentId ?? m.id)) } label: {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack {
                                            Text(m.author.displayName).font(.caption.weight(.semibold))
                                            Text("#\(m.channel)").font(.caption).foregroundStyle(.secondary)
                                            Spacer()
                                            Text(m.createdAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                                .font(.caption).foregroundStyle(.secondary)
                                        }
                                        Text(ActivityView.plain(m.snippet ?? m.body))
                                            .font(.subheadline)
                                            .lineLimit(2)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .foregroundStyle(.primary)
            .searchable(text: $q, placement: .navigationBarDrawer(displayMode: .always), prompt: "Channels, incidents, people, CVEs, messages")
            .navigationTitle("Jump to")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .sheet(item: $selectedParticipant) { p in ParticipantProfileSheet(participant: p) }
            .task(id: trimmed) {
                guard trimmed.count >= 2 else { messageHits = []; return }
                try? await Task.sleep(for: .milliseconds(300))
                guard !Task.isCancelled else { return }
                searchingMessages = true
                messageHits = (try? await store.api.search(trimmed, limit: 10).hits) ?? []
                searchingMessages = false
            }
        }
        .presentationDetents([.large])
    }

    private func go(_ r: AppRoute) {
        dismiss()
        router.tab = .home
        router.homePath = NavigationPath([r])
    }
}

/// Slack's APP chip, used for AGENT and SYSTEM.
struct AppBadge: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 4)
            .padding(.vertical, 1)
            .background(.fill.secondary, in: .rect(cornerRadius: 3))
            .accessibilityLabel(text.lowercased())
    }
}

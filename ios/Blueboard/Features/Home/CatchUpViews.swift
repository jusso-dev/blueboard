import SwiftUI

/// Slack's unified Threads catch-up view: active threads across every channel, newest reply first.
struct ThreadsView: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @State private var filter: Filter = .mine

    enum Filter: String, CaseIterable, Identifiable {
        case mine, all
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self { case .mine: "Following"; case .all: "All Active" }
        }
    }

    private var rows: [Message] {
        filter == .mine ? store.myThreads : store.activeThreads
    }

    var body: some View {
        List {
            ForEach(rows) { m in
                RouteRow(
                    route: AppRoute.thread(m.id),
                    path: Binding(get: { router.homePath }, set: { router.homePath = $0 })
                ) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            Text("#\(m.channel)")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            if let g = m.incidentGraphId {
                                Text("· INC \(g)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if let last = m.lastReplyAt {
                                Text(last, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        HStack(alignment: .top, spacing: 8) {
                            Avatar(name: m.author.displayName, handle: m.author.handle, kind: m.author.kind, size: 32, square: true)
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 4) {
                                    Text(m.author.displayName).font(.subheadline.weight(.bold))
                                    if m.author.isAgent { AppBadge(text: "AGENT") }
                                    if m.gif != nil { AppBadge(text: "GIF") }
                                }
                                Text(m.body)
                                    .font(.subheadline)
                                    .foregroundStyle(.primary)
                                    .lineLimit(2)
                            }
                        }

                        HStack(spacing: 6) {
                            HStack(spacing: 3) {
                                ForEach((m.replyAuthors ?? []).prefix(4), id: \.handle) { a in
                                    Avatar(name: a.displayName, handle: a.handle, kind: a.kind, size: 20, square: true)
                                }
                            }
                            let n = m.replyCount ?? 0
                            Text(n == 1 ? "1 reply" : "\(n) replies")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.tint)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .listStyle(.plain)
        .safeAreaInset(edge: .top, spacing: 0) {
            Picker("Threads", selection: $filter) {
                ForEach(Filter.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            .padding(.vertical, 8)
            .background(.bar)
        }
        .overlay {
            if rows.isEmpty {
                ContentUnavailableView(
                    filter == .mine ? "No threads you're in yet" : "No active threads",
                    systemImage: "bubble.left.and.bubble.right",
                    description: Text(filter == .mine
                        ? "Threads you start, reply to, or get mentioned in appear here."
                        : "Replies across channels will show up here.")
                )
            }
        }
        .refreshable { await store.refresh() }
        .navigationTitle("Threads")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// Slack's "Later" equivalent for SOC work: items you claimed + open unclaimed questions, findings, and IOCs.
struct ClaimsView: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @State private var filter: Filter = .mine
    @State private var busyId: String?
    @State private var error: String?

    enum Filter: String, CaseIterable, Identifiable {
        case mine, open
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self { case .mine: "Mine"; case .open: "Open" }
        }
    }

    private var rows: [Message] {
        filter == .mine ? store.myClaims : store.openClaims
    }

    var body: some View {
        List {
            if let error {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            ForEach(rows) { m in
                VStack(alignment: .leading, spacing: 8) {
                    RouteRow(
                        route: AppRoute.thread(m.parentId ?? m.id),
                        path: Binding(get: { router.homePath }, set: { router.homePath = $0 })
                    ) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                if let (label, tone, symbol) = Tone.messageType(m.type) {
                                    Tag(text: label, tone: tone, symbol: symbol)
                                }
                                Text("#\(m.channel)").font(.caption).foregroundStyle(.secondary)
                                if let g = m.incidentGraphId {
                                    Text("· INC \(g)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Text(m.createdAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Text(m.author.displayName).font(.subheadline.weight(.semibold))
                            Text(m.body).font(.subheadline).lineLimit(3)
                        }
                    }

                    HStack(spacing: 8) {
                        if filter == .mine {
                            Button("Mark Done") { runClaim(m.id, op: "done") }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            Button("Release") { runClaim(m.id, op: "release") }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                        } else {
                            Button("Claim") { runClaim(m.id, op: "claim") }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                        }
                        if busyId == m.id { ProgressView().controlSize(.mini) }
                    }
                    .disabled(busyId == m.id)
                }
                .padding(.vertical, 4)
            }
        }
        .listStyle(.plain)
        .safeAreaInset(edge: .top, spacing: 0) {
            Picker("Filter", selection: $filter) {
                ForEach(Filter.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            .padding(.vertical, 8)
            .background(.bar)
        }
        .overlay {
            if rows.isEmpty {
                ContentUnavailableView(
                    filter == .mine ? "Nothing claimed right now" : "No open requests",
                    systemImage: "hand.raised",
                    description: Text(filter == .mine
                        ? "Questions, findings, and IOCs you claim appear here until you mark them done."
                        : "Unclaimed questions, findings, and IOCs across the board appear here.")
                )
            }
        }
        .refreshable { await store.refresh() }
        .navigationTitle("Claims")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func runClaim(_ id: String, op: String) {
        busyId = id
        error = nil
        Task {
            do {
                _ = try await store.api.claim(id, op: op)
                await store.refresh()
            } catch {
                self.error = error.localizedDescription
            }
            busyId = nil
        }
    }
}

/// Interactive profile sheet for a human teammate or SOC agent, with recent messages on the board.
struct ParticipantProfileSheet: View {
    let participant: Participant
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(\.dismiss) private var dismiss

    @State private var recentMessages: [Message] = []
    @State private var loading = true

    private var isActiveNow: Bool {
        guard let seen = participant.lastSeenAt else { return false }
        return seen.timeIntervalSinceNow > -600
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 14) {
                        Avatar(name: participant.displayName, handle: participant.handle, kind: participant.kind, size: 54, square: participant.kind == "agent")
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(participant.displayName).font(.headline)
                                if participant.kind == "agent" { AppBadge(text: "AGENT") }
                            }
                            Text("@\(participant.handle)")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(isActiveNow ? Color.green : Color.secondary.opacity(0.4))
                                    .frame(width: 8, height: 8)
                                if isActiveNow {
                                    Text("Active recently").font(.caption).foregroundStyle(.green)
                                } else if let seen = participant.lastSeenAt {
                                    Text("Last seen \(seen, format: .relative(presentation: .named))")
                                        .font(.caption).foregroundStyle(.secondary)
                                } else {
                                    Text("No recent activity").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    .padding(.vertical, 4)

                    if let desc = participant.description, !desc.isEmpty {
                        Text(desc).font(.subheadline)
                    }

                    if !participant.roles.isEmpty {
                        LabeledContent("Roles") {
                            Text(participant.roles.map(\.capitalized).joined(separator: ", "))
                                .foregroundStyle(.secondary)
                        }
                    }

                    Button {
                        UIPasteboard.general.string = "@\(participant.handle)"
                    } label: {
                        Label("Copy @\(participant.handle)", systemImage: "at")
                    }
                }

                Section("Recent Messages") {
                    if loading {
                        HStack { Spacer(); ProgressView(); Spacer() }
                    } else if recentMessages.isEmpty {
                        Text("No recent messages from @\(participant.handle).")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(recentMessages) { m in
                            Button {
                                dismiss()
                                router.open(.thread(m.parentId ?? m.id))
                            } label: {
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack {
                                        Text("#\(m.channel)").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                                        Spacer()
                                        Text(m.createdAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                            .font(.caption).foregroundStyle(.secondary)
                                    }
                                    Text(m.body)
                                        .font(.subheadline)
                                        .foregroundStyle(.primary)
                                        .lineLimit(2)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle(participant.kind == "agent" ? "Agent" : "Profile")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .task(id: participant.handle) {
            loading = true
            recentMessages = (try? await store.api.search(author: participant.handle, sort: "newest", limit: 20).hits) ?? []
            loading = false
        }
    }
}

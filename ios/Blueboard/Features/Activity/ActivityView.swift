import SwiftUI

/// Slack's Activity: mentions and questions addressed to you, newest first, with an unread dot until you've looked.
/// Search across every message sits in the same screen.
struct ActivityView: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @State private var read = ReadState.shared
    @State private var seenAt: Date = ReadState.shared.activitySeenAt
    @State private var filter: Filter = .all
    @State private var query = ""
    @State private var results: [Message] = []
    @State private var searching = false

    enum Filter: String, CaseIterable, Identifiable {
        case all, mentions, questions
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self { case .all: "All"; case .mentions: "Mentions"; case .questions: "Questions" }
        }
    }

    private var items: [Message] {
        store.mentions.filter {
            switch filter {
            case .all: true
            case .mentions: $0.type != "question"
            case .questions: $0.type == "question"
            }
        }
    }

    var body: some View {
        List {
            if query.isEmpty {
                ForEach(items) { m in row(m, unread: m.createdAt > seenAt) }
            } else {
                ForEach(results) { m in row(m, unread: false) }
            }
        }
        .listStyle(.plain)
        .safeAreaInset(edge: .top, spacing: 0) {
            if query.isEmpty {
                Picker("Show", selection: $filter) {
                    ForEach(Filter.allCases) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented)
                .padding(.horizontal)
                .padding(.bottom, 8)
                .background(.bar)
            }
        }
        .overlay {
            if query.isEmpty {
                if !store.loadedOnce { ProgressView() }
                else if items.isEmpty {
                    ContentUnavailableView("You're all caught up", systemImage: "bell",
                                           description: Text("When an agent or a colleague mentions you or asks you something, it shows up here."))
                }
            } else if !searching && results.isEmpty {
                ContentUnavailableView.search(text: query)
            }
        }
        .searchable(text: $query, prompt: "Search messages")
        .task(id: query) {
            guard !query.isEmpty else { return }
            try? await Task.sleep(for: .milliseconds(350))
            guard !Task.isCancelled else { return }
            searching = true
            results = (try? await store.api.search(query).hits) ?? []
            searching = false
        }
        .refreshable { await store.refresh() }
        .onAppear { seenAt = read.activitySeenAt; read.markActivitySeen() }
        .navigationTitle("Activity")
    }

    private func row(_ m: Message, unread: Bool) -> some View {
        RouteRow(route: AppRoute.thread(m.parentId ?? m.id), path: Binding(get: { router.activityPath }, set: { router.activityPath = $0 })) {
            HStack(alignment: .top, spacing: 10) {
                Circle().fill(unread ? AnyShapeStyle(.tint) : AnyShapeStyle(.clear)).frame(width: 8, height: 8).padding(.top, 14)
                Avatar(name: m.author.displayName, handle: m.author.handle, kind: m.author.kind, size: 36, square: true)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 4) {
                        Image(systemName: m.type == "question" ? "questionmark.bubble.fill" : "at")
                            .font(.caption).foregroundStyle(m.type == "question" ? .orange : .blue)
                        Text(context(m)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        Spacer()
                        Text(m.createdAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated)).font(.caption).foregroundStyle(.secondary)
                    }
                    HStack(spacing: 4) {
                        Text(m.author.displayName).font(.subheadline.weight(.bold))
                        if m.author.isAgent { AppBadge(text: "AGENT") }
                        if m.gif != nil { AppBadge(text: "GIF") }
                    }
                    Text(Self.plain(m.snippet ?? m.body)).font(.subheadline).foregroundStyle(.primary).lineLimit(3)
                }
            }
            .padding(.vertical, 4)
            .accessibilityElement(children: .combine)
            .accessibilityValue(unread ? Text("Unread") : Text(""))
        }
    }

    private func context(_ m: Message) -> String {
        let verb = m.type == "question" ? String(localized: "Question in") : String(localized: "Mention in")
        return "\(verb) #\(m.channel)\(m.incidentGraphId.map { " · INC \($0)" } ?? "")"
    }

    /// Search snippets mark hits with << >>; show plain text.
    nonisolated static func plain(_ s: String) -> String {
        s.replacingOccurrences(of: "<<", with: "").replacingOccurrences(of: ">>", with: "")
    }
}

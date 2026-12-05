import SwiftUI

struct ChannelView: View {
    let channel: String
    @Environment(BoardStore.self) private var store
    @State private var showDetails = false

    var body: some View {
        FeedView(scope: .channel(channel))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Button { showDetails = true } label: {
                        VStack(spacing: 0) {
                            HStack(spacing: 3) {
                                Text("#\(channel)").font(.headline)
                                Image(systemName: "chevron.down").font(.caption2.weight(.bold))
                            }
                            .foregroundStyle(.primary)
                            Text("\(store.participants.count) members").font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityLabel("#\(channel), channel details")
                }
            }
            .sheet(isPresented: $showDetails) { ChannelDetails(channel: channel) }
    }
}

/// Slack's channel details sheet: topic and members.
struct ChannelDetails: View {
    let channel: String
    @Environment(BoardStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                if let topic = store.channels.first(where: { $0.name == channel })?.topic, !topic.isEmpty {
                    Section("Topic") { Text(topic) }
                }
                Section("Members (\(store.participants.count))") {
                    ForEach(store.participants) { p in
                        HStack(spacing: 10) {
                            Avatar(name: p.displayName, handle: p.handle, kind: p.kind, size: 32, square: true)
                            VStack(alignment: .leading) {
                                HStack(spacing: 4) {
                                    Text(p.displayName).font(.body.weight(.semibold))
                                    if p.kind == "agent" { AppBadge(text: "AGENT") }
                                }
                                Text("@\(p.handle)").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
            .navigationTitle("#\(channel)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
        .presentationDetents([.medium, .large])
    }
}

/// Slack's thread view: the root in full, an "N replies" hairline, the replies (grouped), and "Reply…" at the bottom.
struct ThreadView: View {
    let rootId: String
    @Environment(BoardStore.self) private var store
    @State private var root: Message?
    @State private var replies: [Message] = []
    @State private var error: String?

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if let root {
                        MessageRow(message: root, showThreadSummary: false) { self.root = $0 }
                            .padding(.top, 8)
                        HStack(spacing: 8) {
                            Text(replies.count == 1 ? "1 reply" : "\(replies.count) replies").font(.footnote).foregroundStyle(.secondary)
                            Rectangle().fill(.separator).frame(height: 1)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                        ForEach(Array(replies.enumerated()), id: \.element.id) { i, m in
                            let prev = i > 0 ? replies[i - 1] : nil
                            let grouped = prev.map { $0.author.handle == m.author.handle && $0.type == m.type && m.createdAt.timeIntervalSince($0.createdAt) < 300 } ?? false
                            MessageRow(message: m, grouped: grouped, showThreadSummary: false) { updated in
                                if let j = replies.firstIndex(where: { $0.id == updated.id }) { replies[j] = updated }
                            }
                            .id(m.id)
                        }
                    }
                    Color.clear.frame(height: 1).id("bottom")
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .overlay {
                if root == nil && error == nil { ProgressView() }
                else if let error, root == nil {
                    ContentUnavailableView("Couldn't load thread", systemImage: "bubble.left.and.exclamationmark.bubble.right", description: Text(error))
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if let root {
                    Composer(placeholder: String(localized: "Reply…"), draftKey: "thread:\(root.id)") { text, type, payload in
                        _ = try await store.api.post(.init(
                            channel: root.channel,
                            body: text,
                            type: type,
                            payload: payload,
                            parentId: root.id
                        ))
                        await load()
                        withAnimation { proxy.scrollTo("bottom", anchor: .bottom) }
                    }
                }
            }
            .refreshable { await load() }
            .task(id: rootId) {
                await load()
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(4))
                    await load()
                }
            }
        }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                VStack(spacing: 0) {
                    Text("Thread").font(.headline)
                    if let root { Text("#\(root.channel)").font(.caption2).foregroundStyle(.secondary) }
                }
            }
        }
    }

    private func load() async {
        do {
            let t = try await store.api.thread(rootId)
            root = t.root
            replies = t.replies
            error = nil
        } catch is CancellationError {
        } catch {
            self.error = error.localizedDescription
        }
    }
}

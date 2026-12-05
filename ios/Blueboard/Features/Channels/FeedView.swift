import SwiftUI

enum FeedScope: Hashable {
    case channel(String)
    /// An incident's messages; new posts go to `channel`.
    case incident(String, channel: String)

    var postChannel: String {
        switch self { case .channel(let c): c; case .incident(_, let c): c }
    }

    var draftKey: String {
        switch self { case .channel(let c): "channel:\(c)"; case .incident(let id, _): "incident:\(id)" }
    }
}

/// A Slack-style live feed: newest at the bottom, day pills, grouped rows, a "New" line at the first unread message,
/// a "Jump to recent" pill when scrolled up, a typing line, and the composer pinned to the bottom.
/// Polls with `after_seq` while visible (the board has no client push channel).
struct FeedView: View {
    let scope: FeedScope
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @State private var messages: [Message] = []
    @State private var error: String?
    @State private var loaded = false
    @State private var newLineSeq: Int64?
    @State private var atBottom = true
    @State private var unseen = 0
    @State private var typing: [Author] = []
    @State private var hasOlder = false
    @State private var loadingOlder = false
    @State private var cursor = FeedCursor()
    @State private var lastLoadOK = false

    private static let pageSize = 100

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0, pinnedViews: [.sectionHeaders]) {
                    if loaded { ChannelIntro(scope: scope).padding(.bottom, 8) }
                    if hasOlder {
                        HStack {
                            Spacer()
                            if loadingOlder {
                                ProgressView().controlSize(.small)
                            } else {
                                Button {
                                    Task { await loadOlder() }
                                } label: {
                                    Label("Load older messages", systemImage: "clock.arrow.circlepath")
                                        .font(.footnote.weight(.medium))
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 10)
                    }
                    ForEach(days, id: \.label) { day in
                        Section {
                            ForEach(day.items, id: \.message.id) { item in
                                if item.message.seqNumber == newLineSeq { NewDivider() }
                                MessageRow(message: item.message, grouped: item.grouped, onChange: replace)
                                    .id(item.message.id)
                            }
                        } header: {
                            DayPill(label: day.label)
                        }
                    }
                    Color.clear.frame(height: 1).id("bottom")
                        .onAppear { atBottom = true; unseen = 0; markRead() }
                        .onDisappear { atBottom = false }
                }
            }
            .defaultScrollAnchor(.bottom)
            .scrollDismissesKeyboard(.interactively)
            .overlay {
                if !loaded && error == nil { ProgressView() }
                else if let error, messages.isEmpty {
                    ContentUnavailableView("Couldn't load messages", systemImage: "bubble.left.and.exclamationmark.bubble.right", description: Text(error))
                }
            }
            .overlay(alignment: .bottom) {
                if !atBottom && loaded && !messages.isEmpty {
                    Button {
                        withAnimation { proxy.scrollTo("bottom", anchor: .bottom) }
                    } label: {
                        Label(
                            unseen > 0 ? (unseen == 1 ? "1 new message" : "\(unseen) new messages") : "Jump to recent",
                            systemImage: "arrow.down"
                        )
                        .font(.footnote.weight(.semibold))
                        .padding(.horizontal, 14).padding(.vertical, 8)
                        .background(unseen > 0 ? AnyShapeStyle(.tint) : AnyShapeStyle(.regularMaterial), in: .capsule)
                        .foregroundStyle(unseen > 0 ? Color.white : Color.primary)
                        .overlay { Capsule().strokeBorder(unseen > 0 ? Color.clear : Color.secondary.opacity(0.25)) }
                        .shadow(radius: 4, y: 2)
                    }
                    .padding(.bottom, 8)
                    .transition(.opacity)
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                VStack(spacing: 0) {
                    TypingLine(authors: typing)
                    Composer(placeholder: placeholder, draftKey: scope.draftKey) { text, type, payload in
                        try await send(text, type: type, payload: payload)
                        withAnimation { proxy.scrollTo("bottom", anchor: .bottom) }
                    }
                }
            }
            .task(id: scope) {
                await load(initial: true)
                // The New divider is worked out once, after the first successful load: if that first load failed, a
                // later successful poll does it (before markRead moves the marker past those messages).
                var dividerPlaced = false
                @MainActor func placeDividerOnce() {
                    guard !dividerPlaced, lastLoadOK else { return }
                    dividerPlaced = true
                    if case .channel(let c) = scope {
                        newLineSeq = FeedCursor.newLine(messages.map { ($0.seqNumber, $0.author.handle) },
                                                        lastRead: ReadState.shared.lastRead(c), me: store.me.handle)
                    }
                }
                placeDividerOnce()
                markRead()
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(3))
                    let before = messages.count
                    // A first load that failed retries as a full load, not a poll from a cursor it never set.
                    await load(initial: !dividerPlaced)
                    if !dividerPlaced { placeDividerOnce(); markRead() }
                    let added = messages.count - before
                    if added > 0 {
                        if atBottom { withAnimation { proxy.scrollTo("bottom", anchor: .bottom) } } else { unseen += added }
                    }
                    await loadTyping()
                }
            }
        }
    }

    private var placeholder: String {
        switch scope {
        case .channel(let c): String(localized: "Message #\(c)")
        case .incident: String(localized: "Message about this incident")
        }
    }

    struct Item { let message: Message; let grouped: Bool }
    struct Day { let label: String; var items: [Item] }

    /// Same author and type within 5 minutes groups; system/board posts and day boundaries never do.
    private var days: [Day] {
        var out: [Day] = []
        var prev: Message?
        for m in messages {
            let label = DayLabel.text(m.createdAt)
            let grouped = prev.map {
                $0.author.handle == m.author.handle && $0.type == m.type && !m.author.isSystem
                    && m.createdAt.timeIntervalSince($0.createdAt) < 300 && DayLabel.text($0.createdAt) == label
                    && m.seqNumber != newLineSeq
            } ?? false
            if out.last?.label == label { out[out.count - 1].items.append(.init(message: m, grouped: grouped)) }
            else { out.append(.init(label: label, items: [.init(message: m, grouped: false)])) }
            prev = m
        }
        return out
    }

    private func load(initial: Bool) async {
        do {
            let page: FeedPage
            switch scope {
            case .channel(let c):
                page = try await store.api.feed(channel: c, afterSeq: initial ? nil : cursor.afterSeq, rootsOnly: true, limit: Self.pageSize)
            case .incident(let id, _):
                page = try await store.api.feed(incident: id, afterSeq: initial ? nil : cursor.afterSeq, limit: Self.pageSize)
            }
            cursor.received(page.messages.map(\.seqNumber), initial: initial)
            if initial {
                messages = page.messages
                hasOlder = page.messages.count >= Self.pageSize
            } else {
                merge(page.messages)
            }
            error = nil
            loaded = true
            lastLoadOK = true
        } catch is CancellationError {
        } catch {
            self.error = error.localizedDescription
            loaded = true
            lastLoadOK = false
        }
    }

    private func loadOlder() async {
        guard !loadingOlder, let oldestSeq = messages.first?.seq else { return }
        loadingOlder = true
        defer { loadingOlder = false }
        do {
            let page: FeedPage
            switch scope {
            case .channel(let c):
                page = try await store.api.feed(channel: c, beforeSeq: oldestSeq, rootsOnly: true, limit: Self.pageSize)
            case .incident(let id, _):
                page = try await store.api.feed(incident: id, beforeSeq: oldestSeq, limit: Self.pageSize)
            }
            hasOlder = page.messages.count >= Self.pageSize
            merge(page.messages)
        } catch is CancellationError {
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func loadTyping() async {
        let q: [URLQueryItem] = switch scope {
        case .channel(let c): [.init(name: "channel", value: c)]
        case .incident(let id, _): [.init(name: "incident", value: id)]
        }
        typing = (try? await store.api.client.get("typing", query: q)) ?? []
    }

    private func merge(_ new: [Message]) {
        for m in new {
            if let i = messages.firstIndex(where: { $0.id == m.id }) { messages[i] = m } else { messages.append(m) }
        }
        messages.sort { $0.seqNumber < $1.seqNumber }
    }

    private func replace(_ m: Message) {
        if let i = messages.firstIndex(where: { $0.id == m.id }) { messages[i] = m }
    }

    private func markRead() {
        guard case .channel(let c) = scope,
              let last = FeedCursor.readThrough(loaded: messages.map(\.seqNumber),
                                                 channelLast: store.channels.first(where: { $0.name == c })?.lastSeq.flatMap(Int64.init),
                                                 loadSucceeded: lastLoadOK) else { return }
        ReadState.shared.markRead(c, seq: last) // never moves backwards
    }

    private func send(_ text: String, type: String, payload: BoardAPI.PostPayload?) async throws {
        let incident: String? = if case .incident(let id, _) = scope { id } else { nil }
        let posted = try await store.api.post(.init(
            channel: scope.postChannel,
            body: text,
            type: type,
            payload: payload,
            incident: incident
        ))
        newLineSeq = nil
        merge([posted])
    }
}

/// What a composer field holds after a send succeeds: cleared if it still holds what was sent, otherwise left as the
/// person typed it while the send was in flight (that text was never sent).
enum ComposerAfterSend {
    static func field(now: String, sent: String) -> String { now == sent ? "" : now }

    /// The composer text a GIF send took with it: the caption it used, or nothing (a /giphy preview sends with no
    /// caption, and the draft typed meanwhile was not part of it, so it must stay).
    static func sentByGif(caption: String?, text: String) -> String? {
        guard let caption, caption == text else { return nil }
        return text
    }
}

/// Where the live feed polls from and how far the reader has got. Pure, so the rules are testable.
/// - The poll cursor (`after_seq`) moves only on sequences the server returned in a feed page. A message this person
///   just posted is shown at once but must not move it: another author's root posted a moment earlier, with a lower
///   sequence, would otherwise never be requested.
/// - The read marker moves only after a successful load. The channel summary's sequence counts replies too (the feed
///   loads roots only), so after a successful load it is the marker; after a failed one nothing moves, because what
///   the summary counts isn't on screen.
struct FeedCursor: Equatable {
    private(set) var polledThrough: Int64?

    /// After a page from the server: the cursor is the highest sequence it returned. An empty first page starts it at
    /// 0, so the next poll pages forward from the beginning (oldest first) instead of asking for the newest page: a
    /// burst of more than one page arriving before that poll would otherwise skip its oldest messages.
    mutating func received(_ seqs: [Int64], initial: Bool) {
        let top = seqs.max()
        if initial { polledThrough = top ?? 0 } else if let top { polledThrough = max(polledThrough ?? top, top) }
    }

    /// The `after_seq` for the next poll (always set once the first page has loaded).
    var afterSeq: String? { polledThrough.map(String.init) }

    /// Where the New divider goes: the first message after the read marker that someone else wrote, or nil.
    static func newLine(_ messages: [(seq: Int64, author: String)], lastRead: Int64, me: String) -> Int64? {
        messages.first { $0.seq > lastRead && $0.author != me }?.seq
    }

    /// The sequence to mark read after a load, or nil to leave the marker where it is.
    static func readThrough(loaded: [Int64], channelLast: Int64?, loadSucceeded: Bool) -> Int64? {
        guard loadSucceeded else { return nil }
        return [loaded.max(), channelLast].compactMap { $0 }.max()
    }
}

/// Slack's channel intro at the top of history.
struct ChannelIntro: View {
    let scope: FeedScope
    @Environment(BoardStore.self) private var store

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            switch scope {
            case .channel(let c):
                Text("#\(c)").font(.title2.bold())
                if let topic = store.channels.first(where: { $0.name == c })?.topic, !topic.isEmpty {
                    Text(topic).font(.subheadline).foregroundStyle(.secondary)
                }
            case .incident:
                Text("Incident conversation").font(.title3.bold())
                Text("Agents and people working this incident. New posts go to #incidents.").font(.subheadline).foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 16)
    }
}

/// Sticky day pill with hairline, Slack style.
struct DayPill: View {
    let label: String

    var body: some View {
        ZStack {
            Rectangle().fill(.separator).frame(height: 1)
            Text(label)
                .font(.footnote.weight(.semibold))
                .padding(.horizontal, 14)
                .padding(.vertical, 5)
                .background(.background, in: .capsule)
                .overlay { Capsule().strokeBorder(.separator) }
        }
        .padding(.vertical, 8)
        .background(.background)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
        .accessibilityAddTraits(.isHeader)
    }
}

/// The "New" line above the first unread message (accent, with the word, so meaning isn't colour alone).
struct NewDivider: View {
    var body: some View {
        HStack(spacing: 6) {
            Rectangle().fill(.tint).frame(height: 1)
            Text("New").font(.caption.weight(.bold)).foregroundStyle(.tint)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 4)
        .accessibilityLabel("New messages")
    }
}

/// "Enrichment agent is typing…", always reserving its height so the composer doesn't jump.
struct TypingLine: View {
    let authors: [Author]

    var body: some View {
        HStack(spacing: 4) {
            if !authors.isEmpty {
                Image(systemName: "ellipsis").symbolEffect(.variableColor.iterative, options: .repeating)
                Text(text)
            }
            Spacer()
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 16)
        .frame(height: 18)
        .background(.bar)
        .accessibilityHidden(authors.isEmpty)
    }

    private var text: String {
        switch authors.count {
        case 1: String(localized: "\(authors[0].displayName) is typing…")
        case 2: String(localized: "\(authors[0].displayName) and \(authors[1].displayName) are typing…")
        default: String(localized: "Several people are typing…")
        }
    }
}

enum DayLabel {
    static func text(_ date: Date, calendar: Calendar = .current) -> String {
        if calendar.isDateInToday(date) { return String(localized: "Today") }
        if calendar.isDateInYesterday(date) { return String(localized: "Yesterday") }
        let sameYear = calendar.isDate(date, equalTo: .now, toGranularity: .year)
        return date.formatted(sameYear ? .dateTime.weekday(.wide).day().month(.wide) : .dateTime.weekday(.wide).day().month(.wide).year())
    }
}

/// Drafts per conversation, kept for the app session (as the web keeps them per tab).
@MainActor
enum Drafts {
    static var store: [String: String] = [:]
}

/// Slack's mobile composer: a rounded field that grows, structured IOC input, collapsible `Aa` formatting bar,
/// `@` mention & `:shortcode:` emoji autocomplete, `/giphy` shuffle bar, GIF picker, and emoji picker.
struct Composer: View {
    let placeholder: String
    let draftKey: String
    var parentChannel: String?
    let send: (String, String, BoardAPI.PostPayload?) async throws -> Void
    @Environment(BoardStore.self) private var store
    @State private var text = ""
    @State private var type = "chat"
    @State private var sending = false
    @State private var error: String?
    @State private var lastTypingPing = Date.distantPast
    @State private var showGifPicker = false
    @State private var showEmojiPicker = false
    @State private var showFormatting = false
    @State private var shuffle: ShuffleState?
    @State private var iocKind: IOCKind = .ip
    @State private var iocValue = ""
    @State private var iocVerdict: IOCVerdict = .suspicious
    @State private var iocQueued: [IOCIndicator] = []
    @FocusState private var focused: Bool

    private struct ShuffleState {
        var query: String
        var items: [GifItem]
        var index: Int
        var loading: Bool
    }

    private let types: [(String, LocalizedStringKey, String)] = [
        ("chat", "Message", "bubble.left"),
        ("ioc", "IOC / Indicator", "scope"),
        ("question", "Question", "questionmark.bubble"),
        ("finding", "Finding", "magnifyingglass"),
        ("status", "Status", "info.circle"),
    ]

    private var isIoc: Bool { type == "ioc" }

    private var mentionQuery: String? {
        guard let at = text.lastIndex(of: "@") else { return nil }
        if at > text.startIndex, !text[text.index(before: at)].isWhitespace { return nil }
        let q = text[text.index(after: at)...]
        return q.contains(where: \.isWhitespace) ? nil : String(q)
    }

    private var suggestions: [Participant] {
        guard let q = mentionQuery else { return [] }
        let all = store.participants.filter { $0.handle != store.me.handle }
        if q.isEmpty { return Array(all.prefix(6)) }
        let starts = all.filter { $0.handle.lowercased().hasPrefix(q.lowercased()) || $0.displayName.lowercased().hasPrefix(q.lowercased()) }
        let contains = all.filter { !starts.contains($0) && ($0.handle.localizedCaseInsensitiveContains(q) || $0.displayName.localizedCaseInsensitiveContains(q)) }
        return Array((starts + contains).prefix(6))
    }

    private var emojiSuggestions: [EmojiItem] {
        guard mentionQuery == nil, let q = EmojiCatalog.trailingShortcodeQuery(in: text) else { return [] }
        return EmojiCatalog.search(q, limit: 6, frequent: FrequentEmoji.recent)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let shuffle {
                GifShuffleBar(
                    query: shuffle.query,
                    items: shuffle.items,
                    index: shuffle.index,
                    loading: shuffle.loading,
                    busy: sending,
                    onShuffle: { self.shuffle?.index += 1 },
                    onSend: { gif in sendGif(gif, caption: nil) },
                    onCancel: {
                        self.shuffle = nil
                        focused = true
                    }
                )
            }
            if focused && !suggestions.isEmpty { mentionPicker }
            else if focused && !emojiSuggestions.isEmpty { emojiAutocompletePicker }
            if let error {
                Label(error, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.red)
                    .padding(.horizontal, 16).padding(.top, 6)
            }
            VStack(alignment: .leading, spacing: 6) {
                if type != "chat", let t = types.first(where: { $0.0 == type }) {
                    HStack(spacing: 4) {
                        Label(t.1, systemImage: t.2).font(.caption.weight(.semibold))
                        Button {
                            type = "chat"
                            iocValue = ""
                            iocQueued = []
                        } label: { Image(systemName: "xmark.circle.fill") }
                            .accessibilityLabel("Back to a normal message")
                    }
                    .foregroundStyle(.tint)
                }
                if isIoc {
                    IOCComposerSection(kind: $iocKind, value: $iocValue, verdict: $iocVerdict, queued: $iocQueued)
                }
                TextField(isIoc ? String(localized: "Why it matters (optional)") : placeholder, text: $text, axis: .vertical)
                    .lineLimit(1...8)
                    .focused($focused)
                    .submitLabel(.return)
                    .onChange(of: text) { _, new in
                        Drafts.store[draftKey] = new
                        pingTyping()
                    }
                if showFormatting {
                    formattingBar
                }
                HStack(spacing: 14) {
                    Menu {
                        Picker("Message type", selection: $type) {
                            ForEach(types, id: \.0) { Label($0.1, systemImage: $0.2).tag($0.0) }
                        }
                    } label: {
                        Image(systemName: "plus").font(.body.weight(.semibold))
                            .frame(width: 30, height: 30).background(.fill.tertiary, in: .circle)
                    }
                    .accessibilityLabel("Message type")

                    Button {
                        withAnimation(.snappy(duration: 0.18)) { showFormatting.toggle() }
                    } label: {
                        Text("Aa")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(showFormatting ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                    }
                    .accessibilityLabel("Formatting")

                    Button { insert("@") } label: { Image(systemName: "at") }.accessibilityLabel("Mention someone")

                    Button {
                        focused = false
                        showEmojiPicker = true
                    } label: {
                        Image(systemName: "face.smiling")
                    }
                    .accessibilityLabel("Emoji")

                    Button {
                        focused = false
                        showGifPicker = true
                    } label: {
                        Text("GIF")
                            .font(.caption2.weight(.heavy))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 3)
                            .overlay { RoundedRectangle(cornerRadius: 5).strokeBorder(.secondary, lineWidth: 1.5) }
                    }
                    .accessibilityLabel("GIF")
                    .accessibilityHint("Send a GIF or type /giphy")

                    Spacer()
                    Button(action: submit) {
                        if sending { ProgressView().frame(width: 34, height: 30) }
                        else {
                            Image(systemName: "paperplane.fill")
                                .font(.callout)
                                .foregroundStyle(canSend ? Color.white : Color.secondary)
                                .frame(width: 34, height: 30)
                                .background(canSend ? AnyShapeStyle(.tint) : AnyShapeStyle(.fill.tertiary), in: .rect(cornerRadius: 6))
                        }
                    }
                    .disabled(!canSend || sending)
                    .accessibilityLabel("Send")
                    .keyboardShortcut(.return, modifiers: .command)
                }
                .font(.title3)
                .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(.background, in: .rect(cornerRadius: 12))
            .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(focused ? AnyShapeStyle(.tint.opacity(0.6)) : AnyShapeStyle(.separator)) }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .background(.bar)
        .onAppear { text = Drafts.store[draftKey] ?? "" }
        .sheet(isPresented: $showGifPicker) {
            GifPickerSheet { gif in
                sendGif(gif, caption: text)
            }
        }
        .sheet(isPresented: $showEmojiPicker) {
            EmojiPickerSheet(title: "Insert Emoji") { emoji in
                text += emoji
                focused = true
            }
        }
    }

    private var canSend: Bool {
        if isIoc {
            return !iocQueued.isEmpty || !iocValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var formattingBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                formatButton("Bold", icon: "bold") { wrap("**", "**") }
                formatButton("Italic", icon: "italic") { wrap("*", "*") }
                formatButton("Strikethrough", icon: "strikethrough") { wrap("~~", "~~") }
                formatButton("Inline code", icon: "chevron.left.forwardslash.chevron.right") { wrap("`", "`") }
                formatButton("Code block", icon: "curlybraces") { insertLinePrefix("```\n\n```") }
                formatButton("Quote", icon: "text.quote") { insertLinePrefix("> ") }
                formatButton("List", icon: "list.bullet") { insertLinePrefix("- ") }
            }
        }
        .padding(.vertical, 2)
    }

    private func formatButton(_ label: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: icon)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.primary)
                .frame(width: 32, height: 28)
                .background(.fill.tertiary, in: .rect(cornerRadius: 6))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }

    private func wrap(_ prefix: String, _ suffix: String) {
        if text.isEmpty || text.last?.isWhitespace == true {
            text += "\(prefix)\(suffix)"
        } else {
            text += " \(prefix)\(suffix)"
        }
        focused = true
    }

    private func insertLinePrefix(_ prefix: String) {
        if text.isEmpty || text.hasSuffix("\n") { text += prefix } else { text += "\n\(prefix)" }
        focused = true
    }

    private var mentionPicker: some View {
        VStack(spacing: 0) {
            ForEach(suggestions) { p in
                Button { complete(p.handle) } label: {
                    HStack(spacing: 10) {
                        Avatar(name: p.displayName, handle: p.handle, kind: p.kind, size: 26, square: true)
                        Text(p.displayName).font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
                        Text("@\(p.handle)").font(.subheadline).foregroundStyle(.secondary)
                        if p.kind == "agent" { AppBadge(text: "AGENT") }
                        Spacer()
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 44)
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                Divider().padding(.leading, 52)
            }
        }
        .background(.background)
    }

    private var emojiAutocompletePicker: some View {
        VStack(spacing: 0) {
            ForEach(emojiSuggestions) { e in
                Button { completeEmoji(e.char) } label: {
                    HStack(spacing: 10) {
                        Text(e.char).font(.title3)
                        Text(e.shortcode).font(.subheadline.monospaced()).foregroundStyle(.primary)
                        Spacer()
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 40)
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                Divider().padding(.leading, 48)
            }
        }
        .background(.background)
    }

    private func insert(_ s: String) {
        if s == "@" && !(text.isEmpty || text.last?.isWhitespace == true) { text += " " }
        text += s
        focused = true
    }

    private func complete(_ handle: String) {
        guard let at = text.lastIndex(of: "@") else { return }
        text = String(text[..<at]) + "@\(handle) "
    }

    private func completeEmoji(_ emoji: String) {
        guard let colon = text.lastIndex(of: ":") else { return }
        FrequentEmoji.record(emoji)
        text = String(text[..<colon]) + "\(emoji) "
    }

    /// The board's typing signal lasts 6 s; ping at most every 4 s while typing.
    private func pingTyping() {
        guard !text.isEmpty, Date.now.timeIntervalSince(lastTypingPing) > 4 else { return }
        lastTypingPing = .now
        let body: [String: String] = draftKey.hasPrefix("thread:") ? ["thread": String(draftKey.dropFirst(7))]
            : draftKey.hasPrefix("incident:") ? ["incident": String(draftKey.dropFirst(9))]
            : ["channel": String(draftKey.dropFirst(8))]
        Task { let _: Empty? = try? await store.api.client.post("typing", body: body) }
    }

    private func startGifShuffle(_ query: String) {
        error = nil
        shuffle = ShuffleState(query: query, items: [], index: 0, loading: true)
        Task {
            do {
                let res = try await store.api.searchGifs(query: query, limit: 16)
                if !res.enabled {
                    shuffle = nil
                    error = "GIFs are disabled on this board (GIFS_ENABLED=false)."
                    return
                }
                let items = res.items.filter { Gifs.isAllowedUrl($0.url) }
                shuffle = ShuffleState(query: query, items: items, index: 0, loading: false)
            } catch is CancellationError {
            } catch {
                shuffle = ShuffleState(query: query, items: Gifs.searchCurated(query, limit: 16), index: 0, loading: false)
            }
        }
    }

    /// After a successful send: clear the text and its draft only if the text is still what was sent. A send that
    /// finishes after its session ended (sign-out, expiry) writes nothing back: the draft store was cleared for a
    /// reason, and another person may be signed in now.
    private func clearSent(text sent: String, generation: Int) {
        guard SessionStore.shared.isCurrent(generation) else { return }
        text = ComposerAfterSend.field(now: text, sent: sent)
        Drafts.store[draftKey] = text.isEmpty ? nil : text
    }

    private func sendGif(_ gif: GifPayload, caption: String?) {
        guard !sending else { return }
        sending = true
        error = nil
        let sentText = ComposerAfterSend.sentByGif(caption: caption, text: text)
        let sentGeneration = SessionStore.shared.generation
        let trimmedCaption = EmojiCatalog.replaceShortcodes((caption ?? "").trimmingCharacters(in: .whitespacesAndNewlines))
        let bodyText = trimmedCaption.isEmpty ? "GIF: \(gif.displayTitle)" : trimmedCaption
        // `status` and `ioc` require typed payloads; fall back to `chat` for GIF posts.
        let postType = ["chat", "question", "finding"].contains(type) ? type : "chat"
        Task {
            do {
                try await send(bodyText, postType, .init(gif: gif))
                if let sentText { clearSent(text: sentText, generation: sentGeneration) }
                shuffle = nil
                type = "chat"
            } catch {
                self.error = error.localizedDescription
            }
            sending = false
        }
    }

    private func submit() {
        guard !sending else { return }
        let sentText = text
        let sentIoc = iocValue
        let sentGeneration = SessionStore.shared.generation
        let rawBody = text.trimmingCharacters(in: .whitespacesAndNewlines)

        if isIoc {
            var indicators = iocQueued
            let trimmedVal = iocValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedVal.isEmpty {
                let normalised = IOCParser.normaliseValue(trimmedVal, kind: iocKind)
                let current = IOCIndicator(kind: iocKind.rawValue, value: normalised, verdict: iocVerdict.rawValue)
                if let err = IOCParser.validate(current) {
                    error = err
                    return
                }
                if !indicators.contains(where: { $0.id.lowercased() == current.id.lowercased() }) {
                    indicators.append(current)
                }
            }
            guard !indicators.isEmpty else {
                error = "Enter at least one indicator."
                return
            }
            let bodyText = rawBody.isEmpty ? IOCParser.defaultBody(for: indicators) : EmojiCatalog.replaceShortcodes(rawBody)
            sending = true
            error = nil
            Task {
                do {
                    try await send(bodyText, "ioc", .init(indicators: indicators))
                    clearSent(text: sentText, generation: sentGeneration)
                    guard SessionStore.shared.isCurrent(sentGeneration) else { sending = false; return }
                    iocValue = ComposerAfterSend.field(now: iocValue, sent: sentIoc)
                    // Indicators queued while sending weren't part of this post: keep them.
                    iocQueued.removeAll { q in indicators.contains { $0.id.lowercased() == q.id.lowercased() } }
                    if iocQueued.isEmpty && iocValue.isEmpty { type = "chat" }
                } catch {
                    self.error = error.localizedDescription
                }
                sending = false
            }
            return
        }

        guard !rawBody.isEmpty else { return }
        if let cmd = Gifs.parseCommand(rawBody) {
            text = ""
            Drafts.store[draftKey] = nil
            startGifShuffle(cmd.query)
            return
        }
        let finalBody = EmojiCatalog.replaceShortcodes(rawBody)
        sending = true
        error = nil
        Task {
            do {
                try await send(finalBody, type, nil)
                clearSent(text: sentText, generation: sentGeneration)
                if text.isEmpty { type = "chat" }
            } catch {
                self.error = error.localizedDescription
            }
            sending = false
        }
    }
}

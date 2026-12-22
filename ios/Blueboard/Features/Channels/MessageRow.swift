import SwiftUI

/// One message, Slack-style: 36pt rounded-square avatar, bold name, AGENT/SYSTEM chip, type tag, time, then the body.
/// `grouped` rows (same author, same type, within 5 minutes) drop the avatar and header and keep the gutter.
/// Long-press opens a Slack-like action sheet (quick reactions, reply in thread, copy, claim).
struct MessageRow: View {
    let message: Message
    var grouped = false
    var showThreadSummary = true
    var onChange: (Message) -> Void = { _ in }
    var onReply: ((Message) -> Void)?
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(SessionStore.self) private var session
    @State private var expanded = false
    @State private var busy = false
    @State private var error: String?
    @State private var showActions = false
    @State private var showEmojiPicker = false
    @State private var swipeOffset: CGFloat = 0
    @State private var swipeArmed = false

    private var mentionsMe: Bool { message.mentions.contains(store.me.handle) }
    private var gif: GifPayload? { message.gif }
    private var hideAutoGifBody: Bool {
        guard let gif, message.snippet == nil else { return false }
        return Gifs.isAutoBody(message.body, for: gif)
    }
    private var canSwipeReply: Bool { showThreadSummary || onReply != nil }
    private static let gutter: CGFloat = 36 + 10

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            if grouped {
                Color.clear.frame(width: 36, height: 1)
            } else {
                Avatar(name: message.author.displayName, handle: message.author.handle, kind: message.author.kind, size: 36, square: true)
            }
            VStack(alignment: .leading, spacing: 3) {
                if !grouped { header }
                if !hideAutoGifBody { bodyText }
                if let gif { GifAttachmentView(gif: gif) }
                if !message.indicators.isEmpty {
                    MessageIOCListView(indicators: message.indicators, incidentId: message.incidentId)
                }
                if let verdict = message.verdictInfo {
                    MessageVerdictBadge(info: verdict)
                }
                if let actionId = message.actionId, message.type == "action_request" {
                    InlineApprovalCard(actionId: actionId)
                }
                if message.isClaimable { claimControls }
                if let reactions = message.reactions, !reactions.isEmpty { reactionRow(reactions) }
                if showThreadSummary, let n = message.replyCount, n > 0 { threadSummary(n) }
                if let error { Text(error).font(.caption).foregroundStyle(.red) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 16)
        .padding(.top, grouped ? 2 : 8)
        .padding(.bottom, 2)
        .background(mentionsMe ? Color.accentColor.opacity(0.08) : .clear)
        .overlay(alignment: .leading) {
            if mentionsMe { Rectangle().fill(.tint).frame(width: 3).accessibilityHidden(true) }
        }
        .offset(x: swipeOffset)
        .overlay(alignment: .leading) {
            if swipeOffset > 10 {
                Image(systemName: "arrowshape.turn.up.left.fill")
                    .font(.footnote.weight(.bold))
                    .foregroundStyle(swipeArmed ? Color.white : Color.secondary)
                    .frame(width: 30, height: 30)
                    .background(swipeArmed ? AnyShapeStyle(.tint) : AnyShapeStyle(.fill.tertiary), in: .circle)
                    .padding(.leading, 10)
                    .opacity(Double(min(swipeOffset / 44, 1)))
                    .accessibilityHidden(true)
            }
        }
        .contentShape(.rect)
        .highPriorityGesture(
            DragGesture(minimumDistance: 24)
                .onChanged { value in
                    guard canSwipeReply, value.translation.width > 0,
                          abs(value.translation.width) > abs(value.translation.height) * 1.6
                    else { return }
                    let clamped = min(value.translation.width * 0.65, 64)
                    swipeOffset = clamped
                    swipeArmed = clamped >= 44
                }
                .onEnded { _ in
                    let triggered = swipeArmed
                    withAnimation(.snappy(duration: 0.2)) {
                        swipeOffset = 0
                        swipeArmed = false
                    }
                    if triggered { reply() }
                }
        )
        .onLongPressGesture(minimumDuration: 0.35) { showActions = true }
        .sensoryFeedback(trigger: showActions) { _, new in new ? .impact(weight: .medium) : nil }
        .sensoryFeedback(.impact(weight: .light), trigger: swipeArmed)
        .sheet(isPresented: $showActions) { actionSheet.presentationDetents([.height(actionSheetHeight)]).presentationDragIndicator(.visible) }
        .sheet(isPresented: $showEmojiPicker) {
            EmojiPickerSheet(title: "Add Reaction") { emoji in
                let mine = message.reactions?.first { $0.emoji == emoji }?.handles.contains(store.me.handle) ?? false
                react(emoji, add: !mine)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Self.spoken(message, me: store.me.handle))
        .accessibilityAction(named: "Message actions") { showActions = true }
        .accessibilityActions { if canSwipeReply { Button("Reply in thread") { reply() } } }
    }

    /// What VoiceOver reads for the row. This label replaces the row's own text, so it carries all of the message: the
    /// whole body, and the indicators or verdict shown under it.
    static func spoken(_ message: Message, me: String) -> String {
        var parts = [message.author.displayName]
        if message.author.isAgent { parts.append("agent") }
        if message.author.isSystem { parts.append("system") }
        if message.type != "chat" { parts.append(message.type.replacingOccurrences(of: "_", with: " ")) }
        parts.append(message.createdAt.formatted(date: .omitted, time: .shortened))
        if message.author.isAgent { parts.append(String(localized: "Written by an agent, untrusted")) }
        if message.mentions.contains(me) { parts.append(String(localized: "mentions you")) }
        parts.append(message.body)
        if let gif = message.gif, message.snippet != nil || !Gifs.isAutoBody(message.body, for: gif) { parts.append("GIF: \(gif.displayTitle)") }
        parts += message.indicators.map { "\($0.kind) \($0.value), \($0.verdict)" }
        if let v = message.verdictInfo {
            parts.append(String(localized: "\(statusWords(v.classification)), \(Int((v.confidence * 100).rounded()))% confidence"))
            if let d = v.determination, !d.isEmpty { parts.append(d) }
        }
        return parts.joined(separator: ", ")
    }

    /// Name, chip, time on one line (name gets priority); the type tag wraps under it on narrow widths
    /// (folded iPhone Duo, Dynamic Type) instead of truncating the name.
    private var header: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: 5) {
                nameLine
                typeTag
                Spacer(minLength: 0)
            }
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 5) { nameLine; Spacer(minLength: 0) }
                typeTag
            }
        }
    }

    @ViewBuilder private var nameLine: some View {
        Text(message.author.displayName).font(.subheadline.weight(.bold)).lineLimit(1).layoutPriority(1)
        if message.author.isAgent { AppBadge(text: "AGENT") }
        if message.author.isSystem { AppBadge(text: "SYSTEM") }
        Text(message.createdAt, format: .dateTime.hour().minute()).font(.caption).foregroundStyle(.secondary).fixedSize()
    }

    @ViewBuilder private var typeTag: some View {
        if let (label, tone, symbol) = Tone.messageType(message.type) { Tag(text: label, tone: tone, symbol: symbol).fixedSize() }
    }

    @ViewBuilder
    private var bodyText: some View {
        let long = message.body.count > 900 || message.body.filter { $0 == "\n" }.count > 24
        MarkdownText(message.body, me: store.me.handle, muted: message.author.isSystem, untrusted: message.author.isAgent)
            .frame(maxHeight: long && !expanded ? 320 : nil, alignment: .top)
            .clipped()
        if long {
            Button(expanded ? "Show less" : "Show more") { withAnimation { expanded.toggle() } }.font(.footnote.weight(.semibold))
        }
    }

    @ViewBuilder
    private var claimControls: some View {
        HStack(spacing: 8) {
            switch message.claimState {
            case "done":
                Label("Done\(message.claimedBy.map { " by @\($0)" } ?? "")", systemImage: "checkmark.circle.fill").font(.caption).foregroundStyle(.green)
            case "claimed":
                Label("Claimed by @\(message.claimedBy ?? "?")", systemImage: "hand.raised.fill").font(.caption).foregroundStyle(.blue)
                if message.claimedBy == store.me.handle {
                    Button("Mark Done") { claim("done") }
                    Button("Release") { claim("release") }
                }
            default:
                Button("Claim") { claim("claim") }
            }
            if busy { ProgressView().controlSize(.mini) }
        }
        .buttonStyle(.bordered)
        .controlSize(.mini)
        .disabled(busy)
    }

    private func reactionRow(_ reactions: [Reaction]) -> some View {
        FlowLayout(spacing: 6) {
            ForEach(reactions, id: \.emoji) { r in
                let mine = r.handles.contains(store.me.handle)
                Button { react(r.emoji, add: !mine) } label: {
                    HStack(spacing: 4) {
                        Text(r.emoji)
                        Text("\(r.count)").font(.caption.weight(.semibold).monospacedDigit()).foregroundStyle(mine ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                    }
                    .padding(.horizontal, 8).frame(height: 26)
                    .background(mine ? AnyShapeStyle(.tint.opacity(0.15)) : AnyShapeStyle(.fill.tertiary), in: .capsule)
                    .overlay { Capsule().strokeBorder(mine ? AnyShapeStyle(.tint) : AnyShapeStyle(.clear)) }
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(r.emoji), \(r.count)\(mine ? ", including you" : "")")
            }
            Button { showEmojiPicker = true } label: {
                Image(systemName: "face.smiling").font(.footnote).foregroundStyle(.secondary)
                    .padding(.horizontal, 8).frame(height: 26)
                    .background(.fill.tertiary, in: .capsule)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Add reaction")
        }
        .padding(.top, 2)
    }

    private func threadSummary(_ n: Int) -> some View {
        Button { reply() } label: {
            HStack(spacing: 6) {
                HStack(spacing: 3) {
                    ForEach((message.replyAuthors ?? []).prefix(4), id: \.handle) { a in
                        Avatar(name: a.displayName, handle: a.handle, kind: a.kind, size: 22, square: true)
                    }
                }
                Text(n == 1 ? "1 reply" : "\(n) replies").font(.footnote.weight(.bold)).foregroundStyle(.tint)
                if let last = message.lastReplyAt {
                    Text("Last reply \(last, format: .relative(presentation: .named))").font(.footnote).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
            }
            .padding(.vertical, 4)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("View thread: \(n) replies")
    }

    // MARK: long-press sheet

    private var messagePermalink: String {
        let rootId = message.parentId ?? message.id
        let encodedChannel = message.channel.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? message.channel
        if let base = session.webURL?.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) {
            return "\(base)/channels/\(encodedChannel)#m-\(rootId)"
        }
        return "blueboard://thread/\(rootId)"
    }

    private var actionSheetHeight: CGFloat {
        var h: CGFloat = 390
        if message.isClaimable { h += 46 }
        if gif != nil { h += 46 }
        if message.incidentId != nil { h += 46 }
        return min(h, 540)
    }

    private var actionSheet: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                ForEach(FrequentEmoji.quickBar(count: 6), id: \.self) { e in
                    Button {
                        showActions = false
                        react(e, add: !(message.reactions?.first { $0.emoji == e }?.handles.contains(store.me.handle) ?? false))
                    } label: {
                        Text(e).font(.title2).frame(width: 44, height: 44).background(.fill.tertiary, in: .circle)
                    }
                    .buttonStyle(.plain)
                }
                Button {
                    showActions = false
                    Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(150))
                        showEmojiPicker = true
                    }
                } label: {
                    Image(systemName: "plus")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 44, height: 44)
                        .background(.fill.tertiary, in: .circle)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("More emoji reactions")
            }
            .padding(.top, 22)
            .padding(.bottom, 10)
            List {
                if message.parentId == nil && showThreadSummary {
                    sheetButton("Reply in thread", "bubble.left.and.bubble.right") { reply() }
                }
                sheetButton("Add reaction…", "face.smiling") {
                    Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(150))
                        showEmojiPicker = true
                    }
                }
                sheetButton("Copy text", "doc.on.doc") { UIPasteboard.general.string = message.body }
                sheetButton("Copy link", "link") { UIPasteboard.general.string = messagePermalink }
                if let gif {
                    sheetButton("Copy GIF link", "photo") { UIPasteboard.general.string = gif.url }
                }
                if message.parentId == nil {
                    sheetButton("Mark unread from here", "envelope.badge") {
                        ReadState.shared.markUnread(message.channel, fromSeq: message.seqNumber)
                    }
                }
                if message.isClaimable && message.claimState == "open" {
                    sheetButton("Claim", "hand.raised") { claim("claim") }
                }
                if let g = message.incidentGraphId, let id = message.incidentId {
                    sheetButton("Open INC \(g)", "exclamationmark.triangle") { router.push(.incident(id)) }
                }
            }
            .listStyle(.plain)
            .scrollDisabled(true)
        }
    }

    private func sheetButton(_ title: LocalizedStringKey, _ symbol: String, action: @escaping () -> Void) -> some View {
        Button {
            showActions = false
            action()
        } label: {
            Label(title, systemImage: symbol).foregroundStyle(.primary)
        }
    }

    private func reply() {
        if let onReply { onReply(message) } else { router.push(.thread(message.parentId ?? message.id)) }
    }

    private func claim(_ op: String) {
        busy = true
        error = nil
        Task {
            do { onChange(try await store.api.claim(message.id, op: op)) } catch { self.error = error.localizedDescription }
            busy = false
        }
    }

    private func react(_ emoji: String, add: Bool) {
        if add { FrequentEmoji.record(emoji) }
        // Optimistic, rolled back on error (as the web does).
        let before = message
        var optimistic = message
        var list = optimistic.reactions ?? []
        if let i = list.firstIndex(where: { $0.emoji == emoji }) {
            if add { list[i].count += 1; list[i].handles.append(store.me.handle) }
            else { list[i].count -= 1; list[i].handles.removeAll { $0 == store.me.handle }; if list[i].count <= 0 { list.remove(at: i) } }
        } else if add {
            list.append(Reaction(emoji: emoji, count: 1, handles: [store.me.handle]))
        }
        optimistic.reactions = list
        onChange(optimistic)
        Task {
            do {
                var m = before
                m.reactions = try await store.api.react(message.id, emoji: emoji, add: add)
                onChange(m)
            } catch {
                onChange(before)
                self.error = error.localizedDescription
            }
        }
    }
}

/// The live status of an `action_request` under the message (read from /actions/{id}), with "Review" for approvers.
struct InlineApprovalCard: View {
    let actionId: String
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @State private var action: BoardAction?

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: Tone.actionSymbol(action?.status ?? "pending_approval"))
                .foregroundStyle(Tone.actionStatus(action?.status ?? "pending_approval"))
            VStack(alignment: .leading, spacing: 1) {
                Text(action?.title ?? String(localized: "Action request")).font(.subheadline.weight(.semibold))
                Text(action.map { ActionText.status($0.status) } ?? "…").font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button(action?.isOpen == true && store.me.canApprove && action?.requestedBy != store.me.handle ? "Review" : "View") {
                router.reviewingAction = actionId
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
        }
        .padding(10)
        .background(.fill.quaternary, in: .rect(cornerRadius: 10))
        .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(.separator) }
        .task(id: store.lastUpdated) {
            action = store.openActions.first { $0.id == actionId } ?? store.heldActions.first { $0.id == actionId }
            if action == nil { action = try? await store.api.action(actionId) }
        }
    }
}

/// Markdown body: inline Markdown via AttributedString, fenced code blocks monospaced in a bordered box, @mentions
/// as chips (yours stronger), and only http(s) links tappable. Agent links show their real host in brackets so link
/// text can't impersonate a trusted site.
struct MarkdownText: View {
    let raw: String
    var me: String = ""
    var muted = false
    var untrusted = false

    init(_ raw: String, me: String = "", muted: Bool = false, untrusted: Bool = false) {
        self.raw = raw
        self.me = me
        self.muted = muted
        self.untrusted = untrusted
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(Self.parseBlocks(raw).enumerated()), id: \.offset) { _, block in
                switch block {
                case .text(let s):
                    if Self.isJumbo(s) {
                        Text(s).font(.system(size: 32))
                    } else {
                        Text(Self.attributed(s, me: me, untrusted: untrusted))
                            .font(.body)
                            .foregroundStyle(muted ? .secondary : .primary)
                            .textSelection(.enabled)
                    }
                case .code(let s):
                    ScrollView(.horizontal, showsIndicators: false) {
                        Text(s).font(.footnote.monospaced()).textSelection(.enabled).padding(10)
                    }
                    .background(.fill.quaternary, in: .rect(cornerRadius: 6))
                    .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(.separator) }
                case .gif(let alt, let url):
                    InlineMarkdownGifView(url: url, alt: alt)
                }
            }
        }
    }

    enum Block: Equatable {
        case text(String)
        case code(String)
        case gif(alt: String, url: String)
    }

    /// Splits fenced code blocks and allowlisted inline Markdown GIFs (`![alt](https://media.giphy.com/...)`).
    /// Non-allowlisted `![alt](url)` images are rewritten to plain links to block tracking pixels.
    nonisolated static func parseBlocks(_ raw: String) -> [Block] {
        var out: [Block] = []
        let imagePattern = /!\[([^\]]*)\]\((https?:\/\/[^)\s]+)\)/

        for (i, part) in raw.components(separatedBy: "```").enumerated() {
            if i % 2 == 1 {
                let lines = part.split(separator: "\n", omittingEmptySubsequences: false)
                let code = lines.count > 1 && !lines[0].contains(" ") ? lines.dropFirst().joined(separator: "\n") : part
                out.append(.code(code.trimmingCharacters(in: .newlines)))
                continue
            }

            let trimmedPart = part.trimmingCharacters(in: .newlines)
            if trimmedPart.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { continue }

            var buffer = ""
            var cursor = trimmedPart.startIndex
            for match in trimmedPart.matches(of: imagePattern) {
                buffer += trimmedPart[cursor..<match.range.lowerBound]
                let alt = String(match.output.1).trimmingCharacters(in: .whitespacesAndNewlines)
                let url = String(match.output.2)
                if Gifs.isAllowedUrl(url) {
                    let cleanBefore = buffer.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !cleanBefore.isEmpty {
                        out.append(.text(buffer.trimmingCharacters(in: .newlines)))
                    }
                    buffer = ""
                    out.append(.gif(alt: alt.isEmpty ? "GIF" : alt, url: url))
                } else {
                    let label = alt.isEmpty ? url : alt
                    buffer += "[\(label)](\(url))"
                }
                cursor = match.range.upperBound
            }
            buffer += trimmedPart[cursor...]
            if !buffer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                out.append(.text(buffer.trimmingCharacters(in: .newlines)))
            }
        }
        return out
    }

    /// A body of only 1 to 3 emoji renders large, as Slack does.
    nonisolated static func isJumbo(_ s: String) -> Bool {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines).filter { !$0.isWhitespace }
        return (1...3).contains(t.count) && t.allSatisfy { $0.unicodeScalars.first?.properties.isEmojiPresentation == true || ($0.unicodeScalars.count > 1 && $0.unicodeScalars.first?.properties.isEmoji == true) }
    }

    nonisolated static func attributed(_ s: String, me: String = "", untrusted: Bool = false) -> AttributedString {
        let withEmoji = EmojiCatalog.replaceShortcodes(s)
        let opts = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace, failurePolicy: .returnPartiallyParsedIfPossible)
        var a = (try? AttributedString(markdown: withEmoji, options: opts)) ?? AttributedString(withEmoji)

        // Links: only http(s); in untrusted text, show the real host after the link text.
        var inserts: [(AttributedString.Index, String)] = []
        for run in a.runs where run.link != nil {
            guard let url = run.link else { continue }
            if !(url.scheme == "https" || url.scheme == "http") { a[run.range].link = nil; continue }
            if untrusted, let host = url.host(), !String(a[run.range].characters).localizedCaseInsensitiveContains(host) {
                inserts.append((run.range.upperBound, " (\(host))"))
            }
        }
        for (idx, text) in inserts.reversed() {
            var hostText = AttributedString(text)
            hostText.foregroundColor = .secondary
            a.insert(hostText, at: idx)
        }

        // Inline code gets a tinted background.
        for run in a.runs {
            if let intent = run.inlinePresentationIntent, intent.contains(.code) {
                a[run.range].backgroundColor = Color.secondary.opacity(0.15)
                a[run.range].font = .callout.monospaced()
            }
        }

        // @mentions as chips.
        let plain = String(a.characters)
        let pattern = /@([A-Za-z0-9][A-Za-z0-9._-]{0,63})/
        for match in plain.matches(of: pattern).reversed() {
            // Not inside a word or an email address (a@b).
            if match.range.lowerBound > plain.startIndex {
                let before = plain[plain.index(before: match.range.lowerBound)]
                if before.isLetter || before.isNumber || before == "@" || before == "." { continue }
            }
            guard let lower = AttributedString.Index(match.range.lowerBound, within: a),
                  let upper = AttributedString.Index(match.range.upperBound, within: a) else { continue }
            let isMe = !me.isEmpty && String(match.output.1) == me
            a[lower..<upper].foregroundColor = isMe ? .white : .accentColor
            a[lower..<upper].backgroundColor = isMe ? .accentColor : Color.accentColor.opacity(0.14)
            a[lower..<upper].font = .body.weight(.semibold)
        }

        // Tappable CVE-YYYY-NNNN chips → open Threat Intel lookup sheet via blueboard://intel/<CVE>.
        let cvePattern = /(?i)\b(CVE-\d{4}-\d{4,})\b/
        for match in plain.matches(of: cvePattern).reversed() {
            guard let lower = AttributedString.Index(match.range.lowerBound, within: a),
                  let upper = AttributedString.Index(match.range.upperBound, within: a) else { continue }
            // Don't clobber an existing URL or inline code span.
            if a[lower..<upper].runs.contains(where: { $0.link != nil || ($0.inlinePresentationIntent?.contains(.code) ?? false) }) {
                continue
            }
            let cve = String(match.output.1).uppercased()
            if let url = URL(string: "blueboard://intel/\(cve)") {
                a[lower..<upper].link = url
                a[lower..<upper].foregroundColor = .accentColor
                a[lower..<upper].font = .callout.monospaced().weight(.semibold)
            }
        }
        return a
    }
}

/// Wrapping row layout for reaction pills.
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, rowH: CGFloat = 0, widest: CGFloat = 0
        for v in subviews {
            let s = v.sizeThatFits(.unspecified)
            if x > 0 && x + s.width > maxWidth { y += rowH + spacing; x = 0; rowH = 0 }
            x += s.width + spacing
            rowH = max(rowH, s.height)
            widest = max(widest, x - spacing)
        }
        return CGSize(width: min(widest, maxWidth), height: y + rowH)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, rowH: CGFloat = 0
        for v in subviews {
            let s = v.sizeThatFits(.unspecified)
            if x > bounds.minX && x + s.width > bounds.maxX { y += rowH + spacing; x = bounds.minX; rowH = 0 }
            v.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(s))
            x += s.width + spacing
            rowH = max(rowH, s.height)
        }
    }
}

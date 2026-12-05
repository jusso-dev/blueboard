import Foundation
import Observation
import UserNotifications
import WidgetKit

/// The board's shared, always-on state: queue, open approvals, held actions, status banner, channels and participants.
/// The board has no push channel to clients, so this polls (as the web does) while the app is in the foreground, and a
/// push or a pull-to-refresh refreshes at once. After each refresh it updates the badge and the widget snapshot.
@Observable @MainActor
final class BoardStore {
    private(set) var queue: [QueueRow] = []
    private(set) var openActions: [BoardAction] = []
    private(set) var heldActions: [BoardAction] = []
    private(set) var status: BoardStatus?
    private(set) var channels: [Channel] = []
    private(set) var participants: [Participant] = []
    /// Mentions of me and questions addressed to me, newest first (Activity / the "Mentions" badge).
    private(set) var mentions: [Message] = []
    /// Recent thread roots across channels (powers Threads catch-up and per-channel unread counts).
    private(set) var recentRoots: [Message] = []
    /// Open claims currently assigned to me ("Later" / My Claims).
    private(set) var myClaims: [Message] = []
    /// Open unclaimed questions, findings, and IOCs across the board.
    private(set) var openClaims: [Message] = []
    private(set) var lastUpdated: Date?
    private(set) var offline = false
    private(set) var error: String?
    private(set) var loadedOnce = false

    let api: BoardAPI
    let me: Me
    private var poller: Task<Void, Never>?
    static let pollSeconds: Double = 8

    /// The session this store belongs to (`SessionStore.generation` when it was created).
    let generation: Int
    /// Whether that session is still the current one; injectable for tests.
    private let isCurrent: @MainActor (Int) -> Bool
    private let onSessionExpired: @MainActor (Int) async -> Void
    private let onReconnect: @MainActor (BoardAPI) -> Void

    init(
        api: BoardAPI,
        me: Me,
        generation: Int? = nil,
        isCurrent: (@MainActor (Int) -> Bool)? = nil,
        onSessionExpired: (@MainActor (Int) async -> Void)? = nil,
        onReconnect: (@MainActor (BoardAPI) -> Void)? = nil
    ) {
        self.api = api
        self.me = me
        self.generation = generation ?? SessionStore.shared.generation
        self.isCurrent = isCurrent ?? { SessionStore.shared.isCurrent($0) }
        self.onSessionExpired = onSessionExpired ?? { await SessionStore.shared.sessionExpired(generation: $0) }
        self.onReconnect = onReconnect ?? { PushRegistrar.shared.retryUploadIfNeeded(api: $0) }
        ReadState.shared.configure(scope: "\(api.client.baseURL.host() ?? "board").\(me.handle)")
    }

    var unreadMentions: Int { mentions.filter { $0.createdAt > ReadState.shared.activitySeenAt }.count }
    var unreadChannels: Int { channels.filter(ReadState.shared.isUnread).count }

    /// Exact unread root count for a channel when present in recent history; falls back to 1 when `lastSeq` is newer.
    func unreadCount(for channel: Channel) -> Int {
        guard ReadState.shared.isUnread(channel) else { return 0 }
        let readSeq = ReadState.shared.lastRead(channel.name)
        let count = recentRoots.filter {
            $0.channel == channel.name && $0.seqNumber > readSeq && $0.author.handle != me.handle
        }.count
        return max(count, 1)
    }

    /// Active threads across channels, newest reply first.
    var activeThreads: [Message] {
        recentRoots
            .filter { ($0.replyCount ?? 0) > 0 }
            .sorted { ($0.lastReplyAt ?? $0.createdAt) > ($1.lastReplyAt ?? $1.createdAt) }
    }

    /// Threads where I authored the root, replied, or was mentioned.
    var myThreads: [Message] {
        activeThreads.filter { m in
            m.author.handle == me.handle
                || m.mentions.contains(me.handle)
                || (m.replyAuthors ?? []).contains(where: { $0.handle == me.handle })
        }
    }

    /// Approvals this person can act on: open, not their own request, not already approved by them.
    var actionableApprovals: [BoardAction] {
        guard me.canApprove else { return [] }
        return openActions.filter { $0.requestedBy != me.handle && !$0.approvalList.contains(me.handle) }
    }

    var needsHuman: [QueueRow] { queue.filter(\.needsHuman) }

    func startPolling() {
        guard poller == nil else { return }
        poller = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.refresh()
                try? await Task.sleep(for: .seconds(Self.pollSeconds))
            }
        }
    }

    func stopPolling() {
        poller?.cancel()
        poller = nil
    }

    func refresh() async {
        async let q = api.queue()
        async let open = api.actions(status: "open")
        async let held = me.canApprove ? api.actions(status: "held") : []
        async let st = api.status()
        async let ch = api.channels()
        async let mn = api.mentions(of: me.handle)
        async let roots = api.feed(rootsOnly: true, limit: 100)
        async let claimed = api.search(claimState: "claimed", sort: "newest", limit: 50)
        async let openReqs = api.feed(openRequests: true, limit: 50)
        do {
            let (queue, open, held, status, channels) = try await (q, open, held, st, ch)
            ReadState.shared.seed(channels)
            if let m = try? await mn { mentions = m.messages.sorted { $0.createdAt > $1.createdAt } }
            if let r = try? await roots { recentRoots = r.messages }
            if let c = try? await claimed { myClaims = c.hits.filter { $0.claimedBy == me.handle } }
            if let o = try? await openReqs { openClaims = o.messages.sorted { $0.createdAt > $1.createdAt } }
            self.queue = queue
            self.openActions = open
            self.heldActions = held
            self.status = status
            self.channels = channels
            lastUpdated = .now
            offline = false
            error = nil
            loadedOnce = true
            publish()
            if Self.mayPublish(storeGeneration: generation, isCurrent: isCurrent) {
                onReconnect(api)
                if participants.isEmpty, let p = try? await api.participants() { participants = p }
            }
        } catch is CancellationError {
        } catch let e as APIError {
            offline = e.isOffline || e.status >= 500
            error = e.message
            // The board rejected this session, whether a foreground poll or background refresh asked.
            if e.isUnauthorized {
                if poller != nil { stopPolling() }
                await onSessionExpired(generation)
                return
            }
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// Badge = approvals waiting on me + incidents needing a person; widget gets the same numbers.
    private func publish() {
        // A refresh that finished after its session ended (sign-out, expiry, or a new sign-in, even with the same
        // handle on another board) must not put this board back.
        guard Self.mayPublish(storeGeneration: generation, isCurrent: isCurrent) else { return }
        let approvals = actionableApprovals.count
        let needs = needsHuman.count
        Task { try? await UNUserNotificationCenter.current().setBadgeCount(approvals + needs) }
        let top = queue.prefix(5).map {
            BoardSnapshot.Item(id: $0.id, graphId: $0.graphId, title: $0.displayName, severity: $0.severity, needsHuman: $0.needsHuman, pendingActions: $0.pendingActions)
        }
        let snapshot = BoardSnapshot(updatedAt: .now, pendingApprovals: approvals, needsHuman: needs, openIncidents: queue.count,
                                     brokerMode: status?.broker ?? "live", top: Array(top))
        let previous = BoardSnapshot.load()
        snapshot.save()
        if previous?.top != snapshot.top || previous?.pendingApprovals != approvals || previous?.needsHuman != needs {
            WidgetCenter.shared.reloadAllTimelines()
        }
    }

    static func mayPublish(storeGeneration: Int, isCurrent: (Int) -> Bool) -> Bool { isCurrent(storeGeneration) }

    /// After a write: refresh now rather than on the next tick.
    func changed() { Task { await refresh() } }

    func participant(_ handle: String) -> Participant? { participants.first { $0.handle == handle } }
}

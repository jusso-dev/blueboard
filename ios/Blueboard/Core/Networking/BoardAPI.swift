import Foundation

/// Every board route the app uses, typed. Paths are relative to `{api_base_url}` (which already ends in /api).
struct BoardAPI: Sendable {
    let client: APIClient

    // MARK: identity and shell
    func me() async throws -> Me { try await client.get("me") }
    func status() async throws -> BoardStatus { try await client.get("status") }
    func channels() async throws -> [Channel] { try await client.get("channels") }
    func participants() async throws -> [Participant] { try await client.get("participants") }

    // MARK: incidents
    func queue(includeResolved: Bool = false) async throws -> [QueueRow] {
        var q = [URLQueryItem(name: "view", value: "queue")]
        if includeResolved { q.append(.init(name: "include_resolved", value: "true")) }
        return try await client.get("incidents", query: q)
    }

    func incident(_ id: String) async throws -> IncidentDetail { try await client.get("incidents/\(id)") }
    func timeline(_ id: String) async throws -> Timeline {
        try await client.get("incidents/\(id)/timeline", query: [.init(name: "limit", value: "500")])
    }

    // MARK: messages
    func feed(
        channel: String? = nil,
        incident: String? = nil,
        afterSeq: String? = nil,
        beforeSeq: String? = nil,
        rootsOnly: Bool = false,
        openRequests: Bool = false,
        limit: Int = 100
    ) async throws -> FeedPage {
        var q: [URLQueryItem] = [.init(name: "limit", value: String(limit))]
        if let channel { q.append(.init(name: "channel", value: channel)) }
        if let incident { q.append(.init(name: "incident", value: incident)) }
        if let afterSeq { q.append(.init(name: "after_seq", value: afterSeq)) }
        if let beforeSeq { q.append(.init(name: "before_seq", value: beforeSeq)) }
        if rootsOnly { q.append(.init(name: "roots_only", value: "true")) }
        if openRequests { q.append(.init(name: "open_requests", value: "true")) }
        return try await client.get("messages", query: q)
    }

    func mentions(of handle: String, limit: Int = 50) async throws -> FeedPage {
        try await client.get("messages", query: [.init(name: "mentioning", value: handle), .init(name: "limit", value: String(limit))])
    }

    func thread(_ rootId: String) async throws -> ThreadPayload { try await client.get("threads/\(rootId)") }

    struct PostPayload: Encodable, Sendable {
        var gif: GifPayload?
        var indicators: [IOCIndicator]?
    }

    struct PostInput: Encodable, Sendable {
        var channel: String
        var body: String
        var type: String = "chat"
        var payload: PostPayload?
        var parentId: String?
        var incident: String?
    }

    func post(_ input: PostInput) async throws -> Message { try await client.post("messages", body: input) }

    func searchGifs(query: String, limit: Int = 16) async throws -> GifSearchResponse {
        try await client.get("gifs/search", query: [
            .init(name: "q", value: query),
            .init(name: "limit", value: String(limit)),
        ])
    }

    func react(_ messageId: String, emoji: String, add: Bool) async throws -> [Reaction] {
        struct Body: Encodable { var emoji: String; var op: String }
        return try await client.post("messages/\(messageId)/reactions", body: Body(emoji: emoji, op: add ? "add" : "remove"))
    }

    /// claim | done | release
    func claim(_ messageId: String, op: String) async throws -> Message {
        struct Body: Encodable { var op: String }
        return try await client.post("claims/\(messageId)", body: Body(op: op))
    }

    func search(
        _ q: String? = nil,
        channel: String? = nil,
        author: String? = nil,
        claimState: String? = nil,
        sort: String = "relevance",
        limit: Int = 50
    ) async throws -> SearchResults {
        var query: [URLQueryItem] = [.init(name: "limit", value: String(limit)), .init(name: "sort", value: sort)]
        if let q, !q.isEmpty { query.append(.init(name: "q", value: q)) }
        if let channel { query.append(.init(name: "channel", value: channel)) }
        if let author { query.append(.init(name: "author", value: author)) }
        if let claimState { query.append(.init(name: "claim_state", value: claimState)) }
        return try await client.get("search", query: query)
    }

    // MARK: actions
    /// open | held | nil for everything recent (newest first, at most 100).
    func actions(status: String? = nil, incident: String? = nil) async throws -> [BoardAction] {
        var q: [URLQueryItem] = []
        if let status { q.append(.init(name: "status", value: status)) }
        if let incident { q.append(.init(name: "incident", value: incident)) }
        return try await client.get("actions", query: q)
    }

    func actionCatalog() async throws -> [ActionCatalogEntry] {
        try await client.get("actions", query: [.init(name: "catalog", value: "true")])
    }

    struct ActionPreviewBody: Encodable, Sendable {
        var kind: String
        var params: [String: JSONValue]
        var incident: String?
    }

    func previewAction(kind: String, params: [String: JSONValue], incident: String?) async throws -> ActionAssessment {
        try await client.post("actions/preview", body: ActionPreviewBody(kind: kind, params: params, incident: incident))
    }

    struct ActionRequestBody: Encodable, Sendable {
        var kind: String
        var params: [String: JSONValue]
        var justification: String
        var incident: String?
    }

    func requestAction(kind: String, params: [String: JSONValue], justification: String, incident: String?) async throws -> BoardAction {
        try await client.post("actions", body: ActionRequestBody(kind: kind, params: params, justification: justification, incident: incident))
    }

    // MARK: threat intel
    func intelIndex() async throws -> IntelIndex { try await client.get("intel") }

    func intelLookup(key: String) async throws -> IntelLookup {
        try await client.get("intel/lookup", query: [.init(name: "key", value: key)])
    }

    func intelPost(key: String) async throws -> Message {
        struct Body: Encodable { var key: String }
        return try await client.post("intel/post", body: Body(key: key))
    }

    func pwnBrief(slug: String) async throws -> PwnBriefResponse {
        try await client.get("intel/pwnwatch/\(slug)")
    }

    func addIntelWatch(kind: String, value: String, label: String? = nil) async throws -> IntelWatch {
        struct Body: Encodable { var kind: String; var value: String; var label: String? }
        return try await client.post("intel/watches", body: Body(kind: kind, value: value, label: label.nonEmpty))
    }

    /// The board answers with only the id and the new state, not the whole watch.
    func setIntelWatch(id: String, enabled: Bool) async throws {
        struct Body: Encodable { var enabled: Bool }
        let _: Empty = try await client.post("intel/watches/\(id)", body: Body(enabled: enabled))
    }

    func deleteIntelWatch(id: String) async throws {
        try await client.delete("intel/watches/\(id)")
    }

    func updateIntelFindingStatus(id: String, status: String) async throws -> IntelFinding {
        struct Body: Encodable { var status: String }
        return try await client.post("intel/findings/\(id)/status", body: Body(status: status))
    }

    func action(_ id: String) async throws -> BoardAction { try await client.get("actions/\(id)") }

    struct Decision: Encodable, Sendable {
        var decision: String
        var note: String?
        var confirm: String?
    }

    func decide(_ id: String, approve: Bool, note: String?, confirm: String?) async throws -> BoardAction {
        try await client.post("actions/\(id)", body: Decision(decision: approve ? "approve" : "deny", note: note.nonEmpty, confirm: confirm.nonEmpty))
    }

    func runHeld(_ id: String, confirm: String?) async throws -> BoardAction {
        struct Body: Encodable { var confirm: String? }
        return try await client.post("actions/\(id)/run", body: Body(confirm: confirm.nonEmpty))
    }

    // MARK: notifications and devices
    func notificationSettings() async throws -> NotificationSettingsResponse { try await client.get("notifications/settings") }

    func patchMySettings(_ patch: JSONValue) async throws -> NotificationSettingsResponse {
        try await client.put("notifications/settings/mine", body: patch)
    }

    func sendTest(event: String?) async throws -> [TestResult] {
        struct Body: Encodable { var event: String? }
        return try await client.post("notifications/test", body: Body(event: event))
    }

    struct DeviceInput: Encodable, Sendable {
        var token: String
        var environment: String
        var bundleId: String
        var appVersion: String
        var deviceName: String
    }

    func registerDevice(_ input: DeviceInput) async throws -> PushDevice { try await client.post("devices", body: input) }
    func devices() async throws -> [PushDevice] { try await client.get("devices") }
    func unregisterDevice(token: String) async throws {
        struct Body: Encodable { var token: String }
        do {
            let _: Empty = try await client.post("devices/unregister", body: Body(token: token))
        } catch let e as APIError where e.status == 404 || e.status == 405 {
            // Older board without POST /api/devices/unregister: fall back to the legacy DELETE route.
            try await client.delete("devices/\(token)")
        }
    }

    // MARK: Playbooks Hub
    func playbookCatalog() async throws -> PlaybookCatalogResponse { try await client.get("playbooks/catalog") }

    func playbookRuns(filter: String? = nil) async throws -> [PlaybookRunItem] {
        var q: [URLQueryItem] = []
        if let filter = filter.nonEmpty { q.append(.init(name: "filter", value: filter)) }
        return try await client.get("playbooks/runs", query: q)
    }

    func startPlaybook(id: String, channel: String, title: String? = nil, context: String? = nil) async throws -> PlaybookStartResponse {
        struct Body: Encodable { var channel: String; var title: String?; var context: String? }
        return try await client.post("playbooks/\(id)/run", body: Body(channel: channel, title: title.nonEmpty, context: context.nonEmpty))
    }

    // MARK: Schedules Hub
    func schedules() async throws -> SchedulesOverview { try await client.get("schedules") }

    func scheduleRuns(id: String, limit: Int = 25) async throws -> [ScheduleRunRow] {
        try await client.get("schedules/\(id)/runs", query: [.init(name: "limit", value: String(limit))])
    }

    struct ScheduleUpsertInput: Encodable, Sendable {
        var name: String
        var description: String?
        var kind: String
        var cronExpr: String
        var timezone: String
        var channel: String
        var config: JSONValue
        var enabled: Bool
    }

    func createSchedule(_ input: ScheduleUpsertInput) async throws -> ScheduleRow {
        try await client.post("schedules", body: input)
    }

    func updateSchedule(id: String, _ input: ScheduleUpsertInput) async throws -> ScheduleRow {
        try await client.put("schedules/\(id)", body: input)
    }

    func setScheduleEnabled(id: String, enabled: Bool) async throws -> ScheduleRow {
        struct Body: Encodable { var enabled: Bool }
        return try await client.post("schedules/\(id)/toggle", body: Body(enabled: enabled))
    }

    func runScheduleNow(id: String) async throws -> ScheduleRunRow {
        try await client.post("schedules/\(id)/run", body: Empty())
    }

    func deleteSchedule(id: String) async throws {
        try await client.delete("schedules/\(id)")
    }

    func cancelFollowup(id: String) async throws {
        try await client.delete("schedules/followups/\(id)")
    }

    /// keep: cancel the scheduled revert. now: revert immediately.
    enum RevertOp: String, Encodable, Sendable { case keep, now }

    /// `confirm`: the target typed back, when policy's confirm_target covers the reverse action (now only).
    func revertAction(id: String, op: RevertOp, note: String? = nil, confirm: String? = nil) async throws -> BoardAction {
        struct Body: Encodable { var op: RevertOp; var note: String?; var confirm: String? }
        return try await client.post("actions/\(id)/revert", body: Body(op: op, note: note.nonEmpty, confirm: confirm.nonEmpty))
    }

    // MARK: Watchlists
    func watchlists() async throws -> [WatchlistSummary] { try await client.get("watchlists") }

    func watchlist(alias: String, query: String? = nil, limit: Int = 200) async throws -> WatchlistDetail {
        var q = [URLQueryItem(name: "limit", value: String(limit))]
        if let query = query.nonEmpty { q.append(.init(name: "q", value: query)) }
        return try await client.get("watchlists/\(alias)", query: q)
    }

    func watchlistTemplates() async throws -> [WatchlistTemplateSpec] { try await client.get("watchlists/templates") }

    func discoverSentinelWatchlists() async throws -> WatchlistDiscoveryResponse {
        try await client.get("watchlists/sentinel/discover")
    }

    struct SentinelImportInput: Encodable, Sendable {
        var sentinelAlias: String
        var alias: String?
        var name: String?
        var entityKind: String
        var searchKey: String?
        var sourceMode: String
        var syncCron: String?
    }

    func importSentinelWatchlist(_ input: SentinelImportInput) async throws -> WatchlistSummary {
        try await client.post("watchlists/sentinel/import", body: input)
    }

    struct WatchlistCreateInput: Encodable, Sendable {
        var alias: String
        var name: String
        var description: String?
        var entityKind: String
        var searchKey: String
        var columns: [String]?
        var templateId: String?
        var includeSampleRows: Bool
    }

    func createWatchlist(_ input: WatchlistCreateInput) async throws -> WatchlistSummary {
        try await client.post("watchlists", body: input)
    }

    func importWatchlistRows(alias: String, format: String, content: String, mode: String = "replace", searchKey: String? = nil) async throws -> JSONValue {
        struct Body: Encodable { var format: String; var content: String; var mode: String; var searchKey: String?; var dryRun: Bool }
        return try await client.post("watchlists/\(alias)/import", body: Body(format: format, content: content, mode: mode, searchKey: searchKey.nonEmpty, dryRun: false))
    }

    func syncWatchlist(alias: String) async throws -> WatchlistSummary {
        try await client.post("watchlists/\(alias)/sync", body: Empty())
    }

    func deleteWatchlist(alias: String) async throws {
        try await client.delete("watchlists/\(alias)")
    }

    func addWatchlistItem(alias: String, data: [String: String?]) async throws -> WatchlistItemRow {
        struct Body: Encodable { var data: [String: String?] }
        return try await client.post("watchlists/\(alias)/items", body: Body(data: data))
    }

    func deleteWatchlistItem(alias: String, itemId: String) async throws {
        try await client.delete("watchlists/\(alias)/items/\(itemId)")
    }
}

extension Optional where Wrapped == String {
    var nonEmpty: String? {
        guard let s = self?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return nil }
        return s
    }
}

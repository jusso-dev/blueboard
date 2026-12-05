import Foundation

// Exact wire types matching api/Blueboard.Api/Http/{PlaybooksApi,SchedulesApi,WatchlistsApi}.cs
// and web/src/lib/{playbooks,schedules,watchlists}.ts.
// APIClient.decoder uses .convertFromSnakeCase; APIClient.encoder uses .convertToSnakeCase.

// MARK: - Playbooks Hub

struct PlaybookCatalogResponse: Decodable, Sendable {
    var playbooks: [PlaybookCatalogEntry]
    var problems: [PlaybookProblem]?
    var canEditTriggers: Bool?
    var canSchedule: Bool?
}

struct PlaybookProblem: Decodable, Hashable, Sendable {
    var file: String
    var error: String
}

struct PlaybookStepSpec: Decodable, Identifiable, Hashable, Sendable {
    var index: Int
    var id: String
    var stage: String
    var title: String
    var detail: String?
    var after: [String]
    var suggestedAction: String?
    var suggestedActionMode: String?
}

struct PlaybookScheduleRef: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var name: String
    var cronExpr: String
    var cronDescription: String?
    var enabled: Bool
    var nextRunAt: Date?
    var channel: String?
}

struct PlaybookCatalogEntry: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var title: String
    var file: String?
    var scope: String // incident | intel | scheduled | general
    var priority: Int?
    var contentHash: String
    var fullHash: String?
    var notes: String?
    var stages: [String]?
    var steps: [PlaybookStepSpec]
    var triggerCount: Int?
    var scheduleCount: Int?
    var schedules: [PlaybookScheduleRef]?
    var totalRuns: Int
    var activeRuns: Int
    var avgCostUsd: Double?
}

struct PlaybookRunItem: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var kind: String // incident | intel | scheduled | general
    var playbookId: String
    var playbookTitle: String
    var targetTitle: String
    var severity: String?
    var href: String
    var channel: String
    var doneSteps: Int
    var totalSteps: Int
    var openSteps: Int
    var pendingApprovals: Int
    var needsInput: Bool
    var status: String // needs_input | in_progress | completed
    var costUsd: Double?
    var startedAt: Date
}

struct PlaybookStartResponse: Decodable, Sendable {
    var runId: String?
    var playbookId: String?
    var title: String?
    var channel: String?
    var rootMessageId: String?
    var stepsPosted: Int?
    var totalSteps: Int?
}

// MARK: - Schedules Hub

struct SchedulesOverview: Decodable, Sendable {
    var canEdit: Bool
    var canApprove: Bool
    var schedules: [ScheduleRow]
    var followups: [PendingFollowupItem]
    var reverts: [ScheduledRevertItem]
    var systemJobs: [SystemJobStatusRow]
}

struct ScheduleRow: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var name: String
    var description: String?
    var kind: String // playbook | kql_hunt | watchlist_sync | agent_prompt
    var cronExpr: String
    var cronDescription: String
    var timezone: String
    var channel: String
    var config: JSONValue?
    var enabled: Bool
    var nextRunAt: Date?
    var lastRunAt: Date?
    var lastStatus: String?
    var lastError: String?
    var lastMessageId: String?
    var createdBy: String?
    var createdAt: Date
    var updatedAt: Date

    var kindLabel: String {
        switch kind {
        case "playbook": "Playbook"
        case "kql_hunt": "KQL hunt"
        case "watchlist_sync": "Watchlist sync"
        case "agent_prompt": "Agent task"
        default: kind
        }
    }

    var configSummary: String {
        switch kind {
        case "playbook":
            return "playbook: \(config?["playbook_id"]?.string ?? "—")"
        case "watchlist_sync":
            return "watchlist: \(config?["alias"]?.string ?? "—")"
        case "kql_hunt":
            let target = config?["target"]?.string ?? "defender"
            let ts = config?["timespan"]?.string ?? "P1D"
            return "\(target) · \(ts)"
        case "agent_prompt":
            return config?["prompt"]?.string ?? "Scheduled agent prompt"
        default:
            return kind
        }
    }
}

struct ScheduleRunRow: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var scheduleId: String
    var triggeredBy: String
    var startedAt: Date
    var finishedAt: Date?
    var status: String // running | ok | skipped | error
    var summary: String?
    var messageId: String?
    var error: String?
}

struct PendingFollowupItem: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var principal: String
    var messageId: String
    var channel: String
    var incidentId: String?
    var incidentGraphId: String?
    var note: String
    var dueAt: Date
    var createdAt: Date
}

struct ScheduledRevertItem: Decodable, Identifiable, Hashable, Sendable {
    var actionId: String
    var kind: String
    var targetSummary: String
    var incidentGraphId: String?
    var incidentId: String?
    var requestedBy: String
    var revertAt: Date
    var reverseKind: String?

    var id: String { actionId }
}

struct SystemJobStatusRow: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var name: String
    var cadence: String
    var description: String
    var enabled: Bool
    var flag: String?
    var lastRunAt: Date?
    var lastStatus: String?
    var lastDurationMs: Int?
    var lastSummary: String?
    var lastError: String?
}

// MARK: - Watchlists

struct WatchlistSummary: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var alias: String
    var name: String
    var description: String?
    var entityKind: String // user | device | ip | domain | app | cve | stack | generic
    var searchKey: String
    var columns: [String]
    var sourceKind: String // manual | csv | template | sentinel_arm | sentinel_kql | defender_inventory
    var sourceConfig: JSONValue?
    var enabled: Bool
    var rowCount: Int
    var lastSyncedAt: Date?
    var lastSyncStatus: String?
    var lastSyncError: String?
    var createdBy: String?
    var createdAt: Date
    var updatedAt: Date

    var isSentinel: Bool { sourceKind == "sentinel_arm" || sourceKind == "sentinel_kql" }

    var sourceLabel: String {
        switch sourceKind {
        case "sentinel_arm": "Sentinel ARM"
        case "sentinel_kql": "Sentinel KQL"
        case "csv": "CSV / JSON"
        case "template": "Template"
        case "defender_inventory": "Defender inventory"
        default: "Manual"
        }
    }
}

struct WatchlistItemRow: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var searchKeyRaw: String
    var searchKeyNorm: String
    var data: [String: String]
    var updatedAt: Date
}

struct WatchlistDetail: Decodable, Sendable {
    var watchlist: WatchlistSummary
    var items: [WatchlistItemRow]
    var offset: Int
    var limit: Int
}

struct WatchlistTemplateSpec: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var alias: String
    var name: String
    var description: String
    var entityKind: String
    var searchKey: String
    var columns: [String]
    var sampleRows: [[String: String]]
}

struct SentinelWatchlistRemote: Decodable, Identifiable, Hashable, Sendable {
    var sentinelAlias: String
    var displayName: String
    var description: String?
    var searchKey: String?
    var provider: String?
    var sourceType: String?
    var method: String // sentinel_arm | sentinel_kql
    var alreadyImported: Bool
    var localAlias: String?

    var id: String { sentinelAlias }
}

struct WatchlistDiscoveryResponse: Decodable, Sendable {
    var configured: Bool
    var method: String?
    var note: String?
    var watchlists: [SentinelWatchlistRemote]
}

struct IncidentWatchlistMatch: Decodable, Identifiable, Hashable, Sendable {
    var alias: String
    var watchlistName: String
    var entityKind: String
    var matchedValue: String
    var sourceKind: String
    var data: [String: String]?

    var id: String { "\(alias):\(matchedValue)" }
}

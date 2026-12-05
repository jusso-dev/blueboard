import Foundation

// Wire types for the board API (snake_case JSON, decoded with .convertFromSnakeCase).
// Mirrors api/Blueboard.Contracts and web/src/lib/api.ts. Optional where older APIs may omit a field.

struct Me: Decodable, Equatable, Sendable {
    var id: String?
    var handle: String
    var displayName: String
    var kind: String
    var roles: [String]

    var isHuman: Bool { kind == "human" }
    var canApprove: Bool { isHuman && roles.contains("approver") }
    var canRequest: Bool { roles.contains("requester") }
    var isAdmin: Bool { roles.contains("admin") }
}

struct Author: Codable, Hashable, Sendable {
    var handle: String
    var displayName: String
    var kind: String

    var isAgent: Bool { kind == "agent" }
    var isSystem: Bool { kind == "system" }
}

struct Reaction: Codable, Hashable, Sendable {
    var emoji: String
    var count: Int
    var handles: [String]
}

struct Message: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var seq: String
    var channel: String
    var author: Author
    var parentId: String?
    var incidentId: String?
    var incidentGraphId: String?
    var type: String
    var body: String
    var payload: JSONValue?
    var mentions: [String]
    var claimState: String
    var claimedBy: String?
    var createdAt: Date
    var replyCount: Int?
    var lastReplyAt: Date?
    var replyAuthors: [Author]?
    var snippet: String?
    var reactions: [Reaction]?

    var seqNumber: Int64 { Int64(seq) ?? 0 }
    var isClaimable: Bool { ["question", "finding", "ioc"].contains(type) }
    /// The action this `action_request` / `action_result` message is about, from the board's own payload.
    var actionId: String? {
        guard type == "action_request" || type == "action_result", case .string(let s)? = payload?["action_id"], UUID(uuidString: s) != nil else { return nil }
        return s
    }

    /// Validated GIF attachment from `payload.gif`, if present and on an allowlisted CDN host.
    var gif: GifPayload? {
        Gifs.extract(from: payload)
    }

    /// Structured indicators from `payload.indicators` on `ioc` messages.
    var indicators: [IOCIndicator] {
        type == "ioc" ? IOCParser.extractIndicators(from: payload) : []
    }

    /// Structured classification/confidence from `payload` on `verdict` messages.
    var verdictInfo: MessageVerdictInfo? {
        type == "verdict" ? IOCParser.extractVerdict(from: payload) : nil
    }
}

struct FeedPage: Decodable, Sendable {
    var messages: [Message]
    var cursor: String?
}

struct ThreadPayload: Decodable, Sendable {
    var root: Message
    var replies: [Message]
}

struct Channel: Decodable, Identifiable, Hashable, Sendable {
    var name: String
    var topic: String
    var lastSeq: String?
    var id: String { name }
}

struct Participant: Decodable, Identifiable, Hashable, Sendable {
    var handle: String
    var displayName: String
    var kind: String
    var roles: [String]
    var description: String?
    var lastSeenAt: Date?
    var id: String { handle }
}

struct QueueRow: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var graphId: String
    var displayName: String
    var severity: String
    var status: String
    var webUrl: String?
    var alertCount: Int
    var verdict: String?
    var verdictConfidence: Double?
    var verdictBy: String?
    var openAsks: Int
    var humanAsks: Int
    var pendingActions: Int
    var activeClaims: [String]
    var lastActivityAt: Date
    var createdAt: Date
    var mine: Bool
    var needsHuman: Bool
}

struct BoardStatus: Decodable, Equatable, Sendable {
    var broker: String
    var pausedBy: String?
    var pausedAt: Date?
    var policy: String
    var held: Int
    var sessionIdleMinutes: Int?
    var automationPaused: Bool?
    var automationPausedBy: String?
    var pendingPolicyChanges: Int?
}

// MARK: - Incident detail

struct IncidentDetail: Decodable, Sendable {
    var id: String
    var graphId: String
    var displayName: String
    var severity: String
    var status: String
    var classification: String?
    var determination: String?
    var assignedTo: String?
    var webUrl: String?
    var alerts: [Alert]?
    var entities: Entities?
    var cves: [Cve]?
    var summary: IncidentSummary?
    var watchlistMatches: [IncidentWatchlistMatch]?

    /// Graph's alert keys stay camelCase; after .convertFromSnakeCase they map 1:1, so no custom keys are needed.
    struct Alert: Decodable, Identifiable, Hashable, Sendable {
        var id: String
        var title: String?
        var severity: String?
        var category: String?
        var serviceSource: String?
        var detectionSource: String?
        var firstActivityDateTime: String?
        var lastActivityDateTime: String?
        var mitreTechniques: [String]?
        var description: String?
    }

    struct Entities: Decodable, Sendable {
        struct Device: Decodable, Hashable, Sendable { var mdeDeviceId: String?; var name: String? }
        struct User: Decodable, Hashable, Sendable { var upn: String?; var aadUserId: String?; var name: String? }
        struct File: Decodable, Hashable, Sendable { var sha256: String?; var sha1: String?; var name: String?; var md5: String? }
        struct Email: Decodable, Hashable, Sendable { var networkMessageId: String?; var recipient: String?; var sender: String?; var subject: String? }
        struct CloudApp: Decodable, Hashable, Sendable { var appId: String?; var objectId: String?; var displayName: String?; var kind: String? }

        var devices: [Device]?
        var users: [User]?
        var ips: [String]?
        var urls: [String]?
        var domains: [String]?
        var files: [File]?
        var emails: [Email]?
        var mitre: [String]?
        var cloudApps: [CloudApp]?
    }

    struct Cve: Decodable, Hashable, Sendable {
        struct Kev: Decodable, Hashable, Sendable { var knownExploited: Bool?; var dueDate: String?; var ransomware: String? }
        struct Epss: Decodable, Hashable, Sendable {
            var probability30d: Double?
            var percentile: Double?
            enum CodingKeys: String, CodingKey { case probability30d = "probability30D", percentile }
        }
        var cve: String
        var kev: Kev?
        var epss: Epss?
    }
}

struct IncidentSummary: Decodable, Sendable {
    var verdict: Verdict?
    var verdictsDisagree: Bool
    var verdicts: [Verdict]
    var iocs: [Ioc]
    var actions: [SummaryAction]
    var openAsks: [OpenAsk]
    var entities: [Entity]
    var playbook: Playbook?
    var markdown: String

    struct Verdict: Decodable, Hashable, Sendable {
        var messageId: String
        var threadId: String
        var classification: String
        var confidence: Double
        var determination: String?
        var author: String
        var authorName: String
        var authorKind: String
        var at: Date
        var notInEvidence: [String]
    }

    struct Ioc: Decodable, Hashable, Sendable {
        var kind: String
        var value: String
        var verdict: String
        var firstSeen: Date
        var reporters: [String]
        var threadId: String
        var inEvidence: Bool
        var notInEvidence: Bool
    }

    struct SummaryAction: Decodable, Identifiable, Hashable, Sendable {
        var id: String
        var kind: String
        var title: String
        var status: String
        var statusText: String
        var requestedBy: String
        var requestMessageId: String?
        var createdAt: Date
    }

    struct OpenAsk: Decodable, Hashable, Sendable {
        var messageId: String
        var threadId: String
        var excerpt: String
        var author: String
        var createdAt: Date
        var ageSeconds: Double
    }

    struct Entity: Decodable, Hashable, Sendable {
        var kind: String
        var id: String
        var label: String
    }

    struct Playbook: Decodable, Hashable, Sendable {
        var id: String
        var title: String
        var done: Int
        var total: Int
        var steps: [Step]
    }

    struct Step: Decodable, Identifiable, Hashable, Sendable {
        var id: String
        var title: String
        var stage: String
        var state: String
        var messageId: String?
        var threadId: String?
        var claimedBy: String?
        var suggestedAction: String?
    }
}

struct Timeline: Decodable, Sendable {
    var events: [Event]
    var total: Int
    var truncated: Bool

    struct Event: Decodable, Identifiable, Hashable, Sendable {
        var id: String
        var ts: Date
        var kind: String
        var lane: String
        var action: String
        var entities: [String]
        var source: String
        var reportedBy: [String]
        var threadId: String?
    }
}

// MARK: - Actions (approvals)

struct BoardAction: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var kind: String
    var params: JSONValue?
    var incidentId: String?
    var incidentGraphId: String?
    var requestMessageId: String?
    var requestedBy: String
    var justification: String
    var status: String
    var policyNotes: [String]
    var decidedBy: String?
    var decidedAt: Date?
    var decisionNote: String?
    var error: String?
    var createdAt: Date
    var expiresAt: Date?
    var approvalsRequired: Int?
    var approvals: [String]?
    var heldAt: Date?
    var onBehalfOf: String?
    var autoRule: String?
    var revertAfterMinutes: Int?
    var revertAt: Date?
    var revertState: String?
    var confirmPrompt: String?

    static let openStatuses: Set<String> = ["pending_approval", "approved_once"]
    var isOpen: Bool { Self.openStatuses.contains(status) && heldAt == nil }
    var isHeld: Bool { status == "approved" && heldAt != nil }
    var required: Int { approvalsRequired ?? 1 }
    var approvalList: [String] { approvals ?? [] }
    var title: String { ActionText.title(kind) }
}

enum ActionText {
    /// "isolate_device" → "Isolate device", as the web does.
    static func title(_ kind: String) -> String {
        let s = kind.replacingOccurrences(of: "_", with: " ")
        return s.prefix(1).uppercased() + s.dropFirst()
    }

    static func status(_ s: String) -> String {
        switch s {
        case "pending_approval": "Waiting for approval"
        case "approved_once": "1 approval received"
        case "approved": "Approved"
        case "denied": "Denied"
        case "running": "Running"
        case "succeeded": "Succeeded"
        case "failed": "Failed"
        case "rejected": "Rejected by policy"
        case "expired": "Expired"
        default: s.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }
}

// MARK: - Notifications

struct NotificationSettings: Codable, Equatable, Sendable {
    struct Events: Codable, Equatable, Sendable {
        var approvals: Bool
        var mention: Bool
        var question: Bool
        var reply: Bool
        var verdict: Bool
        var finding: Bool
        var incident: Bool
        var actionResult: Bool
    }

    struct QuietHours: Codable, Equatable, Sendable {
        var enabled: Bool
        var start: String
        var end: String
        var timeZone: String
        var exceptHighSeverity: Bool
    }

    var enabled: Bool
    var events: Events
    var verdictClassifications: [String]
    var minIncidentSeverity: String
    var mentionsFromPeople: Bool
    var includeSummary: Bool
    var quietHours: QuietHours
    var sinks: [String: Bool]
}

struct NotificationSettingsResponse: Decodable, Sendable {
    struct Sink: Decodable, Hashable, Sendable {
        var sink: String
        var configured: Bool
        var ready: Bool
        var problem: String?
    }

    var defaults: NotificationSettings
    var effective: NotificationSettings
    var sinks: [Sink]
    var canEditDefaults: Bool
}

struct TestResult: Decodable, Hashable, Sendable {
    var sink: String
    var ok: Bool
    var detail: String
}

struct PushDevice: Decodable, Identifiable, Hashable, Sendable {
    var tokenSuffix: String
    var environment: String
    var appVersion: String?
    var deviceName: String?
    var createdAt: Date
    var lastSeenAt: Date
    var id: String { tokenSuffix }
}

struct SearchResults: Decodable, Sendable {
    var hits: [Message]
    var total: Int
}

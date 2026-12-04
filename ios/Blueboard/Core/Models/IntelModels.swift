import Foundation

// Wire types for Threat Intel (/intel, /intel/lookup, /intel/watches, /intel/findings)
// and Action Requesting (/actions?catalog=true, /actions/preview, POST /actions).

// MARK: - Action catalog & policy preview

struct ActionCatalogEntry: Decodable, Identifiable, Hashable, Sendable {
    var kind: String
    var title: String
    var stage: String
    var destructive: Bool
    var target: String
    var params: ActionParamSchema
    var mode: String?

    var id: String { kind }
    var isEnabled: Bool { mode != "disabled" }
}

final class ActionParamSchema: Decodable, Hashable, @unchecked Sendable {
    var type: String?
    var properties: [String: ActionParamSchema]?
    var required: [String]?
    var enumValues: [String]?
    var defaultValue: JSONValue?
    var description: String?

    enum CodingKeys: String, CodingKey {
        case type, properties, required, description
        case enumValues = "enum"
        case defaultValue = "default"
    }

    /// Converts camelCased dictionary keys back to snake_case wire keys (reversing .convertFromSnakeCase).
    static func snakeKey(_ key: String) -> String {
        guard !key.contains("_") else { return key }
        var out = ""
        for ch in key {
            if ch.isUppercase {
                if !out.isEmpty { out.append("_") }
                out.append(ch.lowercased())
            } else {
                out.append(ch)
            }
        }
        return out
    }

    /// Schema properties normalised to snake_case wire keys, required fields first.
    var wireProperties: [(key: String, schema: ActionParamSchema, required: Bool)] {
        guard let properties else { return [] }
        let reqSet = Set(required ?? [])
        return properties
            .map { (key: Self.snakeKey($0.key), schema: $0.value, required: reqSet.contains(Self.snakeKey($0.key))) }
            .sorted { a, b in
                if a.required != b.required { return a.required }
                return a.key < b.key
            }
    }

    static func == (lhs: ActionParamSchema, rhs: ActionParamSchema) -> Bool {
        lhs.type == rhs.type && lhs.required == rhs.required && lhs.enumValues == rhs.enumValues && lhs.description == rhs.description
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(type)
        hasher.combine(required)
        hasher.combine(enumValues)
        hasher.combine(description)
    }
}

struct ActionAssessment: Decodable, Equatable, Sendable {
    var kind: String
    var title: String
    var destructive: Bool
    var outcome: String // reject | needs_approval | auto
    var status: String
    var approvalsRequired: Int
    var confirmTarget: Bool
    var expiresInHours: Int
    var notes: [String]
    var summary: String
    var describe: String
    var autoRule: String?
    var revertAfterMinutes: Int?
}

// MARK: - Threat Intel

struct IntelIndex: Decodable, Sendable {
    var anyEnabled: Bool
    var fixtureMode: Bool?
    var canHunt: Bool
    var sources: [IntelSource]
    var watches: [IntelWatch]
    var recent: [IntelRecent]
    var findings: [IntelFinding]?
}

struct IntelSource: Decodable, Identifiable, Hashable, Sendable {
    struct Freshness: Decodable, Hashable, Sendable {
        var freshness: String?
        var stale: Bool
    }
    var id: String
    var name: String
    var flag: String?
    var enabled: Bool
    var attribution: String?
    var mode: String?
    var state: String // ok | off | failing | not run yet | unavailable
    var lastFetchAt: Date?
    var lastError: String?
    var freshness: Freshness?
}

struct IntelWatch: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var kind: String // stack | vendor | product | tag | cve | keyword
    var value: String
    var enabled: Bool
    var origin: String // default | manual | inventory
    var label: String?
}

struct IntelRecent: Decodable, Identifiable, Hashable, Sendable {
    var source: String
    var key: String
    var title: String?
    var severity: String?
    var url: String?
    var retrievedAt: Date?
    var publishedAt: Date?
    var updatedAt: Date?
    var watches: [String]?
    var cveIds: [String]?
    var patchStatus: String?
    var attribution: String?

    var id: String { "\(source):\(key)" }
}

struct IntelFinding: Decodable, Identifiable, Hashable, Sendable {
    struct Indicator: Decodable, Hashable, Sendable {
        var kind: String
        var value: String
    }

    var id: String
    var title: String
    var summary: String
    var severity: String
    var status: String // new | reviewing | mitigated | dismissed
    var techStack: [String]
    var matchedWatches: [String]
    var cves: [String]
    var indicators: [Indicator]
    var source: String
    var sourceUrl: String?
    var recommendation: String?
    var confidence: Double?
    var author: Author
    var messageId: String?
    var createdAt: Date
    var updatedAt: Date
}

struct IntelLookup: Decodable, Sendable {
    struct Card: Decodable, Identifiable, Hashable, Sendable {
        var source: String
        var name: String
        var status: String // found | not_found | not_checked
        var attribution: String?
        var url: String?
        var retrievedAt: Date?
        var title: String?
        var severity: String?
        var data: JSONValue?
        var reason: String?

        var id: String { "\(source):\(name)" }
    }

    struct RelatedIncident: Decodable, Identifiable, Hashable, Sendable {
        var id: String
        var graphId: String
        var displayName: String
        var severity: String
        var status: String
    }

    var key: String
    var kind: String
    var cards: [Card]
    var agree: [String]
    var differ: [String]
    var incidents: [RelatedIncident]
    var messages: [Message]
    var checkedAt: Date
}

struct PwnBriefResponse: Decodable, Sendable {
    var slug: String
    var url: String?
    var retrievedAt: Date?
    var brief: String?
    var attribution: String?
}

enum IntelWatchPresets {
    static let stack: [(value: String, label: String)] = [
        ("Microsoft Entra ID", "Identity"),
        ("Exchange Online", "Email"),
        ("Windows Server", "OS"),
        ("FortiOS", "Edge"),
        ("PAN-OS", "Edge"),
        ("Cisco", "Network"),
        ("VMware", "Virtualisation"),
        ("Kubernetes", "Containers"),
        ("PostgreSQL", "Database"),
        (".NET", "Runtime"),
        ("Docker", "Containers"),
        ("Linux", "OS"),
    ]

    static let watchKinds: [(id: String, label: String, placeholder: String)] = [
        ("stack", "Tech stack", "e.g. FortiOS, Microsoft Entra ID"),
        ("cve", "CVE", "e.g. CVE-2026-1234"),
        ("vendor", "Vendor", "e.g. palo alto"),
        ("product", "Product", "e.g. exchange"),
        ("keyword", "Keyword", "e.g. ransomware"),
        ("tag", "Tag", "e.g. kev"),
    ]
}

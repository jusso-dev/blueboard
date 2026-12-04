import Foundation
import SwiftUI

// Structured IOC models, auto-detection/refanging parser, and action-target mapping.
// Mirrors api/Blueboard.Api/Board/Payloads.cs, web/src/lib/ioc.ts, and web/src/lib/actions.ts.

enum IOCKind: String, CaseIterable, Codable, Identifiable, Sendable {
    case ip, domain, url, sha256, sha1, md5, email, user, device, cve

    var id: String { rawValue }

    var label: String {
        switch self {
        case .ip: "IP"
        case .domain: "Domain"
        case .url: "URL"
        case .sha256: "SHA-256"
        case .sha1: "SHA-1"
        case .md5: "MD5"
        case .email: "Email"
        case .user: "User"
        case .device: "Device"
        case .cve: "CVE"
        }
    }

    var placeholder: String {
        switch self {
        case .ip: "203.0.113.50"
        case .domain: "evil.example"
        case .url: "https://evil.example/payload"
        case .sha256: "64-char hex SHA-256"
        case .sha1: "40-char hex SHA-1"
        case .md5: "32-char hex MD5"
        case .email: "phish@evil.example"
        case .user: "alex@contoso.com"
        case .device: "40-char MDE device ID or hostname"
        case .cve: "CVE-2026-1234"
        }
    }

    var symbol: String {
        switch self {
        case .ip: "network"
        case .domain: "globe"
        case .url: "link"
        case .sha256, .sha1, .md5: "number.square"
        case .email: "envelope"
        case .user: "person"
        case .device: "laptopcomputer"
        case .cve: "ladybug"
        }
    }
}

enum IOCVerdict: String, CaseIterable, Codable, Identifiable, Sendable {
    case malicious, suspicious, benign, unknown

    var id: String { rawValue }

    var label: String { rawValue.capitalized }

    var color: Color {
        switch self {
        case .malicious: .red
        case .suspicious: .orange
        case .benign: .green
        case .unknown: .secondary
        }
    }

    var symbol: String {
        switch self {
        case .malicious: "exclamationmark.octagon.fill"
        case .suspicious: "exclamationmark.triangle.fill"
        case .benign: "checkmark.shield.fill"
        case .unknown: "questionmark.circle"
        }
    }
}

struct IOCIndicator: Codable, Identifiable, Hashable, Sendable {
    var kind: String
    var value: String
    var verdict: String
    var source: String?

    var id: String { "\(kind):\(value)" }
    var typedKind: IOCKind? { IOCKind(rawValue: kind.lowercased()) }
    var typedVerdict: IOCVerdict { IOCVerdict(rawValue: verdict.lowercased()) ?? .unknown }

    var isIntelLookupable: Bool {
        ["ip", "domain", "url", "sha256", "sha1", "md5", "cve"].contains(kind.lowercased())
    }
}

struct MessageVerdictInfo: Hashable, Sendable {
    var classification: String
    var confidence: Double
    var determination: String?
}

/// Target that a containment/eradication action can be aimed at (mirrors web/src/lib/actions.ts).
struct ActionTarget: Identifiable, Hashable, Sendable {
    var type: String // device | user | app | indicator | email | incident | detection
    var label: String
    var params: [String: JSONValue]

    var id: String { "\(type):\(label)" }
}

enum IOCParser {
    /// Refangs common SOC defanging (`hxxp`, `[.]`, `(.)`, `[:]`, `[@]`) so pasted indicators validate cleanly.
    static func refang(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        s = s.replacingOccurrences(of: "hxxps://", with: "https://", options: .caseInsensitive)
        s = s.replacingOccurrences(of: "hxxp://", with: "http://", options: .caseInsensitive)
        s = s.replacingOccurrences(of: "hXXps://", with: "https://")
        s = s.replacingOccurrences(of: "hXXp://", with: "http://")
        s = s.replacingOccurrences(of: "[.]", with: ".")
        s = s.replacingOccurrences(of: "(.)", with: ".")
        s = s.replacingOccurrences(of: "[dot]", with: ".", options: .caseInsensitive)
        s = s.replacingOccurrences(of: "[:]", with: ":")
        s = s.replacingOccurrences(of: "[@]", with: "@")
        s = s.replacingOccurrences(of: "(@)", with: "@")
        return s.trimmingCharacters(in: CharacterSet(charactersIn: " ,;\"'<>[]()"))
    }

    /// Infers the most specific IOC kind for a single token.
    static func detectKind(_ raw: String) -> IOCKind? {
        let s = refang(raw)
        guard !s.isEmpty, s.count <= 2048 else { return nil }

        if s.wholeMatch(of: /(?i)^CVE-\d{4}-\d{4,}$/) != nil { return .cve }
        if s.wholeMatch(of: /(?i)^[0-9a-f]{64}$/) != nil { return .sha256 }
        if s.wholeMatch(of: /(?i)^[0-9a-f]{40}$/) != nil { return .sha1 }
        if s.wholeMatch(of: /(?i)^[0-9a-f]{32}$/) != nil { return .md5 }
        if isIPv4(s) || isIPv6(s) { return .ip }
        if let u = URLComponents(string: s), let scheme = u.scheme?.lowercased(),
           (scheme == "http" || scheme == "https"), let host = u.host, !host.isEmpty {
            return .url
        }
        if s.wholeMatch(of: /^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$/) != nil {
            return .email
        }
        if s.wholeMatch(of: /^(?=.{4,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/) != nil {
            return .domain
        }
        return nil
    }

    /// Extracts one or many deduplicated indicators from pasted text (lines, CSV, prose, or defanged lists).
    static func parseBatch(_ text: String, defaultVerdict: IOCVerdict = .suspicious) -> [IOCIndicator] {
        let separators = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: ",;|"))
        var seen = Set<String>()
        var results: [IOCIndicator] = []

        for rawToken in text.components(separatedBy: separators) {
            let cleaned = refang(rawToken)
            guard !cleaned.isEmpty, let kind = detectKind(cleaned) else { continue }
            let normalised = normaliseValue(cleaned, kind: kind)
            let key = "\(kind.rawValue):\(normalised.lowercased())"
            if seen.insert(key).inserted {
                results.append(IOCIndicator(kind: kind.rawValue, value: normalised, verdict: defaultVerdict.rawValue))
            }
            if results.count >= 200 { break }
        }
        return results
    }

    static func normaliseValue(_ value: String, kind: IOCKind) -> String {
        let trimmed = refang(value)
        switch kind {
        case .cve: return trimmed.uppercased()
        case .sha256, .sha1, .md5: return trimmed.lowercased()
        case .domain: return trimmed.lowercased()
        default: return trimmed
        }
    }

    static func validate(_ indicator: IOCIndicator) -> String? {
        guard let kind = indicator.typedKind else { return "Choose an indicator kind" }
        let v = indicator.value.trimmingCharacters(in: .whitespacesAndNewlines)
        if v.isEmpty { return "Enter the indicator value" }
        if v.count > 2048 { return "Indicator value must be at most 2048 characters" }
        if kind == .cve, v.wholeMatch(of: /(?i)^CVE-\d{4}-\d{4,}$/) == nil {
            return "CVE must look like CVE-2026-1234"
        }
        return nil
    }

    /// Default message body when the user posts IOCs without typing an extra prose note.
    static func defaultBody(for indicators: [IOCIndicator]) -> String {
        guard let first = indicators.first else { return "" }
        if indicators.count == 1 {
            return "Indicator: \(first.kind) \(first.value) (\(first.verdict))"
        }
        let preview = indicators.prefix(3).map(\.value).joined(separator: ", ")
        let suffix = indicators.count > 3 ? " +\(indicators.count - 3) more" : ""
        return "Indicators (\(indicators.count)): \(preview)\(suffix)"
    }

    /// Extracts validated `payload.indicators` from a board message.
    static func extractIndicators(from payload: JSONValue?) -> [IOCIndicator] {
        guard let arr = payload?["indicators"]?.array else { return [] }
        return arr.compactMap { item in
            guard let kind = item["kind"]?.string,
                  let value = item["value"]?.string, !value.isEmpty
            else { return nil }
            let verdict = item["verdict"]?.string ?? "unknown"
            let source = item["source"]?.string
            return IOCIndicator(kind: kind, value: value, verdict: verdict, source: source)
        }
    }

    /// Extracts `payload.classification` + `confidence` for `verdict` messages.
    static func extractVerdict(from payload: JSONValue?) -> MessageVerdictInfo? {
        guard let classification = payload?["classification"]?.string else { return nil }
        let confidence = payload?["confidence"]?.double ?? 0
        let determination = payload?["determination"]?.string
        return MessageVerdictInfo(classification: classification, confidence: confidence, determination: determination)
    }

    /// Maps an IOC row to a containment action target (mirrors web/src/lib/actions.ts:targetFromIoc).
    static func actionTarget(for kind: String, value: String) -> ActionTarget? {
        switch kind.lowercased() {
        case "device":
            guard value.wholeMatch(of: /(?i)^[0-9a-f]{40}$/) != nil else { return nil }
            return ActionTarget(type: "device", label: value, params: ["machine_id": .string(value)])
        case "user", "email":
            return ActionTarget(type: "user", label: value, params: ["user": .string(value)])
        case "ip", "domain", "url", "sha1", "sha256", "md5":
            return ActionTarget(type: "indicator", label: value, params: [
                "indicator_type": .string(kind.lowercased()),
                "value": .string(value),
                "title": .string(String("blueboard: \(value)".prefix(200))),
            ])
        default:
            return nil
        }
    }

    /// Maps all actionable entities on an incident to action targets (mirrors web/src/lib/actions.ts:targetsFromEntities).
    static func actionTargets(for incident: IncidentDetail) -> [ActionTarget] {
        var out: [ActionTarget] = []
        if let e = incident.entities {
            for d in e.devices ?? [] {
                if let id = d.mdeDeviceId, !id.isEmpty {
                    out.append(ActionTarget(type: "device", label: d.name ?? id, params: ["machine_id": .string(id)]))
                }
            }
            for u in e.users ?? [] {
                if let user = u.upn ?? u.aadUserId, !user.isEmpty {
                    var params: [String: JSONValue] = ["user": .string(user)]
                    if let aad = u.aadUserId, !aad.isEmpty { params["user_id"] = .string(aad) }
                    out.append(ActionTarget(type: "user", label: u.upn ?? u.name ?? user, params: params))
                }
            }
            for app in e.cloudApps ?? [] {
                if let oid = app.objectId, !oid.isEmpty {
                    out.append(ActionTarget(type: "app", label: app.displayName ?? oid, params: ["service_principal_id": .string(oid)]))
                }
            }
            let addInd: (String, String) -> Void = { kind, val in
                if let t = actionTarget(for: kind, value: val) { out.append(t) }
            }
            (e.ips ?? []).forEach { addInd("ip", $0) }
            (e.domains ?? []).forEach { addInd("domain", $0) }
            (e.urls ?? []).forEach { addInd("url", $0) }
            for f in e.files ?? [] {
                if let sha256 = f.sha256, !sha256.isEmpty { addInd("sha256", sha256) }
                else if let sha1 = f.sha1, !sha1.isEmpty { addInd("sha1", sha1) }
            }
        }
        out.append(ActionTarget(type: "incident", label: "INC \(incident.graphId)", params: ["incident_id": .string(incident.graphId)]))
        return out
    }

    private static func isIPv4(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { p in
            guard let n = Int(p), (0...255).contains(n) else { return false }
            return String(n) == p
        }
    }

    private static func isIPv6(_ s: String) -> Bool {
        guard s.contains(":"), !s.contains(" "), s.count >= 2, s.count <= 45 else { return false }
        var addr = in6_addr()
        return s.withCString { inet_pton(AF_INET6, $0, &addr) == 1 }
    }
}

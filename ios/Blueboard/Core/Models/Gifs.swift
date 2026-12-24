import Foundation

// Slack-like GIF support helpers and strict URL safety checks.
// Mirrors api/Blueboard.Api/Board/Gifs.cs and web/src/lib/gifs.ts.
// Security model: the app only ever loads animated GIFs from the exact trusted CDN host allowlist
// over HTTPS, preventing tracking pixels and SSRF/leakage.

struct GifPayload: Codable, Hashable, Sendable {
    var url: String
    var previewUrl: String?
    var title: String?
    var width: Int?
    var height: Int?
    var provider: String?

    var displayTitle: String {
        let t = title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return t.isEmpty ? "GIF" : t
    }

    var providerDisplayName: String {
        (provider ?? Gifs.providerOf(url)) == "tenor" ? "Tenor" : "GIPHY"
    }

    var aspectRatio: CGFloat? {
        guard let w = width, let h = height, w > 0, h > 0 else { return nil }
        return CGFloat(w) / CGFloat(h)
    }
}

struct GifItem: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var title: String
    var url: String
    var previewUrl: String
    var width: Int?
    var height: Int?
    var provider: String
    var tags: [String]?

    var toPayload: GifPayload {
        let trimmedTitle = String(title.trimmingCharacters(in: .whitespacesAndNewlines).prefix(200))
        return GifPayload(
            url: url,
            previewUrl: Gifs.isAllowedUrl(previewUrl) ? previewUrl : nil,
            title: trimmedTitle.isEmpty ? nil : trimmedTitle,
            width: width,
            height: height,
            provider: provider == "tenor" ? "tenor" : Gifs.providerOf(url)
        )
    }
}

struct GifSearchResponse: Decodable, Sendable {
    var enabled: Bool
    var provider: String
    var items: [GifItem]
}

struct GifCommand: Equatable, Sendable {
    var command: String
    var query: String
}

enum Gifs {
    static let allowedHosts: Set<String> = [
        "media.giphy.com",
        "media0.giphy.com",
        "media1.giphy.com",
        "media2.giphy.com",
        "media3.giphy.com",
        "media4.giphy.com",
        "i.giphy.com",
        "media.tenor.com",
        "c.tenor.com",
    ]

    static let quickChips: [String] = [
        "this is fine",
        "lgtm",
        "party",
        "coffee",
        "suspicious",
        "ship it",
        "hackerman",
    ]

    /// Returns true only for clean https:// URLs on the exact allowlisted GIF CDN hosts.
    static func isAllowedUrl(_ raw: String?) -> Bool {
        guard let raw, !raw.isEmpty, raw.count <= 2048 else { return false }
        for scalar in raw.unicodeScalars {
            if scalar.value < 0x20 || scalar.value == 0x7F { return false }
            if scalar.properties.isWhitespace { return false }
            if scalar == "(" || scalar == ")" || scalar == "<" || scalar == ">" { return false }
        }
        guard let components = URLComponents(string: raw),
              components.scheme?.lowercased() == "https",
              components.user == nil,
              components.password == nil,
              components.port == nil,
              components.fragment == nil,
              let rawHost = components.host,
              !rawHost.isEmpty
        else {
            return false
        }
        let host = rawHost.hasSuffix(".") ? String(rawHost.dropLast()).lowercased() : rawHost.lowercased()
        return allowedHosts.contains(host)
    }

    /// tenor.com and its subdomains only: a bare suffix check would also accept eviltenor.com.
    static func providerOf(_ url: String) -> String {
        guard let host = URLComponents(string: url)?.host?.lowercased() else { return "giphy" }
        let trimmed = host.hasSuffix(".") ? String(host.dropLast()) : host
        return trimmed == "tenor.com" || trimmed.hasSuffix(".tenor.com") ? "tenor" : "giphy"
    }

    /// Detects Slack-style `/giphy <query>` or `/gif <query>` commands in the composer.
    static func parseCommand(_ text: String) -> GifCommand? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let match = trimmed.wholeMatch(of: /(?i)^\/(giphy|gif)(?:\s+([\s\S]*))?$/) else {
            return nil
        }
        let command = String(match.output.1).lowercased()
        let query = match.output.2.map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
        return GifCommand(command: command, query: query)
    }

    /// Extracts and validates `payload.gif` from a board message payload.
    static func extract(from payload: JSONValue?) -> GifPayload? {
        guard let gif = payload?["gif"], case .object = gif else { return nil }
        guard case .string(let url)? = gif["url"], isAllowedUrl(url) else { return nil }

        let preview: String? = if case .string(let p)? = gif["preview_url"], isAllowedUrl(p) { p } else { nil }
        let title: String? = if case .string(let t)? = gif["title"] {
            String(t.trimmingCharacters(in: .whitespacesAndNewlines).prefix(200))
        } else {
            nil
        }
        let width: Int? = if let n = gif["width"]?.double, let i = Int(exactly: n), (1...4096).contains(i) { i } else { nil }
        let height: Int? = if let n = gif["height"]?.double, let i = Int(exactly: n), (1...4096).contains(i) { i } else { nil }
        let provider: String = if case .string(let p)? = gif["provider"], p == "tenor" || p == "giphy" {
            p
        } else {
            providerOf(url)
        }

        return GifPayload(
            url: url,
            previewUrl: preview,
            title: title?.isEmpty == true ? nil : title,
            width: width,
            height: height,
            provider: provider
        )
    }

    /// Matches the backend/web auto-generated body so the message doesn't duplicate the GIF caption.
    static func isAutoBody(_ body: String, for gif: GifPayload) -> Bool {
        body.trimmingCharacters(in: .whitespacesAndNewlines) == "GIF: \(gif.displayTitle)"
    }

    private static func giphy(_ id: String, _ title: String, _ tags: [String]) -> GifItem {
        GifItem(
            id: id,
            title: title,
            url: "https://media.giphy.com/media/\(id)/giphy.gif",
            previewUrl: "https://media.giphy.com/media/\(id)/200w.gif",
            width: 480,
            height: 270,
            provider: "giphy",
            tags: tags
        )
    }

    /// Local fallback matching the backend curated library so GIF search responds immediately even offline.
    static let curated: [GifItem] = [
        giphy("3o7abKhOpu0NwenH3O", "Thumbs up — looks good", ["thumbs", "up", "lgtm", "approve", "approved", "yes", "ok", "good", "nice"]),
        giphy("QMHoU66sBXqqLqYvGO", "This is fine", ["fine", "fire", "incident", "sev1", "alert", "chaos", "monday", "oncall", "panic"]),
        giphy("l0MYt5jPR6QX5pnqM", "Party celebration", ["party", "celebrate", "win", "resolved", "closed", "done", "yay", "woohoo", "friday"]),
        giphy("3ohzdIuqJoo8QdKlnW", "Yes! Let's go", ["yes", "letsgo", "celebrate", "win", "awesome", "ship", "done"]),
        giphy("xT0xeJpnrWC4XWblEk", "Mind blown", ["mind", "blown", "wow", "whoa", "discovery", "finding", "cve", "zero", "day"]),
        giphy("13HgwGsXF0aiGY", "Typing furiously", ["hack", "hacker", "hackerman", "typing", "coding", "kql", "hunt", "hunting", "investigating"]),
        giphy("3o6Zt481isNVuQI1l6", "Cat typing on keyboard", ["cat", "typing", "work", "triage", "investigating", "busy", "keyboard"]),
        giphy("uWzS6ZLs0AaVOJlgRd", "Grabbing popcorn", ["popcorn", "watching", "waiting", "drama", "logs", "audit"]),
        giphy("3o7TKTDn976rzVgky4", "Suspicious squinting", ["suspicious", "sus", "hmm", "doubt", "ioc", "phishing", "threat", "investigate"]),
        giphy("TJawtKM6OCKkvwCIqX", "Facepalm", ["facepalm", "oops", "fail", "false", "positive", "sigh", "bruh", "misconfig"]),
        giphy("l41lFw057lAJQMwg0", "Coffee time", ["coffee", "morning", "oncall", "shift", "handover", "tired", "caffeine"]),
        giphy("3oriO0OEd9QIDdllqo", "Hello wave", ["hello", "hi", "wave", "hey", "welcome", "morning", "handover", "general"]),
        giphy("26u4lOMA8JKSnL9Uk", "Mission accomplished", ["done", "complete", "contained", "eradicated", "mission", "accomplished", "ship", "clean"]),
        giphy("xT5LMHxhOfscxPfIfm", "Ship it!", ["ship", "deploy", "release", "merge", "go", "rocket", "launch"]),
        giphy("5VKbvrjxpVJCM", "Excited reaction", ["wow", "nice", "excited", "awesome", "cool", "amazing", "great"]),
        giphy("3oEjI6SIIHBdRxXI40", "Waiting / loading", ["waiting", "loading", "pending", "approval", "soon", "patience"]),
        giphy("d3mlE7uhX8KFgEmY", "Smart move", ["smart", "big", "brain", "idea", "clever", "genius", "playbook"]),
        giphy("l2JehQ2GitHGdVG9y", "Alert / alarm", ["alert", "alarm", "siren", "critical", "high", "incident", "breach", "paged"]),
        giphy("111ebonMs90YLu", "Approved nod", ["approve", "approved", "nod", "nice", "good", "lgtm", "agree", "cheers"]),
        giphy("Ju7l5y9osyymQ", "Never gonna give you up", ["rick", "rickroll", "music", "dance", "fun", "troll"]),
    ]

    static func searchCurated(_ query: String, limit: Int = 16) -> [GifItem] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return Array(curated.prefix(limit)) }
        let tokens = q.split(whereSeparator: \.isWhitespace).map(String.init)
        let scored: [(item: GifItem, score: Int)] = curated.compactMap { item in
            let tags = item.tags ?? []
            let title = item.title.lowercased()
            var score = 0
            for t in tokens {
                if tags.contains(t) { score += 10 }
                else if tags.contains(where: { $0.hasPrefix(t) }) { score += 6 }
                else if title.contains(t) { score += 4 }
                else if tags.contains(where: { $0.contains(t) }) { score += 2 }
            }
            return score > 0 ? (item, score) : nil
        }
        let sorted = scored.sorted { $0.score > $1.score }.prefix(limit).map(\.item)
        return sorted.isEmpty ? Array(curated.prefix(min(limit, 6))) : Array(sorted)
    }
}

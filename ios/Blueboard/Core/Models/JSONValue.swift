import Foundation

/// Arbitrary JSON (message payloads, action params). Read-only helpers for the few fields the app looks at.
enum JSONValue: Codable, Hashable, Sendable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let n = try? c.decode(Double.self) { self = .number(n) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else if let a = try? c.decode([JSONValue].self) { self = .array(a) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .string(let s): try c.encode(s)
        case .number(let n): try c.encode(n)
        case .bool(let b): try c.encode(b)
        case .object(let o): try c.encode(o)
        case .array(let a): try c.encode(a)
        case .null: try c.encodeNil()
        }
    }

    /// Looks a key up as written or camelCased: the API client's .convertFromSnakeCase also rewrites dictionary keys.
    subscript(key: String) -> JSONValue? {
        guard case .object(let o) = self else { return nil }
        return o[key] ?? o[Self.camel(key)]
    }

    static func camel(_ snake: String) -> String {
        let parts = snake.split(separator: "_")
        guard let first = parts.first else { return snake }
        return String(first) + parts.dropFirst().map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined()
    }

    /// "machineId" or "machine_id" → "Machine id".
    static func label(_ key: String) -> String {
        var out = ""
        for c in key {
            if c == "_" { out.append(" ") } else if c.isUppercase { out.append(" "); out.append(Character(c.lowercased())) } else { out.append(c) }
        }
        return out.prefix(1).uppercased() + out.dropFirst()
    }

    var string: String? {
        switch self {
        case .string(let s): s
        case .number(let n): Int64(exactly: n).map(String.init) ?? String(n)
        case .bool(let b): String(b)
        default: nil
        }
    }

    var double: Double? { if case .number(let n) = self { n } else { nil } }
    var object: [String: JSONValue]? { if case .object(let o) = self { o } else { nil } }
    var array: [JSONValue]? { if case .array(let a) = self { a } else { nil } }

    /// One-line text for a value in a key/value list (action params).
    var display: String {
        switch self {
        case .string(let s): s
        case .number, .bool: string ?? ""
        case .null: "—"
        case .array(let a): a.map(\.display).joined(separator: ", ")
        case .object:
            (try? String(data: JSONEncoder.sorted.encode(self), encoding: .utf8)) ?? ""
        }
    }
}

extension JSONEncoder {
    static let sorted: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }()
}

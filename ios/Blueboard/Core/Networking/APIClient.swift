import Foundation

/// An error the board returned (`{"error": "..."}`) or a transport failure, with text fit to show next to the control.
struct APIError: LocalizedError, Equatable, Sendable {
    var status: Int
    var message: String
    var retryAfter: String?

    var errorDescription: String? { message }
    var isUnauthorized: Bool { status == 401 }
    var isOffline: Bool { status == 0 }

    static func offline(_ detail: String) -> APIError { .init(status: 0, message: detail) }
}

/// Supplies the auth header for each call; `refresh` forces a new token after a 401.
protocol CredentialProvider: Sendable {
    func authorization(refresh: Bool) async throws -> [String: String]
}

/// JSON client for the board API. snake_case both ways, ISO-8601 dates with or without fractional seconds.
/// A 401 retries once with a refreshed token (an access token can expire right at a clock-skew boundary), as the web does.
struct APIClient: Sendable {
    let baseURL: URL
    let credentials: CredentialProvider
    var session: URLSession = .shared

    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        d.dateDecodingStrategy = .custom { decoder in
            let c = try decoder.singleValueContainer()
            let s = try c.decode(String.self)
            if let date = BoardDate.parse(s) { return date }
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "unrecognised date \(s)")
        }
        return d
    }()

    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.keyEncodingStrategy = .convertToSnakeCase
        return e
    }()

    func get<T: Decodable>(_ path: String, query: [URLQueryItem] = []) async throws -> T {
        try await send(path, method: "GET", query: query, body: Optional<Empty>.none)
    }

    func post<T: Decodable, B: Encodable>(_ path: String, body: B) async throws -> T {
        try await send(path, method: "POST", body: body)
    }

    func put<T: Decodable, B: Encodable>(_ path: String, body: B) async throws -> T {
        try await send(path, method: "PUT", body: body)
    }

    func delete(_ path: String) async throws {
        let _: Empty = try await send(path, method: "DELETE", body: Optional<Empty>.none)
    }

    /// URLComponents leaves "+" as it is in a query, and the board reads it as a space: escape it.
    func url(_ path: String, query: [URLQueryItem] = []) -> URL {
        var components = URLComponents(url: baseURL.appending(path: path), resolvingAgainstBaseURL: false)!
        if !query.isEmpty {
            components.queryItems = query
            components.percentEncodedQuery = components.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        }
        return components.url!
    }

    func send<T: Decodable, B: Encodable>(_ path: String, method: String, query: [URLQueryItem] = [], body: B?) async throws -> T {
        var req = URLRequest(url: url(path, query: query))
        req.httpMethod = method
        req.timeoutInterval = 20
        req.setValue("application/json", forHTTPHeaderField: "accept")
        req.setValue(UserAgent.value, forHTTPHeaderField: "user-agent")
        if let body {
            req.httpBody = try Self.encoder.encode(body)
            req.setValue("application/json", forHTTPHeaderField: "content-type")
        }

        var (data, res) = try await perform(req, refresh: false)
        if res.statusCode == 401 {
            (data, res) = try await perform(req, refresh: true)
        }
        guard (200..<300).contains(res.statusCode) else {
            let msg = (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error
            throw APIError(status: res.statusCode, message: msg ?? HTTPURLResponse.localizedString(forStatusCode: res.statusCode).capitalized,
                           retryAfter: res.value(forHTTPHeaderField: "retry-after"))
        }
        if res.statusCode == 204 || data.isEmpty, let empty = Empty() as? T { return empty }
        do {
            return try Self.decoder.decode(T.self, from: data)
        } catch {
            throw APIError(status: -1, message: "The board sent a response this app doesn't understand. Update the app or check the board version.")
        }
    }

    private func perform(_ base: URLRequest, refresh: Bool) async throws -> (Data, HTTPURLResponse) {
        var req = base
        do {
            for (k, v) in try await credentials.authorization(refresh: refresh) { req.setValue(v, forHTTPHeaderField: k) }
            let (data, res) = try await session.data(for: req)
            guard let http = res as? HTTPURLResponse else { throw APIError.offline("No response from the board.") }
            return (data, http)
        } catch let e as APIError {
            throw e
        } catch let e as URLError where e.code == .cancelled {
            throw CancellationError()
        } catch let e as URLError {
            throw APIError.offline(e.code == .notConnectedToInternet ? "You're offline." : "Can't reach the board: \(e.localizedDescription)")
        }
    }

    private struct ErrorBody: Decodable { var error: String }
}

/// A body or response with no content.
struct Empty: Codable, Sendable {}

enum UserAgent {
    static let value: String = {
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        let b = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0"
        return "blueboard-ios/\(v) (\(b))"
    }()
}

enum BoardDate {
    nonisolated(unsafe) private static let fractional: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    nonisolated(unsafe) private static let plain: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    private static let lock = NSLock()

    /// PostgreSQL writes up to 7 fractional digits; ISO8601DateFormatter wants at most 3, so trim before parsing.
    static func parse(_ raw: String) -> Date? {
        var s = raw
        if let dot = s.firstIndex(of: "."), let end = s[dot...].firstIndex(where: { $0 == "Z" || $0 == "+" || $0 == "-" }) {
            let digits = s[s.index(after: dot)..<end]
            if digits.count > 3 { s.replaceSubrange(s.index(after: dot)..<end, with: digits.prefix(3)) }
        }
        lock.lock()
        defer { lock.unlock() }
        return fractional.date(from: s) ?? plain.date(from: s)
    }
}

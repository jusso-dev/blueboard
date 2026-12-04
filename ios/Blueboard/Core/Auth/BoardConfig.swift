import Foundation

/// What the board's web host serves at /config.json (web/host/WebConfig.cs). One URL configures the app:
/// "entra" gives the tenant, client id and scope; "dev" (local demo only) gives just the API base.
struct BoardConfig: Codable, Equatable, Sendable {
    var mode: String?
    var tenantId: String?
    var clientId: String?
    var authority: String?
    var apiBaseUrl: String
    var scope: String?

    var isDev: Bool { mode == "dev" }
    var apiBase: URL? { URL(string: apiBaseUrl) }

    /// Fetches /config.json from the web address the person typed. Accepts "board.example.com" and adds https.
    static func fetch(from input: String, session: URLSession = .shared) async throws -> (BoardConfig, URL) {
        let web = try normalise(input)
        var req = URLRequest(url: web.appending(path: "config.json"))
        req.cachePolicy = .reloadIgnoringLocalCacheData
        req.timeoutInterval = 15
        let (data, res): (Data, URLResponse)
        do { (data, res) = try await session.data(for: req) }
        catch { throw APIError.offline("Couldn't reach \(web.host() ?? input): \(error.localizedDescription)") }
        guard (res as? HTTPURLResponse)?.statusCode == 200 else {
            throw APIError(status: (res as? HTTPURLResponse)?.statusCode ?? 0, message: "That address doesn't serve a Blueboard configuration (/config.json).")
        }
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        guard let config = try? d.decode(BoardConfig.self, from: data), let api = config.apiBase else {
            throw APIError(status: -1, message: "The board's /config.json is missing api_base_url.")
        }
        if !config.isDev {
            guard config.clientId != nil, config.authority != nil, config.scope != nil else {
                throw APIError(status: -1, message: "The board's /config.json is missing its Entra sign-in settings.")
            }
            guard api.scheme == "https" else { throw APIError(status: -1, message: "The board's API must use https.") }
        }
        return (config, web)
    }

    static func normalise(_ input: String) throws -> URL {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if !s.contains("://") { s = (s.hasPrefix("localhost") || s.hasPrefix("127.0.0.1") ? "http://" : "https://") + s }
        guard var c = URLComponents(string: s), let host = c.host, !host.isEmpty, c.scheme == "https" || c.scheme == "http" else {
            throw APIError(status: -1, message: "Enter the board's web address, for example blueboard.contoso.com.")
        }
        c.path = ""
        c.query = nil
        c.fragment = nil
        return c.url!
    }
}

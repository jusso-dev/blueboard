import AuthenticationServices
import CryptoKit
import Foundation

/// Microsoft Entra sign-in: OAuth 2.0 authorisation code with PKCE in ASWebAuthenticationSession (the system browser
/// sheet, so SSO, MFA and Conditional Access work as they do in Safari), then silent refresh with the refresh token.
///
/// The API only accepts people's tokens whose `azp` is the board's own app registration, so the app signs in with the
/// board's client id. The registration needs a "Mobile and desktop applications" redirect URI of `redirectURI`
/// (infra/entra-app.sh adds it when IOS_BUNDLE_ID is set).
enum EntraAuth {
    static let callbackScheme = "msauth.dev.jusso.blueboard"
    static let redirectURI = "\(callbackScheme)://auth"
    /// ASWebAuthenticationSession must be retained while it runs.
    @MainActor private static var live: ASWebAuthenticationSession?

    struct Tokens: Codable, Sendable {
        var accessToken: String
        var refreshToken: String?
        var expiresAt: Date

        var isFresh: Bool { expiresAt.timeIntervalSinceNow > 120 }
    }

    enum Failure: LocalizedError {
        case cancelled, state, missingCode, server(String), signInRequired

        var errorDescription: String? {
            switch self {
            case .cancelled: "Sign-in was cancelled."
            case .state: "Sign-in response didn't match the request. Try again."
            case .missingCode: "Microsoft didn't return a sign-in code."
            case .server(let s): s
            case .signInRequired: "Your session ended. Sign in again."
            }
        }
    }

    private static func scopes(_ config: BoardConfig) -> String {
        [config.scope ?? "", "offline_access", "openid", "profile"].filter { !$0.isEmpty }.joined(separator: " ")
    }

    private static func endpoint(_ config: BoardConfig, _ leaf: String) -> URL {
        URL(string: config.authority!.trimmingCharacters(in: CharacterSet(charactersIn: "/")))!
            .appending(path: "oauth2/v2.0/\(leaf)")
    }

    /// Interactive sign-in. `anchor` is the window to present over.
    @MainActor
    static func signIn(config: BoardConfig, anchor: ASPresentationAnchor, loginHint: String? = nil) async throws -> Tokens {
        let verifier = randomURLSafe(32)
        let challenge = Data(SHA256.hash(data: Data(verifier.utf8))).base64URL
        let state = randomURLSafe(16)
        var c = URLComponents(url: endpoint(config, "authorize"), resolvingAgainstBaseURL: false)!
        c.queryItems = [
            .init(name: "client_id", value: config.clientId),
            .init(name: "response_type", value: "code"),
            .init(name: "redirect_uri", value: redirectURI),
            .init(name: "response_mode", value: "query"),
            .init(name: "scope", value: scopes(config)),
            .init(name: "state", value: state),
            .init(name: "code_challenge", value: challenge),
            .init(name: "code_challenge_method", value: "S256"),
            .init(name: "prompt", value: "select_account"),
        ]
        if let loginHint { c.queryItems?.append(.init(name: "login_hint", value: loginHint)) }

        let callback: URL = try await withCheckedThrowingContinuation { cont in
            let session = ASWebAuthenticationSession(url: c.url!, callback: .customScheme(callbackScheme)) { url, error in
                if let url { cont.resume(returning: url) }
                else if (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin { cont.resume(throwing: Failure.cancelled) }
                else { cont.resume(throwing: error ?? Failure.missingCode) }
            }
            let provider = AnchorProvider(anchor: anchor)
            session.presentationContextProvider = provider
            session.prefersEphemeralWebBrowserSession = false
            objc_setAssociatedObject(session, &AnchorProvider.key, provider, .OBJC_ASSOCIATION_RETAIN)
            live = session
            session.start()
        }
        live = nil

        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        if let err = items.first(where: { $0.name == "error_description" })?.value ?? items.first(where: { $0.name == "error" })?.value {
            throw Failure.server(err)
        }
        guard items.first(where: { $0.name == "state" })?.value == state else { throw Failure.state }
        guard let code = items.first(where: { $0.name == "code" })?.value else { throw Failure.missingCode }
        return try await token(config, [
            "grant_type": "authorization_code", "code": code, "redirect_uri": redirectURI, "code_verifier": verifier,
        ])
    }

    /// Silent refresh. Throws `.signInRequired` when the refresh token is no longer accepted (revoked, CA, expired).
    static func refresh(config: BoardConfig, refreshToken: String) async throws -> Tokens {
        try await token(config, ["grant_type": "refresh_token", "refresh_token": refreshToken])
    }

    private static func token(_ config: BoardConfig, _ params: [String: String]) async throws -> Tokens {
        var req = URLRequest(url: endpoint(config, "token"))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "content-type")
        var all = params
        all["client_id"] = config.clientId
        all["scope"] = scopes(config)
        req.httpBody = all.map { "\($0.key)=\($0.value.formEncoded)" }.joined(separator: "&").data(using: .utf8)

        let data: Data, res: URLResponse
        do { (data, res) = try await URLSession.shared.data(for: req) }
        catch let e as URLError where e.code != .cancelled { throw APIError.offline("Can't reach Microsoft sign-in: \(e.localizedDescription)") }
        struct Body: Decodable {
            var access_token: String?
            var refresh_token: String?
            var expires_in: Double?
            var error: String?
            var error_description: String?
        }
        guard let body = try? JSONDecoder().decode(Body.self, from: data) else {
            throw APIError(status: (res as? HTTPURLResponse)?.statusCode ?? 0, message: "Microsoft sign-in is unavailable. Try again shortly.")
        }
        guard (res as? HTTPURLResponse)?.statusCode == 200, let at = body.access_token else {
            if body.error == "invalid_grant" || body.error == "interaction_required" || body.error == "login_required" || body.error == "consent_required" {
                throw Failure.signInRequired
            }
            throw Failure.server(body.error_description?.components(separatedBy: "\r\n").first ?? body.error ?? "Sign-in failed.")
        }
        return Tokens(accessToken: at, refreshToken: body.refresh_token ?? params["refresh_token"],
                      expiresAt: .now.addingTimeInterval(body.expires_in ?? 3600))
    }

    /// Logout at Entra (ends the browser SSO session too). Best effort.
    @MainActor
    static func endSession(config: BoardConfig, anchor: ASPresentationAnchor) async {
        var c = URLComponents(url: endpoint(config, "logout"), resolvingAgainstBaseURL: false)!
        c.queryItems = [.init(name: "post_logout_redirect_uri", value: redirectURI)]
        _ = try? await withCheckedThrowingContinuation { (cont: CheckedContinuation<URL, Error>) in
            let session = ASWebAuthenticationSession(url: c.url!, callback: .customScheme(callbackScheme)) { url, error in
                if let url { cont.resume(returning: url) } else { cont.resume(throwing: error ?? Failure.cancelled) }
            }
            let provider = AnchorProvider(anchor: anchor)
            session.presentationContextProvider = provider
            objc_setAssociatedObject(session, &AnchorProvider.key, provider, .OBJC_ASSOCIATION_RETAIN)
            live = session
            session.start()
        }
        live = nil
    }

    private static func randomURLSafe(_ bytes: Int) -> String {
        var b = [UInt8](repeating: 0, count: bytes)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes, &b)
        return Data(b).base64URL
    }
}

private final class AnchorProvider: NSObject, ASWebAuthenticationPresentationContextProviding {
    nonisolated(unsafe) static var key = 0
    let anchor: ASPresentationAnchor
    init(anchor: ASPresentationAnchor) { self.anchor = anchor }
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { anchor }
}

extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

private extension String {
    var formEncoded: String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return addingPercentEncoding(withAllowedCharacters: allowed) ?? self
    }
}

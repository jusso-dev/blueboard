import AuthenticationServices
import Foundation
import Observation
import WidgetKit

/// The signed-in session: which board (config), how to authenticate (Entra tokens or a dev handle), and who the board
/// says we are (/me). Everything sensitive is in the Keychain; nothing is in UserDefaults.
@Observable @MainActor
final class SessionStore {
    enum Phase: Equatable { case loading, needsBoard, needsSignIn, signedIn }

    private(set) var phase: Phase = .loading
    private(set) var config: BoardConfig?
    private(set) var webURL: URL?
    private(set) var me: Me?
    private(set) var api: BoardAPI?
    var error: String?

    private let tokens = TokenBox()

    /// Bumped the moment a session starts ending (sign-out, expiry, forget) and when a new one starts. A store captures
    /// it when created and publishes only while it is unchanged, so a refresh still in flight from an old session
    /// (even one for the same handle on another board) can never write the widget snapshot.
    private(set) var generation = 0

    /// Whether `generation` still names the session a store was created for.
    func isCurrent(_ g: Int) -> Bool { g == generation && phase == .signedIn }

    private enum Key {
        static let config = "board.config"
        static let web = "board.web"
        static let tokens = "entra.tokens"
        static let devHandle = "dev.handle"
    }

    /// One session for the process: the scene, background refresh and notification actions all use it.
    static let shared = SessionStore()
    private var restoring: Task<Void, Never>?

    init() {}

    /// Restores once, however many callers (scene, background task, notification action) ask.
    func ensureRestored() async {
        if phase != .loading { return }
        if let restoring { return await restoring.value }
        let t = Task { await restore() }
        restoring = t
        await t.value
    }

    /// Keychain items outlive deleting the app, so a reinstall would open signed in with the old refresh token. The
    /// App Group container is removed with the app: no install marker there means this is a fresh install.
    static let installMarker = "board.installed"

    /// Every Keychain item a session leaves behind.
    static let sessionKeys = [Key.config, Key.web, Key.tokens, Key.devHandle, "board.me", PushRegistrar.tokenKey]

    static func forgetPreviousInstall(
        defaults: UserDefaults = AppGroup.defaults,
        clear: (String) -> Void = { Keychain.set(nil, for: $0) }
    ) {
        guard !defaults.bool(forKey: installMarker) else { return }
        sessionKeys.forEach(clear)
        defaults.set(true, forKey: installMarker)
    }

    func restore() async {
        Self.forgetPreviousInstall()
        #if DEBUG
        // UI testing and screenshots: `-BBBoard localhost:3417 -BBDevHandle analyst2` connects to a local demo board.
        if let board = UserDefaults.standard.string(forKey: "BBBoard") {
            await connect(to: board)
            if let handle = UserDefaults.standard.string(forKey: "BBDevHandle"), config?.isDev == true { await signInDev(handle: handle) }
            if let open = UserDefaults.standard.string(forKey: "BBOpen"), let url = URL(string: open) { AppRouter.shared.pendingURL = url }
            return
        }
        #endif
        guard let config = Keychain.codable(BoardConfig.self, for: Key.config),
              let web = Keychain.get(Key.web).flatMap({ String(data: $0, encoding: .utf8) }).flatMap(URL.init(string:)) else {
            phase = .needsBoard
            return
        }
        self.config = config
        self.webURL = web
        if IdleSignOut.shared.isExpired() {
            await PushRegistrar.shared.unregister(api: nil)
            await reset(keepBoard: true)
            error = "Signed out after inactivity."
            return
        }
        if config.isDev {
            guard let handle = Keychain.get(Key.devHandle).flatMap({ String(data: $0, encoding: .utf8) }) else { phase = .needsSignIn; return }
            await tokens.setDev(handle)
        } else {
            guard let t = Keychain.codable(EntraAuth.Tokens.self, for: Key.tokens) else { phase = .needsSignIn; return }
            await tokens.setEntra(t, config: config)
        }
        await finishSignIn(offlineOK: true)
    }

    /// Step 1: the person types the board's web address; we read its /config.json.
    func connect(to address: String) async {
        error = nil
        do {
            let (config, web) = try await BoardConfig.fetch(from: address)
            if config != self.config {
                await tokens.clear()
                Keychain.set(nil, for: Key.tokens)
                Keychain.set(nil, for: Key.devHandle)
                Keychain.set(nil, for: "board.me")
            }
            self.config = config
            self.webURL = web
            Keychain.setCodable(config, for: Key.config)
            Keychain.set(Data(web.absoluteString.utf8), for: Key.web)
            phase = .needsSignIn
        } catch {
            self.error = error.localizedDescription
        }
    }

    func signIn(anchor: ASPresentationAnchor) async {
        guard let config else { return }
        error = nil
        do {
            let t = try await EntraAuth.signIn(config: config, anchor: anchor)
            Keychain.setCodable(t, for: Key.tokens)
            await tokens.setEntra(t, config: config)
            await finishSignIn(offlineOK: false)
        } catch EntraAuth.Failure.cancelled {
            // Silent: the person closed the sheet.
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// Local demo only: the API runs with DEV_AUTH and accepts `Bearer dev:<handle>`.
    func signInDev(handle: String) async {
        error = nil
        Keychain.set(Data(handle.utf8), for: Key.devHandle)
        await tokens.setDev(handle)
        await finishSignIn(offlineOK: false)
    }

    private func finishSignIn(offlineOK: Bool) async {
        guard let config, let base = config.apiBase else { phase = .needsBoard; return }
        let api = BoardAPI(client: APIClient(baseURL: base, credentials: tokens))
        self.api = api
        do {
            let me = try await api.me()
            guard me.isHuman else {
                // The credential works (/me just answered), so remove this phone from the board too.
                await PushRegistrar.shared.unregister(api: api)
                await reset(keepBoard: true)
                error = "@\(me.handle) is an agent identity. The app is for people."
                return
            }
            self.me = me
            Keychain.setCodable(CachedMe(me: me), for: "board.me")
            generation += 1
            SignedInFlag.set(handle: me.handle, principalId: me.id)
            if !offlineOK { IdleSignOut.shared.touch(force: true) }
            phase = .signedIn
        } catch let e as APIError where offlineOK && (e.isOffline || e.status >= 500 || e.status == 429 || e.status <= 0) {
            // Open with the last known identity; the views show the offline state and retry.
            if let cached = Keychain.codable(CachedMe.self, for: "board.me") {
                me = cached.me
                generation += 1
                SignedInFlag.set(handle: cached.me.handle, principalId: cached.me.id)
                phase = .signedIn
                BackgroundRefresh.schedule()
            } else {
                error = e.message
                phase = .needsSignIn
            }
        } catch let e as APIError where e.isUnauthorized || e.status == 403 {
            // The board refused this session: stop pushes to this phone too, not only the local credentials.
            await PushRegistrar.shared.unregister(api: nil)
            await reset(keepBoard: true)
            self.error = e.message
        } catch {
            // Anything else (bad config, unexpected response) keeps the tokens: retry is possible.
            self.error = error.localizedDescription
            if offlineOK, let cached = Keychain.codable(CachedMe.self, for: "board.me") {
                me = cached.me
                generation += 1
                SignedInFlag.set(handle: cached.me.handle, principalId: cached.me.id)
                phase = .signedIn
            } else {
                phase = .needsSignIn
            }
        }
    }

    /// Called by views when a call comes back 401 after the client's own refresh: the session is over.
    /// The board refused the session. `generation`: the session that saw the refusal; a late 401 from an older one
    /// (a request sent before sign-out that answered after a new sign-in) leaves the current session alone.
    func sessionExpired(generation seen: Int? = nil) async {
        guard phase == .signedIn else { return }
        if let seen, seen != generation { return }
        generation += 1
        phase = .loading // see signOut
        // The credential is dead, so the board can't be told; unregistering from APNs kills the token instead, and the
        // board drops the device on its next push to it.
        await PushRegistrar.shared.unregister(api: nil)
        await reset(keepBoard: true)
        error = EntraAuth.Failure.signInRequired.errorDescription
    }

    func signOut(anchor: ASPresentationAnchor?) async {
        // Before the first await: a refresh that finishes while the device is being unregistered must not publish.
        generation += 1
        // With the generation: a signed-in phase under a new generation would build a new main view, which registers this
        // phone for pushes again while it is being removed.
        phase = .loading
        SignedInFlag.clear()
        await PushRegistrar.shared.unregister(api: api)
        // Clear the local session before the browser logout: if the app is killed while that page is open, the next
        // launch must not restore the session. The logout only needs the board's configuration, captured here.
        let logout = config.flatMap { $0.isDev ? nil : $0 }
        await reset(keepBoard: true)
        if let logout, let anchor { await EntraAuth.endSession(config: logout, anchor: anchor) }
    }

    func forgetBoard() async {
        generation += 1
        phase = .loading // see signOut
        SignedInFlag.clear()
        await PushRegistrar.shared.unregister(api: api)
        await reset(keepBoard: false)
    }

    private func reset(keepBoard: Bool) async {
        SignedInFlag.clear()
        await tokens.clear()
        Keychain.set(nil, for: Key.tokens)
        Keychain.set(nil, for: Key.devHandle)
        Keychain.set(nil, for: "board.me")
        BoardSnapshot.clear()
        Drafts.store.removeAll()
        IdleSignOut.shared.reset()
        // The widget would otherwise show the last incidents until its next scheduled refresh.
        WidgetCenter.shared.reloadAllTimelines()
        AppRouter.shared.reset()
        me = nil
        api = nil
        if !keepBoard {
            Keychain.set(nil, for: Key.config)
            Keychain.set(nil, for: Key.web)
            config = nil
            webURL = nil
            phase = .needsBoard
        } else {
            phase = config == nil ? .needsBoard : .needsSignIn
        }
    }

    private struct CachedMe: Codable {
        var handle: String, displayName: String, kind: String, roles: [String]
        /// Optional so a cache written before it was kept still decodes.
        var id: String?
        init(me: Me) { id = me.id; handle = me.handle; displayName = me.displayName; kind = me.kind; roles = me.roles }
        var me: Me { Me(id: id, handle: handle, displayName: displayName, kind: kind, roles: roles) }
    }
}

/// Holds the credential and refreshes Entra tokens; one refresh at a time however many calls race for it.
actor TokenBox: CredentialProvider {
    private enum Mode { case none, dev(String), entra(EntraAuth.Tokens, BoardConfig) }
    private var mode: Mode = .none
    private var refreshing: (id: Int, task: Task<EntraAuth.Tokens, Error>)?
    private var nextRefreshId = 0
    /// Bumped on every change of credential, so a refresh that finishes after sign-out can't write tokens back.
    private var generation = 0
    private let refresher: @Sendable (BoardConfig, String) async throws -> EntraAuth.Tokens
    private let persist: @Sendable (EntraAuth.Tokens) -> Void

    init(
        refresher: @escaping @Sendable (BoardConfig, String) async throws -> EntraAuth.Tokens = { try await EntraAuth.refresh(config: $0, refreshToken: $1) },
        persist: @escaping @Sendable (EntraAuth.Tokens) -> Void = { Keychain.setCodable($0, for: "entra.tokens") }
    ) {
        self.refresher = refresher
        self.persist = persist
    }

    func setDev(_ handle: String) { generation += 1; mode = .dev(handle) }
    func setEntra(_ t: EntraAuth.Tokens, config: BoardConfig) { generation += 1; mode = .entra(t, config) }
    func clear() { generation += 1; mode = .none; refreshing?.task.cancel(); refreshing = nil }

    func authorization(refresh: Bool) async throws -> [String: String] {
        switch mode {
        case .none:
            throw APIError(status: 401, message: "Sign in required.")
        case .dev(let handle):
            return ["authorization": "Bearer dev:\(handle)"]
        case .entra(let t, let config):
            if t.isFresh && !refresh { return ["authorization": "Bearer \(t.accessToken)"] }
            guard let rt = t.refreshToken else { throw APIError(status: 401, message: "Sign in required.") }
            let started = generation
            let active: (id: Int, task: Task<EntraAuth.Tokens, Error>)
            if let existing = refreshing {
                active = existing
            } else {
                nextRefreshId += 1
                let id = nextRefreshId
                let run = refresher
                let task = Task { try await run(config, rt) }
                active = (id, task)
                refreshing = active
            }
            defer { if refreshing?.id == active.id { refreshing = nil } }
            do {
                let fresh = try await active.task.value
                guard generation == started else { throw APIError(status: 401, message: "Sign in required.") }
                mode = .entra(fresh, config)
                persist(fresh)
                return ["authorization": "Bearer \(fresh.accessToken)"]
            } catch EntraAuth.Failure.signInRequired {
                throw APIError(status: 401, message: "Your session ended. Sign in again.")
            }
        }
    }
}

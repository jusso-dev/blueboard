import SwiftUI

struct RootView: View {
    @Environment(SessionStore.self) private var session
    @Environment(\.scenePhase) private var scenePhase
    @State private var lock = AppLock.shared

    /// Only a signed-in board has anything to hide.
    private var cover: AppLock.Cover? { session.phase == .signedIn ? lock.cover : nil }

    var body: some View {
        Group {
            switch session.phase {
            case .loading:
                ProgressView().controlSize(.large)
            case .needsBoard:
                ConnectView()
            case .needsSignIn:
                SignInView()
            case .signedIn:
                if let api = session.api, let me = session.me {
                    SignedInView(api: api, me: me)
                        .id(session.generation)
                }
            }
        }
        .animation(.default, value: session.phase)
        // The lock and the app-switcher cover live in their own window above every presentation: a cover presented from a
        // view can't show while that view already has a sheet open, and an approval is a sheet.
        .onChange(of: cover, initial: true) { _, c in PrivacyCoverWindow.shared.set(c) }
        // Asserted again as the scene changes: at launch it may not have been ready to take a window.
        .onChange(of: scenePhase) { PrivacyCoverWindow.shared.set(cover) }
    }
}

/// Owns the BoardStore for one signed-in person (created once, not on every body pass).
private struct SignedInView: View {
    @State private var store: BoardStore
    init(api: BoardAPI, me: Me) { _store = State(initialValue: BoardStore(api: api, me: me)) }
    var body: some View { MainView(store: store) }
}

/// Slack's mobile shell: Home, Approvals (the things only you can do, where Slack has DMs), Activity, You.
/// A tab bar on iPhone; a sidebar on iPad (`.sidebarAdaptable`).
struct MainView: View {
    let store: BoardStore
    @Environment(AppRouter.self) private var router
    @Environment(\.scenePhase) private var scenePhase
    @State private var lock = AppLock.shared

    var body: some View {
        @Bindable var router = router
        TabView(selection: $router.tab) {
            Tab("Home", systemImage: "house", value: AppTab.home) {
                AdaptiveSplit(path: $router.homePath, placeholder: "Pick a channel or incident", placeholderSymbol: "number") { HomeView() }
            }
            .badge(store.needsHuman.count)

            Tab("Approvals", systemImage: "checkmark.shield", value: AppTab.approvals) {
                AdaptiveSplit(path: $router.approvalsPath, placeholder: "Pick a request to review", placeholderSymbol: "checkmark.shield") { ApprovalsView() }
            }
            .badge(store.actionableApprovals.count)

            Tab("Activity", systemImage: "bell", value: AppTab.activity) {
                AdaptiveSplit(path: $router.activityPath, placeholder: "Pick a mention to read the thread", placeholderSymbol: "bell") { ActivityView() }
            }
            .badge(store.unreadMentions)

            Tab("You", systemImage: "person.crop.circle", value: AppTab.you) {
                NavigationStack { SettingsView() }
            }
        }
        .tabViewStyle(.sidebarAdaptable)
        .environment(store)
        .sheet(item: Binding(get: { router.reviewingAction.map(IdentifiedString.init) }, set: { router.reviewingAction = $0?.id })) { item in
            NavigationStack { ActionDetailView(actionId: item.id).routes() }
                .environment(store)
        }
        .sheet(item: Binding(get: { router.inspectingIntelKey.map(IdentifiedString.init) }, set: { router.inspectingIntelKey = $0?.id })) { item in
            IntelLookupSheet(key: item.id)
                .environment(store)
        }
        .sheet(item: $router.requestingAction) { ctx in
            RequestActionSheet(targets: ctx.targets, incident: ctx.incident)
                .environment(store)
        }
        .environment(\.openURL, OpenURLAction { url in
            if url.scheme == "blueboard" {
                router.handle(url: url)
                return .handled
            }
            return .systemAction
        })
        .task {
            if IdleSignOut.shared.check() { return }
            store.startPolling()
            IdleSignOut.shared.touch()
            IdleSignOut.shared.start()
            if let w = UIApplication.shared.keyWindow, !(w.gestureRecognizers ?? []).contains(where: { $0 is IdleTouchRecognizer }) {
                let r = IdleTouchRecognizer(target: nil, action: nil)
                r.cancelsTouchesInView = false
                w.addGestureRecognizer(r)
            }
            await PushRegistrar.shared.activate(api: store.api, me: store.me)
            await router.sendPendingReplyIfPossible()
            try? await Task.sleep(for: .milliseconds(150))
            router.uiReady = true
            router.applyPending()
            if lock.isLocked { await lock.unlock() }
        }
        .onDisappear { store.stopPolling(); router.uiReady = false }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .active:
                IdleSignOut.shared.check()
                lock.didBecomeActive()
                store.startPolling()
                PushRegistrar.shared.refreshRegistration()
            case .inactive:
                lock.isObscured = true
            case .background:
                store.stopPolling()
                lock.didEnterBackground()
            @unknown default: break
            }
        }
        .onChange(of: router.changeToken) { store.changed() }
        .onChange(of: router.tab) { _, tab in if tab == .activity { ReadState.shared.markActivitySeen() } }
        .onChange(of: store.status?.sessionIdleMinutes) { _, m in IdleSignOut.shared.setMinutes(m ?? 0) }
    }
}

/// Hides board content in the app switcher snapshot and while the app is locked.
/// Shows the cover in a separate window at alert level on the active scene. A view overlay sits under any
/// sheet the view presents; a window above the app's own windows covers every presentation.
@MainActor
final class PrivacyCoverWindow {
    static let shared = PrivacyCoverWindow()
    private var window: UIWindow?
    private var showing: AppLock.Cover?

    /// The window level the cover uses: above the app's normal windows and their presentations.
    static let level = UIWindow.Level.alert + 1

    func set(_ cover: AppLock.Cover?) {
        guard let cover else {
            hideFromAssistiveTech(false)
            window?.isHidden = true
            window = nil
            showing = nil
            return
        }
        guard cover != showing else { return }
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        guard let scene = window?.windowScene ?? scenes.first(where: { $0.activationState != .unattached }) ?? scenes.first else { return }
        let w = window ?? UIWindow(windowScene: scene)
        w.windowLevel = Self.level
        switch cover {
        case .privacy: w.rootViewController = UIHostingController(rootView: PrivacyCover())
        case .lock:
            // The keyboard sits above every app window, so typing would still reach a field under the lock.
            scene.windows.forEach { $0.endEditing(true) }
            w.rootViewController = UIHostingController(rootView: LockScreen())
        }
        w.isHidden = false
        window = w
        showing = cover
        hideFromAssistiveTech(cover == .lock)
    }

    /// VoiceOver must not read the windows underneath a lock (accessibilityViewIsModal only covers views in one window).
    private func hideFromAssistiveTech(_ hidden: Bool) {
        window?.windowScene?.windows.filter { $0 !== window }.forEach { $0.accessibilityElementsHidden = hidden }
    }

    var isShowing: Bool { window != nil }
}

struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Rectangle().fill(.background).ignoresSafeArea()
            Image(systemName: "square.grid.3x3.fill").font(.system(size: 56)).foregroundStyle(.tint)
        }
        .accessibilityHidden(true)
    }
}

struct IdentifiedString: Identifiable { let id: String }

extension View {
    /// Every stack resolves the same routes, so a deep link can land in any tab.
    func routes() -> some View {
        navigationDestination(for: AppRoute.self) { route in
            Group {
                switch route {
                case .incident(let id): IncidentView(incidentId: id)
                case .channel(let name): ChannelView(channel: name)
                case .thread(let id): ThreadView(rootId: id)
                case .action(let id): ActionDetailView(actionId: id)
                }
            }
            // Replacing one route with another of the same kind (a push while reading a thread, the iPad sidebar) must
            // start fresh: otherwise the last conversation's messages and half-typed text stay on under the new one.
            .id(route)
        }
        .navigationDestination(for: HomeDestination.self) { d in
            switch d {
            case .queue: QueueView()
            case .threads: ThreadsView()
            case .claims: ClaimsView()
            case .intel: IntelView()
            case .playbooks: PlaybooksView()
            case .schedules: SchedulesView()
            case .watchlists: WatchlistsView()
            }
        }
    }
}

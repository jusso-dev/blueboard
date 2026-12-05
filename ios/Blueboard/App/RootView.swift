import SwiftUI

struct RootView: View {
    @Environment(SessionStore.self) private var session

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
        // Above everything, including sheets: the lock, and the app-switcher privacy cover.
        .fullScreenCover(isPresented: Binding(get: { lock.isLocked }, set: { _ in })) {
            LockScreen().interactiveDismissDisabled()
        }
        // The app-switcher cover lives in its own window above every presentation, so an open sheet is covered too.
        .onChange(of: lock.isObscured && !lock.isLocked, initial: true) { _, cover in PrivacyCoverWindow.shared.set(cover) }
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

/// Hides board content in the app switcher snapshot.
/// Shows the privacy cover in a separate window at alert level on the active scene. A view overlay sits under any
/// sheet the view presents; a window above the app's own windows covers every presentation.
@MainActor
final class PrivacyCoverWindow {
    static let shared = PrivacyCoverWindow()
    private var window: UIWindow?

    /// The window level the cover uses: above the app's normal windows and their presentations.
    static let level = UIWindow.Level.alert + 1

    func set(_ covered: Bool) {
        if covered {
            guard window == nil,
                  let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first(where: { $0.activationState != .unattached })
            else { return }
            let w = UIWindow(windowScene: scene)
            w.windowLevel = Self.level
            w.rootViewController = UIHostingController(rootView: PrivacyCover())
            w.isHidden = false
            window = w
        } else {
            window?.isHidden = true
            window = nil
        }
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
            switch route {
            case .incident(let id): IncidentView(incidentId: id)
            case .channel(let name): ChannelView(channel: name)
            case .thread(let id): ThreadView(rootId: id)
            case .action(let id): ActionDetailView(actionId: id)
            }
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

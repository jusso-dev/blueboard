import SwiftUI

@main
struct BlueboardApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var session = SessionStore.shared
    @State private var router = AppRouter.shared
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(session)
                .environment(router)
                .task { await session.ensureRestored() }
                .onOpenURL { route($0) }
                .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                    if let url = activity.webpageURL { route(url) }
                }
                .onContinueUserActivity("dev.jusso.blueboard.incident") { activity in
                    if let id = activity.userInfo?["incident"] as? String { route(URL(string: "blueboard://incident/\(id)")!) }
                }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { BackgroundRefresh.schedule() }
        }
    }

    private func route(_ url: URL) {
        if router.uiReady { router.handle(url: url) } else { router.pendingURL = url }
    }
}

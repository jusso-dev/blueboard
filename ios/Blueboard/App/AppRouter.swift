import Foundation
import Observation
import SwiftUI
import UserNotifications

/// Slack's mobile tabs: Home (sidebar), Approvals (Blueboard's DMs: the things only you can do), Activity, You.
enum AppTab: String, Hashable, CaseIterable, Sendable {
    case home, approvals, activity, you
}

enum AppRoute: Hashable, Sendable {
    case incident(String)
    case channel(String)
    case thread(String)
    case action(String)
}

struct ActionRequestContext: Identifiable, Hashable, Sendable {
    var targets: [ActionTarget]
    var incident: String?
    var id: String { "\(incident ?? "none"):\(targets.map(\.id).joined(separator: ","))" }
}

/// Shared navigation state: the selected tab, each tab's stack, and deep links from pushes, widgets, Spotlight and URLs.
@Observable @MainActor
final class AppRouter {
    static let shared = AppRouter()

    var tab: AppTab = .home
    var homePath = NavigationPath()
    var approvalsPath = NavigationPath()
    var activityPath = NavigationPath()
    /// An approval to show as a sheet (from a push "Review", a widget or an inline card).
    var reviewingAction: String?
    /// A CVE or indicator key to inspect in the Threat Intel lookup sheet.
    var inspectingIntelKey: String?
    /// Action request sheet triggered from an IOC row, incident entity, or intel card.
    var requestingAction: ActionRequestContext?
    /// Bumped when something says the board changed (a push arrived in the foreground): views refresh now.
    private(set) var changeToken = 0
    var pendingReply: (PushLink, String)?
    /// A link that arrived before the signed-in UI existed (cold launch from a push, widget or URL): applied once the
    /// tab view's stacks are on screen, because a NavigationStack drops a path set before it appears.
    var pendingURL: URL?
    var pendingRoute: AppRoute?

    func applyPending() {
        if let url = pendingURL { pendingURL = nil; handle(url: url) }
        if let r = pendingRoute { pendingRoute = nil; open(r) }
    }
    weak var session: SessionStore?

    func boardChanged() { changeToken &+= 1 }

    func open(_ link: PushLink) {
        guard let route = link.route else { return }
        if session?.phase == .signedIn && uiReady { open(route) } else { pendingRoute = route }
    }

    /// Set by MainView once its stacks are on screen.
    var uiReady = false

    func open(_ route: AppRoute) {
        switch route {
        case .action(let id):
            tab = .approvals
            reviewingAction = id
        case .incident, .channel, .thread:
            tab = .home
            homePath = NavigationPath([route])
        }
        boardChanged()
    }

    /// Opens a route from inside a conversation or incident, on top of the stack being looked at, so Back returns there.
    /// A sheet covers every stack, so the router's own sheets close first.
    func push(_ route: AppRoute) {
        reviewingAction = nil
        inspectingIntelKey = nil
        requestingAction = nil
        switch tab {
        case .home: homePath.append(route)
        case .approvals: approvalsPath.append(route)
        case .activity: activityPath.append(route)
        case .you: open(route) // no stack of its own
        }
    }

    /// blueboard://incident/1001, blueboard://approvals/<id>, blueboard://channel/triage, blueboard://thread/<id>,
    /// and the web's own links (https://<board>/approvals#<id>, /channels/<name>#m-<id>, /incidents/<id>) as universal links.
    func handle(url: URL) {
        let parts: [String]
        if url.scheme == "blueboard" {
            parts = [url.host() ?? ""] + url.pathComponents.filter { $0 != "/" }
        } else {
            parts = url.pathComponents.filter { $0 != "/" }
        }
        guard let head = parts.first else { return }
        let arg = parts.dropFirst().first
        let fragment = url.fragment()
        switch head {
        case "incident", "incidents": if let arg { open(.incident(arg)) } else { tab = .home; homePath = NavigationPath([HomeDestination.queue]) }
        case "approvals", "action":
            if let id = arg ?? fragment { open(.action(id)) } else { tab = .approvals }
        case "channel", "channels":
            if let f = fragment, f.hasPrefix("m-") { open(.thread(String(f.dropFirst(2)))) }
            else if let arg { open(.channel(arg)) } else { tab = .home }
        case "thread": if let arg { open(.thread(arg)) }
        case "intel":
            if let arg, !arg.isEmpty {
                inspectingIntelKey = arg.removingPercentEncoding ?? arg
            } else {
                tab = .home
                homePath = NavigationPath([HomeDestination.intel])
            }
        case "playbooks":
            tab = .home
            homePath = NavigationPath([HomeDestination.playbooks])
        case "schedules":
            tab = .home
            homePath = NavigationPath([HomeDestination.schedules])
        case "watchlists":
            tab = .home
            homePath = NavigationPath([HomeDestination.watchlists])
        case "activity": tab = .activity
        case "settings", "you": tab = .you
        default: break
        }
    }

    /// Sends a reply typed into a notification. Works from a background launch (restores the session first). Replies
    /// only into a real thread root; on failure the person gets a local notification instead of silence.
    func sendPendingReplyIfPossible() async {
        guard let (link, text) = pendingReply else { return }
        let session = SessionStore.shared
        await session.ensureRestored()
        guard let api = session.api, session.phase == .signedIn else { return }
        pendingReply = nil
        if let recipientId = link.recipientId, !SignedInFlag.mayShow(recipientId: recipientId) {
            return
        }
        guard let channel = link.channel, let root = link.threadRootId ?? link.messageId, PushLink.isRealId(root) else {
            await Self.notifyReplyFailed(String(localized: "This notification can't take a reply. Open Blueboard to answer."))
            return
        }
        do {
            _ = try await api.post(.init(channel: channel, body: text, parentId: root))
        } catch {
            await Self.notifyReplyFailed(error.localizedDescription)
        }
    }

    private static func notifyReplyFailed(_ detail: String) async {
        let c = UNMutableNotificationContent()
        c.title = String(localized: "Reply not sent")
        c.body = detail
        c.sound = .default
        try? await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
    }

    func reset() {
        pendingReply = nil
        pendingRoute = nil
        pendingURL = nil
        tab = .home
        homePath = NavigationPath(); approvalsPath = NavigationPath(); activityPath = NavigationPath()
        reviewingAction = nil
        inspectingIntelKey = nil
        requestingAction = nil
    }
}

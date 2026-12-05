import Foundation
import UserNotifications

/// Values shared by the app, the widget and the notification service extension through the App Group.
/// The app writes a small snapshot after every refresh; the extensions only read it. No tokens or message text live here.
enum AppGroup {
    static let id = "group.dev.jusso.blueboard"
    static var defaults: UserDefaults { UserDefaults(suiteName: id) ?? .standard }
}

/// Who is signed in to the app, for the notification service extension and the widget: their handle and their
/// principal id on that board. The extension shows a push's content only when it was built for this exact principal
/// (`bb.to_id`): a handle is unique only within one board, so the same handle on another board doesn't match. The
/// widget shows the board only while someone is signed in. Identifiers only, never a credential.
enum SignedInFlag {
    private static let handleKey = "board.signed_in_handle"
    private static let idKey = "board.signed_in_id"
    /// The App Group, or a test's own suite (tests must not share the real flag).
    nonisolated(unsafe) static var store: UserDefaults = AppGroup.defaults

    static var handle: String? { store.string(forKey: handleKey).flatMap { $0.isEmpty ? nil : $0 } }
    static var principalId: String? { store.string(forKey: idKey).flatMap { $0.isEmpty ? nil : $0 } }
    static var isSignedIn: Bool { handle != nil }

    static func set(handle: String?, principalId: String?) {
        store.set(handle, forKey: handleKey)
        store.set(handle == nil ? nil : principalId, forKey: idKey)
    }
    static func clear() { set(handle: nil, principalId: nil) }

    /// Whether a push may show its content on this phone now: someone is signed in and it was built for that exact
    /// principal. A push that doesn't say who it's for, or that names someone else (even the same handle on another
    /// board), can't be shown.
    static func mayShow(recipientId: String?) -> Bool {
        guard let me = principalId, let recipientId, !recipientId.isEmpty else { return false }
        return recipientId.caseInsensitiveCompare(me) == .orderedSame
    }
}

/// What a push shows while nobody is signed in: everything a signed-out phone could read is replaced with a generic
/// line, and the board identifiers in userInfo are dropped. The category stays so tapping still opens the app.
enum SignedOutRedaction {
    static func apply(to content: UNMutableNotificationContent) {
        content.title = String(localized: "Blueboard")
        content.subtitle = ""
        content.body = String(localized: "Sign in to see this notification.")
        content.userInfo = [:]
        content.threadIdentifier = "signed-out"
    }
}

/// What the widget shows: counts and the top incidents needing a person. Written by the app, read by the widget.
struct BoardSnapshot: Codable, Equatable, Sendable {
    struct Item: Codable, Equatable, Hashable, Sendable, Identifiable {
        var id: String
        var graphId: String
        var title: String
        var severity: String
        var needsHuman: Bool
        var pendingActions: Int
    }

    var updatedAt: Date
    var pendingApprovals: Int
    var needsHuman: Int
    var openIncidents: Int
    var brokerMode: String
    var top: [Item]

    static let placeholder = BoardSnapshot(
        updatedAt: .now, pendingApprovals: 2, needsHuman: 3, openIncidents: 7, brokerMode: "live",
        top: [
            .init(id: "1", graphId: "1001", title: "Credential theft on ws-042", severity: "high", needsHuman: true, pendingActions: 1),
            .init(id: "2", graphId: "1002", title: "Suspicious inbox rule", severity: "medium", needsHuman: true, pendingActions: 0),
            .init(id: "3", graphId: "1003", title: "Malware detected on laptop-17", severity: "low", needsHuman: false, pendingActions: 0),
        ])

    private static let key = "board.snapshot"
    /// The App Group, or a test's own suite.
    nonisolated(unsafe) static var store: UserDefaults = AppGroup.defaults

    static func load() -> BoardSnapshot? {
        guard let data = store.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(BoardSnapshot.self, from: data)
    }

    func save() {
        if let data = try? JSONEncoder().encode(self) { Self.store.set(data, forKey: Self.key) }
    }

    static func clear() { store.removeObject(forKey: key) }
}

/// The `bb` dictionary the board puts in every APNs payload (api/Blueboard.Api/Ops/Apns.cs), plus the categories.
enum PushKeys {
    static let root = "bb"
    static let event = "event"
    static let actionId = "action_id"
    static let messageId = "message_id"
    static let threadRootId = "thread_root_id"
    static let channel = "channel"
    static let incidentGraphId = "incident_graph_id"
    static let test = "test"
    /// The handle and the board-specific principal id the push was built for.
    static let recipient = "to"
    static let recipientId = "to_id"
}

enum PushCategory {
    static let approval = "BB_APPROVAL"
    static let action = "BB_ACTION"
    static let message = "BB_MESSAGE"
    static let incident = "BB_INCIDENT"
    static let test = "BB_TEST"
}

enum PushAction {
    static let review = "BB_REVIEW"
    static let reply = "BB_REPLY"
    static let open = "BB_OPEN"
}

import Foundation
import UserNotifications

/// Foreground presentation, taps and notification actions. Approve/Deny are deliberately NOT notification actions:
/// the board needs the approver to read the justification (and maybe type the target back), so "Review" opens the
/// approval sheet in the app, behind Face ID / passcode.
final class NotificationCenterDelegate: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    static let shared = NotificationCenterDelegate()

    static func registerCategories() {
        let review = UNNotificationAction(identifier: PushAction.review, title: String(localized: "Review"),
                                          options: [.foreground, .authenticationRequired], icon: .init(systemImageName: "checkmark.shield"))
        let open = UNNotificationAction(identifier: PushAction.open, title: String(localized: "Open"),
                                        options: [.foreground], icon: .init(systemImageName: "arrow.up.forward.app"))
        let reply = UNTextInputNotificationAction(identifier: PushAction.reply, title: String(localized: "Reply"),
                                                  options: [.authenticationRequired], icon: .init(systemImageName: "arrowshape.turn.up.left"),
                                                  textInputButtonTitle: String(localized: "Send"), textInputPlaceholder: String(localized: "Reply in thread…"))
        let categories: Set<UNNotificationCategory> = [
            .init(identifier: PushCategory.approval, actions: [review], intentIdentifiers: [],
                  hiddenPreviewsBodyPlaceholder: String(localized: "Approval needed"),
                  categorySummaryFormat: String(localized: "%u more approvals"), options: []),
            .init(identifier: PushCategory.action, actions: [open], intentIdentifiers: [],
                  hiddenPreviewsBodyPlaceholder: String(localized: "Action update"), options: []),
            .init(identifier: PushCategory.message, actions: [reply, open], intentIdentifiers: [],
                  hiddenPreviewsBodyPlaceholder: String(localized: "New message"), options: []),
            .init(identifier: PushCategory.incident, actions: [open], intentIdentifiers: [],
                  hiddenPreviewsBodyPlaceholder: String(localized: "Incident update"), options: []),
            .init(identifier: PushCategory.test, actions: [], intentIdentifiers: [], options: []),
        ]
        UNUserNotificationCenter.current().setNotificationCategories(categories)
    }

    /// Whether a notification payload belongs to the person currently signed in. Non-board local notifications pass;
    /// board pushes carrying `bb` must match `SignedInFlag.mayShow` (guards against NSE timeout or mid-flight sign-out).
    static func shouldDeliver(userInfo: [AnyHashable: Any]) -> Bool {
        guard let bb = userInfo[PushKeys.root] as? [String: Any] else { return true }
        return SignedInFlag.mayShow(recipientId: bb[PushKeys.recipientId] as? String)
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        guard Self.shouldDeliver(userInfo: notification.request.content.userInfo) else { return [] }
        // Banner while the app is open too: an approval shouldn't wait for the next poll.
        Task { @MainActor in AppRouter.shared.boardChanged() }
        return [.banner, .list, .sound, .badge]
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        guard let link = PushLink(userInfo: info) else { return }
        if !Self.shouldDeliver(userInfo: info) { return }
        switch response.actionIdentifier {
        case PushAction.reply:
            guard let text = (response as? UNTextInputNotificationResponse)?.userText else { return }
            await MainActor.run { AppRouter.shared.pendingReply = (link, text) }
            await AppRouter.shared.sendPendingReplyIfPossible()
        case UNNotificationDismissActionIdentifier:
            break
        default:
            await MainActor.run { AppRouter.shared.open(link) }
        }
    }
}

/// Where a push points, from its `bb` dictionary.
struct PushLink: Equatable, Sendable {
    var event: String
    var actionId: String?
    var messageId: String?
    var threadRootId: String?
    var channel: String?
    var incidentGraphId: String?
    var recipientId: String?

    init?(userInfo: [AnyHashable: Any]) {
        guard let bb = userInfo[PushKeys.root] as? [String: Any], let event = bb[PushKeys.event] as? String else { return nil }
        self.event = event
        actionId = bb[PushKeys.actionId] as? String
        messageId = bb[PushKeys.messageId] as? String
        threadRootId = bb[PushKeys.threadRootId] as? String
        channel = bb[PushKeys.channel] as? String
        incidentGraphId = bb[PushKeys.incidentGraphId] as? String
        recipientId = bb[PushKeys.recipientId] as? String
    }

    init(event: String, actionId: String? = nil, messageId: String? = nil, threadRootId: String? = nil, channel: String? = nil, incidentGraphId: String? = nil, recipientId: String? = nil) {
        self.event = event; self.actionId = actionId; self.messageId = messageId
        self.threadRootId = threadRootId; self.channel = channel; self.incidentGraphId = incidentGraphId; self.recipientId = recipientId
    }

    /// The destination this push opens, most specific first.
    var route: AppRoute? {
        if event.hasPrefix("action."), let actionId { return .action(actionId) }
        if let root = threadRootId ?? messageId, Self.isRealId(root) { return .thread(root) }
        if let incidentGraphId, incidentGraphId != "0" { return .incident(incidentGraphId) }
        if let channel { return .channel(channel) }
        return nil
    }

    static func isRealId(_ s: String) -> Bool { UUID(uuidString: s) != nil && s != "00000000-0000-0000-0000-000000000000" }
}

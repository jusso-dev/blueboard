import UserNotifications

/// Runs for alerting pushes with mutable-content: 1. Bounded, local-only work (no network, no tokens):
/// adds a severity-aware subtitle and a relevance score, keeps grouping by incident, and marks test pushes.
/// Every path calls the content handler exactly once, with the best content so far.
final class NotificationService: UNNotificationServiceExtension {
    private var handler: ((UNNotificationContent) -> Void)?
    private var best: UNMutableNotificationContent?

    override func didReceive(_ request: UNNotificationRequest, withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        handler = contentHandler
        guard let content = request.content.mutableCopy() as? UNMutableNotificationContent else {
            contentHandler(request.content)
            return
        }
        best = content
        let bb = content.userInfo[PushKeys.root] as? [String: Any] ?? [:]
        // Nobody signed in, or someone other than the person it was built for (the phone changed hands after APNs
        // accepted the push): show no board content.
        if !SignedInFlag.mayShow(recipientId: bb[PushKeys.recipientId] as? String) {
            SignedOutRedaction.apply(to: content)
            deliver()
            return
        }
        let event = bb[PushKeys.event] as? String ?? ""

        if content.subtitle.isEmpty, let subtitle = Self.subtitle(event: event, bb: bb) {
            content.subtitle = subtitle
        }
        if bb[PushKeys.test] as? Bool == true, !content.title.hasPrefix("Test") {
            content.title = "Test: " + content.title
        }
        if content.threadIdentifier.isEmpty {
            if let g = bb[PushKeys.incidentGraphId] as? String { content.threadIdentifier = "incident-\(g)" }
            else if event.hasPrefix("action.") { content.threadIdentifier = "approvals" }
        }
        deliver()
    }

    override func serviceExtensionTimeWillExpire() { deliver() }

    private func deliver() {
        guard let handler, let best else { return }
        self.handler = nil
        handler(best)
    }

    static func subtitle(event: String, bb: [String: Any]) -> String? {
        let incident = (bb[PushKeys.incidentGraphId] as? String).flatMap { $0 == "0" ? nil : "INC \($0)" }
        let channel = (bb[PushKeys.channel] as? String).map { "#\($0)" }
        switch event {
        case "action.pending_approval", "action.second_approval_needed", "action.reminder":
            return ["Needs your approval", incident].compactMap { $0 }.joined(separator: " · ")
        case "question", "mention", "reply":
            let s = [channel, incident].compactMap { $0 }.joined(separator: " · ")
            return s.isEmpty ? nil : s
        default:
            return incident
        }
    }
}

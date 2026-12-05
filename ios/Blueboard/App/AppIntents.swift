import SwiftUI
import AppIntents

/// Siri, Shortcuts, Spotlight and the Action button: open the places a person checks most. Nothing here decides an
/// approval: that always happens in the app, after reading the request.
struct OpenApprovalsIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Approvals"
    static let description = IntentDescription("Shows approvals waiting on Blueboard.")
    static let openAppWhenRun = true

    @MainActor
    func perform() async throws -> some IntentResult {
        AppRouter.shared.tab = .approvals
        return .result()
    }
}

struct OpenQueueIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Incident Queue"
    static let description = IntentDescription("Shows the incidents that need a person.")
    static let openAppWhenRun = true

    @MainActor
    func perform() async throws -> some IntentResult {
        AppRouter.shared.tab = .home
        AppRouter.shared.homePath = NavigationPath([HomeDestination.queue])
        return .result()
    }
}

struct OpenIncidentIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Incident"
    static let openAppWhenRun = true

    @Parameter(title: "Incident ID", description: "The Defender XDR incident number, for example 1001.")
    var incidentId: String

    @MainActor
    func perform() async throws -> some IntentResult {
        AppRouter.shared.open(.incident(incidentId.trimmingCharacters(in: .whitespaces)))
        return .result()
    }
}

struct PendingApprovalsCountIntent: AppIntent {
    static let title: LocalizedStringResource = "How Many Approvals Are Waiting"
    static let description = IntentDescription("Reads the count from the last refresh, without opening the app.")

    func perform() async throws -> some IntentResult & ReturnsValue<Int> & ProvidesDialog {
        let n = BoardSnapshot.load()?.pendingApprovals ?? 0
        return .result(value: n, dialog: n == 1 ? "1 approval is waiting." : "\(n) approvals are waiting.")
    }
}

struct BlueboardShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: OpenApprovalsIntent(), phrases: ["Open \(.applicationName) approvals", "Show approvals in \(.applicationName)"],
                    shortTitle: "Approvals", systemImageName: "checkmark.shield")
        AppShortcut(intent: OpenQueueIntent(), phrases: ["Open the \(.applicationName) queue", "Show incidents in \(.applicationName)"],
                    shortTitle: "Incident Queue", systemImageName: "list.bullet.rectangle.portrait")
        AppShortcut(intent: PendingApprovalsCountIntent(), phrases: ["How many approvals are waiting in \(.applicationName)"],
                    shortTitle: "Approvals Waiting", systemImageName: "number")
    }
}

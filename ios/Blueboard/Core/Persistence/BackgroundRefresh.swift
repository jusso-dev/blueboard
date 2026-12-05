import BackgroundTasks
import Foundation
import UserNotifications
import WidgetKit

/// Opportunistic background app refresh: keeps the badge and widget roughly current between pushes. The system decides
/// when (and whether) it runs; pushes remain the timely path.
enum BackgroundRefresh {
    static let id = "dev.jusso.blueboard.refresh"

    static func register() {
        // Launch handler on the main queue, so the task never leaves the main actor.
        BGTaskScheduler.shared.register(forTaskWithIdentifier: id, using: .main) { task in
            let box = TaskBox(task: task)
            schedule()
            let work = Task { @MainActor in
                let session = SessionStore.shared
                await session.ensureRestored()
                guard let api = session.api, let me = session.me else {
                    box.task.setTaskCompleted(success: false)
                    return
                }
                let store = BoardStore(api: api, me: me)
                await store.refresh()
                box.task.setTaskCompleted(success: store.loadedOnce)
            }
            task.expirationHandler = { work.cancel() }
        }
    }

    /// BGTask is thread-safe for setTaskCompleted; it just isn't annotated Sendable.
    private struct TaskBox: @unchecked Sendable { let task: BGTask }

    static func schedule() {
        let req = BGAppRefreshTaskRequest(identifier: id)
        req.earliestBeginDate = .now.addingTimeInterval(15 * 60)
        try? BGTaskScheduler.shared.submit(req)
    }
}

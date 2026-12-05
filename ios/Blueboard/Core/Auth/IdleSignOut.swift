import Foundation
import UIKit

/// The board's SESSION_IDLE_MINUTES (from /status), as the web enforces it: sign out after that long without input,
/// counting time in the background. 0 is off.
@MainActor
final class IdleSignOut {
    static let shared = IdleSignOut()
    var minutes = 0
    private var lastInput = Date.now
    private var timer: Timer?

    func touch() { lastInput = .now }

    func start() {
        guard timer == nil else { return }
        timer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { _ in
            MainActor.assumeIsolated { IdleSignOut.shared.check() }
        }
    }

    func check() {
        guard minutes > 0, SessionStore.shared.phase == .signedIn, Date.now.timeIntervalSince(lastInput) > Double(minutes) * 60 else { return }
        lastInput = .now
        Task { await SessionStore.shared.signOut(anchor: nil) }
    }
}

/// Counts every touch as input without interfering with gestures.
final class IdleTouchRecognizer: UIGestureRecognizer {
    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        MainActor.assumeIsolated { IdleSignOut.shared.touch() }
        state = .failed
    }
}

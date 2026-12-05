import Foundation
import UIKit

/// The board's SESSION_IDLE_MINUTES (from /status), as the web enforces it: sign out after that long without input,
/// counting time in the background and across app restarts. 0 is off.
@MainActor
final class IdleSignOut {
    static let shared = IdleSignOut()

    private static let lastInputKey = "board.idle.last_input"
    private static let minutesKey = "board.idle.minutes"
    private static let persistThrottleSeconds: TimeInterval = 5

    private let store: UserDefaults
    private let clock: () -> Date
    private let onExpire: @MainActor () async -> Void
    private var timer: Timer?
    private var lastPersistedAt: Date = .distantPast
    private var lastInput: Date?

    var minutes: Int {
        get { store.integer(forKey: Self.minutesKey) }
        set { setMinutes(newValue) }
    }

    init(
        store: UserDefaults = AppGroup.defaults,
        clock: @escaping () -> Date = { .now },
        onExpire: @escaping @MainActor () async -> Void = { await SessionStore.shared.signOut(anchor: nil) }
    ) {
        self.store = store
        self.clock = clock
        self.onExpire = onExpire
        let stored = store.double(forKey: Self.lastInputKey)
        if stored > 0 { self.lastInput = Date(timeIntervalSince1970: stored) }
    }

    /// Updates the server-confirmed idle limit (including 0 when disabled) and immediately checks staleness.
    func setMinutes(_ value: Int) {
        let clamped = max(0, value)
        store.set(clamped, forKey: Self.minutesKey)
        if clamped > 0 { check() }
    }

    /// True when a stored last-input timestamp is older than the persisted idle limit (e.g. reopened after termination).
    func isExpired(at now: Date? = nil) -> Bool {
        let limit = store.integer(forKey: Self.minutesKey)
        guard limit > 0 else { return false }
        let recorded = lastInput ?? {
            let v = store.double(forKey: Self.lastInputKey)
            return v > 0 ? Date(timeIntervalSince1970: v) : nil
        }()
        guard let recorded else { return false }
        return (now ?? clock()).timeIntervalSince(recorded) > Double(limit) * 60
    }

    /// Records user input, throttling UserDefaults writes unless forced (e.g. fresh interactive sign-in).
    func touch(force: Bool = false) {
        let now = clock()
        lastInput = now
        if force || now.timeIntervalSince(lastPersistedAt) >= Self.persistThrottleSeconds {
            lastPersistedAt = now
            store.set(now.timeIntervalSince1970, forKey: Self.lastInputKey)
        }
    }

    /// Clears the persisted activity timestamp (on sign-out or session reset).
    func reset() {
        lastInput = nil
        lastPersistedAt = .distantPast
        store.removeObject(forKey: Self.lastInputKey)
    }

    func start() {
        guard timer == nil else { return }
        timer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { _ in
            MainActor.assumeIsolated { IdleSignOut.shared.check() }
        }
    }

    @discardableResult
    func check(isSignedIn: Bool? = nil) -> Bool {
        let signedIn = isSignedIn ?? (SessionStore.shared.phase == .signedIn)
        guard signedIn, isExpired() else { return false }
        reset()
        Task { await onExpire() }
        return true
    }
}

/// Counts every touch as input without interfering with gestures.
final class IdleTouchRecognizer: UIGestureRecognizer {
    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        MainActor.assumeIsolated { IdleSignOut.shared.touch() }
        state = .failed
    }
}

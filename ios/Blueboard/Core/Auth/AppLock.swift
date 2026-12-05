import LocalAuthentication
import SwiftUI

/// Optional Face ID / Touch ID / passcode lock after the app has been in the background for a while, plus a fresh
/// biometric check before every approval (always on: approving containment is the riskiest thing the app does).
@Observable @MainActor
final class AppLock {
    static let shared = AppLock()

    private(set) var isLocked: Bool
    /// Covers content in the app switcher snapshot and while returning, before Face ID runs.
    var isObscured = false
    var enabled: Bool {
        didSet { UserDefaults.standard.set(enabled, forKey: "lock.enabled") }
    }
    /// Seconds in the background before the lock applies.
    var graceSeconds: Double {
        didSet { UserDefaults.standard.set(graceSeconds, forKey: "lock.grace") }
    }
    private var backgroundedAt: Date?

    init() {
        let d = UserDefaults.standard
        let on = d.object(forKey: "lock.enabled") == nil ? true : d.bool(forKey: "lock.enabled")
        enabled = on
        graceSeconds = d.object(forKey: "lock.grace") == nil ? 60 : d.double(forKey: "lock.grace")
        // A fresh launch with the lock on starts locked.
        isLocked = on && Self.hasPasscode
    }

    func setEnabled(_ on: Bool) async {
        // Turning the lock off needs the device owner, so whoever holds an unlocked phone can't.
        if !on {
            let ok = await Self.authenticate(reason: String(localized: "Turn off the Blueboard lock"))
            if !ok && Self.hasPasscode { return }
        }
        enabled = on
    }

    var biometryName: String {
        let ctx = LAContext()
        _ = ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
        switch ctx.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return String(localized: "Passcode")
        }
    }

    func didEnterBackground() {
        if backgroundedAt == nil { backgroundedAt = .now }
        isObscured = true
    }

    func didBecomeActive() {
        defer { isObscured = false; backgroundedAt = nil }
        if enabled, let at = backgroundedAt, Date.now.timeIntervalSince(at) >= graceSeconds { isLocked = true }
        if isLocked { Task { await unlock() } }
    }

    private var unlocking = false

    func unlock() async {
        guard !unlocking else { return }
        unlocking = true
        defer { unlocking = false }
        // No passcode on the device: the app lock can't apply (approvals still refuse without one).
        if !enabled || !Self.hasPasscode { isLocked = false; return }
        if await Self.authenticate(reason: String(localized: "Unlock Blueboard")) { isLocked = false }
    }

    /// Device-owner authentication (biometrics with passcode fallback). False when the device has no passcode:
    /// approvals need one (`hasPasscode` lets the UI say so).
    static func authenticate(reason: String) async -> Bool {
        let ctx = LAContext()
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { return false }
        return (try? await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }

    static var hasPasscode: Bool { LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) }
}

struct LockScreen: View {
    @State private var lock = AppLock.shared

    var body: some View {
        ZStack {
            Rectangle().fill(.regularMaterial).ignoresSafeArea()
            VStack(spacing: 16) {
                Image(systemName: "lock.fill").font(.system(size: 44)).foregroundStyle(.secondary)
                Text("Blueboard is locked").font(.title3.weight(.semibold))
                Button("Unlock with \(lock.biometryName)") { Task { await lock.unlock() } }
                    .buttonStyle(.borderedProminent)
            }
        }
        .accessibilityAddTraits(.isModal)
    }
}

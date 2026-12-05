import Foundation
import UIKit
import UserNotifications

/// APNs registration and the board's device list. The token is uploaded on every `didRegister` callback (tokens change
/// after restores and reinstalls), never treated as a cached constant. Alert permission and APNs registration are separate:
/// the app registers for a token whenever someone is signed in, and asks for alert permission in context.
@Observable @MainActor
final class PushRegistrar {
    static let shared = PushRegistrar()

    private(set) var authorization: UNAuthorizationStatus = .notDetermined
    private(set) var lastError: String?
    private(set) var registered = false
    /// The token we last uploaded, kept in the Keychain so sign-out can remove exactly this device even right after a
    /// cold start, before APNs calls back. Not a source of truth for anything else.
    static let tokenKey = "push.token"
    private var currentToken: String? {
        get { Keychain.get(Self.tokenKey).flatMap { String(data: $0, encoding: .utf8) } }
        set { Keychain.set(newValue.map { Data($0.utf8) }, for: Self.tokenKey) }
    }
    private var api: BoardAPI?

    func refreshAuthorization() async {
        authorization = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }

    /// Called once signed in: remember the API and ask APNs for a token (no prompt).
    func activate(api: BoardAPI, me: Me) async {
        self.api = api
        SignedInFlag.set(handle: me.handle, principalId: me.id)
        await refreshAuthorization()
        UIApplication.shared.registerForRemoteNotifications()
    }

    /// Asks for alert permission (the system prompt appears once). Time-sensitive comes with the entitlement.
    @discardableResult
    /// Called when the app becomes active while signed in: asks APNs for the token again, so the board sees the device
    /// even if iOS kept this process suspended for weeks (the board drops devices not seen for 30 days).
    func refreshRegistration() {
        guard api != nil else { return }
        UIApplication.shared.registerForRemoteNotifications()
    }

    func requestPermission() async -> Bool {
        let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
        await refreshAuthorization()
        if granted { UIApplication.shared.registerForRemoteNotifications() }
        return granted
    }

    func didRegister(token data: Data) {
        let token = data.map { String(format: "%02x", $0) }.joined()
        currentToken = token
        guard let api = self.api else { return }
        Task { await upload(token, api: api) }
    }

    func didFail(_ error: Error) {
        // Expected on the Simulator; use `xcrun simctl push` with an .apns file to exercise delivery there.
        lastError = error.localizedDescription
        registered = false
    }

    private func upload(_ token: String, api: BoardAPI) async {
        let input = BoardAPI.DeviceInput(
            token: token, environment: Self.environment, bundleId: Bundle.main.bundleIdentifier ?? "",
            appVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "",
            deviceName: UIDevice.current.model)
        do {
            _ = try await api.registerDevice(input)
            registered = true
            lastError = nil
        } catch let e as APIError where e.status == 404 {
            lastError = "This board doesn't support iOS push yet. Ask an admin to update Blueboard."
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// Stops this phone receiving board pushes: removes the device from the board while the credential still works,
    /// then unregisters from APNs so the token dies anyway (the board deletes a dead token on its next push), and tells
    /// the notification extension nobody is signed in. Safe to call with no API (an expired session).
    func unregister(api: BoardAPI?) async {
        if let token = currentToken, let api { try? await api.unregisterDevice(token: token) }
        currentToken = nil
        SignedInFlag.clear()
        UIApplication.shared.unregisterForRemoteNotifications()
        self.api = nil
        registered = false
        try? await UNUserNotificationCenter.current().setBadgeCount(0)
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    /// Debug builds get a development (sandbox) token; TestFlight and App Store builds get production.
    static var environment: String {
        #if DEBUG
        "development"
        #else
        "production"
        #endif
    }
}

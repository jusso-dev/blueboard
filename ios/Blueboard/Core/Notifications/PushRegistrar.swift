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
    /// The token we last uploaded, so sign-out can remove exactly this device. Not a source of truth for anything else.
    private var currentToken: String?
    private var api: BoardAPI?

    func refreshAuthorization() async {
        authorization = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }

    /// Called once signed in: remember the API and ask APNs for a token (no prompt).
    func activate(api: BoardAPI) async {
        self.api = api
        await refreshAuthorization()
        UIApplication.shared.registerForRemoteNotifications()
    }

    /// Asks for alert permission (the system prompt appears once). Time-sensitive comes with the entitlement.
    @discardableResult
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

    func unregister(api: BoardAPI?) async {
        if let token = currentToken, let api { try? await api.unregisterDevice(token: token) }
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

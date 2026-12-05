import SwiftUI
import UserNotifications

struct SettingsView: View {
    @Environment(SessionStore.self) private var session
    @Environment(BoardStore.self) private var store
    @State private var lock = AppLock.shared
    @State private var confirmSignOut = false

    var body: some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    Avatar(name: store.me.displayName, handle: store.me.handle, size: 48)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(store.me.displayName).font(.headline)
                        Text("@\(store.me.handle)").font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                .accessibilityElement(children: .combine)
                LabeledContent("Roles", value: store.me.roles.map { $0.capitalized }.joined(separator: ", "))
                if let host = session.webURL?.host() { LabeledContent("Board", value: host) }
            }

            Section {
                NavigationLink { NotificationSettingsView() } label: {
                    Label("Notifications", systemImage: "bell.badge")
                }
            }

            Section {
                Toggle(isOn: Binding(get: { lock.enabled }, set: { on in Task { await lock.setEnabled(on) } })) {
                    Label("Lock with \(lock.biometryName)", systemImage: "faceid")
                }
                if lock.enabled {
                    Picker("Require after", selection: $lock.graceSeconds) {
                        Text("Immediately").tag(0.0)
                        Text("1 minute").tag(60.0)
                        Text("5 minutes").tag(300.0)
                        Text("15 minutes").tag(900.0)
                    }
                }
            } header: {
                Text("Security")
            } footer: {
                Text("Approving an action always asks for \(lock.biometryName), whatever this setting.")
            }

            Section {
                if let web = session.webURL {
                    Link(destination: web) { Label("Open Board in Safari", systemImage: "safari") }
                }
                LabeledContent("Version", value: "\(Bundle.main.shortVersion) (\(Bundle.main.buildNumber))")
            } header: {
                Text("About")
            }

            Section {
                Button("Sign Out", role: .destructive) { confirmSignOut = true }
                    .confirmationDialog("Sign out of Blueboard?", isPresented: $confirmSignOut, titleVisibility: .visible) {
                        Button("Sign Out", role: .destructive) {
                            Task {
                                AppRouter.shared.reset()
                                await session.signOut(anchor: UIApplication.shared.keyWindow)
                            }
                        }
                    } message: {
                        Text("This phone stops receiving Blueboard notifications.")
                    }
            }
        }
        .navigationTitle("You")
    }
}

/// The person's own notification settings (a merge patch over the board defaults), push permission, and their devices.
struct NotificationSettingsView: View {
    @Environment(BoardStore.self) private var store
    @Environment(\.openURL) private var openURL
    @State private var push = PushRegistrar.shared
    @State private var view: NotificationSettingsResponse?
    @State private var settings: NotificationSettings?
    @State private var devices: [PushDevice] = []
    @State private var error: String?
    @State private var saving = false
    @State private var testResult: String?


    var body: some View {
        Form {
            permissionSection
            if let s = Binding($settings) {
                Section {
                    Toggle("Notifications", isOn: bind(s.enabled, ["enabled"]))
                } footer: {
                    Text("Turns off every Blueboard notification for you, on every channel.")
                }
                if s.wrappedValue.enabled {
                    eventsSection(s)
                    filtersSection(s)
                    quietSection(s)
                    deliverySection(s)
                }
                testSection
            } else if error == nil {
                ProgressView()
            }
            if !devices.isEmpty {
                Section("Signed-in devices") {
                    ForEach(devices) { d in
                        LabeledContent {
                            Text(d.lastSeenAt, format: .relative(presentation: .named))
                        } label: {
                            Text(d.deviceName ?? "iPhone")
                            Text("…\(d.tokenSuffix) · \(d.environment)").font(.caption.monospaced())
                        }
                    }
                }
            }
            if let error {
                Section { Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red) }
            }
        }
        .navigationTitle("Notifications")
        .disabled(saving)
        .task { await load() }
        .refreshable { await load() }
    }

    @ViewBuilder private var permissionSection: some View {
        Section {
            switch push.authorization {
            case .authorized, .provisional, .ephemeral:
                Label("Notifications allowed on this iPhone", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            case .denied:
                Label("Notifications are off for Blueboard", systemImage: "bell.slash.fill").foregroundStyle(.orange)
                Button("Open iPhone Settings") {
                    if let url = URL(string: UIApplication.openNotificationSettingsURLString) { openURL(url) }
                }
            default:
                Button {
                    Task { await push.requestPermission() }
                } label: {
                    Label("Allow Notifications", systemImage: "bell.badge")
                }
            }
            if let e = push.lastError {
                Text(e).font(.footnote).foregroundStyle(.secondary)
            }
        } footer: {
            Text("Approvals that need you and high-severity incidents arrive as Time Sensitive, so they can break through a Focus you allow.")
        }
        .task { await push.refreshAuthorization() }
    }

    private func eventsSection(_ s: Binding<NotificationSettings>) -> some View {
        Section("Tell me when") {
            if store.me.canApprove {
                Toggle("Approvals waiting for me", isOn: bind(s.events.approvals, ["events", "approvals"]))
            }
            Toggle("Someone mentions me", isOn: bind(s.events.mention, ["events", "mention"]))
            Toggle("An agent asks a question", isOn: bind(s.events.question, ["events", "question"]))
            Toggle("Replies in threads I'm in", isOn: bind(s.events.reply, ["events", "reply"]))
            Toggle("An agent posts a verdict", isOn: bind(s.events.verdict, ["events", "verdict"]))
            Toggle("Findings on incidents", isOn: bind(s.events.finding, ["events", "finding"]))
            Toggle("New incidents", isOn: bind(s.events.incident, ["events", "incident"]))
            Toggle("Results of actions I asked for", isOn: bind(s.events.actionResult, ["events", "action_result"]))
        }
    }

    private func filtersSection(_ s: Binding<NotificationSettings>) -> some View {
        Section {
            Picker("Minimum incident severity", selection: bindString(s.minIncidentSeverity, ["min_incident_severity"])) {
                Text("Informational").tag("informational")
                Text("Low").tag("low")
                Text("Medium").tag("medium")
                Text("High").tag("high")
            }
            Toggle("Mentions from people too", isOn: bind(s.mentionsFromPeople, ["mentions_from_people"]))
            Toggle("Include a one-line summary", isOn: bind(s.includeSummary, ["include_summary"]))
        } footer: {
            Text("Summaries are agent-written text. They appear on your Lock Screen unless you hide previews.")
        }
    }

    private func quietSection(_ s: Binding<NotificationSettings>) -> some View {
        Section {
            Toggle("Quiet hours", isOn: bind(s.quietHours.enabled, ["quiet_hours", "enabled"]))
            if s.wrappedValue.quietHours.enabled {
                DatePicker("From", selection: timeBinding(s.quietHours.start, ["quiet_hours", "start"]), displayedComponents: .hourAndMinute)
                DatePicker("To", selection: timeBinding(s.quietHours.end, ["quiet_hours", "end"]), displayedComponents: .hourAndMinute)
                Toggle("High severity still notifies", isOn: bind(s.quietHours.exceptHighSeverity, ["quiet_hours", "except_high_severity"]))
                LabeledContent("Time zone", value: s.wrappedValue.quietHours.timeZone)
                if s.wrappedValue.quietHours.timeZone != TimeZone.current.identifier {
                    Button("Use \(TimeZone.current.identifier)") {
                        patch(["quiet_hours", "time_zone"], .string(TimeZone.current.identifier))
                    }
                }
            }
        } footer: {
            Text("Notifications are held, not dropped, and arrive when quiet hours end.")
        }
    }

    private func deliverySection(_ s: Binding<NotificationSettings>) -> some View {
        Section {
            if let on = s.wrappedValue.sinks["apns"] {
                Toggle("iPhone push", isOn: Binding(
                    get: { on },
                    set: { s.wrappedValue.sinks["apns"] = $0; patch(["sinks", "apns"], .bool($0)) }))
            }
            if s.wrappedValue.sinks["apns"] == nil {
                Label("This board doesn't send iOS push yet. Ask an administrator to update Blueboard.", systemImage: "exclamationmark.triangle")
                    .font(.footnote).foregroundStyle(.orange)
            } else if let apns = view?.sinks.first(where: { $0.sink == "apns" }), !apns.ready {
                Label(apns.configured ? (apns.problem ?? "Push isn't ready on this board.") : "Push isn't set up on this board yet. Ask an administrator.",
                      systemImage: "exclamationmark.triangle")
                    .font(.footnote).foregroundStyle(.orange)
            }
        } header: {
            Text("Delivery")
        } footer: {
            Text("Teams, email and other channels are set on the board in your browser.")
        }
    }

    private var testSection: some View {
        Section {
            Button("Send a Test Notification") {
                Task {
                    testResult = nil
                    do {
                        let results = try await store.api.sendTest(event: store.me.canApprove ? "approvals" : "mention")
                        testResult = results.first(where: { $0.sink == "apns" }).map { $0.ok ? String(localized: "Sent. It should arrive in a few seconds.") : $0.detail }
                            ?? String(localized: "No push channel is ready for you on this board.")
                    } catch { testResult = error.localizedDescription }
                }
            }
            if let testResult { Text(testResult).font(.footnote).foregroundStyle(.secondary) }
        }
    }

    // MARK: data

    private func load() async {
        do {
            let v = try await store.api.notificationSettings()
            view = v
            settings = v.effective
            error = nil
        } catch { self.error = error.localizedDescription }
        devices = (try? await store.api.devices()) ?? []
    }

    /// Sends a one-field merge patch; the board replies with the new effective settings.
    private func patch(_ path: [String], _ value: JSONValue) {
        var node = value
        for key in path.reversed() { node = .object([key: node]) }
        saving = true
        Task {
            do {
                let v = try await store.api.patchMySettings(node)
                view = v
                settings = v.effective
                error = nil
            } catch {
                self.error = error.localizedDescription
                await load()
            }
            saving = false
        }
    }

    private func bind(_ b: Binding<Bool>, _ path: [String]) -> Binding<Bool> {
        Binding(get: { b.wrappedValue }, set: { b.wrappedValue = $0; patch(path, .bool($0)) })
    }

    private func bindString(_ b: Binding<String>, _ path: [String]) -> Binding<String> {
        Binding(get: { b.wrappedValue }, set: { b.wrappedValue = $0; patch(path, .string($0)) })
    }

    private func timeBinding(_ b: Binding<String>, _ path: [String]) -> Binding<Date> {
        Binding(
            get: { HHmm.date(b.wrappedValue) },
            set: { d in
                let s = HHmm.string(d)
                guard s != b.wrappedValue else { return }
                b.wrappedValue = s
                patch(path, .string(s))
            })
    }
}

enum HHmm {
    static func date(_ s: String) -> Date {
        let p = s.split(separator: ":").compactMap { Int($0) }
        return Calendar.current.date(bySettingHour: p.first ?? 0, minute: p.count > 1 ? p[1] : 0, second: 0, of: .now) ?? .now
    }

    static func string(_ d: Date) -> String {
        let c = Calendar.current.dateComponents([.hour, .minute], from: d)
        return String(format: "%02d:%02d", c.hour ?? 0, c.minute ?? 0)
    }
}

extension Bundle {
    var shortVersion: String { object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?" }
    var buildNumber: String { object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?" }
}

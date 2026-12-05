import SwiftUI
import UIKit

struct SignInView: View {
    @Environment(SessionStore.self) private var session
    @State private var busy = false

    /// Seeded identities in the local demo (api/Blueboard.Tools seed-dev). People only: the app refuses agent identities.
    private let devPeople = [
        ("analyst", "SOC Analyst", "All roles"),
        ("analyst2", "Second Analyst", "Approver"),
    ]

    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Sign in").font(.largeTitle.bold())
                        if let host = session.webURL?.host() {
                            Label(host, systemImage: "network").foregroundStyle(.secondary)
                        }
                    }
                    .listRowBackground(Color.clear)
                }

                if session.config?.isDev == true {
                    Section {
                        ForEach(devPeople, id: \.0) { handle, name, note in
                            Button {
                                run { await session.signInDev(handle: handle) }
                            } label: {
                                HStack(spacing: 12) {
                                    Avatar(name: name, handle: handle)
                                    VStack(alignment: .leading) {
                                        Text(name).foregroundStyle(.primary)
                                        Text("@\(handle) · \(note)").font(.footnote).foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    } header: {
                        Text("Local demo identities")
                    } footer: {
                        Text("This board runs in local demo mode. In Azure, Microsoft Entra sign-in replaces this list.")
                    }
                } else {
                    Section {
                        Button {
                            run {
                                guard let anchor = UIApplication.shared.keyWindow else { return }
                                await session.signIn(anchor: anchor)
                            }
                        } label: {
                            Label("Sign in with Microsoft", systemImage: "person.badge.key.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .listRowInsets(.init())
                        .listRowBackground(Color.clear)
                    } footer: {
                        Text("Uses your organisation's Microsoft Entra account. Your administrator controls who can sign in and what you can approve.")
                    }
                }

                if let error = session.error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    }
                }

                Section {
                    Button("Use a different board", role: .destructive) {
                        Task { await session.forgetBoard() }
                    }
                }
            }
            .disabled(busy)
            .overlay { if busy { ProgressView().controlSize(.large) } }
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func run(_ work: @escaping @MainActor () async -> Void) {
        busy = true
        Task {
            await work()
            busy = false
        }
    }
}

extension UIApplication {
    var keyWindow: UIWindow? {
        connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows).first(where: \.isKeyWindow)
    }
}

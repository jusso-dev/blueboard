import SwiftUI

/// First run: which board? One web address configures everything (the board serves its sign-in settings).
struct ConnectView: View {
    @Environment(SessionStore.self) private var session
    @State private var address = ""
    @State private var busy = false
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: 12) {
                        Image(systemName: "square.grid.3x3.square.fill")
                            .font(.system(size: 52))
                            .foregroundStyle(.tint)
                            .accessibilityHidden(true)
                        Text("Blueboard").font(.largeTitle.bold())
                        Text("Approve containment, answer agents and follow incidents from Microsoft Defender XDR and Sentinel.")
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 8)
                    .listRowBackground(Color.clear)
                }

                Section {
                    TextField("blueboard.contoso.com", text: $address)
                        .textContentType(.URL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.go)
                        .focused($focused)
                        .onSubmit(connect)
                } header: {
                    Text("Board address")
                } footer: {
                    if let error = session.error {
                        Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    } else {
                        Text("The web address you use for Blueboard in your browser. Your administrator can tell you.")
                    }
                }

                Section {
                    Button(action: connect) {
                        HStack {
                            Text("Continue")
                            Spacer()
                            if busy { ProgressView() }
                        }
                    }
                    .disabled(address.trimmingCharacters(in: .whitespaces).isEmpty || busy)
                }
            }
            .navigationTitle("Connect")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear { focused = true }
        }
    }

    private func connect() {
        guard !busy else { return }
        busy = true
        Task {
            await session.connect(to: address)
            busy = false
        }
    }
}

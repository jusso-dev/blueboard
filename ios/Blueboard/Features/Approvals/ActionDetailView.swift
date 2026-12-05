import SwiftUI

/// One action: what it will change, why, policy notes, and (for an approver, while open) Approve / Deny.
/// Approving needs device-owner authentication every time, plus the typed target when policy asks for it.
struct ActionDetailView: View {
    let actionId: String
    @Environment(BoardStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @Environment(\.isPresented) private var isPresented
    @State private var action: BoardAction?
    @State private var loadError: String?
    @State private var note = ""
    @State private var confirm = ""
    @State private var busy: Bool?
    @State private var error: String?
    @State private var confirmDeny = false
    @State private var decided = 0
    @FocusState private var confirmFocused: Bool

    var body: some View {
        Group {
            if let a = action { form(a) }
            else if let loadError {
                ContentUnavailableView {
                    Label("Couldn't load the request", systemImage: "exclamationmark.triangle")
                } description: { Text(loadError) } actions: {
                    Button("Try Again") { Task { await load() } }
                }
            } else { ProgressView() }
        }
        .navigationTitle(action?.title ?? String(localized: "Request"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if isPresented {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
        .task(id: actionId) { await load() }
        .sensoryFeedback(.success, trigger: decided)
        .interactiveDismissDisabled(busy != nil)
    }

    private var canDecide: Bool {
        guard let a = action else { return false }
        return store.me.canApprove && a.isOpen && a.requestedBy != store.me.handle && !a.approvalList.contains(store.me.handle)
    }

    @ViewBuilder
    private func form(_ a: BoardAction) -> some View {
        Form {
            Section {
                HStack {
                    Tag(text: LocalizedStringKey(ActionText.status(a.status)), tone: Tone.actionStatus(a.status), symbol: Tone.actionSymbol(a.status))
                    if a.required > 1 { Tag(text: "\(a.approvalList.count) of \(a.required) approvals", symbol: "person.2") }
                    if a.autoRule != nil { Tag(text: "Automation rule", tone: .purple, symbol: "gearshape.2") }
                }
                LabeledContent("Requested by", value: "@\(a.requestedBy)")
                if let on = a.onBehalfOf { LabeledContent("On instruction from", value: on) }
                LabeledContent("Requested") { Text(a.createdAt, format: .dateTime.day().month().hour().minute()) }
                if let exp = a.expiresAt, a.isOpen {
                    LabeledContent("Expires") { Text(exp, format: .relative(presentation: .named)).foregroundStyle(exp.timeIntervalSinceNow < 900 ? .orange : .primary) }
                }
                if let g = a.incidentGraphId, let id = a.incidentId {
                    NavigationLink(value: AppRoute.incident(id)) { LabeledContent("Incident", value: "INC \(g)") }
                }
            }

            Section("What it changes") {
                if let params = a.params?.object, !params.isEmpty {
                    ForEach(params.keys.sorted(), id: \.self) { k in
                        LabeledContent(JSONValue.label(k)) {
                            Text(params[k]!.display).font(.callout.monospaced()).textSelection(.enabled).multilineTextAlignment(.trailing)
                        }
                    }
                } else {
                    Text(a.kind)
                }
            }

            Section("Justification") {
                Text(a.justification).textSelection(.enabled)
                Text("Written by the requester. If it came from an agent, treat it as untrusted.").font(.caption).foregroundStyle(.secondary)
            }

            if !a.policyNotes.isEmpty {
                Section("Policy notes") {
                    ForEach(a.policyNotes, id: \.self) { n in Label(n, systemImage: "doc.text.magnifyingglass").font(.callout) }
                }
            }

            if let by = a.decidedBy {
                Section("Decision") {
                    LabeledContent("Decided by", value: "@\(by)")
                    if let at = a.decidedAt { LabeledContent("At") { Text(at, format: .dateTime.day().month().hour().minute()) } }
                    if let n = a.decisionNote, !n.isEmpty { Text(n) }
                }
            }
            if let err = a.error, !err.isEmpty {
                Section("Error") { Text(err).foregroundStyle(.red) }
            }

            if canDecide {
                decisionSection(a)
            } else if a.isOpen {
                Section {
                    Text(reason(a)).font(.footnote).foregroundStyle(.secondary)
                }
            }

            if a.isHeld && store.me.canApprove && a.requestedBy != store.me.handle {
                Section {
                    if let prompt = a.confirmPrompt { confirmField(prompt) }
                    Button("Run Now") { Task { await runHeld(a) } }
                        .disabled(busy != nil || (a.confirmPrompt != nil && confirm.trimmingCharacters(in: .whitespaces).isEmpty))
                } footer: {
                    if let error { Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red) }
                    else { Text("Approved while the broker was paused. Run it now that the broker is live.") }
                }
            }
        }
    }

    @ViewBuilder
    private func decisionSection(_ a: BoardAction) -> some View {
        Section {
            if let prompt = a.confirmPrompt { confirmField(prompt) }
            TextField("Note for the record (optional)", text: $note, axis: .vertical)
                .lineLimit(1...4)
        } header: {
            Text("Your decision")
        } footer: {
            if let error {
                Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
            } else if a.confirmPrompt != nil {
                Text("Policy asks you to type the target back before approving.")
            }
        }

        Section {
            Button {
                Task { await decide(a, approve: true) }
            } label: {
                HStack {
                    Label(approveTitle(a), systemImage: "checkmark.shield.fill")
                    Spacer()
                    if busy == true { ProgressView() }
                }
            }
            .disabled(busy != nil || (a.confirmPrompt != nil && confirm.trimmingCharacters(in: .whitespaces).isEmpty))

            Button(role: .destructive) {
                confirmDeny = true
            } label: {
                HStack {
                    Label("Deny", systemImage: "hand.raised.fill")
                    Spacer()
                    if busy == false { ProgressView() }
                }
            }
            .disabled(busy != nil)
            .confirmationDialog("Deny this request?", isPresented: $confirmDeny, titleVisibility: .visible) {
                Button("Deny", role: .destructive) { Task { await decide(a, approve: false) } }
            } message: {
                Text("The requester is told it was denied. Add a note so they know why.")
            }
        }
    }

    private func confirmField(_ prompt: String) -> some View {
        TextField(text: $confirm) { Text("Type \(prompt) to confirm") }
            .font(.body.monospaced())
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .focused($confirmFocused)
            .accessibilityLabel("Type \(prompt) to confirm")
    }

    private func approveTitle(_ a: BoardAction) -> LocalizedStringKey {
        a.required > 1 && a.approvalList.count + 1 < a.required ? "Approve (1 of \(a.required))" : "Approve and Run"
    }

    private func reason(_ a: BoardAction) -> LocalizedStringKey {
        if a.requestedBy == store.me.handle { return "You requested this, so a different approver has to approve it." }
        if a.approvalList.contains(store.me.handle) { return "You approved this. A second, different approver must complete it." }
        return "Only human approvers can decide."
    }

    private func load() async {
        do { action = try await store.api.action(actionId); loadError = nil }
        catch is CancellationError {}
        catch { loadError = error.localizedDescription }
    }

    private func decide(_ a: BoardAction, approve: Bool) async {
        guard busy == nil else { return }
        busy = approve
        error = nil
        if approve {
            guard await AppLock.authenticate(reason: String(localized: "Approve \(a.title)")) else {
                error = AppLock.hasPasscode
                    ? String(localized: "Approval needs Face ID, Touch ID or your passcode.")
                    : String(localized: "Set a passcode on this iPhone to approve actions.")
                busy = nil
                return
            }
        }
        do {
            action = try await store.api.decide(a.id, approve: approve, note: note, confirm: confirm)
            decided += 1
            store.changed()
            note = ""
            confirm = ""
        } catch {
            self.error = error.localizedDescription
            await load()
        }
        busy = nil
    }

    private func runHeld(_ a: BoardAction) async {
        guard busy == nil else { return }
        busy = true
        error = nil
        guard await AppLock.authenticate(reason: String(localized: "Run \(a.title)")) else {
            error = AppLock.hasPasscode ? String(localized: "Running needs Face ID, Touch ID or your passcode.") : String(localized: "Set a passcode on this iPhone to run actions.")
            busy = nil
            return
        }
        do { action = try await store.api.runHeld(a.id, confirm: confirm); store.changed() }
        catch { self.error = error.localizedDescription }
        busy = nil
    }
}

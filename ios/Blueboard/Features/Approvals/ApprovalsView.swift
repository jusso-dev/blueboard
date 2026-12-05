import SwiftUI

struct ApprovalsView: View {
    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(\.horizontalSizeClass) private var size
    @State private var scope: Scope = .waiting
    @State private var history: [BoardAction] = []
    @State private var historyError: String?

    enum Scope: String, CaseIterable, Identifiable {
        case waiting, held, history
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self { case .waiting: "Waiting"; case .held: "Held"; case .history: "History" }
        }
    }

    private var waiting: [BoardAction] { store.openActions }

    var body: some View {
        List {
            if !store.me.canApprove {
                Section {
                    Label("You can see approvals, but only people with the approver role can decide them.", systemImage: "info.circle")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            switch scope {
            case .waiting:
                ForEach(waiting) { a in row(a) }
            case .held:
                ForEach(store.heldActions) { a in row(a) }
            case .history:
                if let historyError { Text(historyError).foregroundStyle(.red) }
                ForEach(history) { a in row(a) }
            }
        }
        .overlay { empty }
        .safeAreaInset(edge: .top) {
            Picker("Show", selection: $scope) {
                ForEach(availableScopes) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            .padding(.bottom, 8)
            .background(.bar)
        }
        .refreshable {
            await store.refresh()
            if scope == .history { await loadHistory() }
        }
        .task(id: scope) { if scope == .history { await loadHistory() } }
        .navigationTitle("Approvals")
    }

    private var availableScopes: [Scope] { store.me.canApprove ? Scope.allCases : [.waiting, .history] }

    private func row(_ a: BoardAction) -> some View {
        Button { open(a.id) } label: { ApprovalRow(action: a, me: store.me) }
            .buttonStyle(.plain)
            .swipeActions(edge: .trailing) {
                if a.isOpen && canDecide(a) {
                    Button("Review", systemImage: "checkmark.shield") { open(a.id) }.tint(.blue)
                }
            }
    }

    /// A sheet on compact widths; the detail column when there's room (unfolded Duo, iPad).
    private func open(_ id: String) {
        if size == .regular { router.approvalsPath = NavigationPath([AppRoute.action(id)]) } else { router.reviewingAction = id }
    }

    private func canDecide(_ a: BoardAction) -> Bool {
        store.me.canApprove && a.requestedBy != store.me.handle && !a.approvalList.contains(store.me.handle)
    }

    @ViewBuilder private var empty: some View {
        switch scope {
        case .waiting where waiting.isEmpty && store.loadedOnce:
            ContentUnavailableView("Nothing waiting", systemImage: "checkmark.shield", description: Text("Requests for containment and remediation appear here. You'll get a notification when one needs you."))
        case .held where store.heldActions.isEmpty:
            ContentUnavailableView("Nothing held", systemImage: "pause.circle", description: Text("Actions approved while the broker is paused wait here."))
        case .history where history.isEmpty && historyError == nil:
            ProgressView()
        default:
            EmptyView()
        }
    }

    private func loadHistory() async {
        do { history = try await store.api.actions(); historyError = nil } catch { historyError = error.localizedDescription }
    }
}

struct ApprovalRow: View {
    let action: BoardAction
    let me: Me

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(action.title).font(.headline)
                Spacer()
                Text(action.createdAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated)).font(.caption).foregroundStyle(.secondary)
            }
            Text(ActionParams.target(action)).font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(1)
            HStack(spacing: 6) {
                Tag(text: LocalizedStringKey(ActionText.status(action.status)), tone: Tone.actionStatus(action.status), symbol: Tone.actionSymbol(action.status))
                if action.required > 1 {
                    Tag(text: "\(action.approvalList.count) of \(action.required) approvals", symbol: "person.2")
                }
                if let g = action.incidentGraphId { Tag(text: "INC \(g)") }
                if action.autoRule != nil { Tag(text: "Ran automatically", tone: .purple, symbol: "gearshape.2") }
            }
            Text("Requested by @\(action.requestedBy)").font(.caption).foregroundStyle(.secondary)
            if let exp = action.expiresAt, action.isOpen {
                Text("Expires \(exp, format: .relative(presentation: .named))").font(.caption).foregroundStyle(exp.timeIntervalSinceNow < 900 ? .orange : .secondary)
            }
        }
        .padding(.vertical, 4)
        .contentShape(.rect)
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens the request to review")
    }
}

enum ActionParams {
    /// The first identifying param, for a one-line target (device, user, indicator…).
    static func target(_ a: BoardAction) -> String {
        guard let p = a.params, let o = p.object else { return a.kind }
        for key in ["machine_id", "user", "upn", "value", "service_principal_id", "incident_id", "rule_id"] {
            if let v = p[key]?.display, !v.isEmpty { return v }
        }
        return o.sorted { $0.key < $1.key }.first?.value.display ?? a.kind
    }
}

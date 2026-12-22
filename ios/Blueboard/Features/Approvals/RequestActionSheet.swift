import SwiftUI

/// Native HIG sheet for requesting a containment/eradication action (`POST /api/actions`),
/// backed by `/actions?catalog=true` and live server-side policy preview (`POST /actions/preview`).
/// Mirrors web/src/components/request-action.tsx.
struct RequestActionSheet: View {
    let targets: [ActionTarget]
    let incident: String?

    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(\.dismiss) private var dismiss

    @State private var catalog: [ActionCatalogEntry] = []
    @State private var loadError: String?
    @State private var selectedTargetIndex = 0
    @State private var selectedKind = ""
    @State private var paramStrings: [String: String] = [:]
    @State private var paramBools: [String: Bool] = [:]
    @State private var justification = ""
    @State private var preview: ActionAssessment?
    @State private var previewError: String?
    @State private var submitting = false
    @State private var submitError: String?

    private static let minJustification = 20

    private var currentTarget: ActionTarget? {
        guard !targets.isEmpty else { return nil }
        return targets[min(selectedTargetIndex, targets.count - 1)]
    }

    private var choices: [ActionCatalogEntry] {
        guard let target = currentTarget else { return [] }
        return catalog.filter { $0.target == target.type && $0.isEnabled }
    }

    private var currentEntry: ActionCatalogEntry? {
        choices.first { $0.kind == selectedKind } ?? choices.first
    }

    private var trimmedJustification: String {
        justification.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canSubmit: Bool {
        guard let entry = currentEntry, !submitting else { return false }
        if trimmedJustification.count < Self.minJustification { return false }
        if preview?.kind == entry.kind && preview?.outcome == "reject" { return false }
        for prop in entry.params.wireProperties where prop.required {
            if prop.schema.type == "boolean" { continue }
            if (paramStrings[prop.key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return false
            }
        }
        return true
    }

    var body: some View {
        NavigationStack {
            Group {
                if let loadError {
                    ContentUnavailableView {
                        Label("Couldn't load action catalog", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(loadError)
                    } actions: {
                        Button("Try Again") { Task { await loadCatalog() } }
                    }
                } else if catalog.isEmpty {
                    ProgressView("Loading actions…")
                } else if choices.isEmpty && targets.count <= 1 {
                    ContentUnavailableView(
                        "No actions available",
                        systemImage: "hand.raised.slash",
                        description: Text("Policy has no enabled actions for this \(currentTarget?.type ?? "target").")
                    )
                } else if choices.isEmpty {
                    // Another target may have actions: keep the picker so the requester can switch to it.
                    Form {
                        targetSection
                        Section {
                            Label("Policy has no enabled actions for this \(currentTarget?.type ?? "target"). Choose another target.",
                                  systemImage: "hand.raised.slash")
                                .foregroundStyle(.secondary)
                        }
                    }
                } else if let entry = currentEntry {
                    formContent(entry: entry)
                }
            }
            .navigationTitle("Request Action")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .disabled(submitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task { await submit() }
                    } label: {
                        if submitting { ProgressView() }
                        else { Text("Request").fontWeight(.semibold) }
                    }
                    .disabled(!canSubmit)
                }
            }
        }
        .interactiveDismissDisabled(submitting)
        .task { await loadCatalog() }
        .onChange(of: selectedTargetIndex) { _, _ in syncKindAndParams() }
        .onChange(of: selectedKind) { _, _ in applySchemaDefaults() }
        .task(id: previewKey) { await runPreview() }
    }

    @ViewBuilder
    private var targetSection: some View {
        if targets.count > 1 {
            Section("Target") {
                Picker("Target", selection: $selectedTargetIndex) {
                    ForEach(Array(targets.enumerated()), id: \.offset) { idx, t in
                        Text("\(t.type.capitalized): \(t.label)").tag(idx)
                    }
                }
            }
        } else if let t = currentTarget {
            Section("Target") {
                LabeledContent(t.type.capitalized) {
                    Text(t.label).font(.callout.monospaced()).textSelection(.enabled)
                }
            }
        }
    }

    @ViewBuilder
    private func formContent(entry: ActionCatalogEntry) -> some View {
        Form {
            targetSection

            Section("Action") {
                Picker("Action", selection: $selectedKind) {
                    ForEach(choices) { c in
                        Text(c.title).tag(c.kind)
                    }
                }
                HStack {
                    if entry.destructive {
                        Tag(text: "Destructive", tone: .red, symbol: "exclamationmark.triangle.fill")
                    }
                    if let mode = entry.mode {
                        Tag(text: LocalizedStringKey(modeLabel(mode)), tone: mode == "auto" ? .green : .orange)
                    }
                }
            }

            let props = entry.params.wireProperties
            if !props.isEmpty {
                Section("Parameters") {
                    ForEach(props, id: \.key) { prop in
                        paramField(key: prop.key, schema: prop.schema, required: prop.required)
                    }
                }
            }

            Section {
                TextField("Why is this action needed? (min \(Self.minJustification) characters)", text: $justification, axis: .vertical)
                    .lineLimit(3...6)
            } header: {
                Text("Justification")
            } footer: {
                HStack {
                    Text("\(trimmedJustification.count) / \(Self.minJustification)+ chars")
                        .foregroundStyle(trimmedJustification.count < Self.minJustification ? .orange : .secondary)
                    Spacer()
                }
            }

            if let preview, preview.kind == entry.kind {
                Section("Policy Preview") {
                    HStack(spacing: 8) {
                        Image(systemName: previewSymbol(preview.outcome))
                            .foregroundStyle(previewColor(preview.outcome))
                        Text(preview.summary)
                            .font(.subheadline.weight(.medium))
                    }
                    if !preview.notes.isEmpty {
                        ForEach(preview.notes, id: \.self) { note in
                            Label(note, systemImage: "info.circle")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            } else if let previewError {
                Section("Policy Preview") {
                    Label(previewError, systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }

            if let submitError {
                Section {
                    Label(submitError, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                }
            }
        }
    }

    @ViewBuilder
    private func paramField(key: String, schema: ActionParamSchema, required: Bool) -> some View {
        let label = JSONValue.label(key) + (required ? " *" : "")
        if let options = schema.enumValues, !options.isEmpty {
            let canLeaveUnset = !required && schema.defaultValue == nil
            Picker(label, selection: Binding(
                get: { paramStrings[key] ?? (canLeaveUnset ? "" : options[0]) },
                set: { paramStrings[key] = $0 }
            )) {
                if canLeaveUnset { Text("Leave unchanged").tag("") }
                ForEach(options, id: \.self) { opt in Text(opt).tag(opt) }
            }
        } else if schema.type == "boolean" {
            Toggle(label, isOn: Binding(
                get: { paramBools[key] ?? false },
                set: { paramBools[key] = $0 }
            ))
        } else {
            VStack(alignment: .leading, spacing: 4) {
                Text(label).font(.caption).foregroundStyle(.secondary)
                TextField(schema.description ?? label, text: Binding(
                    get: { paramStrings[key] ?? "" },
                    set: { paramStrings[key] = $0 }
                ))
                .font(.callout.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(schema.type == "integer" || schema.type == "number" ? .numberPad : .default)
            }
        }
    }

    private var previewKey: String {
        "\(selectedKind)|\(paramStrings.sorted(by: { $0.key < $1.key }))|\(paramBools.sorted(by: { $0.key < $1.key }))"
    }

    private func loadCatalog() async {
        loadError = nil
        do {
            catalog = try await store.api.actionCatalog()
            syncKindAndParams()
        } catch is CancellationError {
        } catch {
            loadError = error.localizedDescription
        }
    }

    private func syncKindAndParams() {
        if !choices.contains(where: { $0.kind == selectedKind }) {
            selectedKind = choices.first?.kind ?? ""
        }
        applySchemaDefaults()
    }

    private func applySchemaDefaults() {
        guard let entry = currentEntry, let target = currentTarget else { return }
        (paramStrings, paramBools) = Self.initialParams(for: entry, target: target)
    }

    /// Form values for an action: the target's, then the schema's defaults. A required choice starts on its first option;
    /// an optional one with no default stays unset, so a request never carries a change nobody chose.
    static func initialParams(for entry: ActionCatalogEntry, target: ActionTarget) -> (strings: [String: String], bools: [String: Bool]) {
        var nextStrings: [String: String] = [:]
        var nextBools: [String: Bool] = [:]

        for prop in entry.params.wireProperties {
            let prefill = target.params[prop.key] ?? prop.schema.defaultValue
            if prop.schema.type == "boolean" {
                if case .bool(let b)? = prefill { nextBools[prop.key] = b } else { nextBools[prop.key] = false }
            } else if let str = prefill?.string {
                nextStrings[prop.key] = str
            } else if prop.required, let firstEnum = prop.schema.enumValues?.first {
                nextStrings[prop.key] = firstEnum
            }
        }
        return (nextStrings, nextBools)
    }

    private func builtParams(for entry: ActionCatalogEntry) -> [String: JSONValue] {
        var out: [String: JSONValue] = [:]
        for prop in entry.params.wireProperties {
            if prop.schema.type == "boolean" {
                if let b = paramBools[prop.key] { out[prop.key] = .bool(b) }
            } else if prop.schema.type == "integer" || prop.schema.type == "number" {
                let raw = (paramStrings[prop.key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if let n = Double(raw) { out[prop.key] = .number(n) }
            } else {
                let raw = (paramStrings[prop.key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if !raw.isEmpty { out[prop.key] = .string(raw) }
            }
        }
        return out
    }

    private func runPreview() async {
        guard let entry = currentEntry else { return }
        try? await Task.sleep(for: .milliseconds(250))
        guard !Task.isCancelled else { return }
        do {
            preview = try await store.api.previewAction(kind: entry.kind, params: builtParams(for: entry), incident: incident)
            previewError = nil
        } catch is CancellationError {
        } catch {
            preview = nil
            previewError = error.localizedDescription
        }
    }

    private func submit() async {
        guard let entry = currentEntry, canSubmit else { return }
        submitting = true
        submitError = nil
        do {
            let created = try await store.api.requestAction(
                kind: entry.kind,
                params: builtParams(for: entry),
                justification: trimmedJustification,
                incident: incident
            )
            store.changed()
            dismiss()
            if let msgId = created.requestMessageId {
                router.open(.thread(msgId))
            } else {
                router.reviewingAction = created.id
            }
        } catch {
            submitError = error.localizedDescription
            submitting = false
        }
    }

    private func modeLabel(_ mode: String) -> String {
        switch mode {
        case "auto": "Runs on its own"
        case "approval": "Needs approval"
        case "on_instruction": "Runs on instruction"
        case "two_approvers": "Needs two approvers"
        case "conditional": "Conditional auto"
        default: mode.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }

    private func previewSymbol(_ outcome: String) -> String {
        switch outcome {
        case "auto": "checkmark.circle.fill"
        case "reject": "xmark.octagon.fill"
        default: "hourglass"
        }
    }

    private func previewColor(_ outcome: String) -> Color {
        switch outcome {
        case "auto": .green
        case "reject": .red
        default: .orange
        }
    }
}

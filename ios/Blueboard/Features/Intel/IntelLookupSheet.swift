import SwiftUI

/// Threat Intel lookup sheet for a single CVE or indicator (`GET /api/intel/lookup?key=...`).
/// Shows agree/differ callouts, per-source cards, related board incidents/messages, and quick actions
/// (Post to #intel, Request containment action, Watch CVE). Mirrors web/src/pages/IntelKey.tsx.
struct IntelLookupSheet: View {
    let key: String

    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL

    @State private var lookup: IntelLookup?
    @State private var error: String?
    @State private var posting = false
    @State private var postedMessageId: String?
    @State private var postError: String?
    @State private var watching = false
    @State private var watchStatus: String?

    var body: some View {
        NavigationStack {
            Group {
                if let lookup {
                    content(lookup)
                } else if let error {
                    ContentUnavailableView {
                        Label("Couldn't look up \(key)", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(error)
                    } actions: {
                        Button("Try Again") { Task { await load() } }
                    }
                } else {
                    ProgressView("Checking enabled intel sources…")
                }
            }
            .navigationTitle(lookup?.key ?? key)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
                if let lookup {
                    ToolbarItem(placement: .primaryAction) {
                        Menu {
                            Button {
                                UIPasteboard.general.string = lookup.key
                            } label: {
                                Label("Copy \(lookup.key)", systemImage: "doc.on.doc")
                            }
                            if store.me.canRequest, let target = IOCParser.actionTarget(for: lookup.kind, value: lookup.key) {
                                Button {
                                    dismiss()
                                    Task { @MainActor in
                                        try? await Task.sleep(for: .milliseconds(150))
                                        router.requestingAction = ActionRequestContext(targets: [target], incident: nil)
                                    }
                                } label: {
                                    Label("Request Action…", systemImage: "bolt.shield")
                                }
                            }
                            if lookup.kind.lowercased() == "cve" && store.me.roles.contains("hunter") {
                                Button {
                                    Task { await watchCve(lookup.key) }
                                } label: {
                                    Label("Watch this CVE", systemImage: "eye")
                                }
                                .disabled(watching)
                            }
                        } label: {
                            Label("Actions", systemImage: "ellipsis.circle")
                        }
                    }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .task(id: key) { await load() }
    }

    @ViewBuilder
    private func content(_ data: IntelLookup) -> some View {
        List {
            Section {
                HStack(spacing: 8) {
                    Tag(text: LocalizedStringKey(data.kind.uppercased()), tone: .blue, symbol: "shield.lefthalf.filled")
                    Text("Checked \(data.checkedAt, format: .relative(presentation: .named))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }

                if let postedMessageId {
                    Button {
                        dismiss()
                        router.open(.thread(postedMessageId))
                    } label: {
                        Label("Posted to #intel — View thread", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                    }
                } else {
                    Button {
                        Task { await postToIntel() }
                    } label: {
                        HStack {
                            Label("Post summary to #intel", systemImage: "paperplane")
                            Spacer()
                            if posting { ProgressView().controlSize(.small) }
                        }
                    }
                    .disabled(posting)
                }

                if let postError {
                    Label(postError, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
                if let watchStatus {
                    Text(watchStatus).font(.caption).foregroundStyle(.secondary)
                }
            }

            if !data.agree.isEmpty || !data.differ.isEmpty {
                Section("Cross-Source Assessment") {
                    ForEach(data.agree, id: \.self) { line in
                        Label(line, systemImage: "checkmark.circle.fill")
                            .font(.subheadline)
                            .foregroundStyle(.green)
                    }
                    ForEach(data.differ, id: \.self) { line in
                        Label(line, systemImage: "exclamationmark.triangle.fill")
                            .font(.subheadline)
                            .foregroundStyle(.orange)
                    }
                }
            }

            Section("Sources (\(data.cards.count))") {
                ForEach(data.cards) { card in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            Text(card.name).font(.subheadline.weight(.semibold))
                            Spacer()
                            Tag(
                                text: LocalizedStringKey(statusLabel(card.status)),
                                tone: statusTone(card.status)
                            )
                        }
                        if let title = card.title, !title.isEmpty {
                            Text(title).font(.subheadline)
                        }
                        if let severity = card.severity, !severity.isEmpty {
                            SeverityTag(severity, compact: true)
                        }
                        if let reason = card.reason, !reason.isEmpty {
                            Text(reason).font(.caption).foregroundStyle(.secondary)
                        }
                        if let obj = card.data?.object, !obj.isEmpty {
                            VStack(alignment: .leading, spacing: 3) {
                                ForEach(obj.keys.sorted().prefix(6), id: \.self) { k in
                                    if let val = obj[k], case .null = val { EmptyView() }
                                    else if let val = obj[k] {
                                        HStack(alignment: .top, spacing: 6) {
                                            Text(JSONValue.label(k))
                                                .font(.caption2.weight(.medium))
                                                .foregroundStyle(.secondary)
                                            Spacer(minLength: 4)
                                            Text(val.display)
                                                .font(.caption2.monospaced())
                                                .foregroundStyle(.primary)
                                                .multilineTextAlignment(.trailing)
                                                .lineLimit(2)
                                        }
                                    }
                                }
                            }
                            .padding(8)
                            .background(.fill.quaternary, in: .rect(cornerRadius: 8))
                        }
                        if let urlStr = card.url, let url = URL(string: urlStr),
                           url.scheme == "https" || url.scheme == "http" {
                            Button {
                                openURL(url)
                            } label: {
                                Label("Open source report", systemImage: "arrow.up.right.square")
                                    .font(.caption.weight(.medium))
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }
            }

            if !data.incidents.isEmpty {
                Section("Related Incidents (\(data.incidents.count))") {
                    ForEach(data.incidents) { inc in
                        Button {
                            dismiss()
                            router.open(.incident(inc.id))
                        } label: {
                            HStack(spacing: 8) {
                                SeverityTag(inc.severity, compact: true)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(inc.displayName).foregroundStyle(.primary).lineLimit(1)
                                    Text("INC \(inc.graphId) · \(statusWords(inc.status))")
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
            }

            if !data.messages.isEmpty {
                Section("Board Mentions (\(data.messages.count))") {
                    ForEach(data.messages.prefix(10)) { m in
                        Button {
                            dismiss()
                            router.open(.thread(m.parentId ?? m.id))
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(m.author.displayName).font(.caption.weight(.semibold))
                                    Text("#\(m.channel)").font(.caption).foregroundStyle(.secondary)
                                    Spacer()
                                    Text(m.createdAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                                Text(m.body).font(.subheadline).foregroundStyle(.primary).lineLimit(2)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
    }

    private func load() async {
        error = nil
        do {
            lookup = try await store.api.intelLookup(key: key)
        } catch is CancellationError {
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func postToIntel() async {
        posting = true
        postError = nil
        defer { posting = false }
        do {
            let posted = try await store.api.intelPost(key: key)
            postedMessageId = posted.id
            store.changed()
        } catch {
            postError = error.localizedDescription
        }
    }

    private func watchCve(_ cve: String) async {
        watching = true
        defer { watching = false }
        do {
            _ = try await store.api.addIntelWatch(kind: "cve", value: cve)
            watchStatus = "Added \(cve) to Threat Intel watches."
        } catch {
            watchStatus = error.localizedDescription
        }
    }

    private func statusLabel(_ s: String) -> String {
        switch s {
        case "found": "Has record"
        case "not_found": "No record"
        default: "Not checked"
        }
    }

    private func statusTone(_ s: String) -> Color {
        switch s {
        case "found": .green
        case "not_found": .secondary
        default: .orange
        }
    }
}

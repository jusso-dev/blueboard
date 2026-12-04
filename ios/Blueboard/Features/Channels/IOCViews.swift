import SwiftUI

/// Inline IOC composer card shown inside `Composer` when message type is `.ioc`.
/// Supports single-IOC entry with live kind auto-detection AND multi-IOC paste/batch extraction.
struct IOCComposerSection: View {
    @Binding var kind: IOCKind
    @Binding var value: String
    @Binding var verdict: IOCVerdict
    @Binding var queued: [IOCIndicator]

    @State private var userChoseKind = false
    @State private var showBatchPaste = false
    @State private var batchText = ""
    @State private var pasteFeedback: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Menu {
                    ForEach(IOCKind.allCases) { k in
                        Button {
                            kind = k
                            userChoseKind = true
                        } label: {
                            Label(k.label, systemImage: k.symbol)
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: kind.symbol).font(.caption2)
                        Text(kind.label).font(.caption.weight(.semibold))
                        Image(systemName: "chevron.down").font(.system(size: 9, weight: .bold))
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .background(.fill.tertiary, in: .capsule)
                    .foregroundStyle(.primary)
                }

                Menu {
                    ForEach(IOCVerdict.allCases) { v in
                        Button {
                            verdict = v
                        } label: {
                            Label(v.label, systemImage: v.symbol)
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: verdict.symbol).font(.caption2)
                        Text(verdict.label).font(.caption.weight(.semibold))
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .background(verdict.color.opacity(0.14), in: .capsule)
                    .foregroundStyle(verdict.color)
                }

                Spacer(minLength: 4)

                Button {
                    pasteFromClipboard()
                } label: {
                    Label("Paste", systemImage: "doc.on.clipboard")
                        .font(.caption.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .accessibilityLabel("Paste and detect IOCs from clipboard")

                Button {
                    showBatchPaste = true
                } label: {
                    Label("Batch", systemImage: "list.bullet.rectangle")
                        .font(.caption.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .accessibilityLabel("Paste multiple IOCs")
            }

            HStack(spacing: 6) {
                TextField(kind.placeholder, text: $value)
                    .font(.callout.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onChange(of: value) { _, newValue in
                        pasteFeedback = nil
                        if !userChoseKind, let detected = IOCParser.detectKind(newValue) {
                            kind = detected
                        }
                    }

                if !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Button {
                        addCurrentToQueue()
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .font(.title3)
                            .foregroundStyle(.tint)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Add indicator to list")
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(.fill.quaternary, in: .rect(cornerRadius: 8))

            if let pasteFeedback {
                Text(pasteFeedback)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if !queued.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(queued) { item in
                            HStack(spacing: 4) {
                                Text(item.kind.uppercased())
                                    .font(.system(size: 10, weight: .bold).monospaced())
                                    .foregroundStyle(item.typedVerdict.color)
                                Text(item.value)
                                    .font(.caption.monospaced())
                                    .lineLimit(1)
                                Button {
                                    queued.removeAll { $0.id == item.id }
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel("Remove \(item.value)")
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(item.typedVerdict.color.opacity(0.1), in: .capsule)
                            .overlay { Capsule().strokeBorder(item.typedVerdict.color.opacity(0.35)) }
                        }
                    }
                }
            }
        }
        .padding(.bottom, 6)
        .sheet(isPresented: $showBatchPaste) {
            batchPasteSheet
        }
    }

    private var batchPasteSheet: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                Text("Paste IPs, domains, URLs, SHA-256/SHA-1/MD5 hashes, emails, or CVEs (defanged text like `hxxps://evil[.]com` is refanged automatically).")
                    .font(.footnote)
                    .foregroundStyle(.secondary)

                TextEditor(text: $batchText)
                    .font(.callout.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .frame(minHeight: 140)
                    .padding(8)
                    .background(.fill.quaternary, in: .rect(cornerRadius: 10))
                    .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(.separator) }

                let detected = IOCParser.parseBatch(batchText, defaultVerdict: verdict)
                if !detected.isEmpty {
                    Text("Detected \(detected.count) \(detected.count == 1 ? "indicator" : "indicators")")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    List(detected) { ind in
                        HStack(spacing: 8) {
                            Text(ind.kind.uppercased())
                                .font(.caption2.weight(.bold).monospaced())
                                .foregroundStyle(ind.typedVerdict.color)
                                .frame(width: 52, alignment: .leading)
                            Text(ind.value)
                                .font(.caption.monospaced())
                                .lineLimit(1)
                        }
                    }
                    .listStyle(.plain)
                }
                Spacer(minLength: 0)
            }
            .padding(16)
            .navigationTitle("Batch Paste IOCs")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { showBatchPaste = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    let detected = IOCParser.parseBatch(batchText, defaultVerdict: verdict)
                    Button("Add \(detected.count)") {
                        mergeDetected(detected)
                        batchText = ""
                        showBatchPaste = false
                    }
                    .disabled(detected.isEmpty)
                    .fontWeight(.semibold)
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func addCurrentToQueue() {
        let normalised = IOCParser.normaliseValue(value, kind: kind)
        guard !normalised.isEmpty else { return }
        let ind = IOCIndicator(kind: kind.rawValue, value: normalised, verdict: verdict.rawValue)
        if !queued.contains(where: { $0.id.lowercased() == ind.id.lowercased() }) {
            queued.append(ind)
        }
        value = ""
        userChoseKind = false
    }

    private func pasteFromClipboard() {
        guard let clip = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines), !clip.isEmpty else {
            pasteFeedback = "Clipboard is empty."
            return
        }
        let detected = IOCParser.parseBatch(clip, defaultVerdict: verdict)
        if detected.count > 1 {
            mergeDetected(detected)
            pasteFeedback = "Added \(detected.count) indicators from clipboard."
        } else if let one = detected.first {
            if let k = one.typedKind { kind = k }
            value = one.value
            userChoseKind = false
            pasteFeedback = "Detected \(one.kind.uppercased()) from clipboard."
        } else {
            value = IOCParser.refang(clip)
            pasteFeedback = "Pasted value (select kind if needed)."
        }
    }

    private func mergeDetected(_ detected: [IOCIndicator]) {
        for item in detected {
            if !queued.contains(where: { $0.id.lowercased() == item.id.lowercased() }) {
                queued.append(item)
            }
        }
    }
}

/// Structured IOC table rendered inside a `MessageRow` (mirrors web/src/components/message.tsx).
struct MessageIOCListView: View {
    let indicators: [IOCIndicator]
    let incidentId: String?

    @Environment(BoardStore.self) private var store
    @Environment(AppRouter.self) private var router

    var body: some View {
        VStack(spacing: 0) {
            ForEach(Array(indicators.enumerated()), id: \.offset) { idx, ind in
                if idx > 0 { Divider() }
                HStack(alignment: .center, spacing: 8) {
                    Text(ind.kind.uppercased())
                        .font(.caption2.weight(.bold).monospaced())
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 42, alignment: .leading)

                    Text(ind.value)
                        .font(.caption.monospaced())
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                        .lineLimit(2)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    Text(ind.verdict)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(ind.typedVerdict.color)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(ind.typedVerdict.color.opacity(0.12), in: .capsule)

                    if ind.isIntelLookupable {
                        Button {
                            router.inspectingIntelKey = ind.value
                        } label: {
                            Image(systemName: "magnifyingglass.circle")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Look up \(ind.value) in Threat Intel")
                    }

                    if store.me.canRequest, let target = IOCParser.actionTarget(for: ind.kind, value: ind.value) {
                        Button("Act") {
                            router.requestingAction = ActionRequestContext(targets: [target], incident: incidentId)
                        }
                        .font(.caption.weight(.semibold))
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .accessibilityLabel("Request action on \(ind.value)")
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .contextMenu {
                    Button("Copy value", systemImage: "doc.on.doc") {
                        UIPasteboard.general.string = ind.value
                    }
                    if ind.isIntelLookupable {
                        Button("Threat Intel lookup", systemImage: "magnifyingglass") {
                            router.inspectingIntelKey = ind.value
                        }
                    }
                    if store.me.canRequest, let target = IOCParser.actionTarget(for: ind.kind, value: ind.value) {
                        Button("Request action…", systemImage: "bolt.shield") {
                            router.requestingAction = ActionRequestContext(targets: [target], incident: incidentId)
                        }
                    }
                }
            }
        }
        .background(.fill.quaternary, in: .rect(cornerRadius: 8))
        .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(.separator) }
        .padding(.top, 4)
    }
}

/// Classification and confidence summary rendered beneath `verdict` messages.
struct MessageVerdictBadge: View {
    let info: MessageVerdictInfo

    var body: some View {
        let (label, tone, symbol) = Tone.verdict(info.classification)
        HStack(spacing: 6) {
            Label(label, systemImage: symbol)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tone)
            Text("·")
                .foregroundStyle(.tertiary)
            Text("\(Int((info.confidence * 100).rounded()))% confidence")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            if let det = info.determination, !det.isEmpty {
                Text("· \(det)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(tone.opacity(0.1), in: .rect(cornerRadius: 8))
        .padding(.top, 2)
    }
}

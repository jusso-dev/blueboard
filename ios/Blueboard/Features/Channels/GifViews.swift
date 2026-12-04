import SwiftUI

/// Inline animated GIF attachment rendered beneath a message body, with a Slack-like collapse toggle
/// and tap-to-preview sheet. Mirrors `GifAttachment` in web/src/components/gifs.tsx.
struct GifAttachmentView: View {
    let gif: GifPayload

    @State private var collapsed = false
    @State private var loadedSize: CGSize?
    @State private var showLightbox = false

    private static let maxWidth: CGFloat = 320
    private static let maxHeight: CGFloat = 240

    private var aspectRatio: CGFloat {
        if let loadedSize, loadedSize.width > 0, loadedSize.height > 0 {
            return loadedSize.width / loadedSize.height
        }
        return gif.aspectRatio ?? (16.0 / 9.0)
    }

    private var displaySize: CGSize {
        let ratio = max(0.35, min(aspectRatio, 3.0))
        let wByHeight = Self.maxHeight * ratio
        if wByHeight <= Self.maxWidth {
            return CGSize(width: max(wByHeight, 120), height: Self.maxHeight)
        } else {
            return CGSize(width: Self.maxWidth, height: max(Self.maxWidth / ratio, 90))
        }
    }

    var body: some View {
        if Gifs.isAllowedUrl(gif.url) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 4) {
                    Text(gif.displayTitle)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Text("·")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                    Text("via \(gif.providerDisplayName)")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                        .fixedSize()
                    Spacer(minLength: 8)
                    Button(collapsed ? "Show GIF" : "Hide") {
                        withAnimation(.snappy(duration: 0.2)) { collapsed.toggle() }
                    }
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .buttonStyle(.plain)
                }
                .frame(maxWidth: Self.maxWidth)

                if !collapsed {
                    let size = displaySize
                    RemoteAnimatedGifView(url: gif.url, contentMode: .fit, maxPixelSize: 640) { pixelSize in
                        loadedSize = pixelSize
                    }
                    .frame(maxWidth: size.width, idealHeight: size.height, maxHeight: Self.maxHeight)
                    .aspectRatio(aspectRatio, contentMode: .fit)
                    .background(.fill.quaternary)
                    .clipShape(.rect(cornerRadius: 10))
                    .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(.separator) }
                    .contentShape(.rect(cornerRadius: 10))
                    .onTapGesture { showLightbox = true }
                    .accessibilityLabel("GIF: \(gif.displayTitle), via \(gif.providerDisplayName)")
                    .accessibilityHint("Double tap to view full size")
                    .accessibilityAddTraits(.isImage)
                }
            }
            .padding(.top, 4)
            .sheet(isPresented: $showLightbox) {
                GifLightboxSheet(url: gif.url, title: gif.displayTitle, providerName: gif.providerDisplayName)
            }
        }
    }
}

/// Inline allowlisted GIF embedded directly via Markdown `![alt](https://media.giphy.com/...)`.
struct InlineMarkdownGifView: View {
    let url: String
    let alt: String

    @State private var loadedSize: CGSize?
    @State private var showLightbox = false

    private static let maxWidth: CGFloat = 320
    private static let maxHeight: CGFloat = 240

    private var aspectRatio: CGFloat {
        if let loadedSize, loadedSize.width > 0, loadedSize.height > 0 {
            return loadedSize.width / loadedSize.height
        }
        return 16.0 / 9.0
    }

    var body: some View {
        if Gifs.isAllowedUrl(url) {
            let ratio = max(0.35, min(aspectRatio, 3.0))
            let targetHeight = min(Self.maxHeight, Self.maxWidth / ratio)
            RemoteAnimatedGifView(url: url, contentMode: .fit, maxPixelSize: 640) { pixelSize in
                loadedSize = pixelSize
            }
            .frame(maxWidth: Self.maxWidth, idealHeight: targetHeight, maxHeight: Self.maxHeight)
            .aspectRatio(ratio, contentMode: .fit)
            .background(.fill.quaternary)
            .clipShape(.rect(cornerRadius: 10))
            .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(.separator) }
            .contentShape(.rect(cornerRadius: 10))
            .onTapGesture { showLightbox = true }
            .accessibilityLabel("GIF: \(alt)")
            .accessibilityAddTraits(.isImage)
            .sheet(isPresented: $showLightbox) {
                GifLightboxSheet(
                    url: url,
                    title: alt,
                    providerName: Gifs.providerOf(url) == "tenor" ? "Tenor" : "GIPHY"
                )
            }
        }
    }
}

/// Full-size GIF viewer sheet with copy/share actions.
struct GifLightboxSheet: View {
    let url: String
    let title: String
    let providerName: String
    @Environment(\.dismiss) private var dismiss
    @State private var copied = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                Spacer(minLength: 0)
                RemoteAnimatedGifView(url: url, contentMode: .fit, maxPixelSize: 960)
                    .frame(maxWidth: .infinity, maxHeight: 420)
                    .clipShape(.rect(cornerRadius: 12))
                    .padding(.horizontal)
                VStack(spacing: 4) {
                    Text(title)
                        .font(.headline)
                        .multilineTextAlignment(.center)
                    Text("via \(providerName)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal)
                Spacer(minLength: 0)
            }
            .navigationTitle("GIF")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        UIPasteboard.general.string = url
                        copied = true
                    } label: {
                        Label(copied ? "Copied" : "Copy URL", systemImage: copied ? "checkmark" : "doc.on.doc")
                    }
                    if let shareURL = URL(string: url) {
                        ShareLink(item: shareURL)
                    }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }
}

/// Slack-style ephemeral `/giphy <query>` shuffle preview card shown above the composer before sending.
struct GifShuffleBar: View {
    let query: String
    let items: [GifItem]
    let index: Int
    let loading: Bool
    let busy: Bool
    let onShuffle: () -> Void
    let onSend: (GifPayload) -> Void
    let onCancel: () -> Void

    private var current: GifItem? {
        guard !items.isEmpty else { return nil }
        return items[index % items.count]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("/giphy\(query.isEmpty ? "" : " \(query)")")
                    .font(.caption.monospaced().weight(.semibold))
                    .foregroundStyle(.tint)
                    .lineLimit(1)
                Tag(text: "Only visible to you")
                if !items.isEmpty {
                    Text("\((index % items.count) + 1) / \(items.count)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                Button(action: onCancel) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Cancel GIF")
            }

            if loading {
                HStack {
                    Spacer()
                    ProgressView()
                    Spacer()
                }
                .frame(height: 140)
            } else if let current {
                HStack(alignment: .bottom, spacing: 12) {
                    RemoteAnimatedGifView(url: current.url, contentMode: .fit, maxPixelSize: 480)
                        .frame(maxWidth: 200, maxHeight: 150)
                        .background(.fill.quaternary)
                        .clipShape(.rect(cornerRadius: 8))
                        .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(.separator) }

                    VStack(alignment: .leading, spacing: 8) {
                        Text(current.title)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                        HStack(spacing: 8) {
                            Button {
                                onSend(current.toPayload)
                            } label: {
                                if busy {
                                    ProgressView().controlSize(.mini)
                                } else {
                                    Text("Send")
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(busy)

                            Button(action: onShuffle) {
                                Label("Shuffle", systemImage: "shuffle")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(items.count <= 1 || busy)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                Text("No GIFs found for \"\(query)\".")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(.background, in: .rect(cornerRadius: 12))
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(.separator) }
        .padding(.horizontal, 12)
        .padding(.top, 8)
    }
}

/// Native HIG GIF picker sheet: live search via `/gifs/search` (with curated offline fallback),
/// quick filter chips, 2-column animated grid, and direct allowlisted URL paste mode.
struct GifPickerSheet: View {
    let onPick: (GifPayload) -> Void

    @Environment(BoardStore.self) private var store
    @Environment(\.dismiss) private var dismiss

    @State private var query = ""
    @State private var items: [GifItem] = Gifs.curated
    @State private var provider = "curated"
    @State private var enabled = true
    @State private var loading = false
    @State private var mode: Mode = .search

    @State private var pasteUrl = ""
    @State private var pasteTitle = ""
    @State private var pasteError: String?

    private enum Mode: String, CaseIterable, Identifiable {
        case search, url
        var id: String { rawValue }
        var label: LocalizedStringKey {
            switch self {
            case .search: "Search"
            case .url: "Paste URL"
            }
        }
    }

    private let columns = [
        GridItem(.adaptive(minimum: 145), spacing: 8),
    ]

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("Mode", selection: $mode) {
                    ForEach(Mode.allCases) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented)
                .padding(.horizontal, 16)
                .padding(.top, 4)
                .padding(.bottom, 10)

                switch mode {
                case .search:
                    searchContent
                case .url:
                    pasteUrlContent
                }
            }
            .navigationTitle("GIFs")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .task(id: query) {
            await performSearch()
        }
    }

    @ViewBuilder
    private var searchContent: some View {
        if !enabled {
            ContentUnavailableView(
                "GIFs are disabled",
                systemImage: "photo.on.rectangle.angled",
                description: Text("GIFs are turned off for this board (GIFS_ENABLED=false).")
            )
            .frame(maxHeight: .infinity)
        } else {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField("Search GIFs or try /giphy…", text: $query)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.search)
                    if !query.isEmpty {
                        Button {
                            query = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Clear search")
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(.fill.tertiary, in: .rect(cornerRadius: 10))
                .padding(.horizontal, 16)
                .padding(.bottom, 8)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(Gifs.quickChips, id: \.self) { chip in
                            let selected = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == chip
                            Button {
                                query = selected ? "" : chip
                            } label: {
                                Text(chip)
                                    .font(.caption.weight(.medium))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(
                                        selected ? AnyShapeStyle(.tint.opacity(0.16)) : AnyShapeStyle(.fill.tertiary),
                                        in: .capsule
                                    )
                                    .foregroundStyle(selected ? AnyShapeStyle(.tint) : AnyShapeStyle(.primary))
                                    .overlay {
                                        Capsule().strokeBorder(selected ? AnyShapeStyle(.tint) : AnyShapeStyle(.clear))
                                    }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 16)
                }
                .padding(.bottom, 8)

                Divider()

                Group {
                    if loading && items.isEmpty {
                        ProgressView()
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else if items.isEmpty {
                        ContentUnavailableView.search(text: query)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        ScrollView {
                            LazyVGrid(columns: columns, spacing: 8) {
                                ForEach(items) { item in
                                    Button {
                                        onPick(item.toPayload)
                                        dismiss()
                                    } label: {
                                        ZStack(alignment: .bottomLeading) {
                                            RemoteAnimatedGifView(
                                                url: Gifs.isAllowedUrl(item.previewUrl) ? item.previewUrl : item.url,
                                                contentMode: .fill,
                                                maxPixelSize: 320
                                            )
                                            .frame(maxWidth: .infinity)
                                            .frame(height: 112)
                                            .clipped()

                                            LinearGradient(
                                                colors: [.clear, .black.opacity(0.68)],
                                                startPoint: .top,
                                                endPoint: .bottom
                                            )
                                            .frame(height: 36)

                                            Text(item.title)
                                                .font(.caption2.weight(.medium))
                                                .foregroundStyle(.white)
                                                .lineLimit(1)
                                                .padding(.horizontal, 6)
                                                .padding(.bottom, 5)
                                        }
                                        .clipShape(.rect(cornerRadius: 8))
                                        .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(.separator) }
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel("Send GIF: \(item.title)")
                                }
                            }
                            .padding(12)
                        }
                    }
                }

                Divider()

                HStack {
                    Text(providerAttribution)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if loading {
                        ProgressView().controlSize(.mini)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(.bar)
            }
        }
    }

    private var pasteUrlContent: some View {
        Form {
            Section {
                TextField("https://media.giphy.com/media/…/giphy.gif", text: $pasteUrl)
                    .font(.callout.monospaced())
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onChange(of: pasteUrl) { _, _ in pasteError = nil }

                TextField("Caption (optional)", text: $pasteTitle)
            } header: {
                Text("GIF URL")
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Paste an HTTPS GIF URL from GIPHY or Tenor (other hosts are blocked for security).")
                    if let pasteError {
                        Label(pasteError, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                    }
                }
            }

            let trimmed = pasteUrl.trimmingCharacters(in: .whitespacesAndNewlines)
            if Gifs.isAllowedUrl(trimmed) {
                Section("Preview") {
                    HStack {
                        Spacer()
                        RemoteAnimatedGifView(url: trimmed, contentMode: .fit, maxPixelSize: 480)
                            .frame(maxWidth: 260, maxHeight: 180)
                            .clipShape(.rect(cornerRadius: 8))
                        Spacer()
                    }
                }
            }

            Section {
                Button {
                    submitPastedUrl()
                } label: {
                    Text("Send GIF")
                        .frame(maxWidth: .infinity)
                        .fontWeight(.semibold)
                }
                .disabled(trimmed.isEmpty)
            }
        }
    }

    private var providerAttribution: String {
        switch provider {
        case "giphy": "Powered by GIPHY"
        case "tenor": "Powered by Tenor"
        default: "Curated reaction GIFs · /giphy <search>"
        }
    }

    private func performSearch() async {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            try? await Task.sleep(for: .milliseconds(220))
            guard !Task.isCancelled else { return }
        }
        loading = true
        defer { loading = false }
        do {
            let res = try await store.api.searchGifs(query: trimmed, limit: 16)
            guard !Task.isCancelled else { return }
            enabled = res.enabled
            provider = res.provider
            items = res.items.filter { Gifs.isAllowedUrl($0.url) }
        } catch is CancellationError {
        } catch {
            guard !Task.isCancelled else { return }
            provider = "curated"
            items = Gifs.searchCurated(trimmed, limit: 16)
        }
    }

    private func submitPastedUrl() {
        let u = pasteUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Gifs.isAllowedUrl(u) else {
            pasteError = "Use an https:// URL from media.giphy.com, i.giphy.com, or media.tenor.com."
            return
        }
        let title = String(pasteTitle.trimmingCharacters(in: .whitespacesAndNewlines).prefix(200))
        onPick(GifPayload(
            url: u,
            previewUrl: u,
            title: title.isEmpty ? "GIF" : title,
            provider: Gifs.providerOf(u)
        ))
        dismiss()
    }
}

import SwiftUI

/// Native HIG emoji picker sheet with Frequently Used, category tabs, and live shortcode/keyword search.
/// Used both for message reactions and inserting emoji into the composer.
struct EmojiPickerSheet: View {
    var title: LocalizedStringKey = "Emoji"
    let onPick: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var query = ""
    @State private var selectedCategory = "all"

    private let columns = [GridItem(.adaptive(minimum: 46), spacing: 6)]

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                    TextField("Search emoji or :shortcode:", text: $query)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    if !query.isEmpty {
                        Button { query = "" } label: {
                            Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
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

                if query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            categoryChip(id: "all", label: "All", symbol: "square.grid.2x2")
                            ForEach(EmojiCatalog.categories) { cat in
                                categoryChip(id: cat.id, label: cat.label, symbol: cat.symbol)
                            }
                        }
                        .padding(.horizontal, 16)
                    }
                    .padding(.bottom, 8)
                }

                Divider()

                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 14) {
                        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !trimmed.isEmpty {
                            let matches = EmojiCatalog.search(trimmed, limit: 80, frequent: FrequentEmoji.recent)
                            if matches.isEmpty {
                                ContentUnavailableView.search(text: trimmed)
                                    .padding(.top, 40)
                            } else {
                                emojiGrid(matches)
                            }
                        } else {
                            let recent = FrequentEmoji.recent
                            if selectedCategory == "all" && !recent.isEmpty {
                                sectionHeader("Frequently Used")
                                LazyVGrid(columns: columns, spacing: 6) {
                                    ForEach(recent.prefix(14), id: \.self) { ch in
                                        emojiButton(ch, label: ch)
                                    }
                                }
                                .padding(.horizontal, 12)
                            }

                            let visibleCategories = selectedCategory == "all"
                                ? EmojiCatalog.categories
                                : EmojiCatalog.categories.filter { $0.id == selectedCategory }

                            ForEach(visibleCategories) { cat in
                                sectionHeader(cat.label)
                                emojiGrid(cat.emoji)
                            }
                        }
                    }
                    .padding(.vertical, 12)
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func categoryChip(id: String, label: String, symbol: String) -> some View {
        let active = selectedCategory == id
        return Button {
            selectedCategory = id
        } label: {
            Label(label, systemImage: symbol)
                .font(.caption.weight(.medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(active ? AnyShapeStyle(.tint.opacity(0.16)) : AnyShapeStyle(.fill.tertiary), in: .capsule)
                .foregroundStyle(active ? AnyShapeStyle(.tint) : AnyShapeStyle(.primary))
        }
        .buttonStyle(.plain)
    }

    private func sectionHeader(_ text: String) -> some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 16)
    }

    private func emojiGrid(_ items: [EmojiItem]) -> some View {
        LazyVGrid(columns: columns, spacing: 6) {
            ForEach(items) { item in
                emojiButton(item.char, label: item.name.replacingOccurrences(of: "_", with: " "))
            }
        }
        .padding(.horizontal, 12)
    }

    private func emojiButton(_ char: String, label: String) -> some View {
        Button {
            FrequentEmoji.record(char)
            onPick(char)
            dismiss()
        } label: {
            Text(char)
                .font(.system(size: 28))
                .frame(maxWidth: .infinity, minHeight: 44)
                .background(.fill.quaternary, in: .rect(cornerRadius: 8))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }
}

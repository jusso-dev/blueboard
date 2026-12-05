import SwiftUI

/// Clean, List-safe action pill button for Operations cards (Playbooks, Schedules, Watchlists).
/// Uses `.buttonStyle(.plain)` so SwiftUI List rows never hijack taps or clip `.mini` bordered controls.
struct OperationPillButton: View {
    enum RoleStyle { case primary, secondary, destructive }

    let title: LocalizedStringKey
    var systemImage: String? = nil
    var style: RoleStyle = .secondary
    var loading: Bool = false
    var disabled: Bool = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if loading {
                    ProgressView()
                        .controlSize(.small)
                        .tint(foreground)
                } else if let systemImage {
                    Image(systemName: systemImage)
                        .font(.footnote.weight(.semibold))
                }
                Text(title)
                    .font(.subheadline.weight(style == .primary ? .semibold : .medium))
                    .lineLimit(1)
            }
            .foregroundStyle(foreground)
            .padding(.horizontal, 14)
            .frame(minHeight: 36)
            .background(background, in: .rect(cornerRadius: 10, style: .continuous))
            .contentShape(.rect(cornerRadius: 10, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(disabled || loading)
        .opacity(disabled ? 0.45 : 1)
    }

    private var foreground: Color {
        switch style {
        case .primary: .white
        case .secondary: .primary
        case .destructive: .red
        }
    }

    private var background: AnyShapeStyle {
        switch style {
        case .primary: AnyShapeStyle(.tint)
        case .secondary: AnyShapeStyle(.fill.tertiary)
        case .destructive: AnyShapeStyle(Color.red.opacity(0.14))
        }
    }
}

/// Compact 36x36 overflow menu button that pairs cleanly with OperationPillButton inside List cards.
struct OperationMenuButton<Content: View>: View {
    @ViewBuilder var content: () -> Content

    var body: some View {
        Menu {
            content()
        } label: {
            Image(systemName: "ellipsis")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)
                .frame(width: 36, height: 36)
                .background(.fill.tertiary, in: .rect(cornerRadius: 10, style: .continuous))
                .contentShape(.rect(cornerRadius: 10, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("More options")
    }
}

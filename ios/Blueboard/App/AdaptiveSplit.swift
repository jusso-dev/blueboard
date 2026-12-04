import SwiftUI

/// One stack on compact widths (iPhone, folded iPhone Duo); a sidebar + detail split on regular widths (unfolded Duo,
/// iPad, landscape Max), as Slack does on tablets and foldables. The path lives in the router, so folding or
/// unfolding mid-conversation keeps your place.
struct AdaptiveSplit<Sidebar: View>: View {
    @Binding var path: NavigationPath
    let placeholder: LocalizedStringKey
    let placeholderSymbol: String
    @ViewBuilder var sidebar: () -> Sidebar
    @Environment(\.horizontalSizeClass) private var size

    var body: some View {
        if size == .regular {
            NavigationSplitView {
                sidebar()
                    .navigationSplitViewColumnWidth(min: 300, ideal: 340, max: 420)
            } detail: {
                NavigationStack(path: $path) {
                    ContentUnavailableView(placeholder, systemImage: placeholderSymbol)
                        .routes()
                }
            }
            .navigationSplitViewStyle(.balanced)
        } else {
            NavigationStack(path: $path) { sidebar().routes() }
        }
    }
}

/// A list row that opens a route: pushes on compact, fills the detail column on regular. Chevron only when it pushes.
struct RouteRow<Label: View>: View {
    let route: AnyHashable
    @Binding var path: NavigationPath
    @ViewBuilder var label: () -> Label
    @Environment(\.horizontalSizeClass) private var size

    var body: some View {
        Button {
            var p = NavigationPath()
            if let r = route.base as? AppRoute { p.append(r) } else if let d = route.base as? HomeDestination { p.append(d) }
            path = p
        } label: {
            HStack(spacing: 6) {
                label()
                if size != .regular {
                    Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary)
                }
            }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

import SwiftUI

/// Blueboard's status vocabulary on iOS. System colours and materials (so light/dark, Increase Contrast and
/// Smart Invert behave), one accent, and status colour never on its own: every tag also has a word and a symbol.
enum Severity: String, CaseIterable, Sendable {
    case critical, high, medium, low, informational, unknown

    init(_ raw: String) { self = Severity(rawValue: raw.lowercased()) ?? .unknown }

    var label: LocalizedStringKey {
        switch self {
        case .critical: "Critical"
        case .high: "High"
        case .medium: "Medium"
        case .low: "Low"
        case .informational: "Info"
        case .unknown: "Unknown"
        }
    }

    var color: Color {
        switch self {
        case .critical, .high: .red
        case .medium: .orange
        case .low: .yellow
        case .informational, .unknown: .secondary
        }
    }

    var symbol: String {
        switch self {
        case .critical: "exclamationmark.octagon.fill"
        case .high: "exclamationmark.triangle.fill"
        case .medium: "exclamationmark.circle.fill"
        case .low: "info.circle.fill"
        case .informational, .unknown: "circle.dotted"
        }
    }

    var rank: Int {
        switch self {
        case .critical: 4
        case .high: 3
        case .medium: 2
        case .low: 1
        case .informational: 0
        case .unknown: -1
        }
    }
}

struct SeverityTag: View {
    let severity: Severity
    var compact = false

    init(_ raw: String, compact: Bool = false) {
        severity = Severity(raw)
        self.compact = compact
    }

    var body: some View {
        Label(severity.label, systemImage: severity.symbol)
            .labelStyle(.titleAndIcon)
            .font(compact ? .caption2.weight(.semibold) : .caption.weight(.semibold))
            .foregroundStyle(severity.color)
            .padding(.horizontal, compact ? 6 : 8)
            .padding(.vertical, compact ? 2 : 3)
            .background(severity.color.opacity(0.14), in: .capsule)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text("Severity \(Text(severity.label))"))
    }
}

/// A neutral or toned word tag (message type, action status, verdict).
struct Tag: View {
    let text: LocalizedStringKey
    var tone: Color = .secondary
    var symbol: String?

    var body: some View {
        HStack(spacing: 3) {
            if let symbol { Image(systemName: symbol).imageScale(.small) }
            Text(text)
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(tone)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(tone.opacity(0.12), in: .capsule)
    }
}

enum Tone {
    static func actionStatus(_ s: String) -> Color {
        switch s {
        case "pending_approval", "approved_once": .orange
        case "approved", "running": .blue
        case "succeeded": .green
        case "failed", "rejected", "denied": .red
        default: .secondary
        }
    }

    static func actionSymbol(_ s: String) -> String {
        switch s {
        case "pending_approval", "approved_once": "hourglass"
        case "approved": "checkmark.seal"
        case "running": "arrow.triangle.2.circlepath"
        case "succeeded": "checkmark.circle.fill"
        case "failed": "xmark.octagon.fill"
        case "rejected", "denied": "hand.raised.fill"
        case "expired": "clock.badge.xmark"
        default: "circle"
        }
    }

    static func verdict(_ c: String?) -> (LocalizedStringKey, Color, String) {
        switch c {
        case "truePositive": ("True positive", .red, "exclamationmark.shield.fill")
        case "falsePositive": ("False positive", .green, "checkmark.shield")
        case "informationalExpectedActivity": ("Expected activity", .teal, "checkmark.shield")
        case "unknown": ("Undetermined", .orange, "questionmark.diamond")
        default: ("No verdict", .secondary, "shield")
        }
    }

    static func messageType(_ t: String) -> (LocalizedStringKey, Color, String)? {
        switch t {
        case "question": ("Question", .orange, "questionmark.bubble")
        case "finding": ("Finding", .purple, "magnifyingglass")
        case "ioc": ("IOC", .pink, "scope")
        case "verdict": ("Verdict", .indigo, "checkmark.shield")
        case "action_request": ("Action request", .orange, "hand.raised")
        case "action_result": ("Action result", .blue, "bolt.horizontal")
        case "incident": ("Incident", .red, "exclamationmark.triangle")
        case "status": ("Status", .secondary, "info.circle")
        default: nil
        }
    }
}

/// Avatar tint hashed from the handle (it means nothing), initials on top. Agents get a square, people a circle.
struct Avatar: View {
    let name: String
    let handle: String
    var kind: String = "human"
    var size: CGFloat = 36
    /// Slack's rounded-square avatar (message rows). Otherwise people are circles and agents squares.
    var square = false

    private static let tints: [Color] = [.blue, .teal, .green, .orange, .pink, .purple]

    var body: some View {
        let tint = kind == "system" ? Color.gray : Self.tints[abs(handle.unicodeScalars.reduce(0) { ($0 &* 31) &+ Int($1.value) }) % Self.tints.count]
        let shape = kind == "human" && !square ? AnyShape(.circle) : AnyShape(.rect(cornerRadius: size * 0.22))
        ZStack {
            shape.fill(tint.opacity(0.85))
            if kind == "system" {
                Image(systemName: "square.grid.3x3.square").font(.system(size: size * 0.5)).foregroundStyle(.white)
            } else if kind == "agent" {
                Image(systemName: "cpu").font(.system(size: size * 0.46, weight: .medium)).foregroundStyle(.white)
            } else {
                Text(initials).font(.system(size: size * 0.4, weight: .bold)).foregroundStyle(.white)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    private var initials: String {
        let words = name.split(whereSeparator: { $0 == " " || $0 == "-" || $0 == "_" })
        let letters = words.prefix(2).compactMap(\.first)
        return String(letters).uppercased().ifEmpty(String(handle.prefix(2)).uppercased())
    }
}

extension String {
    func ifEmpty(_ fallback: String) -> String { isEmpty ? fallback : self }
}

import Foundation
import Observation

/// Local read markers, Slack-style: the last seq read per channel, and when Activity was last opened. Per board and
/// person, on this device only (the board has no read receipts). A channel never seen before counts as read, so the
/// first launch isn't a wall of bold.
@Observable @MainActor
final class ReadState {
    static let shared = ReadState()

    private(set) var channelSeq: [String: Int64] = [:]
    private(set) var activitySeenAt: Date = .distantPast
    private var key = "read.default"

    func configure(scope: String) {
        key = "read.\(scope)"
        channelSeq = (UserDefaults.standard.dictionary(forKey: key + ".channels") as? [String: Int64]) ?? [:]
        activitySeenAt = UserDefaults.standard.object(forKey: key + ".activity") as? Date ?? .now
    }

    /// First sight of a channel: treat everything so far as read.
    func seed(_ channels: [Channel]) {
        var changed = false
        for c in channels where channelSeq[c.name] == nil {
            channelSeq[c.name] = c.lastSeq.flatMap(Int64.init) ?? 0
            changed = true
        }
        if changed { save() }
    }

    func lastRead(_ channel: String) -> Int64 { channelSeq[channel] ?? 0 }

    func isUnread(_ c: Channel) -> Bool {
        guard let last = c.lastSeq.flatMap(Int64.init) else { return false }
        return last > lastRead(c.name)
    }

    func markRead(_ channel: String, seq: Int64) {
        guard seq > lastRead(channel) else { return }
        channelSeq[channel] = seq
        save()
    }

    /// Slack-style "Mark unread from here": moves the channel's read watermark just before `seq`.
    func markUnread(_ channel: String, fromSeq seq: Int64) {
        channelSeq[channel] = max(0, seq - 1)
        save()
    }

    func markAllRead(_ channels: [Channel]) {
        var changed = false
        for c in channels {
            if let last = c.lastSeq.flatMap(Int64.init), last > lastRead(c.name) {
                channelSeq[c.name] = last
                changed = true
            }
        }
        if changed { save() }
    }

    func markActivitySeen() {
        activitySeenAt = .now
        UserDefaults.standard.set(activitySeenAt, forKey: key + ".activity")
    }

    private func save() { UserDefaults.standard.set(channelSeq, forKey: key + ".channels") }
}

import Foundation

// Curated Slack-style emoji catalog, :shortcode: replacement (skipping code blocks, inline code, URLs,
// and timestamps/IPv6), search, and frequent-emoji tracking. Mirrors web/src/lib/emoji.ts.

struct EmojiItem: Identifiable, Hashable, Sendable {
    let char: String
    let name: String
    let aliases: [String]
    let keywords: [String]
    let category: String

    var id: String { "\(category):\(name)" }
    var shortcode: String { ":\(name):" }
}

struct EmojiCategory: Identifiable, Sendable {
    let id: String
    let label: String
    let symbol: String
    let emoji: [EmojiItem]
}

enum EmojiCatalog {
    static let defaultQuickReactions: [String] = ["👍", "👀", "✅", "🙏", "🔥", "❗"]

    static let categories: [EmojiCategory] = rawCategories.map { raw in
        let items = raw.lines
            .split(separator: "\n")
            .compactMap { line -> EmojiItem? in
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                guard !trimmed.isEmpty else { return nil }
                let parts = trimmed.split(whereSeparator: \.isWhitespace).map(String.init)
                guard parts.count >= 2 else { return nil }
                let codes = parts[1].split(separator: ",").map(String.init)
                guard let primary = codes.first else { return nil }
                return EmojiItem(
                    char: parts[0],
                    name: primary,
                    aliases: Array(codes.dropFirst()),
                    keywords: Array(parts.dropFirst(2)),
                    category: raw.id
                )
            }
        return EmojiCategory(id: raw.id, label: raw.label, symbol: raw.symbol, emoji: items)
    }

    static let all: [EmojiItem] = categories.flatMap(\.emoji)

    private static let byCode: [String: EmojiItem] = {
        var map: [String: EmojiItem] = [:]
        for item in all {
            for code in [item.name] + item.aliases {
                if map[code] == nil { map[code] = item }
            }
        }
        return map
    }()

    static func emoji(for code: String) -> String? {
        byCode[code.lowercased()]?.char
    }

    static func search(_ query: String, limit: Int = 60, frequent: [String] = []) -> [EmojiItem] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: ":"))
            .lowercased()
        if q.isEmpty { return Array(all.prefix(limit)) }

        var freqRank: [String: Int] = [:]
        for (idx, c) in frequent.enumerated() where freqRank[c] == nil { freqRank[c] = idx }

        var scored: [(item: EmojiItem, score: Int, index: Int)] = []
        for (idx, e) in all.enumerated() {
            let s: Int?
            if e.name == q || e.aliases.contains(q) { s = -1 }
            else if e.name.hasPrefix(q) { s = 0 }
            else if e.aliases.contains(where: { $0.hasPrefix(q) }) { s = 1 }
            else if e.keywords.contains(where: { $0.hasPrefix(q) }) { s = 2 }
            else if ([e.name] + e.aliases).contains(where: { $0.split(whereSeparator: { $0 == "_" || $0 == "-" }).contains { $0.hasPrefix(q) } }) { s = 3 }
            else if e.name.contains(q) || e.aliases.contains(where: { $0.contains(q) }) { s = 4 }
            else { s = nil }
            if let s { scored.append((e, s, idx)) }
        }
        scored.sort {
            if $0.score != $1.score { return $0.score < $1.score }
            let fa = freqRank[$0.item.char] ?? Int.max
            let fb = freqRank[$1.item.char] ?? Int.max
            if fa != fb { return fa < fb }
            return $0.index < $1.index
        }
        return Array(scored.prefix(limit).map(\.item))
    }

    /// Replaces `:name:` shortcodes in prose while leaving code blocks, inline code, URLs, and timestamps untouched.
    static func replaceShortcodes(_ text: String) -> String {
        guard text.contains(":") else { return text }
        var out = ""
        let parts = text.components(separatedBy: "```")
        for (i, part) in parts.enumerated() {
            if i > 0 { out += "```" }
            if i % 2 == 1 {
                out += part
            } else {
                out += replaceOutsideInlineCode(part)
            }
        }
        return out
    }

    /// Returns the active `:query` prefix at the end of a draft for autocomplete (e.g. "looks :thu" → "thu").
    static func trailingShortcodeQuery(in text: String) -> String? {
        guard let colon = text.lastIndex(of: ":") else { return nil }
        if colon > text.startIndex {
            let before = text[text.index(before: colon)]
            if !before.isWhitespace && before != "(" && before != "[" { return nil }
        }
        let after = text[text.index(after: colon)...]
        guard after.count >= 2, after.count <= 32 else { return nil }
        guard after.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" || $0 == "+" }) else { return nil }
        return String(after)
    }

    private static func replaceOutsideInlineCode(_ text: String) -> String {
        var out = ""
        let parts = text.components(separatedBy: "`")
        for (i, part) in parts.enumerated() {
            if i > 0 { out += "`" }
            if i % 2 == 1 && parts.count > 2 {
                out += part
            } else {
                out += replacePlain(part)
            }
        }
        return out
    }

    private static func replacePlain(_ text: String) -> String {
        let urlRegex = /\bhttps?:\/\/\S+/
        let urlRanges = text.matches(of: urlRegex).map(\.range)
        let codeRegex = /:([A-Za-z0-9_+\-]{1,40}):/

        var out = ""
        var cursor = text.startIndex
        var lastConvertedEnd: String.Index?

        for match in text.matches(of: codeRegex) {
            let range = match.range
            if urlRanges.contains(where: { range.lowerBound >= $0.lowerBound && range.lowerBound < $0.upperBound }) {
                continue
            }
            let beforeOK: Bool
            if range.lowerBound == text.startIndex {
                beforeOK = true
            } else if lastConvertedEnd == range.lowerBound {
                beforeOK = true
            } else {
                let b = text[text.index(before: range.lowerBound)]
                beforeOK = !(b.isLetter || b.isNumber || b == "_" || b == ":" || b == "/")
            }

            let afterOK: Bool
            if range.upperBound == text.endIndex {
                afterOK = true
            } else {
                let a = text[range.upperBound]
                afterOK = !(a.isLetter || a.isNumber || a == "_")
            }

            let code = String(match.output.1)
            if beforeOK, afterOK, let ch = emoji(for: code) {
                out += text[cursor..<range.lowerBound]
                out += ch
                cursor = range.upperBound
                lastConvertedEnd = range.upperBound
            }
        }
        out += text[cursor...]
        return out
    }

    private static let rawCategories: [(id: String, label: String, symbol: String, lines: String)] = [
        ("people", "Smileys & People", "face.smiling", """
        😀 grinning smile happy
        😃 smiley happy joy
        😄 smile happy joy laugh
        😁 grin happy smile
        😆 laughing,satisfied happy laugh
        😅 sweat_smile relief nervous phew
        🤣 rofl,rolling_on_the_floor_laughing laugh lol
        😂 joy laugh tears lol
        🙂 slightly_smiling_face smile
        🙃 upside_down_face sarcasm silly
        😉 wink flirt
        😊 blush smile proud
        😇 innocent angel halo
        😍 heart_eyes love
        🤩 star_struck wow amazing
        🤗 hugs,hugging_face hug
        🤔 thinking,thinking_face hmm consider
        🫡 salute,saluting_face respect ack roger
        🤨 raised_eyebrow,face_with_raised_eyebrow skeptical suspicious
        😐 neutral_face meh
        🙄 eyeroll,face_with_rolling_eyes whatever
        😬 grimacing awkward yikes
        😮‍💨 face_exhaling sigh relief
        😌 relieved calm
        😴 sleeping zzz tired
        🤯 mind_blown,exploding_head shocked wow
        🥳 partying_face party celebrate
        😎 sunglasses cool
        🤓 nerd_face geek
        🧐 monocle,face_with_monocle inspect investigate
        😕 confused unsure
        😳 flushed embarrassed
        🥹 holding_back_tears grateful
        😢 cry sad tear
        😭 sob cry sad
        😱 scream horror shocked
        😤 triumph frustrated
        😡 rage,angry mad
        🤬 cursing,swearing angry
        💀 skull dead rip
        🤡 clown silly
        👻 ghost boo
        🤖 robot,bot agent ai
        👾 alien_monster retro
        """),
        ("gestures", "Gestures", "hand.thumbsup", """
        👍 +1,thumbsup,thumbs_up yes ok approve lgtm
        👎 -1,thumbsdown,thumbs_down no reject
        👏 clap applause bravo congrats
        🙌 raised_hands hooray celebrate
        🙏 pray thanks please
        🤝 handshake deal agree
        💪 muscle strong
        👌 ok_hand ok good
        ✌️ v,peace victory
        🤞 crossed_fingers luck hope
        👋 wave hello hi bye
        ✋ raised_hand stop wait
        🤚 raised_back_of_hand stop
        🫡 salute ack roger
        👀 eyes look looking watch investigate
        🧠 brain smart think
        🫀 heart
        🤦 facepalm oops fail
        🤷 shrug idk dunno
        """),
        ("soc", "SOC & Status", "shield", """
        ✅ white_check_mark,check,done yes ok complete resolved
        ❌ x,cross no fail error wrong
        ❗ exclamation,heavy_exclamation_mark alert urgent important
        ‼️ bangbang urgent critical
        ❓ question ask
        ⚠️ warning,warn caution alert
        🚨 rotating_light,siren,alert emergency incident sev1
        🔥 fire hot lit urgent
        💥 boom,collision explosion impact
        🛡️ shield defend security protect
        🔒 lock,locked secure private
        🔓 unlock,unlocked open
        🔑 key access token auth
        🔍 mag,search investigate inspect
        🔎 mag_right search inspect
        🕵️ detective investigate hunt
        🎯 dart,target hit mitre
        🧪 test_tube test experiment
        🐛 bug defect cve
        🦠 microbe malware virus
        🪝 hook phish phishing
        🎣 fishing_pole phish phishing
        🧱 brick firewall block
        🛑 octagonal_sign,stop_sign block stop
        ⛔ no_entry blocked denied
        🚫 no_entry_sign forbidden block
        ♻️ recycle revert undo
        🔄 arrows_counterclockwise refresh sync
        ⏳ hourglass_flowing_sand waiting pending
        ⌛ hourglass time
        ⏱️ stopwatch fast latency
        📊 bar_chart metrics stats
        📈 chart_with_upwards_trend spike increase
        📉 chart_with_downwards_trend drop decrease
        📋 clipboard checklist playbook
        📝 memo,note write log
        📌 pushpin pin pinned
        📎 paperclip attach
        🔗 link url
        💻 computer,laptop device endpoint
        🖥️ desktop_computer server host
        🌐 globe_with_meridians network web domain
        📡 satellite_antenna telemetry signal
        📧 email,e-mail mail
        """),
        ("celebration", "Celebration & Fun", "party.popper", """
        🎉 tada,party celebrate win resolved
        🎊 confetti_ball celebrate
        🚀 rocket ship deploy launch fast
        ⚡ zap,lightning fast power
        ✨ sparkles magic clean nice
        🌟 star2,glowing_star awesome
        ⭐ star favorite
        💯 100 perfect agree
        🏆 trophy win champion
        🥇 first_place_medal winner
        🎯 bullseye,dart hit
        ❤️ heart,red_heart love
        🧡 orange_heart
        💛 yellow_heart
        💚 green_heart
        💙 blue_heart
        💜 purple_heart
        ☕ coffee morning oncall caffeine
        🍕 pizza food
        🍿 popcorn watching drama
        🍺 beer cheers friday
        🥂 clinking_glasses cheers
        🍰 cake
        🐶 dog
        🐱 cat
        🦊 fox
        🐻 bear
        🦄 unicorn
        """),
        ("symbols", "Symbols & Arrows", "sparkles", """
        🔴 red_circle critical high
        🟠 orange_circle medium
        🟡 yellow_circle low
        🟢 green_circle ok healthy resolved
        🔵 blue_circle info
        ⚪ white_circle
        ⚫ black_circle
        ⬆️ arrow_up up
        ⬇️ arrow_down down
        ➡️ arrow_right next
        ⬅️ arrow_left back
        ➕ heavy_plus_sign add
        ➖ heavy_minus_sign remove
        ℹ️ information_source info
        🆕 new
        🆙 up
        🆗 ok
        🆘 sos help urgent
        🔔 bell notify alert
        🔕 no_bell mute quiet
        💬 speech_balloon chat comment
        💭 thought_balloon thinking
        📢 loudspeaker announce
        📣 mega announce
        🏷️ label tag
        """),
    ]
}

/// Persists the user's frequently used reaction emoji (mirrors web/src/lib/emoji.ts).
@MainActor
enum FrequentEmoji {
    private static let key = "blueboard.frequentEmoji"

    static var recent: [String] {
        UserDefaults.standard.stringArray(forKey: key) ?? []
    }

    static func quickBar(count: Int = 6) -> [String] {
        var out: [String] = []
        for e in recent + EmojiCatalog.defaultQuickReactions {
            if !out.contains(e) { out.append(e) }
            if out.count >= count { break }
        }
        return out
    }

    static func record(_ emoji: String) {
        var list = recent.filter { $0 != emoji }
        list.insert(emoji, at: 0)
        if list.count > 24 { list = Array(list.prefix(24)) }
        UserDefaults.standard.set(list, forKey: key)
    }
}

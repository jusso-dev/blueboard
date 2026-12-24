import Foundation
import ImageIO
import SwiftUI
import UIKit
import UserNotifications
import Testing
@testable import Blueboard

@Suite struct DecodingTests {
    @Test func decodesQueueRowsWithFractionalDates() throws {
        let json = """
        [{"id":"7f0c5f1e-9d7a-4a49-9a8c-1a2b3c4d5e6f","graph_id":"1001","display_name":"Credential theft on ws-042","severity":"high",
          "status":"active","web_url":null,"alert_count":3,"verdict":"truePositive","verdict_confidence":0.9,"verdict_by":"enrichment-agent",
          "open_asks":1,"human_asks":1,"pending_actions":1,"active_claims":["analyst"],"last_activity_at":"2026-11-28T03:04:05.1234567+00:00",
          "created_at":"2026-11-28T01:00:00Z","mine":false,"needs_human":true}]
        """
        let rows = try APIClient.decoder.decode([QueueRow].self, from: Data(json.utf8))
        #expect(rows.count == 1)
        #expect(rows[0].graphId == "1001")
        #expect(rows[0].needsHuman)
        #expect(rows[0].activeClaims == ["analyst"])
    }

    @Test func decodesActionAndReadsSnakeCaseParamsAfterKeyConversion() throws {
        let json = """
        {"id":"a1","kind":"isolate_device","params":{"machine_id":"abc123","isolation_type":"Full"},"incident_id":null,"incident_graph_id":"1001",
         "request_message_id":null,"requested_by":"enrichment-agent","justification":"Credential theft confirmed on ws-042 by the agent.",
         "status":"pending_approval","requires_approval":true,"policy_notes":["destructive"],"decided_by":null,"decided_at":null,
         "decision_note":null,"result":null,"error":null,"created_at":"2026-11-28T01:00:00.5Z","expires_at":"2026-11-29T01:00:00Z",
         "approvals_required":2,"approvals":[],"held_at":null,"on_behalf_of":null,"auto_rule":null,"revert_after_minutes":null,
         "revert_at":null,"revert_state":null,"revert_action_id":null,"revert_of":null,"confirm_prompt":"ws-042"}
        """
        let a = try APIClient.decoder.decode(BoardAction.self, from: Data(json.utf8))
        #expect(a.isOpen)
        #expect(a.required == 2)
        #expect(a.confirmPrompt == "ws-042")
        #expect(a.title == "Isolate device")
        #expect(ActionParams.target(a) == "abc123")
        #expect(a.params?["machine_id"]?.string == "abc123")
    }

    @Test func hugeNumbersInPayloadsDoNotCrash() throws {
        let json = """
        {"id":"m2","seq":"7","channel":"triage","author":{"handle":"x","display_name":"X","kind":"agent"},"parent_id":null,
         "incident_id":null,"incident_graph_id":null,"type":"chat","body":"hi","payload":{"action_id":1e300,"n":12345678901234567890},
         "mentions":[],"claim_state":"open","claimed_by":null,"created_at":"2026-11-28T01:00:00Z"}
        """
        let m = try APIClient.decoder.decode(Message.self, from: Data(json.utf8))
        #expect(m.actionId == nil)
        #expect(m.payload?["n"]?.string != nil)
        #expect(m.payload?["action_id"]?.display != nil)
    }

    @Test func decodesMessageActionIdFromPayload() throws {
        let json = """
        {"id":"m1","seq":"42","channel":"containment","author":{"handle":"board","display_name":"Blueboard","kind":"system"},
         "parent_id":null,"incident_id":null,"incident_graph_id":null,"type":"action_request","body":"Isolate ws-042",
         "payload":{"action_id":"7f0c5f1e-9d7a-4a49-9a8c-1a2b3c4d5e6f","status":"pending_approval"},"mentions":[],"claim_state":"open","claimed_by":null,
         "created_at":"2026-11-28T01:00:00Z","reply_count":0}
        """
        let m = try APIClient.decoder.decode(Message.self, from: Data(json.utf8))
        #expect(m.actionId == "7f0c5f1e-9d7a-4a49-9a8c-1a2b3c4d5e6f")
        #expect(m.seqNumber == 42)
        #expect(m.author.isSystem)
    }
}

/// Shapes the board really sends or expects, where the app once disagreed.
@Suite struct BoardContractTests {
    @Test func incidentWithAKnownExploitedCveDecodes() throws {
        // api IntelService.AnnotateIncidentAsync: ransomware is a boolean, and kev or epss can be null.
        let json = """
        {"id":"i1","graph_id":"1001","display_name":"Exploit on edge device","severity":"high","status":"active",
         "cves":[{"cve":"CVE-2026-1234","kev":{"known_exploited":true,"due_date":"2026-12-24","ransomware":true,"source":"kev"},
                  "epss":{"probability_30d":0.97,"percentile":0.99,"source":"epss"}},
                 {"cve":"CVE-2026-9999","kev":null,"epss":null}]}
        """
        let d = try APIClient.decoder.decode(IncidentDetail.self, from: Data(json.utf8))
        #expect(d.cves?.count == 2)
        #expect(d.cves?[0].kev?.ransomware == true)
        #expect(d.cves?[0].epss?.probability30d == 0.97)
        #expect(d.cves?[1].kev == nil)
    }

    @Test @MainActor func anActionRequestCarriesOnlyWhatWasChosen() throws {
        let catalog = try APIClient.decoder.decode([ActionCatalogEntry].self, from: Data("""
        [{"kind":"update_incident","title":"Update incident","stage":"record","destructive":true,"target":"incident","mode":"approval",
          "params":{"type":"object","required":["incident_id"],"properties":{"incident_id":{"type":"string"},
            "status":{"type":"string","enum":["active","inProgress","resolved","redirected"]},
            "classification":{"type":"string","enum":["truePositive","falsePositive"]},"assigned_to":{"type":"string"}}}},
         {"kind":"block_indicator","title":"Block","stage":"contain","destructive":true,"target":"indicator","mode":"approval",
          "params":{"type":"object","required":["indicator_type","value"],"properties":{"value":{"type":"string"},
            "indicator_type":{"type":"string","enum":["ip","domain"]},
            "severity":{"type":"string","enum":["Informational","High"],"default":"High"}}}}]
        """.utf8))
        // Optional choices with no default stay unset, so they aren't sent.
        let update = RequestActionSheet.initialParams(for: catalog[0], target: .init(type: "incident", label: "INC 1001", params: ["incident_id": .string("1001")]))
        #expect(update.strings == ["incident_id": "1001"])
        // Schema defaults, the target's values and required choices are still filled in.
        let block = RequestActionSheet.initialParams(for: catalog[1], target: .init(type: "indicator", label: "x", params: ["indicator_type": .string("domain"), "value": .string("evil.example")]))
        #expect(block.strings == ["indicator_type": "domain", "value": "evil.example", "severity": "High"])
        let bare = RequestActionSheet.initialParams(for: catalog[1], target: .init(type: "indicator", label: "x", params: [:]))
        #expect(bare.strings["indicator_type"] == "ip")
    }

    @Test func scheduleTemplatesAreLocalTimes() {
        // The board runs cron in the schedule's own time zone, so these are Sydney hours, as in the web's templates.
        #expect(ScheduleTemplate.timezone == "Australia/Sydney")
        #expect(ScheduleTemplate.all.map(\.cronExpr) == ["0 8 * * 1-5", "0 12 * * 1-5", "0 17 * * 1-5", "0 7 * * *"])
    }

    @Test func plusSignsSurviveInQueries() throws {
        struct NoAuth: CredentialProvider { func authorization(refresh: Bool) async throws -> [String: String] { [:] } }
        let client = APIClient(baseURL: URL(string: "https://board.test/api")!, credentials: NoAuth())
        let url = client.url("intel/lookup", query: [.init(name: "key", value: "https://evil.example/a+b c?x=1&y=2")])
        #expect(url.absoluteString.contains("a%2Bb%20c"))
        #expect(!url.absoluteString.contains("+"))
        #expect(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first?.value == "https://evil.example/a+b c?x=1&y=2")
        #expect(client.url("me").absoluteString == "https://board.test/api/me")
    }

    @Test @MainActor func voiceOverReadsTheWholeMessage() throws {
        let long = String(repeating: "word ", count: 100) + "isolate ws-042 now"
        let json = """
        {"id":"m1","seq":"1","channel":"triage","author":{"handle":"bot","display_name":"Bot","kind":"agent"},"parent_id":null,
         "incident_id":null,"incident_graph_id":null,"type":"ioc","body":"\(long)",
         "payload":{"indicators":[{"kind":"ip","value":"203.0.113.50","verdict":"malicious"}]},
         "mentions":["ana"],"claim_state":"open","claimed_by":null,"created_at":"2026-12-05T00:00:00Z"}
        """
        let spoken = MessageRow.spoken(try APIClient.decoder.decode(Message.self, from: Data(json.utf8)), me: "ana")
        #expect(spoken.contains("isolate ws-042 now"))
        #expect(spoken.contains("ip 203.0.113.50, malicious"))
        #expect(spoken.contains("mentions you"))
    }

    @Test @MainActor func contentLinksOpenOnTheStackBeingLookedAt() {
        let r = AppRouter()
        r.tab = .activity
        r.activityPath = NavigationPath([AppRoute.thread("t1")])
        r.push(.incident("i1"))
        #expect(r.tab == .activity && r.activityPath.count == 2 && r.homePath.isEmpty)
        // From inside the approval sheet: the sheet closes, or the new screen would sit behind it.
        r.tab = .home
        r.reviewingAction = "a1"
        r.push(.thread("t2"))
        #expect(r.reviewingAction == nil && r.homePath.count == 1)
    }
}

@Suite struct PushLinkTests {
    @Test func approvalPushOpensTheAction() {
        let info: [AnyHashable: Any] = ["bb": ["event": "action.pending_approval", "action_id": "a1", "incident_graph_id": "1001"]]
        #expect(PushLink(userInfo: info)?.route == .action("a1"))
    }

    @Test func mentionPushOpensTheThreadRoot() {
        let root = UUID().uuidString
        let info: [AnyHashable: Any] = ["bb": ["event": "mention", "message_id": UUID().uuidString, "thread_root_id": root, "channel": "triage"]]
        #expect(PushLink(userInfo: info)?.route == .thread(root))
    }

    @Test func samplePushWithEmptyIdsFallsBackToChannel() {
        let info: [AnyHashable: Any] = ["bb": ["event": "question", "message_id": "00000000-0000-0000-0000-000000000000", "channel": "triage", "incident_graph_id": "0", "test": true]]
        #expect(PushLink(userInfo: info)?.route == .channel("triage"))
    }

    @Test func nonBoardPushIsIgnored() {
        #expect(PushLink(userInfo: ["aps": ["alert": "hi"]]) == nil)
    }
}

@Suite struct HelperTests {
    @Test func boardDateTrimsLongFractions() {
        #expect(BoardDate.parse("2026-11-28T03:04:05.1234567+00:00") != nil)
        #expect(BoardDate.parse("2026-11-28T03:04:05Z") != nil)
        #expect(BoardDate.parse("not a date") == nil)
    }

    @Test func normalisesBoardAddress() throws {
        #expect(try BoardConfig.normalise("blueboard.contoso.com").absoluteString == "https://blueboard.contoso.com")
        #expect(try BoardConfig.normalise("https://blueboard.contoso.com/approvals#x").absoluteString == "https://blueboard.contoso.com")
        #expect(try BoardConfig.normalise("localhost:3417").absoluteString == "http://localhost:3417")
        #expect(throws: APIError.self) { try BoardConfig.normalise("ftp://x") }
    }

    @Test func statusWordsSplitsCamelCase() {
        #expect(statusWords("inProgress") == "In progress")
        #expect(statusWords("active") == "Active")
    }

    @Test func jsonKeyHelpers() {
        #expect(JSONValue.camel("machine_id") == "machineId")
        #expect(JSONValue.label("machineId") == "Machine id")
        #expect(JSONValue.label("indicator_type") == "Indicator type")
    }

    @Test func hhmmRoundTrips() {
        #expect(HHmm.string(HHmm.date("22:05")) == "22:05")
    }

    @Test @MainActor func routerHandlesWebAndSchemeLinks() {
        let r = AppRouter()
        r.handle(url: URL(string: "https://board.example.com/approvals#a1")!)
        #expect(r.reviewingAction == "a1")
        r.handle(url: URL(string: "blueboard://incident/1001")!)
        #expect(r.tab == .home && r.homePath.count == 1)
        let root = UUID().uuidString
        r.handle(url: URL(string: "https://board.example.com/channels/triage#m-\(root)")!)
        #expect(r.tab == .home && r.homePath.count == 1)
    }

    @Test func searchSnippetMarkersAreStripped() {
        #expect(ActivityView.plain("found <<ws-042>> here") == "found ws-042 here")
    }

    @Test func untrustedLinksShowTheirRealHost() {
        let a = MarkdownText.attributed("see [https://security.microsoft.com](https://evil.example/x)", untrusted: true)
        #expect(String(a.characters).contains("(evil.example)"))
        let b = MarkdownText.attributed("[docs](javascript:alert(1))", untrusted: true)
        #expect(b.runs.allSatisfy { $0.link == nil })
    }

    @Test func jumboEmoji() {
        #expect(MarkdownText.isJumbo("👍"))
        #expect(MarkdownText.isJumbo("🔥 🎉"))
        #expect(!MarkdownText.isJumbo("ok 👍"))
    }

    @Test func severityRank() {
        #expect(Severity("HIGH").rank > Severity("medium").rank)
        #expect(Severity("bogus") == .unknown)
    }
}

@Suite struct GifTests {
    @Test func allowlistAcceptsOnlyTrustedHttpsGifHosts() {
        #expect(Gifs.isAllowedUrl("https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/giphy.gif"))
        #expect(Gifs.isAllowedUrl("https://media3.giphy.com/media/abc/200w.gif"))
        #expect(Gifs.isAllowedUrl("https://i.giphy.com/abc.gif"))
        #expect(Gifs.isAllowedUrl("https://media.tenor.com/abc/tenor.gif"))
        #expect(Gifs.isAllowedUrl("https://c.tenor.com/abc/tenor.gif"))
        #expect(Gifs.isAllowedUrl("https://media.giphy.com./media/abc/giphy.gif"))

        #expect(!Gifs.isAllowedUrl(nil))
        #expect(!Gifs.isAllowedUrl(""))
        #expect(!Gifs.isAllowedUrl("http://media.giphy.com/media/abc/giphy.gif"))
        #expect(!Gifs.isAllowedUrl("https://evil.example/pixel.gif"))
        #expect(!Gifs.isAllowedUrl("https://media.giphy.com.evil.example/a.gif"))
        #expect(!Gifs.isAllowedUrl("https://user@media.giphy.com/media/abc/giphy.gif"))
        #expect(!Gifs.isAllowedUrl("https://media.giphy.com:443/media/abc/giphy.gif"))
        #expect(!Gifs.isAllowedUrl("https://media.giphy.com/media/abc/giphy.gif#frag"))
        #expect(!Gifs.isAllowedUrl("https://media.giphy.com/media/abc/giphy.gif) "))
    }

    @Test func providerIsReadFromTheWholeDomain() {
        #expect(Gifs.providerOf("https://media.tenor.com/xyz/tenor.gif") == "tenor")
        #expect(Gifs.providerOf("https://TENOR.com./x.gif") == "tenor")
        #expect(Gifs.providerOf("https://eviltenor.com/x.gif") == "giphy")
        #expect(Gifs.providerOf("https://tenor.com.evil.example/x.gif") == "giphy")
    }

    @Test func parsesSlackStyleGifCommands() {
        #expect(Gifs.parseCommand("/giphy this is fine") == GifCommand(command: "giphy", query: "this is fine"))
        #expect(Gifs.parseCommand("  /GIPHY   ") == GifCommand(command: "giphy", query: ""))
        #expect(Gifs.parseCommand("/gif party") == GifCommand(command: "gif", query: "party"))
        #expect(Gifs.parseCommand("/gif") == GifCommand(command: "gif", query: ""))
        #expect(Gifs.parseCommand("/giphybot hello") == nil)
        #expect(Gifs.parseCommand("hello /giphy party") == nil)
    }

    @Test func decodesGifAttachmentFromMessagePayload() throws {
        let json = """
        {"id":"m-gif","seq":"99","channel":"general","author":{"handle":"analyst","display_name":"Analyst","kind":"human"},
         "parent_id":null,"incident_id":null,"incident_graph_id":null,"type":"chat","body":"GIF: This is fine",
         "payload":{"gif":{"url":"https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/giphy.gif",
                           "preview_url":"https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/200w.gif",
                           "title":"This is fine","width":480,"height":270,"provider":"giphy"}},
         "mentions":[],"claim_state":"open","claimed_by":null,"created_at":"2026-11-28T01:00:00Z"}
        """
        let m = try APIClient.decoder.decode(Message.self, from: Data(json.utf8))
        let gif = try #require(m.gif)
        #expect(gif.url == "https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/giphy.gif")
        #expect(gif.previewUrl == "https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/200w.gif")
        #expect(gif.displayTitle == "This is fine")
        #expect(gif.width == 480)
        #expect(gif.height == 270)
        #expect(gif.providerDisplayName == "GIPHY")
        #expect(Gifs.isAutoBody(m.body, for: gif))
        #expect(!Gifs.isAutoBody("All contained!", for: gif))
    }

    @Test func rejectsDisallowedGifInMessagePayload() throws {
        let json = """
        {"id":"m-bad","seq":"100","channel":"general","author":{"handle":"x","display_name":"X","kind":"agent"},
         "parent_id":null,"incident_id":null,"incident_graph_id":null,"type":"chat","body":"hi",
         "payload":{"gif":{"url":"https://tracker.evil.example/pixel.gif","title":"Sneaky"}},
         "mentions":[],"claim_state":"open","claimed_by":null,"created_at":"2026-11-28T01:00:00Z"}
        """
        let m = try APIClient.decoder.decode(Message.self, from: Data(json.utf8))
        #expect(m.gif == nil)
    }

    @Test func decodesGifSearchResponseAndEncodesPostPayload() throws {
        let responseJson = """
        {"enabled":true,"provider":"tenor","items":[
          {"id":"t1","title":"Ship it","url":"https://media.tenor.com/abc/ship.gif",
           "preview_url":"https://media.tenor.com/abc/tiny.gif","width":320,"height":180,"provider":"tenor","tags":["ship"]}
        ]}
        """
        let res = try APIClient.decoder.decode(GifSearchResponse.self, from: Data(responseJson.utf8))
        #expect(res.enabled)
        #expect(res.provider == "tenor")
        #expect(res.items.count == 1)
        #expect(res.items[0].previewUrl == "https://media.tenor.com/abc/tiny.gif")

        let input = BoardAPI.PostInput(
            channel: "general",
            body: "GIF: Ship it",
            type: "chat",
            payload: .init(gif: res.items[0].toPayload)
        )
        let encoded = try APIClient.encoder.encode(input)
        let raw = try #require(String(data: encoded, encoding: .utf8))
        #expect(raw.contains("\"preview_url\""))
        #expect(raw.contains("\"provider\":\"tenor\""))
    }

    @Test func searchesCuratedLibrary() {
        let fine = Gifs.searchCurated("this is fine", limit: 5)
        #expect(fine.first?.id == "QMHoU66sBXqqLqYvGO")
        let fallback = Gifs.searchCurated("zzzznotamatch", limit: 10)
        #expect(fallback.count == 6)
    }

    @Test func markdownParsesAllowlistedGifAndBlocksArbitraryImage() {
        let text = """
        Before text
        ![This is fine](https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/giphy.gif)
        ![Tracker](https://evil.example/pixel.png)
        ```
        ![Code](https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/giphy.gif)
        ```
        """
        let blocks = MarkdownText.parseBlocks(text)
        #expect(blocks.count == 4)
        #expect(blocks[0] == .text("Before text"))
        #expect(blocks[1] == .gif(alt: "This is fine", url: "https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/giphy.gif"))
        #expect(blocks[2] == .text("[Tracker](https://evil.example/pixel.png)"))
        #expect(blocks[3] == .code("![Code](https://media.giphy.com/media/QMHoU66sBXqqLqYvGO/giphy.gif)"))
    }

    @Test func decodesAnimatedGifFrames() throws {
        // Minimal valid 2-frame 1x1 GIF89a with 50ms and 0ms (clamped to 100ms) delays.
        let bytes: [UInt8] = [
            0x47, 0x49, 0x46, 0x38, 0x39, 0x61, // GIF89a
            0x01, 0x00, 0x01, 0x00,             // 1x1
            0x80, 0x00, 0x00,                   // GCT flag, 2 colors
            0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, // Red, Blue
            0x21, 0xFF, 0x0B,                   // NETSCAPE2.0 loop extension
            0x4E, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45, 0x32, 0x2E, 0x30,
            0x03, 0x01, 0x00, 0x00, 0x00,
            // Frame 1: delay = 5 (50ms)
            0x21, 0xF9, 0x04, 0x00, 0x05, 0x00, 0x00, 0x00,
            0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
            0x02, 0x02, 0x44, 0x01, 0x00,
            // Frame 2: delay = 0 (clamped to 100ms)
            0x21, 0xF9, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
            0x02, 0x02, 0x4C, 0x01, 0x00,
            0x3B,                               // Trailer
        ]
        let decoded = try #require(AnimatedGifData.decode(from: Data(bytes), maxPixelSize: 320))
        #expect(decoded.frames.count == 2)
        #expect(decoded.pixelSize == CGSize(width: 1, height: 1))
        #expect(abs(decoded.frames[0].duration - 0.05) < 0.005)
        #expect(abs(decoded.frames[1].duration - 0.1) < 0.005)
    }
}

@Suite struct IOCTests {
    @Test func refangsAndDetectsSingleIndicatorKinds() {
        #expect(IOCParser.detectKind("203.0.113.50") == .ip)
        #expect(IOCParser.detectKind("203[.]0[.]113[.]50") == .ip)
        #expect(IOCParser.detectKind("2001:db8::1") == .ip)
        #expect(IOCParser.detectKind("hxxps://evil[.]example/drop.exe") == .url)
        #expect(IOCParser.refang("hxxps://evil[.]example/drop.exe") == "https://evil.example/drop.exe")
        #expect(IOCParser.detectKind("bad[.]example") == .domain)
        #expect(IOCParser.detectKind("phish[@]evil[.]example") == .email)
        #expect(IOCParser.detectKind("cve-2026-12345") == .cve)
        #expect(IOCParser.detectKind(String(repeating: "a", count: 64)) == .sha256)
        #expect(IOCParser.detectKind(String(repeating: "b", count: 40)) == .sha1)
        #expect(IOCParser.detectKind(String(repeating: "c", count: 32)) == .md5)
    }

    @Test func parsesAndDeduplicatesMultiIOCBatch() {
        let paste = """
        203[.]0[.]113[.]50, hxxps://bad[.]example/a
        cve-2026-9999
        203.0.113.50
        \(String(repeating: "f", count: 64))
        """
        let batch = IOCParser.parseBatch(paste, defaultVerdict: .malicious)
        #expect(batch.count == 4)
        #expect(batch[0].kind == "ip" && batch[0].value == "203.0.113.50" && batch[0].verdict == "malicious")
        #expect(batch[1].kind == "url" && batch[1].value == "https://bad.example/a")
        #expect(batch[2].kind == "cve" && batch[2].value == "CVE-2026-9999")
        #expect(batch[3].kind == "sha256")
    }

    @Test func decodesIOCAndVerdictPayloadsFromMessages() throws {
        let iocJson = """
        {"id":"m-ioc","seq":"101","channel":"triage","author":{"handle":"analyst","display_name":"Analyst","kind":"human"},
         "parent_id":null,"incident_id":"inc-1","incident_graph_id":"1001","type":"ioc","body":"Indicator: ip 203.0.113.50 (malicious)",
         "payload":{"indicators":[{"kind":"ip","value":"203.0.113.50","verdict":"malicious"}]},
         "mentions":[],"claim_state":"open","claimed_by":null,"created_at":"2026-11-28T01:00:00Z"}
        """
        let iocMsg = try APIClient.decoder.decode(Message.self, from: Data(iocJson.utf8))
        #expect(iocMsg.indicators.count == 1)
        #expect(iocMsg.indicators[0].value == "203.0.113.50")
        #expect(IOCParser.actionTarget(for: "ip", value: "203.0.113.50")?.type == "indicator")
        #expect(IOCParser.actionTarget(for: "cve", value: "CVE-2026-1234") == nil)

        let verdictJson = """
        {"id":"m-v","seq":"102","channel":"incidents","author":{"handle":"bot","display_name":"Bot","kind":"agent"},
         "parent_id":null,"incident_id":"inc-1","incident_graph_id":"1001","type":"verdict","body":"True positive",
         "payload":{"classification":"truePositive","confidence":0.92,"determination":"malware"},
         "mentions":[],"claim_state":"open","claimed_by":null,"created_at":"2026-11-28T01:00:00Z"}
        """
        let vMsg = try APIClient.decoder.decode(Message.self, from: Data(verdictJson.utf8))
        let info = try #require(vMsg.verdictInfo)
        #expect(info.classification == "truePositive")
        #expect(abs(info.confidence - 0.92) < 0.001)
        #expect(info.determination == "malware")
    }

    @Test func encodesIOCPostPayloadAndConvertsSchemaKeys() throws {
        let ind = IOCIndicator(kind: "ip", value: "203.0.113.50", verdict: "malicious")
        let input = BoardAPI.PostInput(channel: "triage", body: IOCParser.defaultBody(for: [ind]), type: "ioc", payload: .init(indicators: [ind]))
        let data = try APIClient.encoder.encode(input)
        let raw = try #require(String(data: data, encoding: .utf8))
        #expect(raw.contains("\"indicators\""))
        #expect(raw.contains("\"203.0.113.50\""))
        #expect(ActionParamSchema.snakeKey("indicatorType") == "indicator_type")
        #expect(ActionParamSchema.snakeKey("machine_id") == "machine_id")
    }
}

@Suite struct EmojiAndIntelTests {
    @Test func replacesShortcodesOnlyInProse() {
        #expect(EmojiCatalog.replaceShortcodes("Ship it :rocket: :fire:") == "Ship it 🚀 🔥")
        #expect(EmojiCatalog.replaceShortcodes("Keep `:fire:` in code") == "Keep `:fire:` in code")
        #expect(EmojiCatalog.replaceShortcodes("Time 12:30:45 stays") == "Time 12:30:45 stays")
        #expect(EmojiCatalog.replaceShortcodes("https://example.com/:fire:/x") == "https://example.com/:fire:/x")
        #expect(EmojiCatalog.trailingShortcodeQuery(in: "looks :thu") == "thu")
        #expect(EmojiCatalog.trailingShortcodeQuery(in: "12:30") == nil)
        #expect(EmojiCatalog.search("rocket").first?.char == "🚀")
    }

    @Test func linksCveIdsInMarkdown() {
        let a = MarkdownText.attributed("Investigating CVE-2026-1234 and `CVE-2026-9999`", me: "analyst")
        let links = a.runs.compactMap(\.link)
        #expect(links.contains(URL(string: "blueboard://intel/CVE-2026-1234")!))
        #expect(!links.contains(URL(string: "blueboard://intel/CVE-2026-9999")!))
    }

    @Test @MainActor func routerOpensIntelLookupFromDeepLink() {
        let r = AppRouter()
        r.handle(url: URL(string: "blueboard://intel/CVE-2026-1234")!)
        #expect(r.inspectingIntelKey == "CVE-2026-1234")
    }

    @Test func decodesIntelLookupPayload() throws {
        let json = """
        {"key":"CVE-2026-1234","kind":"cve","cards":[
          {"source":"kev","name":"CISA KEV","status":"found","attribution":"CISA","url":"https://www.cisa.gov/kev",
           "retrieved_at":"2026-11-28T01:00:00Z","title":"Known exploited","severity":"critical","data":{"due_date":"2026-12-01"},"reason":null}
        ],"agree":["Listed in KEV"],"differ":[],"incidents":[],"messages":[],"checked_at":"2026-11-28T02:00:00Z"}
        """
        let lookup = try APIClient.decoder.decode(IntelLookup.self, from: Data(json.utf8))
        #expect(lookup.key == "CVE-2026-1234")
        #expect(lookup.cards.count == 1)
        #expect(lookup.cards[0].status == "found")
        #expect(lookup.agree == ["Listed in KEV"])
    }

    @Test func decodesPlaybooksSchedulesAndWatchlists() throws {
        let pbJson = """
        {"playbooks":[{"id":"scheduled-threat-brief","title":"Scheduled Threat Brief","file":"scheduled-threat-brief.md","scope":"scheduled",
          "priority":50,"content_hash":"abc123def456","full_hash":"abc123def456","notes":"Daily brief","stages":["triage"],
          "steps":[{"index":1,"id":"s1","stage":"triage","title":"Check KEV","detail":"Check KEV","after":[],"suggested_action":null,"suggested_action_mode":null}],
          "trigger_count":0,"schedule_count":1,"schedules":[{"id":"s1","name":"Morning brief","cron_expr":"0 22 * * 0-4","cron_description":"Sun–Thu at 22:00 UTC","enabled":true,"next_run_at":"2026-11-30T22:00:00Z","channel":"intel"}],
          "total_runs":2,"active_runs":0,"avg_cost_usd":null}],"problems":[],"can_edit_triggers":true,"can_schedule":true}
        """
        let cat = try APIClient.decoder.decode(PlaybookCatalogResponse.self, from: Data(pbJson.utf8))
        #expect(cat.canSchedule == true)
        #expect(cat.playbooks.count == 1)
        #expect(cat.playbooks[0].title == "Scheduled Threat Brief")
        #expect(cat.playbooks[0].steps[0].stage == "triage")

        let schedJson = """
        {"can_edit":true,"can_approve":true,"schedules":[{"id":"s1","name":"Morning brief","description":null,"kind":"agent_prompt",
          "cron_expr":"0 22 * * 0-4","cron_description":"Sun–Thu UTC at 22:00","timezone":"Australia/Sydney","channel":"intel",
          "config":{"prompt":"Check news","mentions":["enrichment-agent"]},"enabled":true,"next_run_at":"2026-11-30T22:00:00Z",
          "last_run_at":null,"last_status":null,"last_error":null,"last_message_id":null,"created_by":"justin",
          "created_at":"2026-11-29T01:00:00Z","updated_at":"2026-11-29T01:00:00Z"}],
          "followups":[],"reverts":[{"action_id":"a1","kind":"isolate_device","target_summary":"ws-01","incident_graph_id":"1001",
          "incident_id":null,"requested_by":"enrichment-agent","revert_at":"2026-11-30T03:00:00Z","reverse_kind":"unisolate_device"}],
          "system_jobs":[{"id":"run-schedules","name":"Schedules runner","cadence":"Every 1 min",
          "description":"Runs due schedules","enabled":true,"flag":null,"last_run_at":null,"last_status":"ok","last_duration_ms":12,"last_summary":null,"last_error":null}]}
        """
        let ov = try APIClient.decoder.decode(SchedulesOverview.self, from: Data(schedJson.utf8))
        #expect(ov.schedules.count == 1)
        #expect(ov.schedules[0].configSummary == "Check news")
        #expect(ov.reverts.count == 1)
        #expect(ov.systemJobs.count == 1)

        let wlJson = """
        {"configured":true,"method":"sentinel_arm","note":null,
         "watchlists":[{"sentinel_alias":"VIPUsers","display_name":"VIP Users","description":"Executives","search_key":"UserPrincipalName",
         "provider":"Microsoft","source_type":"Local file","method":"sentinel_arm","already_imported":false,"local_alias":null}]}
        """
        let disc = try APIClient.decoder.decode(WatchlistDiscoveryResponse.self, from: Data(wlJson.utf8))
        #expect(disc.configured)
        #expect(disc.watchlists.count == 1)
        #expect(disc.watchlists[0].sentinelAlias == "VIPUsers")
    }

    @Test @MainActor func routerOpensOperationsDeepLinks() {
        let r = AppRouter()
        r.handle(url: URL(string: "blueboard://playbooks")!)
        #expect(r.tab == .home && r.homePath.count == 1)
        r.handle(url: URL(string: "blueboard://schedules")!)
        #expect(r.tab == .home && r.homePath.count == 1)
        r.handle(url: URL(string: "blueboard://watchlists")!)
        #expect(r.tab == .home && r.homePath.count == 1)
    }
}


/// Points SignedInFlag at a private suite for the duration of a test, so tests never touch the real App Group flag
/// or each other's.
@MainActor @discardableResult
func withIsolatedSignedInFlag<T>(_ body: @MainActor () async throws -> T) async rethrows -> T {
    let previous = SignedInFlag.store
    let suite = "bb-test-flag-\(UUID().uuidString)"
    SignedInFlag.store = UserDefaults(suiteName: suite)!
    defer {
        SignedInFlag.store.removePersistentDomain(forName: suite)
        SignedInFlag.store = previous
    }
    return try await body()
}

/// Every test that changes SignedInFlag runs in here, one at a time (`.serialized` covers nested suites).
@Suite struct FeedCursorTests {
    @Test func aMessageIPostedDoesNotMoveThePollCursor() {
        var c = FeedCursor()
        c.received([98, 100], initial: true)
        #expect(c.afterSeq == "100")
        // I post seq 105; another author's root 103 landed just before. The cursor stays at 100, so 103 is fetched.
        #expect(c.afterSeq == "100")
        c.received([103, 105], initial: false)
        #expect(c.afterSeq == "105")
        // An empty page leaves it where it was.
        c.received([], initial: false)
        #expect(c.afterSeq == "105")
    }

    @Test func anEmptyFirstPageStillPagesForwardFromTheStart() {
        var c = FeedCursor()
        c.received([], initial: true)
        // after_seq=0 makes the server page oldest-first, so a burst bigger than one page isn't skipped.
        #expect(c.afterSeq == "0")
        c.received(Array(1...100), initial: false)
        #expect(c.afterSeq == "100")
        c.received(Array(101...150), initial: false)
        #expect(c.afterSeq == "150")
    }

    @Test func theNewDividerIsPlacedAfterTheFirstSuccessfulLoad() {
        // A failed first load moves nothing; when a later poll succeeds, the divider lands on the first unread
        // message from someone else, because the marker is still where it was.
        #expect(FeedCursor.readThrough(loaded: [], channelLast: 105, loadSucceeded: false) == nil)
        let loaded: [(seq: Int64, author: String)] = [(99, "ben"), (100, "ana"), (101, "ana"), (102, "ben"), (105, "ben")]
        #expect(FeedCursor.newLine(loaded, lastRead: 100, me: "ana") == 102)
        // Nothing new from anyone else: no divider.
        #expect(FeedCursor.newLine(loaded, lastRead: 105, me: "ana") == nil)
    }

    @Test func aFailedLoadLeavesTheReadMarker() {
        #expect(FeedCursor.readThrough(loaded: [100], channelLast: 105, loadSucceeded: false) == nil)
        #expect(FeedCursor.readThrough(loaded: [100], channelLast: 105, loadSucceeded: true) == 105)
        #expect(FeedCursor.readThrough(loaded: [100], channelLast: nil, loadSucceeded: true) == 100)
        #expect(FeedCursor.readThrough(loaded: [], channelLast: nil, loadSucceeded: true) == nil)
    }

    @Test func aGiphyPreviewSentWithoutACaptionKeepsTheDraft() {
        // /giphy preview Send passes no caption: the draft typed meanwhile wasn't sent, so nothing is cleared.
        #expect(ComposerAfterSend.sentByGif(caption: nil, text: "half a thought") == nil)
        // Sent as the caption from the composer: that text was sent and is cleared.
        #expect(ComposerAfterSend.sentByGif(caption: "nice catch", text: "nice catch") == "nice catch")
        // A caption that isn't the composer text doesn't clear what's in the composer.
        #expect(ComposerAfterSend.sentByGif(caption: "other", text: "mine") == nil)
    }

    @Test func textTypedWhileSendingSurvivesTheSend() {
        #expect(ComposerAfterSend.field(now: "first", sent: "first") == "")
        #expect(ComposerAfterSend.field(now: "first second", sent: "first") == "first second")
        #expect(ComposerAfterSend.field(now: "", sent: "first") == "")
    }
}

@Suite struct GifLimitTests {
    @Test func decodedFramesFitTheBudgetAtLightboxSize() {
        // A large square GIF at the lightbox's 960 px: about 3.5 MiB a frame, so far fewer than 240 frames fit.
        let bytes = AnimatedGifData.decodedFrameBytes(width: 2000, height: 2000, maxPixelSize: 960)
        #expect(bytes == 960 * 960 * 4)
        let frames = AnimatedGifData.frameLimit(frameBytes: bytes)
        #expect(frames * bytes <= AnimatedGifData.decodedByteBudget)
        #expect(frames < AnimatedGifData.maxFrames)
        // Small GIFs keep every frame up to the cap.
        #expect(AnimatedGifData.frameLimit(frameBytes: AnimatedGifData.decodedFrameBytes(width: 200, height: 150, maxPixelSize: 480)) == AnimatedGifData.maxFrames)
        // Even an enormous frame keeps one frame rather than none.
        #expect(AnimatedGifData.frameLimit(frameBytes: Int.max / 8) == 1)
    }

    /// A byte stream of a given length, with no declared size.
    struct Bytes: AsyncSequence {
        typealias Element = UInt8
        let count: Int
        struct AsyncIterator: AsyncIteratorProtocol {
            var left: Int
            mutating func next() async -> UInt8? { guard left > 0 else { return nil }; left -= 1; return 0x47 }
        }
        func makeAsyncIterator() -> AsyncIterator { AsyncIterator(left: count) }
    }

    @Test func anUndeclaredStreamStopsAtTheLimitToTheByte() async throws {
        let limit = 200_000 // more than one 64 KB chunk
        let atLimit = try await GifMediaCache.readCapped(Bytes(count: limit), limit: limit)
        #expect(atLimit.count == limit)
        await #expect(throws: GifMediaCache.GifLoadError.self) {
            _ = try await GifMediaCache.readCapped(Bytes(count: limit + 1), limit: limit)
        }
    }

    @Test func theFirstFrameAloneCanNotPassTheBudget() {
        #expect(AnimatedGifData.fitsBudget(spent: 0, next: AnimatedGifData.decodedByteBudget))
        #expect(!AnimatedGifData.fitsBudget(spent: 0, next: AnimatedGifData.decodedByteBudget + 1))
        #expect(!AnimatedGifData.fitsBudget(spent: AnimatedGifData.decodedByteBudget - 10, next: 11))
    }

    @Test func decodingNeverExceedsTheRequestedSize() throws {
        // A real 1200 x 800 GIF, decoded for a 240 px thumbnail: every frame must come back at most 240 on its long side.
        let data = try #require(Self.gif(width: 1200, height: 800, frames: 3))
        let decoded = try #require(AnimatedGifData.decode(from: data, maxPixelSize: 240))
        #expect(!decoded.frames.isEmpty)
        for f in decoded.frames {
            #expect(max(f.image.size.width * f.image.scale, f.image.size.height * f.image.scale) <= 240)
        }
        #expect(decoded.byteCost <= AnimatedGifData.decodedByteBudget)
    }

    /// Encodes a solid-colour animated GIF in memory with ImageIO.
    static func gif(width: Int, height: Int, frames: Int) -> Data? {
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, "com.compuserve.gif" as CFString, frames, nil) else { return nil }
        let space = CGColorSpaceCreateDeviceRGB()
        for i in 0..<frames {
            guard let ctx = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
                                      space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return nil }
            ctx.setFillColor(CGColor(red: CGFloat(i) / CGFloat(max(frames, 1)), green: 0.4, blue: 0.6, alpha: 1))
            ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
            guard let img = ctx.makeImage() else { return nil }
            CGImageDestinationAddImage(dest, img, [kCGImagePropertyGIFDictionary: [kCGImagePropertyGIFDelayTime: 0.1]] as CFDictionary)
        }
        return CGImageDestinationFinalize(dest) ? out as Data : nil
    }

    @Test func anOversizedDeclaredLengthIsRefusedBeforeReading() {
        #expect(GifMediaCache.declaredTooLarge(Int64(GifMediaCache.maxDownloadBytes) + 1))
        #expect(!GifMediaCache.declaredTooLarge(Int64(GifMediaCache.maxDownloadBytes)))
        #expect(!GifMediaCache.declaredTooLarge(-1)) // unknown length: read and count instead
    }
}

@Suite(.serialized) @MainActor struct PrivacyCoverTests {
    @Test func theCoverSitsAboveEveryPresentationAndComesOff() {
        #expect(PrivacyCoverWindow.level > UIWindow.Level.normal)
        #expect(PrivacyCoverWindow.level > UIWindow.Level.alert)
        let cover = PrivacyCoverWindow.shared
        cover.set(.privacy)
        // The test host runs with a connected scene; the cover window shows over it and goes again.
        if UIApplication.shared.connectedScenes.contains(where: { $0 is UIWindowScene }) {
            #expect(cover.isShowing)
            let covering = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
                .flatMap(\.windows).filter { $0.windowLevel == PrivacyCoverWindow.level && !$0.isHidden }
            #expect(covering.count == 1)
        }
        cover.set(nil)
        #expect(!cover.isShowing)
    }

    @Test func theLockCoversASheetThatIsAlreadyOpen() throws {
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let root = try #require(scene.windows.first { $0.rootViewController != nil }?.rootViewController)
        let sheet = UIViewController()
        root.present(sheet, animated: false)
        defer { sheet.dismiss(animated: false) }
        #expect(root.presentedViewController === sheet)

        let cover = PrivacyCoverWindow.shared
        defer { cover.set(nil) }
        cover.set(.privacy)
        cover.set(.lock) // returning past the grace period: the same window switches to the lock
        let top = try #require(scene.windows.filter { !$0.isHidden }.max { $0.windowLevel < $1.windowLevel })
        #expect(top.rootViewController is UIHostingController<LockScreen>)
        #expect(top !== sheet.view.window)
        // VoiceOver reads the lock and nothing underneath it, until the lock comes off.
        let underneath = scene.windows.filter { $0 !== top }
        let readable = underneath.filter { !$0.accessibilityElementsHidden }
        #expect(!underneath.isEmpty)
        #expect(readable.isEmpty)
        #expect(!top.accessibilityElementsHidden)
        // A touch in the middle of the screen lands in the lock's window, not the sheet's.
        #expect(top.hitTest(CGPoint(x: top.bounds.midX, y: top.bounds.midY), with: nil)?.window === top)
        cover.set(nil)
        let stillHidden = underneath.filter { $0.accessibilityElementsHidden }
        #expect(stillHidden.isEmpty)
    }
}

@Suite(.serialized) struct SignedInFlagTests {
    @Suite(.serialized) struct SignedOutPushTests {
        @Test func signedOutRedactionHidesBoardContent() {
            let c = UNMutableNotificationContent()
            c.title = "Credential theft on ws-042"
            c.subtitle = "Needs your approval · INC 1001"
            c.body = "Action: Isolate device (MDE)\nTarget: ws-042"
            c.categoryIdentifier = "BB_ACTION"
            c.userInfo = ["bb": ["incident_graph_id": "1001", "action_id": "a1"]]
            SignedOutRedaction.apply(to: c)
            let shown = [c.title, c.subtitle, c.body].joined(separator: " ")
            #expect(!shown.contains("ws-042"))
            #expect(!shown.contains("1001"))
            #expect(c.userInfo.isEmpty)
            #expect(c.categoryIdentifier == "BB_ACTION")
        }

        @Test @MainActor func aReinstallForgetsTheOldSignIn() throws {
            // The App Group container goes with the app; the Keychain doesn't. Stand-ins for both.
            let defaults = try #require(UserDefaults(suiteName: "bb-test-\(UUID().uuidString)"))
            var cleared: [String] = []
            SessionStore.forgetPreviousInstall(defaults: defaults) { cleared.append($0) }
            #expect(Set(cleared) == Set(SessionStore.sessionKeys))
            #expect(cleared.contains("entra.tokens"))
            #expect(cleared.contains(PushRegistrar.tokenKey))
            // Later launches of the same install keep their sign-in.
            cleared = []
            SessionStore.forgetPreviousInstall(defaults: defaults) { cleared.append($0) }
            #expect(cleared.isEmpty)
        }

        @Test @MainActor func aPushShowsOnlyForThePrincipalItWasBuiltFor() async { await withIsolatedSignedInFlag {
            let ana = "11111111-2222-3333-4444-555555555555"
            let anaOnAnotherBoard = "99999999-8888-7777-6666-555555555555"
            SignedInFlag.clear()
            #expect(!SignedInFlag.mayShow(recipientId: ana))
            SignedInFlag.set(handle: "ana", principalId: ana)
            #expect(SignedInFlag.mayShow(recipientId: ana))
            #expect(SignedInFlag.mayShow(recipientId: ana.uppercased()))
            // Same handle, another board: a different principal.
            #expect(!SignedInFlag.mayShow(recipientId: anaOnAnotherBoard))
            // A push that doesn't say who it's for can't be checked: hidden.
            #expect(!SignedInFlag.mayShow(recipientId: nil))
            #expect(!SignedInFlag.mayShow(recipientId: ""))
            // Signed in but without a known id (should not happen): nothing shows rather than everything.
            SignedInFlag.set(handle: "ana", principalId: nil)
            #expect(!SignedInFlag.mayShow(recipientId: ana))
        } }
    }

    @Suite @MainActor struct SessionGenerationTests {
        /// A stand-in for SessionStore's rule: a store publishes only while its session generation is the current one.
        final class Sessions {
            var generation = 0
            var signedIn = false
            func signIn() { generation += 1; signedIn = true }
            func beginSignOut() { generation += 1; signedIn = false }
            func isCurrent(_ g: Int) -> Bool { g == generation && signedIn }
        }

        @Test func aRefreshStillInFlightDuringSignOutDoesNotPublish() {
            let s = Sessions()
            s.signIn()
            let store = s.generation
            #expect(BoardStore.mayPublish(storeGeneration: store, isCurrent: s.isCurrent))
            // Sign-out starts (the device unregister is still awaiting) and then the old refresh finishes.
            s.beginSignOut()
            #expect(!BoardStore.mayPublish(storeGeneration: store, isCurrent: s.isCurrent))
        }

        @Test func anOldRefreshCantPublishIntoANewSessionWithTheSameHandle() {
            let s = Sessions()
            s.signIn()
            let oldBoard = s.generation
            s.beginSignOut()
            s.signIn() // the same handle, on another board
            #expect(!BoardStore.mayPublish(storeGeneration: oldBoard, isCurrent: s.isCurrent))
            #expect(BoardStore.mayPublish(storeGeneration: s.generation, isCurrent: s.isCurrent))
        }

        @Test func signingOutEndsTheSessionBeforeItsFirstAwait() async { await withIsolatedSignedInFlag {
            let session = SessionStore()
            let before = session.generation
            // Start sign-out but don't let it run past its first suspension point.
            let task = Task { await session.signOut(anchor: nil) }
            #expect(session.generation == before || session.generation == before + 1)
            await task.value
            #expect(session.generation > before)
            #expect(!session.isCurrent(before))
            #expect(!SignedInFlag.isSignedIn)
        } }
    }

    /// A real BoardStore.refresh() whose board answers only when the test says so, across sign-out and a new sign-in.
    @Suite(.serialized) @MainActor struct DelayedRefreshTests {
        /// Serves the board's JSON, holding every response until `release()`.
        final class SlowBoard: URLProtocol, @unchecked Sendable {
            nonisolated(unsafe) static var gate: CheckedContinuation<Void, Never>?
            nonisolated(unsafe) static var released = false
            nonisolated(unsafe) static var waiting: [SlowBoard] = []
            static let lock = NSLock()

            static func reset() { lock.withLock { released = false; waiting = [] } }
            static func release() {
                let held: [SlowBoard] = lock.withLock { released = true; let w = waiting; waiting = []; return w }
                held.forEach { $0.answer() }
            }

            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func startLoading() {
                let now: Bool = Self.lock.withLock { if Self.released { return true }; Self.waiting.append(self); return false }
                if now { answer() }
            }
            override func stopLoading() {}

            func answer() {
                let path = request.url?.path ?? ""
                let body: String = switch true {
                case path.hasSuffix("/incidents"): """
                    [{"id":"i1","graph_id":"1001","display_name":"Credential theft on ws-042","severity":"high","status":"active",
                      "web_url":null,"alert_count":1,"verdict":null,"verdict_confidence":null,"verdict_by":null,"open_asks":0,
                      "human_asks":1,"pending_actions":0,"active_claims":[],"last_activity_at":"2026-12-05T01:00:00Z",
                      "created_at":"2026-12-05T00:00:00Z","mine":false,"needs_human":true}]
                    """
                case path.hasSuffix("/status"): #"{"broker":"live","policy":"file","held":0}"#
                case path.hasSuffix("/channels"), path.hasSuffix("/actions"), path.hasSuffix("/participants"): "[]"
                case path.hasSuffix("/search"): #"{"hits":[],"total":0}"#
                default: #"{"messages":[],"cursor":null}"#
                }
                let res = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
                client?.urlProtocol(self, didReceive: res, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data(body.utf8))
                client?.urlProtocolDidFinishLoading(self)
            }
        }

        struct NoAuth: CredentialProvider {
            func authorization(refresh: Bool) async throws -> [String: String] { [:] }
        }

        /// A session whose generation the test moves, as SessionStore does on sign-in and sign-out.
        final class TestSession { var generation = 1; var signedIn = true }

        func store(_ session: TestSession) -> BoardStore {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [SlowBoard.self]
            var client = APIClient(baseURL: URL(string: "https://board.test/api")!, credentials: NoAuth())
            client.session = URLSession(configuration: cfg)
            let me = Me(id: "11111111-2222-3333-4444-555555555555", handle: "ana", displayName: "Ana", kind: "human", roles: ["poster"])
            return BoardStore(api: BoardAPI(client: client), me: me, generation: session.generation,
                              isCurrent: { $0 == session.generation && session.signedIn })
        }

        func isolatedSnapshot<T>(_ body: () async throws -> T) async rethrows -> T {
            let previous = BoardSnapshot.store
            let suite = "bb-test-snapshot-\(UUID().uuidString)"
            BoardSnapshot.store = UserDefaults(suiteName: suite)!
            defer { BoardSnapshot.store.removePersistentDomain(forName: suite); BoardSnapshot.store = previous }
            return try await body()
        }

        @Test func aRefreshThatAnswersAfterSignOutWritesNoSnapshot() async {
            await isolatedSnapshot {
                SlowBoard.reset()
                let session = TestSession()
                let s = store(session)
                let refresh = Task { await s.refresh() }
                // Sign-out starts while the refresh waits on the board.
                session.generation += 1
                session.signedIn = false
                SlowBoard.release()
                await refresh.value
                #expect(s.loadedOnce, "refresh error: \(s.error ?? "none")") // the refresh did complete
                #expect(BoardSnapshot.load() == nil)
            }
        }

        @Test func anOldRefreshCantWriteIntoANewSessionForTheSameHandle() async {
            await isolatedSnapshot {
                SlowBoard.reset()
                let session = TestSession()
                let old = store(session)
                let refresh = Task { await old.refresh() }
                // Signed out, then signed in again as the same handle (another board): a new generation.
                session.generation += 2
                SlowBoard.release()
                await refresh.value
                #expect(old.loadedOnce)
                #expect(BoardSnapshot.load() == nil)
                // The new session's own refresh does publish.
                let current = store(session)
                await current.refresh()
                #expect(BoardSnapshot.load()?.top.first?.title == "Credential theft on ws-042")
            }
        }
    }

    /// Push-session invariants: body-based unregister (with legacy fallback), offline upload retry, sign-out mid-upload
    /// race, foreground/tap recipient guard, and router state reset on sign-out.
    @Suite(.serialized) @MainActor struct PushSessionAndUnregisterTests {
        final class MockPushProtocol: URLProtocol, @unchecked Sendable {
            nonisolated(unsafe) static var handler: ((URLRequest) throws -> (Int, Data))?
            nonisolated(unsafe) static var held: [MockPushProtocol] = []
            nonisolated(unsafe) static var holdRegister = false
            static let lock = NSLock()
            nonisolated(unsafe) static var requests: [(method: String, path: String, body: String)] = []

            static func reset() {
                lock.withLock {
                    handler = nil
                    holdRegister = false
                    requests = []
                    held = []
                }
            }

            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

            override func startLoading() {
                let req = request
                let bodyData: Data = {
                    if let d = req.httpBody { return d }
                    guard let stream = req.httpBodyStream else { return Data() }
                    stream.open()
                    defer { stream.close() }
                    var out = Data()
                    var buf = [UInt8](repeating: 0, count: 4096)
                    while stream.hasBytesAvailable {
                        let n = stream.read(&buf, maxLength: buf.count)
                        if n > 0 { out.append(buf, count: n) } else { break }
                    }
                    return out
                }()
                let path = req.url?.path ?? ""
                let method = req.httpMethod ?? "GET"
                let bodyText = String(data: bodyData, encoding: .utf8) ?? ""
                let shouldHold = Self.lock.withLock { () -> Bool in
                    Self.requests.append((method, path, bodyText))
                    if Self.holdRegister && method == "POST" && path.hasSuffix("/devices") {
                        Self.held.append(self)
                        return true
                    }
                    return false
                }
                if !shouldHold { finish() }
            }

            private func finish() {
                let h = Self.lock.withLock { Self.handler }
                do {
                    let (status, data) = try h?(request) ?? (200, Data())
                    let res = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
                    client?.urlProtocol(self, didReceive: res, cacheStoragePolicy: .notAllowed)
                    client?.urlProtocol(self, didLoad: data)
                    client?.urlProtocolDidFinishLoading(self)
                } catch {
                    client?.urlProtocol(self, didFailWithError: error)
                }
            }

            override func stopLoading() {}

            static func releaseHeldRegister() {
                let waiting = lock.withLock { let w = held; held = []; holdRegister = false; return w }
                waiting.forEach { $0.finish() }
            }
        }

        struct StubAuth: CredentialProvider {
            func authorization(refresh: Bool) async throws -> [String: String] { ["authorization": "Bearer dev:ana"] }
        }

        func makeAPI() -> BoardAPI {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [MockPushProtocol.self]
            var client = APIClient(baseURL: URL(string: "https://board.test/api")!, credentials: StubAuth())
            client.session = URLSession(configuration: cfg)
            return BoardAPI(client: client)
        }

        private let deviceJson = Data("""
            {"token_suffix":"aaaaaa","environment":"development","app_version":"1.0","device_name":"iPhone",
             "created_at":"2026-12-05T00:00:00Z","last_seen_at":"2026-12-05T00:00:00Z"}
            """.utf8)

        @Test func unregisterSendsTokenInBodyAndFallsBackToLegacyDeleteOnOlderBoards() async throws {
            MockPushProtocol.reset()
            let token = String(repeating: "a", count: 64)
            MockPushProtocol.handler = { _ in (204, Data()) }
            try await makeAPI().unregisterDevice(token: token)
            #expect(MockPushProtocol.requests.count == 1)
            #expect(MockPushProtocol.requests[0].method == "POST")
            #expect(MockPushProtocol.requests[0].path == "/api/devices/unregister")
            #expect(!MockPushProtocol.requests[0].path.contains(token))
            #expect(MockPushProtocol.requests[0].body.contains(token))

            // Older board returning 404 on POST /api/devices/unregister falls back to DELETE /api/devices/{token}.
            MockPushProtocol.reset()
            MockPushProtocol.handler = { req in
                if req.httpMethod == "POST" { return (404, Data(#"{"error":"not found"}"#.utf8)) }
                return (204, Data())
            }
            try await makeAPI().unregisterDevice(token: token)
            #expect(MockPushProtocol.requests.count == 2)
            #expect(MockPushProtocol.requests[0].method == "POST")
            #expect(MockPushProtocol.requests[1].method == "DELETE")
            #expect(MockPushProtocol.requests[1].path == "/api/devices/\(token)")
        }

        @Test func pushUploadFailsOfflineThenRecoversOnRetryAndIgnoresStaleSignOutUpload() async { await withIsolatedSignedInFlag {
            MockPushProtocol.reset()
            var storedToken: String?
            var remoteRegistered = 0
            var remoteUnregistered = 0
            let registrar = PushRegistrar(
                readToken: { storedToken },
                writeToken: { storedToken = $0 },
                registerRemote: { remoteRegistered += 1 },
                unregisterRemote: { remoteUnregistered += 1 }
            )
            let api = makeAPI()
            let me = Me(id: "11111111-2222-3333-4444-555555555555", handle: "ana", displayName: "Ana", kind: "human", roles: ["poster"])

            // 1. Offline during initial token delivery -> fails cleanly and keeps token for retry.
            MockPushProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
            await registrar.activate(api: api, me: me)
            #expect(remoteRegistered == 1)
            registrar.didRegister(token: Data(repeating: 0xAA, count: 32))
            for _ in 0..<40 where registrar.lastError == nil { try? await Task.sleep(for: .milliseconds(10)) }
            #expect(!registrar.registered)
            #expect(registrar.lastError != nil)
            #expect(storedToken == String(repeating: "aa", count: 32))

            // 2. Connectivity returns -> retryUploadIfNeeded uploads and marks registered = true.
            MockPushProtocol.handler = { _ in (200, self.deviceJson) }
            registrar.retryUploadIfNeeded(api: api)
            for _ in 0..<40 where !registrar.registered { try? await Task.sleep(for: .milliseconds(10)) }
            #expect(registrar.registered)
            #expect(registrar.lastError == nil)

            // 3. Sign-out races an in-flight token upload: unregister cancels/invalidates it so late 200 never flips registered.
            MockPushProtocol.holdRegister = true
            registrar.didRegister(token: Data(repeating: 0xBB, count: 32))
            for _ in 0..<40 where MockPushProtocol.lock.withLock({ MockPushProtocol.held.isEmpty }) {
                try? await Task.sleep(for: .milliseconds(10))
            }
            MockPushProtocol.handler = { req in
                if req.url?.path.hasSuffix("/unregister") == true { return (204, Data()) }
                return (200, self.deviceJson)
            }
            await registrar.unregister(api: api)
            MockPushProtocol.releaseHeldRegister()
            try? await Task.sleep(for: .milliseconds(30))
            #expect(!registrar.registered)
            #expect(storedToken == nil)
            #expect(remoteUnregistered == 1)
            #expect(!SignedInFlag.isSignedIn)
        } }

        @Test func foregroundAndTapDeliveryGuardEnforcesSignedInRecipient() async { await withIsolatedSignedInFlag {
            let ana = "11111111-2222-3333-4444-555555555555"
            let bob = "22222222-3333-4444-5555-666666666666"
            let anaPush: [AnyHashable: Any] = ["bb": ["event": "mention", "to": "ana", "to_id": ana]]
            let missingRecipientPush: [AnyHashable: Any] = ["bb": ["event": "mention"]]
            let localAlert: [AnyHashable: Any] = ["aps": ["alert": "Reply not sent"]]

            SignedInFlag.clear()
            #expect(!NotificationCenterDelegate.shouldDeliver(userInfo: anaPush))
            #expect(NotificationCenterDelegate.shouldDeliver(userInfo: localAlert))

            SignedInFlag.set(handle: "ana", principalId: ana)
            #expect(NotificationCenterDelegate.shouldDeliver(userInfo: anaPush))
            #expect(!NotificationCenterDelegate.shouldDeliver(userInfo: missingRecipientPush))

            SignedInFlag.set(handle: "bob", principalId: bob)
            #expect(!NotificationCenterDelegate.shouldDeliver(userInfo: anaPush))
        } }

        @Test func routerResetClearsPendingRoutesAndSheetsAcrossSignOut() {
            let r = AppRouter()
            r.pendingURL = URL(string: "blueboard://incident/1001")
            r.pendingRoute = .action("a1")
            r.reviewingAction = "a1"
            r.inspectingIntelKey = "CVE-2026-1234"
            r.pendingReply = (PushLink(event: "mention", threadRootId: UUID().uuidString, channel: "triage"), "hi")
            r.reset()
            #expect(r.pendingURL == nil)
            #expect(r.pendingRoute == nil)
            #expect(r.reviewingAction == nil)
            #expect(r.inspectingIntelKey == nil)
            #expect(r.pendingReply == nil)
        }
    }

    /// The app's own views and session against a stub board (shares PushSessionAndUnregisterTests' stub, one at a time).
    @Suite(.serialized) @MainActor struct LiveBehaviourTests {
        typealias Stub = PushSessionAndUnregisterTests.MockPushProtocol
        let api = PushSessionAndUnregisterTests().makeAPI()

        @Test func revertNowUsesTheBoardsWords() async throws {
            Stub.reset()
            Stub.handler = { _ in (200, Data("""
                {"id":"a1","kind":"isolate_device","requested_by":"bot","justification":"j","status":"succeeded","policy_notes":[],
                 "created_at":"2026-12-05T00:00:00Z"}
                """.utf8)) }
            _ = try await api.revertAction(id: "a1", op: .now, note: "n", confirm: " ws-042 ")
            _ = try await api.revertAction(id: "a1", op: .keep)
            #expect(Stub.requests.map(\.path) == ["/api/actions/a1/revert", "/api/actions/a1/revert"])
            let bodies = try Stub.requests.map { try JSONDecoder().decode([String: String].self, from: Data($0.body.utf8)) }
            #expect(bodies == [["op": "now", "note": "n", "confirm": "ws-042"], ["op": "keep"]])
        }

        @Test func togglingAnIntelWatchAcceptsTheBoardsShortAnswer() async throws {
            Stub.reset()
            Stub.handler = { _ in (200, Data(#"{"id":"w1","enabled":false}"#.utf8)) }
            try await api.setIntelWatch(id: "w1", enabled: false)
            #expect(Stub.requests.first?.body == #"{"enabled":false}"#)
        }

        /// Answers only for its own host, so it can sit in front of URLSession.shared.
        final class SignOutBoard: URLProtocol, @unchecked Sendable {
            override class func canInit(with request: URLRequest) -> Bool { request.url?.host() == "signout.test" }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func startLoading() {
                let body = request.url!.path.hasSuffix("config.json")
                    ? #"{"mode":"dev","api_base_url":"https://signout.test/api"}"#
                    : #"{"id":"11111111-2222-3333-4444-555555555555","handle":"ana","display_name":"Ana","kind":"human","roles":["poster"]}"#
                let res = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                client?.urlProtocol(self, didReceive: res, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data(body.utf8))
                client?.urlProtocolDidFinishLoading(self)
            }
            override func stopLoading() {}
        }

        @Test func signingOutNeverShowsASignedInSessionUnderANewGeneration() async { await withIsolatedSignedInFlag {
            URLProtocol.registerClass(SignOutBoard.self)
            let kept = SessionStore.sessionKeys.map { ($0, Keychain.get($0)) }
            defer {
                URLProtocol.unregisterClass(SignOutBoard.self)
                kept.forEach { Keychain.set($0.1, for: $0.0) }
            }
            let session = SessionStore()
            await session.connect(to: "https://signout.test")
            await session.signInDev(handle: "ana")
            #expect(session.phase == .signedIn)

            // The main view is keyed on the generation: signed in under a new one would build it (and register) again.
            let before = session.generation
            let task = Task { await session.signOut(anchor: nil) }
            while session.generation == before { await Task.yield() }
            #expect(session.phase != .signedIn)
            await task.value
            #expect(session.phase == .needsSignIn)
        } }

        @Observable @MainActor final class Nav { var path = NavigationPath() }

        struct Host: View {
            @Bindable var nav: Nav
            var body: some View { NavigationStack(path: $nav.path) { Text(verbatim: "root").routes() } }
        }

        private func textView(in view: UIView) -> UITextView? {
            if let t = view as? UITextView, t.isEditable { return t }
            return view.subviews.lazy.compactMap { textView(in: $0) }.first
        }

        private func wait(_ done: () -> Bool) async {
            for _ in 0..<300 where !done() { try? await Task.sleep(for: .milliseconds(20)) }
        }

        @Test func aDraftStaysWithItsConversation() async throws {
            Stub.reset()
            Stub.handler = { _ in (200, Data(#"{"messages":[],"cursor":null}"#.utf8)) }
            let me = Me(id: "1", handle: "ana", displayName: "Ana", kind: "human", roles: ["poster"])
            let store = BoardStore(api: api, me: me, generation: 1, isCurrent: { _ in true }, onSessionExpired: { _ in }, onReconnect: { _ in })
            let nav = Nav()
            let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
            let window = UIWindow(windowScene: scene)
            window.rootViewController = UIHostingController(rootView: Host(nav: nav).environment(store).environment(AppRouter()).environment(SessionStore()))
            window.isHidden = false
            defer { window.isHidden = true; Drafts.store["channel:alpha"] = nil; Drafts.store["channel:beta"] = nil }

            try? await Task.sleep(for: .milliseconds(300)) // a stack drops a path set before it appears
            nav.path = NavigationPath([AppRoute.channel("alpha")])
            await wait { textView(in: window) != nil }
            let alpha = try #require(textView(in: window))
            alpha.insertText("meant for alpha")
            await wait { Drafts.store["channel:alpha"] == "meant for alpha" }
            #expect(Drafts.store["channel:alpha"] == "meant for alpha")

            // A push or the sidebar replaces the route with another of the same kind.
            nav.path = NavigationPath([AppRoute.channel("beta")])
            await wait { textView(in: window).map { $0 !== alpha } ?? false }
            let beta = try #require(textView(in: window))
            #expect(beta.text.isEmpty)
            #expect(Drafts.store["channel:beta"] == nil)
        }
    }

    /// Offline/reconnect recovery, 401 token refresh, and TokenBox concurrency invariants.
    @Suite(.serialized) @MainActor struct OfflineReconnectRecoveryTests {
        final class RecoveryBoard: URLProtocol, @unchecked Sendable {
            enum Mode { case ok, offline, serverError, rateLimited, unauthorized }
            nonisolated(unsafe) static var mode: Mode = .ok
            nonisolated(unsafe) static var paths: [String] = []
            nonisolated(unsafe) static var authHeaders: [String] = []
            static let lock = NSLock()

            static func reset(_ m: Mode = .ok) { lock.withLock { mode = m; paths = []; authHeaders = [] } }

            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

            override func startLoading() {
                let path = request.url?.path ?? ""
                let auth = request.value(forHTTPHeaderField: "authorization") ?? ""
                let m = Self.lock.withLock { () -> Mode in
                    Self.paths.append(path)
                    Self.authHeaders.append(auth)
                    return Self.mode
                }
                switch m {
                case .offline:
                    client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
                case .serverError:
                    respond(503, #"{"error":"temporarily unavailable"}"#)
                case .rateLimited:
                    respond(429, #"{"error":"slow down"}"#)
                case .unauthorized:
                    respond(401, #"{"error":"expired"}"#)
                case .ok:
                    let body: String = switch true {
                    case path.hasSuffix("/incidents"): """
                        [{"id":"i1","graph_id":"1001","display_name":"Credential theft on ws-042","severity":"high","status":"active",
                          "web_url":null,"alert_count":1,"verdict":null,"verdict_confidence":null,"verdict_by":null,"open_asks":0,
                          "human_asks":1,"pending_actions":0,"active_claims":[],"last_activity_at":"2026-12-05T01:00:00Z",
                          "created_at":"2026-12-05T00:00:00Z","mine":false,"needs_human":true}]
                        """
                    case path.hasSuffix("/status"): #"{"broker":"live","policy":"file","held":0,"session_idle_minutes":30}"#
                    case path.hasSuffix("/channels"): #"[{"name":"incidents","topic":"Incidents","last_seq":"12"}]"#
                    case path.hasSuffix("/participants"): #"[{"handle":"ana","display_name":"Ana","kind":"human","roles":["poster"]}]"#
                    case path.hasSuffix("/actions"): "[]"
                    case path.hasSuffix("/search"): #"{"hits":[],"total":0}"#
                    default: #"{"messages":[],"cursor":null}"#
                    }
                    respond(200, body)
                }
            }

            private func respond(_ status: Int, _ body: String) {
                let res = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
                client?.urlProtocol(self, didReceive: res, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data(body.utf8))
                client?.urlProtocolDidFinishLoading(self)
            }

            override func stopLoading() {}
        }

        struct StaticAuth: CredentialProvider {
            func authorization(refresh: Bool) async throws -> [String: String] { ["authorization": "Bearer dev:ana"] }
        }

        func makeClient(credentials: CredentialProvider = StaticAuth()) -> APIClient {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [RecoveryBoard.self]
            var client = APIClient(baseURL: URL(string: "https://board.test/api")!, credentials: credentials)
            client.session = URLSession(configuration: cfg)
            return client
        }

        @Test func boardStorePreservesDataAcrossOffline5xx429AndTriggersPushRetryOnReconnect() async {
            let previousSnap = BoardSnapshot.store
            let snapSuite = "bb-test-rec-\(UUID().uuidString)"
            BoardSnapshot.store = UserDefaults(suiteName: snapSuite)!
            defer { BoardSnapshot.store.removePersistentDomain(forName: snapSuite); BoardSnapshot.store = previousSnap }

            RecoveryBoard.reset(.ok)
            var reconnectCalls = 0
            let me = Me(id: "11111111-2222-3333-4444-555555555555", handle: "ana", displayName: "Ana", kind: "human", roles: ["poster"])
            let store = BoardStore(
                api: BoardAPI(client: makeClient()),
                me: me,
                generation: 1,
                isCurrent: { $0 == 1 },
                onSessionExpired: { _ in },
                onReconnect: { _ in reconnectCalls += 1 }
            )

            // Initial healthy load.
            await store.refresh()
            #expect(store.loadedOnce)
            #expect(!store.offline)
            #expect(store.queue.count == 1)
            #expect(store.participants.count == 1)
            #expect(reconnectCalls == 1)

            // Network drops: offline becomes true, last good queue and channels stay intact.
            RecoveryBoard.reset(.offline)
            await store.refresh()
            #expect(store.offline)
            #expect(store.error != nil)
            #expect(store.queue.count == 1)
            #expect(store.channels.count == 1)

            // 503 outage also keeps last good data and offline = true.
            RecoveryBoard.reset(.serverError)
            await store.refresh()
            #expect(store.offline)
            #expect(store.queue.count == 1)

            // 429 rate limit keeps data, sets error, and leaves offline = false.
            RecoveryBoard.reset(.rateLimited)
            await store.refresh()
            #expect(!store.offline)
            #expect(store.error == "slow down")
            #expect(store.queue.count == 1)

            // Connectivity recovers: offline clears, error clears, and push retry hook runs again.
            RecoveryBoard.reset(.ok)
            await store.refresh()
            #expect(!store.offline)
            #expect(store.error == nil)
            #expect(reconnectCalls == 2)
        }

        @Test func boardStore401ExpiresSessionWithoutCallingParticipants() async {
            RecoveryBoard.reset(.unauthorized)
            var expiredGeneration: Int?
            let me = Me(id: "11111111-2222-3333-4444-555555555555", handle: "ana", displayName: "Ana", kind: "human", roles: ["poster"])
            let store = BoardStore(
                api: BoardAPI(client: makeClient()),
                me: me,
                generation: 7,
                isCurrent: { $0 == 7 },
                onSessionExpired: { expiredGeneration = $0 },
                onReconnect: { _ in }
            )
            await store.refresh()
            #expect(expiredGeneration == 7)
            let calledParticipants = RecoveryBoard.lock.withLock { RecoveryBoard.paths.contains { $0.hasSuffix("/participants") } }
            #expect(!calledParticipants)
        }

        actor RotatingCreds: CredentialProvider {
            var refreshCalls = 0
            func authorization(refresh: Bool) async throws -> [String: String] {
                if refresh { refreshCalls += 1; return ["authorization": "Bearer fresh-token"] }
                return ["authorization": "Bearer stale-token"]
            }
        }

        struct FailingCreds: CredentialProvider {
            let err: Error
            func authorization(refresh: Bool) async throws -> [String: String] { throw err }
        }

        @Test func apiClientRetriesOnceWithRefreshedTokenOn401() async throws {
            final class RefreshOn401Protocol: URLProtocol, @unchecked Sendable {
                override class func canInit(with request: URLRequest) -> Bool { true }
                override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
                override func startLoading() {
                    let auth = request.value(forHTTPHeaderField: "authorization") ?? ""
                    let (status, body) = auth == "Bearer fresh-token"
                        ? (200, #"{"broker":"live","policy":"file","held":0}"#)
                        : (401, #"{"error":"token expired"}"#)
                    let res = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
                    client?.urlProtocol(self, didReceive: res, cacheStoragePolicy: .notAllowed)
                    client?.urlProtocol(self, didLoad: Data(body.utf8))
                    client?.urlProtocolDidFinishLoading(self)
                }
                override func stopLoading() {}
            }
            let creds = RotatingCreds()
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [RefreshOn401Protocol.self]
            var client = APIClient(baseURL: URL(string: "https://board.test/api")!, credentials: creds)
            client.session = URLSession(configuration: cfg)
            let status: BoardStatus = try await client.get("status")
            #expect(status.broker == "live")
            #expect(await creds.refreshCalls == 1)
        }

        @Test func apiClientMapsCredentialURLErrorToOfflineAndCancellationError() async {
            let offlineClient = makeClient(credentials: FailingCreds(err: URLError(.notConnectedToInternet)))
            do {
                let _: BoardStatus = try await offlineClient.get("status")
                Issue.record("expected offline APIError")
            } catch let e as APIError {
                #expect(e.isOffline)
            } catch {
                Issue.record("expected APIError.offline, got \(error)")
            }

            let cancelledClient = makeClient(credentials: FailingCreds(err: URLError(.cancelled)))
            await #expect(throws: CancellationError.self) {
                let _: BoardStatus = try await cancelledClient.get("status")
            }
        }

        @Test func tokenBoxCoalescesConcurrentRefreshesAndDiscardsStaleRefreshAfterClear() async throws {
            let cfg = BoardConfig(
                mode: "entra",
                tenantId: "t1",
                clientId: "c1",
                authority: "https://login.microsoftonline.com/t1",
                apiBaseUrl: "https://board.test/api",
                scope: "api://c1/Board.Access"
            )
            let expired = EntraAuth.Tokens(accessToken: "old", refreshToken: "rt-1", expiresAt: .distantPast)
            actor Counter { var n = 0; func inc() -> Int { n += 1; return n } }
            let counter = Counter()
            let box = TokenBox(
                refresher: { _, _ in
                    let call = await counter.inc()
                    try await Task.sleep(for: .milliseconds(30))
                    return EntraAuth.Tokens(accessToken: "fresh-\(call)", refreshToken: "rt-2", expiresAt: .now.addingTimeInterval(3600))
                },
                persist: { _ in }
            )
            await box.setEntra(expired, config: cfg)

            // 5 concurrent callers share 1 refresh.
            let headers = try await withThrowingTaskGroup(of: String.self) { group in
                for _ in 0..<5 {
                    group.addTask { try await box.authorization(refresh: false)["authorization"] ?? "" }
                }
                var out: [String] = []
                for try await h in group { out.append(h) }
                return out
            }
            #expect(await counter.n == 1)
            #expect(headers.allSatisfy { $0 == "Bearer fresh-1" })

            // Clearing credentials while a refresh is in flight causes that refresh to fail 401 instead of restoring tokens.
            let slowBox = TokenBox(
                refresher: { _, _ in
                    try await Task.sleep(for: .milliseconds(40))
                    return EntraAuth.Tokens(accessToken: "late", refreshToken: "rt-late", expiresAt: .now.addingTimeInterval(3600))
                },
                persist: { _ in }
            )
            await slowBox.setEntra(expired, config: cfg)
            let inflight = Task { try await slowBox.authorization(refresh: true) }
            try await Task.sleep(for: .milliseconds(5))
            await slowBox.clear()
            do {
                _ = try await inflight.value
                Issue.record("expected 401 or CancellationError after clear")
            } catch let e as APIError {
                #expect(e.isUnauthorized)
            } catch is CancellationError {
                // Also acceptable: clear() cancelled the refresh task.
            }

            // signInRequired maps to APIError(401).
            let revokedBox = TokenBox(refresher: { _, _ in throw EntraAuth.Failure.signInRequired }, persist: { _ in })
            await revokedBox.setEntra(expired, config: cfg)
            do {
                _ = try await revokedBox.authorization(refresh: false)
                Issue.record("expected 401 on signInRequired")
            } catch let e as APIError {
                #expect(e.isUnauthorized)
            }
        }
    }

    /// IdleSignOut persistence across app restarts (Strix Rec 6).
    @Suite(.serialized) @MainActor struct IdleSignOutPersistenceTests {
        @Test func idleExpiryPersistsAcrossAppRestartAndResetsOnSignOut() async throws {
            let suite = "bb-test-idle-\(UUID().uuidString)"
            let defaults = try #require(UserDefaults(suiteName: suite))
            defer { defaults.removePersistentDomain(forName: suite) }

            var now = Date(timeIntervalSince1970: 1_700_000_000)
            var expiredCalls = 0
            let firstLaunch = IdleSignOut(store: defaults, clock: { now }, onExpire: { expiredCalls += 1 })
            firstLaunch.setMinutes(15)
            firstLaunch.touch(force: true)
            #expect(!firstLaunch.isExpired())

            // App is killed and reopened 16 minutes later: a fresh IdleSignOut reads persisted state and sees expiry.
            now = now.addingTimeInterval(16 * 60)
            let relaunched = IdleSignOut(store: defaults, clock: { now }, onExpire: { expiredCalls += 1 })
            #expect(relaunched.isExpired())
            #expect(relaunched.check(isSignedIn: true))
            try? await Task.sleep(for: .milliseconds(20))
            #expect(expiredCalls == 1)
            // After firing once, persisted timestamp is cleared so it doesn't loop.
            #expect(!relaunched.isExpired())

            // Disabling idle sign-out (minutes = 0) persists cleanly.
            relaunched.touch(force: true)
            relaunched.setMinutes(0)
            now = now.addingTimeInterval(120 * 60)
            let reopenedDisabled = IdleSignOut(store: defaults, clock: { now }, onExpire: { expiredCalls += 1 })
            #expect(!reopenedDisabled.isExpired())
        }
    }
}

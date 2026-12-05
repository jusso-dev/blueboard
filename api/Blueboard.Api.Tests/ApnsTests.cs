using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Ops;
using Blueboard.Contracts;
using Xunit;

namespace Blueboard.Api.Tests;

/// <summary>The apns sink: the payload the iOS app reads, the ES256 provider token, settings checks, device tokens, dead tokens.</summary>
public class ApnsTests
{
    private static readonly string Pem = ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem();
    private static readonly Settings Good = new() { ApnsTeamId = "ABCDE12345", ApnsKeyId = "KEY0000001", ApnsBundleId = "com.example.blueboard", ApnsAuthKey = Pem };
    private static readonly Guid MessageId = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid RootId = Guid.Parse("99999999-2222-3333-4444-555555555555");

    private static Notifier N(Settings s) =>
        new(new HttpClient(), new Db(new Settings { DatabaseUrl = "postgres://u:p@127.0.0.1:1/none" }), null!, null!, s);

    private static MessageNotice Msg(string evt, string? classification = null, string? severity = "high", string? graph = "90210", string? summary = "Credential theft on ws-042", NoticeAction? action = null) =>
        new(evt, MessageId, "triage", new Author("enrichment-agent", "Enrichment agent", "agent"), evt,
            summary, graph, graph is null ? null : "Suspicious PowerShell", severity, classification, classification is null ? null : 0.92, action,
            [new NotificationRecipient("ana", "Ana Lopez", "ana@contoso.com")], "https://board.example/channels/triage#m-x", ThreadRootId: RootId);

    private static Notice Approval(string evt, string? graph = "90210") =>
        new(evt, Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"), "Isolate device (MDE)", "ws-042", "agent", graph, graph is null ? null : "Suspicious PowerShell", "high", 1,
            "https://board.example/approvals#x", "pending_approval", [new NotificationRecipient("ana", "Ana Lopez"), new NotificationRecipient("ben", "Ben")]);

    private static JsonNode Payload(ApnsNotice n) => JsonNode.Parse(Apns.PayloadJson(n))!;

    // ── payload ──────────────────────────────────────────────────────────────────────────────────
    [Fact]
    public void Payload_has_the_contract_the_ios_app_reads()
    {
        var p = Payload(Notifier.ApnsFor(Msg("question")));
        Assert.Equal(["aps", "bb"], p.AsObject().Select(kv => kv.Key));
        var aps = p["aps"]!.AsObject();
        Assert.Equal(["alert", "sound", "thread-id", "category", "interruption-level", "relevance-score", "mutable-content"], aps.Select(kv => kv.Key));
        Assert.Equal("@enrichment-agent needs your input", aps["alert"]!["title"]!.GetValue<string>());
        Assert.Equal("default", aps["sound"]!.GetValue<string>());
        Assert.Equal("incident-90210", aps["thread-id"]!.GetValue<string>());
        Assert.Equal("BB_MESSAGE", aps["category"]!.GetValue<string>());
        Assert.Equal("active", aps["interruption-level"]!.GetValue<string>());
        Assert.Equal(0.5, aps["relevance-score"]!.GetValue<double>());
        Assert.Equal(1, aps["mutable-content"]!.GetValue<int>());
        var body = aps["alert"]!["body"]!.GetValue<string>().Split('\n');
        Assert.Equal("From: @enrichment-agent (Enrichment agent)", body[0]);
        Assert.Contains("Summary: Credential theft on ws-042", body);
        Assert.DoesNotContain(body, l => l.StartsWith("For:", StringComparison.Ordinal)); // a push is only ever for its reader

        var bb = p["bb"]!.AsObject();
        Assert.Equal(["event", "action_id", "message_id", "thread_root_id", "channel", "incident_graph_id", "test", "to", "to_id"], bb.Select(kv => kv.Key));
        Assert.Null(bb["to"]);
        Assert.Null(bb["to_id"]);
        var ana = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var addressed = JsonNode.Parse(Apns.PayloadJson(Notifier.ApnsFor(Msg("question")), "ana", ana))!["bb"]!;
        Assert.Equal("ana", addressed["to"]!.GetValue<string>());
        Assert.Equal(ana.ToString(), addressed["to_id"]!.GetValue<string>());
        Assert.Equal("question", bb["event"]!.GetValue<string>());
        Assert.Null(bb["action_id"]);
        Assert.Equal(MessageId.ToString(), bb["message_id"]!.GetValue<string>());
        Assert.Equal(RootId.ToString(), bb["thread_root_id"]!.GetValue<string>());
        Assert.Equal("triage", bb["channel"]!.GetValue<string>());
        Assert.Equal("90210", bb["incident_graph_id"]!.GetValue<string>());
        Assert.False(bb["test"]!.GetValue<bool>());
    }

    [Fact]
    public void Approval_payload_opens_the_action_and_never_carries_the_justification()
    {
        var n = Notifier.ApnsFor(Approval("action.pending_approval"));
        var json = Apns.PayloadJson(n);
        Assert.DoesNotContain("justification", json, StringComparison.OrdinalIgnoreCase);
        var p = JsonNode.Parse(json)!;
        Assert.Equal("Approval needed", p["aps"]!["alert"]!["title"]!.GetValue<string>());
        Assert.StartsWith("Action: Isolate device (MDE)\nTarget: ws-042\nRequested by: @agent", p["aps"]!["alert"]!["body"]!.GetValue<string>());
        Assert.Equal("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", p["bb"]!["action_id"]!.GetValue<string>());
        Assert.Null(p["bb"]!["message_id"]);
        Assert.Null(p["bb"]!["channel"]);
        Assert.Equal(1.0, p["aps"]!["relevance-score"]!.GetValue<double>());
        Assert.Equal(["ana", "ben"], n.Recipients);
        Assert.Equal("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", n.CollapseId); // reminders replace the request on the phone
        Assert.Equal(10, n.Priority);
    }

    [Theory]
    [InlineData("action.pending_approval", "BB_APPROVAL", "time-sensitive")]
    [InlineData("action.second_approval_needed", "BB_APPROVAL", "time-sensitive")]
    [InlineData("action.reminder", "BB_APPROVAL", "time-sensitive")]
    [InlineData("action.failed", "BB_ACTION", "time-sensitive")]
    [InlineData("action.interrupted", "BB_ACTION", "time-sensitive")]
    [InlineData("action.revert_failed", "BB_ACTION", "time-sensitive")]
    [InlineData("action.expired", "BB_ACTION", "active")]
    [InlineData("action.auto_executed", "BB_ACTION", "active")]
    public void Approval_events_map_to_category_and_interruption_level(string evt, string category, string level)
    {
        var n = Notifier.ApnsFor(Approval(evt));
        Assert.Equal(category, n.Category);
        Assert.Equal(level, n.InterruptionLevel);
        Assert.Equal("incident-90210", n.ThreadId);
        Assert.Equal(evt == "action.expired" || evt == "action.auto_executed" ? 5 : 10, n.Priority);
        if (category != "BB_APPROVAL") Assert.Null(n.CollapseId);
    }

    [Theory]
    [InlineData("question", null, "high", "BB_MESSAGE", "active")]
    [InlineData("mention", null, "high", "BB_MESSAGE", "active")]
    [InlineData("reply", null, "high", "BB_MESSAGE", "active")]
    [InlineData("verdict", "truePositive", "low", "BB_INCIDENT", "time-sensitive")]
    [InlineData("verdict", "unknown", "high", "BB_INCIDENT", "active")]
    [InlineData("finding", null, "high", "BB_INCIDENT", "time-sensitive")]
    [InlineData("finding", null, "critical", "BB_INCIDENT", "time-sensitive")]
    [InlineData("finding", null, "medium", "BB_INCIDENT", "active")]
    [InlineData("incident", null, "high", "BB_INCIDENT", "time-sensitive")]
    [InlineData("incident", null, "low", "BB_INCIDENT", "active")]
    [InlineData("action_result", null, "high", "BB_INCIDENT", "active")]
    public void Message_events_map_to_category_and_interruption_level(string evt, string? classification, string? severity, string category, string level)
    {
        var n = Notifier.ApnsFor(Msg(evt, classification, severity));
        Assert.Equal(category, n.Category);
        Assert.Equal(level, n.InterruptionLevel);
        Assert.Equal(level == "time-sensitive" ? 1.0 : 0.5, Payload(n)["aps"]!["relevance-score"]!.GetValue<double>());
    }

    [Fact]
    public void Thread_id_falls_back_to_approvals_then_the_channel()
    {
        Assert.Equal("approvals", Notifier.ApnsFor(Approval("action.reminder", graph: null)).ThreadId);
        Assert.Equal("channel-triage", Notifier.ApnsFor(Msg("mention", graph: null)).ThreadId);
        Assert.Null(Payload(Notifier.ApnsFor(Msg("mention", graph: null)))["bb"]!["incident_graph_id"]);
    }

    [Fact]
    public void Generic_test_notice_is_bb_test()
    {
        var n = Notifier.ApnsFor(new Notice("test", null, "Test notification", "No action", "ana", null, null, null, 0, null, "test"));
        Assert.Equal("BB_TEST", n.Category);
        Assert.Equal("active", n.InterruptionLevel);
        Assert.Equal("test", n.Event);
        Assert.Empty(n.Recipients);
        var sample = Notifier.ApnsFor(Approval("action.pending_approval") with { Test = true });
        Assert.True(Payload(sample)["bb"]!["test"]!.GetValue<bool>());
        Assert.Null(sample.CollapseId); // a sample never replaces a real request on the phone
        Assert.StartsWith("Test: ", sample.Title);
    }

    [Fact]
    public void Action_results_carry_the_action_id()
    {
        var id = Guid.NewGuid();
        var p = Payload(Notifier.ApnsFor(Msg("action_result", action: new NoticeAction(id, "Update incident", "failed"))));
        Assert.Equal(id.ToString(), p["bb"]!["action_id"]!.GetValue<string>());
        Assert.Equal("action_result", p["bb"]!["event"]!.GetValue<string>());
    }

    [Fact]
    public void Title_and_body_are_plain_and_capped()
    {
        var hostile = "evil‮gnp.exe\r\nInjected: line\u0000 [x](https://evil.example)";
        var n = Notifier.ApnsFor(Msg("finding", summary: hostile + new string('a', 2000)) with { Author = new Author(new string('h', 400), "D\nisplay", "agent") });
        Assert.True(n.Title.Length <= 120);
        Assert.True(n.Body.Length <= 400);
        Assert.EndsWith("…", n.Body);
        Assert.DoesNotContain('‮', n.Body);
        Assert.DoesNotContain('\r', n.Body);
        Assert.DoesNotContain('\0', n.Body);
        Assert.DoesNotContain('\n', n.Title);
        Assert.All(n.Body.Split('\n'), l => Assert.Matches(@"^(From|Channel|Incident|Summary): ", l));
    }

    [Fact]
    public void Payload_stays_under_4_kb_and_cuts_on_a_character_boundary()
    {
        // Emoji are 4 UTF-8 bytes each; a long channel and incident id push the payload toward the limit.
        var emoji = string.Concat(Enumerable.Repeat("😀", 300));
        var n = Notifier.ApnsFor(Msg("question", summary: emoji)) with { Body = string.Concat(Enumerable.Repeat("😀\"\\", 1500)) };
        var json = Apns.PayloadJson(n);
        Assert.True(Encoding.UTF8.GetByteCount(json) <= Apns.MaxPayloadBytes);
        var body = JsonNode.Parse(json)!["aps"]!["alert"]!["body"]!.GetValue<string>();
        Assert.EndsWith("…", body);
        for (var i = 0; i < body.Length; i++)
            if (char.IsHighSurrogate(body[i])) Assert.True(i + 1 < body.Length && char.IsLowSurrogate(body[i + 1]));

        var short_ = Notifier.ApnsFor(Msg("question", summary: emoji));
        Assert.True(short_.Body.Length <= 400);
        for (var i = 0; i < short_.Body.Length; i++)
            if (char.IsHighSurrogate(short_.Body[i])) Assert.True(i + 1 < short_.Body.Length && char.IsLowSurrogate(short_.Body[i + 1]));
    }

    // ── provider token ───────────────────────────────────────────────────────────────────────────
    private static JsonElement Part(string b64) => JsonDocument.Parse(Base64Url.DecodeFromChars(b64)).RootElement;

    [Fact]
    public void Provider_token_is_an_es256_jwt_that_verifies_with_the_public_key()
    {
        using var key = Apns.ParseKey(Pem)!;
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var jwt = Apns.ProviderToken("ABCDE12345", "KEY0000001", key, now);
        var parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);
        Assert.All(parts, p => Assert.DoesNotMatch("[=+/]", p)); // base64url, no padding
        var header = Part(parts[0]);
        Assert.Equal(["alg", "kid"], header.EnumerateObject().Select(p => p.Name));
        Assert.Equal("ES256", header.GetProperty("alg").GetString());
        Assert.Equal("KEY0000001", header.GetProperty("kid").GetString());
        var claims = Part(parts[1]);
        Assert.Equal(["iss", "iat"], claims.EnumerateObject().Select(p => p.Name));
        Assert.Equal("ABCDE12345", claims.GetProperty("iss").GetString());
        Assert.Equal(1_800_000_000, claims.GetProperty("iat").GetInt64());

        var signature = Base64Url.DecodeFromChars(parts[2]);
        Assert.Equal(64, signature.Length); // IEEE P1363 r‖s, not DER
        using var pub = ECDsa.Create(key.ExportParameters(false));
        Assert.True(pub.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.False(pub.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}x"), signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public void Provider_token_is_reused_for_50_minutes()
    {
        var clock = new Clock(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));
        var cache = new ApnsTokenCache(clock);
        var first = cache.Get("ABCDE12345", "KEY0000001", Pem);
        clock.Now = clock.Now.AddMinutes(49);
        Assert.Same(first, cache.Get("ABCDE12345", "KEY0000001", Pem));
        clock.Now = clock.Now.AddMinutes(1);
        var second = cache.Get("ABCDE12345", "KEY0000001", Pem);
        Assert.NotEqual(first, second);
        Assert.Equal(clock.Now.ToUnixTimeSeconds(), Part(second.Split('.')[1]).GetProperty("iat").GetInt64());
        Assert.NotEqual(second, cache.Get("ABCDE12345", "KEY0000002", Pem)); // a different key id signs its own
        var third = cache.Get("ABCDE12345", "KEY0000002", Pem);
        cache.Invalidate(third);
        Assert.NotSame(third, cache.Get("ABCDE12345", "KEY0000002", Pem));
    }

    [Fact]
    public void Pem_with_escaped_line_breaks_still_parses()
    {
        using var k = Apns.ParseKey(Pem.ReplaceLineEndings("\\n"));
        Assert.NotNull(k);
    }

    // ── settings ─────────────────────────────────────────────────────────────────────────────────
    [Fact]
    public void Configured_sink_with_good_settings_is_ready()
    {
        var sink = N(Good).Sinks().Single();
        Assert.Equal("apns", sink.Sink);
        Assert.Null(sink.Problem);
        Assert.Empty(N(new Settings()).Sinks()); // not configured: not listed
        Assert.Contains(N(Good).SinkStatus(), s => s is { Sink: "apns", Configured: true, Ready: true });
    }

    public static TheoryData<string, string> BadSettings()
    {
        var rsa = RSA.Create(2048).ExportPkcs8PrivateKeyPem();
        var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384).ExportPkcs8PrivateKeyPem();
        return new()
        {
            { """{"ApnsTeamId":"abcde12345"}""", "APNS_TEAM_ID" },
            { """{"ApnsTeamId":"SHORT"}""", "APNS_TEAM_ID" },
            { """{"ApnsKeyId":"KEY-000001"}""", "APNS_KEY_ID" },
            { """{"ApnsBundleId":"nodotsbundle"}""", "APNS_BUNDLE_ID" },
            { """{"ApnsBundleId":"com.example/evil"}""", "APNS_BUNDLE_ID" },
            { """{"ApnsAuthKey":null}""", "APNS_AUTH_KEY must be set" },
            { """{"ApnsAuthKey":"not a key at all, hunter2"}""", "APNS_AUTH_KEY must be an APNs auth key" },
            { JsonSerializer.Serialize(new { ApnsAuthKey = rsa }), "APNS_AUTH_KEY must be an APNs auth key" },
            { JsonSerializer.Serialize(new { ApnsAuthKey = p384 }), "APNS_AUTH_KEY must be an APNs auth key" },
            { """{"ApnsAuthKey":null,"ApnsAuthKeyFile":"/nope/AuthKey.p8"}""", "APNS_AUTH_KEY_FILE" },
        };
    }

    [Theory]
    [MemberData(nameof(BadSettings))]
    public void Sink_problems_name_the_setting_without_echoing_secrets(string overrides, string problem)
    {
        var o = JsonDocument.Parse(overrides).RootElement;
        string? V(string k, string? d) => o.TryGetProperty(k, out var v) ? v.GetString() : d;
        var s = Good with
        {
            ApnsTeamId = V("ApnsTeamId", Good.ApnsTeamId), ApnsKeyId = V("ApnsKeyId", Good.ApnsKeyId), ApnsBundleId = V("ApnsBundleId", Good.ApnsBundleId),
            ApnsAuthKey = V("ApnsAuthKey", Good.ApnsAuthKey), ApnsAuthKeyFile = V("ApnsAuthKeyFile", null),
        };
        var sink = N(s).Sinks().Single();
        Assert.Contains(problem, sink.Problem);
        Assert.DoesNotContain("PRIVATE KEY", sink.Problem);
        Assert.DoesNotContain("hunter2", sink.Problem);
        foreach (var value in new[] { s.ApnsTeamId, s.ApnsKeyId, s.ApnsBundleId }.OfType<string>())
            Assert.DoesNotContain(value, sink.Problem);
    }

    [Fact]
    public void Settings_read_apns_from_the_environment_and_a_key_file()
    {
        var file = Path.GetTempFileName();
        try
        {
            File.WriteAllText(file, Pem);
            var s = Settings.FromEnvironment(k => k switch
            {
                "APNS_TEAM_ID" => "ABCDE12345", "APNS_KEY_ID" => "KEY0000001", "APNS_BUNDLE_ID" => "com.example.blueboard", "APNS_AUTH_KEY_FILE" => file, _ => null,
            });
            Assert.Equal(Pem, s.ApnsAuthKey);
            Assert.Null(Apns.Problem(s));
            Assert.Equal("inline", Settings.FromEnvironment(k => k == "APNS_AUTH_KEY" ? "inline" : k == "APNS_AUTH_KEY_FILE" ? file : null).ApnsAuthKey);
        }
        finally { File.Delete(file); }
    }

    // ── device tokens ────────────────────────────────────────────────────────────────────────────
    [Theory]
    [InlineData(64, true)]
    [InlineData(400, true)]
    [InlineData(62, false)]
    [InlineData(65, false)]
    [InlineData(402, false)]
    public void Token_length_is_32_to_200_bytes_of_hex(int length, bool ok) =>
        Assert.Equal(ok, Apns.NormalizeToken(new string('a', length)) is not null);

    [Fact]
    public void Tokens_are_stored_lower_case_and_shown_by_suffix()
    {
        var t = "ABCDEF0123456789" + new string('0', 48);
        Assert.Equal(t.ToLowerInvariant(), Apns.NormalizeToken(t));
        Assert.Null(Apns.NormalizeToken(new string('g', 64)));
        Assert.Null(Apns.NormalizeToken(new string('a', 62) + "/."));
        Assert.Null(Apns.NormalizeToken(null));
        Assert.Equal("000000", Apns.Suffix(Apns.NormalizeToken(t)!));
    }

    [Theory]
    [InlineData("""{"token":"zz","environment":"production"}""", "token")]
    [InlineData("""{"token":"0000000000000000000000000000000000000000000000000000000000000000","environment":"staging"}""", "environment")]
    [InlineData("""{"environment":"production"}""", "token")]
    public void Device_input_is_validated_by_its_record(string json, string field) =>
        Assert.Contains(field, Assert.Throws<ContractException>(() => Contract.Read<PushDeviceInput>(JsonDocument.Parse(json).RootElement)).Message);

    [Theory]
    [InlineData("""{"token":"zz"}""", "token")]
    [InlineData("""{}""", "token")]
    public void Device_remove_input_is_validated_by_its_record(string json, string field) =>
        Assert.Contains(field, Assert.Throws<ContractException>(() => Contract.Read<PushDeviceRemoveInput>(JsonDocument.Parse(json).RootElement)).Message);

    // ── dead tokens ──────────────────────────────────────────────────────────────────────────────
    [Theory]
    [InlineData(410, "Unregistered", true)]
    [InlineData(410, null, true)]
    [InlineData(400, "BadDeviceToken", true)]
    [InlineData(400, "DeviceTokenNotForTopic", true)]
    [InlineData(400, "Unregistered", true)]
    [InlineData(400, "BadTopic", false)]
    [InlineData(400, "PayloadTooLarge", false)]
    [InlineData(403, "ExpiredProviderToken", false)]
    [InlineData(429, "TooManyRequests", false)]
    [InlineData(500, null, false)]
    public void Dead_token_decision(int status, string? reason, bool dead) => Assert.Equal(dead, Apns.IsDeadToken(status, reason));

    [Theory]
    [InlineData("""{"reason":"BadDeviceToken"}""", "BadDeviceToken")]
    [InlineData("""{"reason":"Unregistered","timestamp":1700000000000}""", "Unregistered")]
    [InlineData("""{"reason":"<script>"}""", null)]
    [InlineData("""{"reason":5}""", null)]
    [InlineData("not json", null)]
    [InlineData("", null)]
    public void Reason_is_read_only_when_it_is_a_short_word(string body, string? reason) => Assert.Equal(reason, Apns.ReasonOf(body));

    // ── the request ──────────────────────────────────────────────────────────────────────────────
    private sealed class Apple(HttpStatusCode status, string body = "") : HttpMessageHandler
    {
        public HttpRequestMessage? Got;
        public string? Body;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            Got = r;
            Body = await r.Content!.ReadAsStringAsync(ct);
            return new HttpResponseMessage(status) { Content = new StringContent(body) };
        }
    }

    private static string H(HttpRequestMessage r, string name) => r.Headers.GetValues(name).Single();

    [Fact]
    public async Task Request_goes_to_apple_over_http2_with_the_apns_headers()
    {
        var apple = new Apple(HttpStatusCode.OK);
        var token = new string('a', 64);
        var n = Notifier.ApnsFor(Approval("action.pending_approval"));
        var result = await new ApnsClient(new HttpClient(apple), Good, new ApnsTokenCache()).SendAsync(token, "production", Apns.PayloadJson(n), n, TestContext.Current.CancellationToken);
        Assert.Equal(ApnsOutcome.Sent, result.Outcome);
        var r = apple.Got!;
        Assert.Equal($"https://api.push.apple.com/3/device/{token}", r.RequestUri!.ToString());
        Assert.Equal(HttpVersion.Version20, r.Version);
        Assert.Equal(HttpVersionPolicy.RequestVersionExact, r.VersionPolicy);
        Assert.StartsWith("bearer ", H(r, "authorization"));
        Assert.Equal(3, H(r, "authorization")["bearer ".Length..].Split('.').Length);
        Assert.Equal("com.example.blueboard", H(r, "apns-topic"));
        Assert.Equal("alert", H(r, "apns-push-type"));
        Assert.Equal("10", H(r, "apns-priority"));
        Assert.InRange(long.Parse(H(r, "apns-expiration")), DateTimeOffset.UtcNow.AddHours(23).ToUnixTimeSeconds(), DateTimeOffset.UtcNow.AddHours(25).ToUnixTimeSeconds());
        Assert.Equal(n.ActionId.ToString(), H(r, "apns-collapse-id"));
        Assert.Equal(Apns.PayloadJson(n), apple.Body);

        var dev = new Apple(HttpStatusCode.OK);
        var m = Notifier.ApnsFor(Msg("incident", severity: "low"));
        await new ApnsClient(new HttpClient(dev), Good, new ApnsTokenCache()).SendAsync(token, "development", Apns.PayloadJson(m), m, TestContext.Current.CancellationToken);
        Assert.Equal("api.sandbox.push.apple.com", dev.Got!.RequestUri!.Host);
        Assert.Equal("5", H(dev.Got, "apns-priority"));
        Assert.False(dev.Got.Headers.Contains("apns-collapse-id"));
    }

    [Theory]
    [InlineData(HttpStatusCode.Gone, """{"reason":"Unregistered"}""", ApnsOutcome.DeadToken)]
    [InlineData(HttpStatusCode.BadRequest, """{"reason":"BadDeviceToken"}""", ApnsOutcome.DeadToken)]
    [InlineData(HttpStatusCode.BadRequest, """{"reason":"BadTopic"}""", ApnsOutcome.Failed)]
    [InlineData(HttpStatusCode.Forbidden, """{"reason":"InvalidProviderToken"}""", ApnsOutcome.Failed)]
    [InlineData(HttpStatusCode.Redirect, "", ApnsOutcome.Failed)]
    public async Task Responses_map_to_outcomes(HttpStatusCode status, string body, ApnsOutcome outcome)
    {
        var token = new string('b', 64);
        var n = Notifier.ApnsFor(Msg("mention"));
        var result = await new ApnsClient(new HttpClient(new Apple(status, body)), Good, new ApnsTokenCache()).SendAsync(token, "production", "{}", n, TestContext.Current.CancellationToken);
        Assert.Equal(outcome, result.Outcome);
        Assert.DoesNotContain(token, result.Error ?? "");
    }

    // ── settings document ────────────────────────────────────────────────────────────────────────
    [Fact]
    public void Apns_is_a_sink_setting_that_defaults_on()
    {
        Assert.Equal(["webhook", "teams", "mail", "ntfy", "apns"], NotificationRules.SinkKeys);
        Assert.True(NotificationRules.SinkOn(NotificationRules.BuiltIn, "apns"));
        var off = NotificationRules.Effective(NotificationRules.BuiltIn, NotificationRules.ValidatePatch(JsonDocument.Parse("""{"sinks":{"apns":false}}""").RootElement));
        Assert.False(NotificationRules.SinkOn(off, "apns"));
        Assert.True(off.Sinks.Ntfy);
        var direct = JsonSerializer.Deserialize<NotificationSinkToggles>("""{"webhook":true,"teams":false,"mail":true,"ntfy":false}""", Json.Options)!;
        Assert.True(direct.Apns); // stored before apns existed
    }
}

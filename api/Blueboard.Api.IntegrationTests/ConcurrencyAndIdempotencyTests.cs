using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Board;
using Blueboard.Api.Connectors;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Graph;
using Blueboard.Api.Http;
using Blueboard.Api.Ops;
using Blueboard.Api.Webhooks;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>
/// Concurrent board mutation invariants and duplicate webhook/event idempotency against real PostgreSQL:
/// optimistic concurrency on 1-approver / 2-approver / approve-vs-deny decisions, parallel claim/settle/reaction races,
/// duplicate Defender incident ingest and out-of-order updates, concurrent signed inbound webhook replay,
/// webhook delivery & follow-up deduplication, and APNs dead-token vs reassignment races.
/// </summary>
public sealed class ConcurrencyAndIdempotencyTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string InboundSecret = "concurrency-test-secret-0123456789abcdef";
    private const string Bundle = "com.example.blueboard";
    private static readonly string Pem = ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem();

    // ── Optimistic concurrency on Broker.DecideAsync ─────────────────────────────────────────────

    [DbFact]
    public async Task Concurrent_approvals_on_single_approval_action_execute_strictly_once()
    {
        var agent = await t.As("agent");
        var a1 = await t.As("analyst");
        var a2 = await t.As("analyst2");
        var broker = t.Broker;

        var action = await broker.RequestAsync(agent, new ActionRequest(
            "isolate_device",
            Json.Element(new { machine_id = TestBoard.Device, isolation_type = "Selective" }),
            "Concurrent 1-approver race test on ws-042 with confirmed C2 beacon.",
            TestBoard.IncidentGraphId), Ct);
        Assert.Equal("pending_approval", action.Status);

        var approvers = new[] { a1, a2, a1, a2, a1, a2 };
        var outcomes = await Task.WhenAll(approvers.Select(async p =>
        {
            try { return (Ok: true, Row: await broker.DecideAsync(p, action.Id, "approve", "go", Ct), Status: 200); }
            catch (BoardException ex) { return (Ok: false, Row: (ActionRow?)null, Status: ex.Status); }
        }));

        Assert.Equal(1, outcomes.Count(o => o.Ok));
        Assert.All(outcomes.Where(o => !o.Ok), o => Assert.Equal(409, o.Status));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from action_approvals where action_id = @id", ("id", action.Id)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from messages where type = 'action_result' and payload->>'action_id' = @id", ("id", action.Id.ToString())));
    }

    [DbFact]
    public async Task Concurrent_approvals_on_two_approver_action_require_two_distinct_people_and_execute_once()
    {
        var policy = new Policy { RequireTwoApprovers = ["isolate_device"] };
        var broker = new Broker(t.Db, t.Audit, t.Board, t.Ms, t.Settings, policy, t.System);
        var agent = await t.As("agent");
        var a1 = await t.As("analyst");
        var a2 = await t.As("analyst2");

        var action = await broker.RequestAsync(agent, new ActionRequest(
            "isolate_device",
            Json.Element(new { machine_id = TestBoard.Device, isolation_type = "Full" }),
            "Concurrent 2-approver race test requiring two distinct human approvers.",
            TestBoard.IncidentGraphId), Ct);
        Assert.Equal(2, action.ApprovalsRequired);

        // Two concurrent calls from each of the two approvers: each person can count at most once.
        var calls = new[] { a1, a1, a2, a2 };
        var outcomes = await Task.WhenAll(calls.Select(async p =>
        {
            try { return (Ok: true, Row: await broker.DecideAsync(p, action.Id, "approve", "checked", Ct), Status: 200); }
            catch (BoardException ex) { return (Ok: false, Row: (ActionRow?)null, Status: ex.Status); }
        }));

        Assert.Equal(2, outcomes.Count(o => o.Ok));
        Assert.All(outcomes.Where(o => !o.Ok), o => Assert.Equal(409, o.Status));
        Assert.Equal(2, await t.ScalarAsync("select count(*) from action_approvals where action_id = @id", ("id", action.Id)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from messages where type = 'action_result' and payload->>'action_id' = @id", ("id", action.Id.ToString())));

        var final = (await broker.GetAsync(action.Id, Ct))!;
        Assert.Equal("succeeded", final.Status);
    }

    [DbFact]
    public async Task Concurrent_approve_and_deny_race_commits_a_single_consistent_decision()
    {
        var agent = await t.As("agent");
        var a1 = await t.As("analyst");
        var a2 = await t.As("analyst2");
        var broker = t.Broker;

        var action = await broker.RequestAsync(agent, new ActionRequest(
            "revoke_sessions",
            Json.Element(new { user = "ana@contoso.com" }),
            "Concurrent approve vs deny race test on compromised user session.",
            TestBoard.IncidentGraphId), Ct);

        var tApprove = Task.Run(async () =>
        {
            try { await broker.DecideAsync(a1, action.Id, "approve", "approve", Ct); return (Decision: "approve", Status: 200); }
            catch (BoardException ex) { return (Decision: "approve", Status: ex.Status); }
        }, Ct);
        var tDeny = Task.Run(async () =>
        {
            try { await broker.DecideAsync(a2, action.Id, "deny", "false alarm", Ct); return (Decision: "deny", Status: 200); }
            catch (BoardException ex) { return (Decision: "deny", Status: ex.Status); }
        }, Ct);

        var results = await Task.WhenAll(tApprove, tDeny);
        Assert.Equal(1, results.Count(r => r.Status == 200));
        Assert.Equal(1, results.Count(r => r.Status == 409));

        var winner = results.Single(r => r.Status == 200).Decision;
        var final = (await broker.GetAsync(action.Id, Ct))!;
        if (winner == "deny")
        {
            Assert.Equal("denied", final.Status);
            Assert.Equal(0, await t.ScalarAsync("select count(*) from messages where type = 'action_result' and payload->>'action_id' = @id", ("id", action.Id.ToString())));
        }
        else
        {
            Assert.Equal("succeeded", final.Status);
            Assert.Equal(1, await t.ScalarAsync("select count(*) from messages where type = 'action_result' and payload->>'action_id' = @id", ("id", action.Id.ToString())));
        }
    }

    // ── Concurrent board mutations: claims, settle, and reaction caps ────────────────────────────

    [DbFact]
    public async Task Concurrent_claim_and_settle_races_leave_consistent_ownership()
    {
        var reader = await t.As("reader");
        var agent = await t.As("agent");
        var agent2 = await t.As("agent2");
        var analyst = await t.As("analyst");
        var q = await t.Board.PostAsync(reader, new PostInput("triage", "Who takes this alert?", "question"), ct: Ct);

        // 6 concurrent claim attempts across 3 principals -> only one distinct owner wins.
        var claimers = new[] { agent, agent2, analyst, agent2, analyst, agent };
        var realClaims = await Task.WhenAll(claimers.Select(async p =>
        {
            try { await t.Board.ClaimAsync(p, q.Id, 120, Ct); return (Owner: p.Handle, Ok: true, Status: 200); }
            catch (BoardException ex) { return (Owner: p.Handle, Ok: false, Status: ex.Status); }
        }));
        var winners = realClaims.Where(r => r.Ok).Select(r => r.Owner).Distinct().ToArray();
        Assert.Single(winners);
        Assert.All(realClaims.Where(r => !r.Ok), r => Assert.Equal(409, r.Status));

        // Holder racing Settle("done") vs Settle("release"): strictly one wins, the other gets 409.
        var holder = await t.As(winners[0]);
        var settleResults = await Task.WhenAll(
            Task.Run(async () => { try { await t.Board.SettleClaimAsync(holder, q.Id, "done", Ct); return (Op: "done", Status: 200); } catch (BoardException ex) { return (Op: "done", Status: ex.Status); } }, Ct),
            Task.Run(async () => { try { await t.Board.SettleClaimAsync(holder, q.Id, "release", Ct); return (Op: "release", Status: 200); } catch (BoardException ex) { return (Op: "release", Status: ex.Status); } }, Ct));
        Assert.Equal(1, settleResults.Count(r => r.Status == 200));
        Assert.Equal(1, settleResults.Count(r => r.Status == 409));

        var after = (await t.Board.GetAsync(q.Id, Ct))!;
        var expectedState = settleResults.Single(r => r.Status == 200).Op == "done" ? "done" : "open";
        Assert.Equal(expectedState, after.ClaimState);
    }

    [DbFact]
    public async Task Concurrent_distinct_reactions_enforce_twenty_emoji_cap_and_duplicate_adds_are_idempotent()
    {
        var analyst = await t.As("analyst");
        var msg = await t.Board.PostAsync(analyst, new PostInput("general", "Reaction cap race test"), ct: Ct);

        // 25 distinct emoji added concurrently -> strictly capped at 20.
        string[] emojis =
        [
            "👍", "👎", "🔥", "🎉", "🚀", "👀", "✅", "❌", "⚠️", "🔒",
            "🛡️", "🔍", "📌", "💡", "⚡", "🎯", "🧠", "🧪", "🧰", "📊",
            "📝", "🔔", "🏁", "🧭", "💎",
        ];
        var results = await Task.WhenAll(emojis.Select(async e =>
        {
            try { await t.Board.ReactAsync(analyst, msg.Id, e, remove: false, Ct); return 200; }
            catch (BoardException ex) { return ex.Status; }
        }));

        Assert.Equal(Emoji.MaxPerMessage, results.Count(s => s == 200));
        Assert.Equal(emojis.Length - Emoji.MaxPerMessage, results.Count(s => s == 400));
        Assert.Equal(Emoji.MaxPerMessage, await t.ScalarAsync("select count(distinct emoji) from message_reactions where message_id = @m", ("m", msg.Id)));

        // Concurrent idempotent duplicate adds of an already-present emoji all succeed and keep count = 1.
        var existingEmoji = (await t.Board.GetAsync(msg.Id, Ct))!.Reactions![0].Emoji;
        await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => t.Board.ReactAsync(analyst, msg.Id, existingEmoji, remove: false, Ct)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from message_reactions where message_id = @m and emoji = @e and principal_id = @p",
            ("m", msg.Id), ("e", existingEmoji), ("p", analyst.Id)));
    }

    // ── Duplicate webhooks & event idempotency ───────────────────────────────────────────────────

    [DbFact]
    public async Task Concurrent_duplicate_incident_ingest_creates_one_incident_and_rejects_stale_updates()
    {
        var graphId = "884422";
        var now = DateTimeOffset.UtcNow;
        var fresh = JsonSerializer.SerializeToElement(new Dictionary<string, object>
        {
            ["id"] = graphId,
            ["displayName"] = "Concurrent ingest test incident",
            ["severity"] = "high",
            ["status"] = "active",
            ["createdDateTime"] = now.AddMinutes(-10),
            ["lastUpdateDateTime"] = now,
            ["alerts"] = Array.Empty<object>(),
        });

        var outcomes = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => t.Ingest.UpsertAsync(fresh, Ct)));
        Assert.Equal(1, outcomes.Count(o => o == UpsertOutcome.Created));
        Assert.Equal(7, outcomes.Count(o => o == UpsertOutcome.Unchanged));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from incidents where graph_id = @g", ("g", graphId)));
        Assert.Equal(1, await t.ScalarAsync("""
            select count(*) from messages m join incidents i on i.id = m.incident_id
            where i.graph_id = @g and m.type = 'incident' and m.parent_id is null
            """, ("g", graphId)));

        // Out-of-order stale payload (older lastUpdateDateTime) must be ignored and never downgrade severity.
        var stale = JsonSerializer.SerializeToElement(new Dictionary<string, object>
        {
            ["id"] = graphId,
            ["displayName"] = "Stale payload",
            ["severity"] = "low",
            ["status"] = "resolved",
            ["createdDateTime"] = now.AddMinutes(-10),
            ["lastUpdateDateTime"] = now.AddMinutes(-5),
            ["alerts"] = Array.Empty<object>(),
        });
        Assert.Equal(UpsertOutcome.Unchanged, await t.Ingest.UpsertAsync(stale, Ct));
        await using var check = t.Db.Command("select severity, status from incidents where graph_id = @g").With("g", graphId);
        await using var r = await check.ExecuteReaderAsync(Ct);
        await r.ReadAsync(Ct);
        Assert.Equal("high", r.GetString(0));
        Assert.Equal("active", r.GetString(1));
    }

    private sealed class FakeServiceNow : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"result":{"sys_id":"deadbeef000000000000000000000001","number":"INC0077777"}}""", Encoding.UTF8, "application/json"),
            });
    }

    [DbFact]
    public async Task Concurrent_signed_inbound_webhooks_with_same_nonce_accept_strictly_once()
    {
        var connectors = new ConnectorSettings
        {
            ServiceNow = new ServiceNowSettings { InstanceUrl = "http://sn.test", WebhookSecret = InboundSecret },
            Mocked = true,
        };
        var settings = t.Settings with { Connectors = connectors };
        var hub = new ConnectorHub(t.Db, t.Audit, t.Board, t.System, settings, new Policy(), t.Runner,
            null, [new ServiceNowClient(connectors.ServiceNow, new HttpClient(new FakeServiceNow()), mocked: true)]);

        var analyst = await t.As("analyst");
        await hub.CreateTicketAsync(analyst, TestBoard.IncidentGraphId, "servicenow", Ct);

        var body = JsonSerializer.Serialize(new { type = "comment", ticket = "INC0077777", author = "On-call", comment = "Duplicate webhook burst" });
        var nonce = $"burst-{Guid.NewGuid():N}";
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var headers = new Dictionary<string, string>
        {
            ["x-blueboard-timestamp"] = ts.ToString(),
            ["x-blueboard-nonce"] = nonce,
            ["x-blueboard-signature"] = TicketSignature.Sign(InboundSecret, ts, nonce, body),
        };

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => hub.InboundAsync("servicenow", headers, body, Ct)));

        Assert.Equal(1, results.Count(r => r.Status == 200));
        Assert.Equal(7, results.Count(r => r.Status == 409));
        Assert.Equal(7, await t.ScalarAsync("select count(*) from audit_log where event = 'connector.inbound_replay' and detail->>'nonce' = @n", ("n", nonce)));
    }

    [DbFact]
    public async Task Concurrent_webhook_enqueue_and_followup_firing_produce_zero_duplicates()
    {
        var key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var settings = t.Settings with { WebhookSigningKey = key, WebhookAllowedHosts = ["agent.example.com"] };
        var webhooks = new WebhookService(t.Db, t.Audit, t.Board, t.System, settings, new HttpClient(),
            (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));

        // Advance cursor to current head before subscribing.
        await webhooks.EnqueueAsync(Ct);

        var agent = await t.As("agent");
        var analyst = await t.As("analyst");
        var sub = await webhooks.SubscribeAsync(agent, new SubscribeInput("https://agent.example.com/hook", ["mention"], "triage"), Ct);

        var mention = await t.Board.PostAsync(analyst, new PostInput("triage", "Hey @agent please review"), ct: Ct);

        // Concurrent EnqueueAsync runs must produce strictly 1 delivery for this mention.
        await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => webhooks.EnqueueAsync(Ct)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from webhook_deliveries where subscription_id = @s and message_id = @m and event = 'mention'",
            ("s", sub.Id), ("m", mention.Id)));

        // Due follow-up raced across 6 concurrent FireDueFollowupsAsync calls -> fires strictly once.
        var followup = await webhooks.ScheduleFollowupAsync(agent, new FollowupInput(mention.Id, "check back", 1), Ct);
        await using (var due = t.Db.Command("update followups set due_at = now() - interval '1 minute' where id = @id").With("id", followup.Id))
            await due.ExecuteNonQueryAsync(Ct);
        var firedCounts = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => webhooks.FireDueFollowupsAsync(Ct)));
        Assert.Equal(1, firedCounts.Sum());
        Assert.Equal(1, await t.ScalarAsync("select count(*) from messages where payload->>'followup_id' = @id", ("id", followup.Id.ToString())));
    }

    // ── APNs body unregister, reassignment audit, and dead-token race ────────────────────────────

    private sealed class RacingApple(Func<string, Task> onSend) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var token = request.RequestUri!.AbsolutePath.Split('/')[^1];
            await onSend(token);
            return new HttpResponseMessage(HttpStatusCode.Gone) { Content = new StringContent("""{"reason":"Unregistered"}""") };
        }
    }

    [DbFact]
    public async Task Apns_dead_token_response_never_deletes_device_reassigned_mid_flight_and_body_unregister_works()
    {
        await t.Db.Command("delete from push_devices").ExecuteNonQueryAsync(Ct);
        var settings = t.Settings with { ApnsTeamId = "ABCDE12345", ApnsKeyId = "KEY0000001", ApnsBundleId = Bundle, ApnsAuthKey = Pem };
        var devices = new PushDevices(t.Db, t.Audit, settings);
        var api = new DevicesApi(new Endpoint(A1.Build(t, new Policy()).Auth, NullLogger<Endpoint>.Instance), devices);

        var tok = new string('7', 64);
        var reader = await t.As("reader");
        var analyst2 = await t.As("analyst2");

        // Reader registers the device.
        await devices.RegisterAsync(reader, new PushDeviceInput(tok, "production", Bundle), Ct);

        // While APNs push to reader is in flight (and about to answer 410 Unregistered), analyst2 takes over the phone.
        var racingApple = new RacingApple(async _ =>
        {
            await devices.RegisterAsync(analyst2, new PushDeviceInput(tok, "production", Bundle), Ct);
        });
        var notifier = new Notifier(new HttpClient(), t.Db, t.Audit, t.Ms, settings,
            apns: new ApnsClient(new HttpClient(racingApple), settings, new ApnsTokenCache()));

        await notifier.SendSampleAsync(reader, "question", Ct);

        // Analyst2's newly registered device row MUST still exist (reader's stale 410 must not delete analyst2's row!).
        Assert.Equal(1, await t.ScalarAsync("select count(*) from push_devices where token = @t and principal_id = @p", ("t", tok), ("p", analyst2.Id)));

        // Reassignment was audited for the previous owner without exposing the raw token.
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'push.device_reassigned' and subject = 'reader' and detail->>'new_owner' = 'analyst2'"));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from audit_log where event = 'push.device_reassigned' and strpos(detail::text, @t) > 0", ("t", tok)));

        // POST /api/devices/unregister removes via JSON body (Strix Rec 4), refuses agents, and leaves other owners untouched.
        Assert.Equal(403, A1.Read(await api.Unregister(A1.Request("agent", "POST", new { token = tok }))).Status);
        Assert.Equal(204, A1.Read(await api.Unregister(A1.Request("reader", "POST", new { token = tok }))).Status);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", tok)));
        Assert.Equal(204, A1.Read(await api.Unregister(A1.Request("analyst2", "POST", new { token = tok }))).Status);
        Assert.Equal(0, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", tok)));

        // Concurrent registration of the same brand-new token by two people serializes cleanly and always emits push.device_reassigned.
        var raceTok = new string('8', 64);
        await Task.WhenAll(
            devices.RegisterAsync(reader, new PushDeviceInput(raceTok, "production", Bundle), Ct),
            devices.RegisterAsync(analyst2, new PushDeviceInput(raceTok, "production", Bundle), Ct));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", raceTok)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'push.device_reassigned' and detail->>'token_suffix' = '888888'"));
    }
}

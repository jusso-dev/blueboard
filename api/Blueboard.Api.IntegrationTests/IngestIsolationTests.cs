using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Graph;
using Blueboard.Api.Ops;
using Blueboard.Contracts;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>The ingest poll: one incident the board can't store never stops or hides the others, and none is skipped.</summary>
public sealed class IngestIsolationTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Graph's incident list: honours the $filter lower bound, order and page size, and serves one incident by id.</summary>
    private sealed class FakeGraph : HttpMessageHandler
    {
        public readonly List<JsonNode> Incidents = [];
        public string? LastFilter;
        /// <summary>Ids Graph answers 500 for when asked for one by one.</summary>
        public readonly HashSet<string> Refused = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var path = req.RequestUri!.AbsolutePath;
            object? body;
            if (Refused.Any(id => path.EndsWith("/" + id, StringComparison.Ordinal)))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("{}", Encoding.UTF8, "application/json") });
            if (path == "/v1.0/security/incidents")
            {
                var q = System.Web.HttpUtility.ParseQueryString(req.RequestUri.Query);
                LastFilter = q["$filter"]!;
                var parts = LastFilter.Split(' ');
                var from = DateTimeOffset.Parse(parts[2]);
                var skip = int.Parse(q["$skip"] ?? "0");
                var hits = Incidents.Where(i => parts[1] == "ge" ? At(i) >= from : At(i) > from).OrderBy(At).ToList();
                body = new Dictionary<string, object?>
                {
                    ["value"] = hits.Skip(skip).Take(50),
                    ["@odata.nextLink"] = hits.Count > skip + 50 ? $"http://graph.test/v1.0/security/incidents?$filter={Uri.EscapeDataString(LastFilter)}&$skip={skip + 50}" : null,
                };
            }
            else body = Incidents.FirstOrDefault(i => path.EndsWith("/" + i["id"]!.GetValue<string>(), StringComparison.Ordinal));
            return Task.FromResult(new HttpResponseMessage(body is null ? HttpStatusCode.NotFound : HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(body ?? new { error = new { message = "gone" } }), Encoding.UTF8, "application/json"),
            });
        }
        private static DateTimeOffset At(JsonNode i) => DateTimeOffset.Parse(i["lastUpdateDateTime"]!.GetValue<string>());
    }

    private static JsonNode Incident(string id, DateTimeOffset at, params object[] evidence)
    {
        var n = JsonNode.Parse(TestBoard.SampleIncident(id).GetRawText())!;
        n["lastUpdateDateTime"] = at.UtcDateTime.ToString("O");
        if (evidence.Length > 0) n["alerts"]![0]!["evidence"] = JsonSerializer.SerializeToNode(evidence);
        return n;
    }

    private static Dictionary<string, object> Email(int i) => new()
    {
        ["@odata.type"] = "#microsoft.graph.security.analyzedMessageEvidence", ["networkMessageId"] = $"3f2504e0-4f89-11d3-9a0c-{i:000000000000}",
        ["recipientEmailAddress"] = $"firstname.lastname{i}@contoso.com", ["subject"] = "Overdue invoice 48213 - action required today",
        ["p1Sender"] = new Dictionary<string, object> { ["emailAddress"] = "billing@evil.example" },
    };

    /// <summary>Evidence of a type the board can't read: a stand-in for any one incident that is refused.</summary>
    private static JsonNode Unstorable(string id, DateTimeOffset at)
    {
        var n = Incident(id, at);
        n["alerts"]![0]!["mitreTechniques"] = new JsonArray(JsonValue.Create(7)); // not a string: the evidence can't be read
        return n;
    }

    private Ingest New(FakeGraph g) => new(t.Db, t.Board, new MsClient(new HttpClient(g), origins: new MsOrigins("http://graph.test", "http://mde.test", Mocked: true)), t.System, t.Settings, t.Runner);

    private async Task StartAsync(DateTimeOffset cursor)
    {
        await t.Db.Command("delete from kv_state where key like 'ingest.%'").ExecuteNonQueryAsync(Ct);
        await new KvState(t.Db).SetAsync(KvState.IngestCursor, cursor.UtcDateTime.ToString("O"), Ct);
    }

    private Task<long> Stored(string id) => t.ScalarAsync("select count(*) from incidents where graph_id = @g", ("g", id));

    [DbFact]
    public async Task An_incident_with_hundreds_of_entities_is_stored_in_full_and_posted_with_a_capped_payload()
    {
        var at = DateTimeOffset.UtcNow;
        await StartAsync(at.AddHours(-1));
        var g = new FakeGraph();
        g.Incidents.Add(Incident("81001", at.AddMinutes(-20), Enumerable.Range(0, 900).Select(i => (object)Email(i)).ToArray()));
        g.Incidents.Add(Incident("81002", at.AddMinutes(-10)));

        var r = await New(g).RunOnceAsync(Ct);
        Assert.Equal((2, 0), (r.Created, r.Failed!.Count));
        Assert.Equal(900, await t.ScalarAsync("select jsonb_array_length(data->'alerts'->0->'evidence') from incidents where graph_id = '81001'"));
        var id = (await t.Board.ResolveIncidentAsync("81001", Ct))!.Value;
        var root = (await t.Board.ReadFeedAsync(new FeedQuery(Incident: id.ToString(), Limit: 50), Ct)).Messages.Single(m => m.Type == "incident");
        Assert.True(root.Payload!.Value.GetRawText().Length < Payloads.MaxPayloadBytes);
        var entities = root.Payload.Value.GetProperty("entities");
        var shown = entities.GetProperty("emails").GetArrayLength();
        Assert.InRange(shown, 1, 899);
        Assert.Equal(900 - shown, entities.GetProperty("entities_omitted").GetProperty("emails").GetInt32());
    }

    [DbFact]
    public async Task Nul_characters_in_evidence_are_removed_and_the_incident_is_stored()
    {
        var at = DateTimeOffset.UtcNow;
        await StartAsync(at.AddHours(-1));
        var g = new FakeGraph();
        g.Incidents.Add(Incident("81010", at.AddMinutes(-10), new Dictionary<string, object> { ["@odata.type"] = "#microsoft.graph.security.registryValueEvidence", ["registryValue"] = "one\0two\0" }));
        Assert.Equal(1, (await New(g).RunOnceAsync(Ct)).Created);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from incidents where graph_id = '81010' and data->'alerts'->0->'evidence'->0->>'registryValue' = 'onetwo'"));
    }

    [DbFact]
    public async Task A_bad_incident_is_reported_and_retried_while_the_others_carry_on()
    {
        var at = DateTimeOffset.UtcNow;
        await StartAsync(at.AddHours(-1));
        var g = new FakeGraph();
        g.Incidents.Add(Unstorable("81020", at.AddMinutes(-30)));
        g.Incidents.Add(Incident("81021", at.AddMinutes(-10)));

        var r = await New(g).RunOnceAsync(Ct);
        Assert.Equal(1, r.Created);
        Assert.Equal("81020", Assert.Single(r.Failed!).GraphId);
        Assert.Equal((0L, 1L), (await Stored("81020"), await Stored("81021")));

        // It shows where ingest errors show, and stays there while it isn't on the board.
        await new KvState(t.Db).SetAsync(KvState.IngestLastSuccess, new Setup.IngestRun(DateTimeOffset.UtcNow, r.Fetched), Ct);
        var setup = new Setup(t.Db, t.Settings with { IngestEnabled = true }, new Actions.Policy(), t.Ms, new Notifier(new HttpClient(), t.Db, t.Audit, t.Ms, t.Settings));
        var check = (await setup.RunAsync(Ct)).Checks.Single(c => c.Id == "ingest");
        Assert.Equal(CheckStatus.Failed, check.Status);
        Assert.Contains("81020", check.Detail);

        // Nothing new in the feed: it is asked for by id once its backoff is over, and forgotten once stored.
        await New(g).RunOnceAsync(Ct);
        Assert.Equal(0, await Stored("81020"));
        g.Incidents[0]["alerts"]![0]!["mitreTechniques"] = new JsonArray("T1059");
        await t.Db.Command("update kv_state set value = jsonb_set(value, '{0,next_attempt_at}', to_jsonb(now() - interval '1 minute')) where key = @k").With("k", Ingest.FailedKey).ExecuteNonQueryAsync(Ct);
        await New(g).RunOnceAsync(Ct);
        Assert.Equal(1, await Stored("81020"));
        Assert.Equal(0, await t.ScalarAsync("select jsonb_array_length(value) from kv_state where key = @k", ("k", Ingest.FailedKey)));
    }

    [DbFact]
    public async Task A_cancelled_or_transient_failure_stops_the_run_and_keeps_the_cursor()
    {
        var at = DateTimeOffset.UtcNow;
        await StartAsync(at.AddHours(-1));
        var before = await new KvState(t.Db).GetAsync<string>(KvState.IngestCursor, Ct);
        var g = new FakeGraph();
        g.Incidents.Add(Incident("81030", at.AddMinutes(-10)));
        // The feed lock is held elsewhere until the statement times out: the database's trouble, not the incident's.
        await using var other = await t.Db.OpenAsync(Ct);
        await using (var hold = new Npgsql.NpgsqlCommand("select pg_advisory_lock(@k)", other).With("k", BoardService.FeedLock)) await hold.ExecuteNonQueryAsync(Ct);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
            cts.CancelAfter(TimeSpan.FromSeconds(3));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => New(g).RunOnceAsync(cts.Token));
        }
        finally
        {
            await using var free = new Npgsql.NpgsqlCommand("select pg_advisory_unlock(@k)", other).With("k", BoardService.FeedLock);
            await free.ExecuteNonQueryAsync(Ct);
        }
        Assert.Equal(before, await new KvState(t.Db).GetAsync<string>(KvState.IngestCursor, Ct));
        Assert.Null(await new KvState(t.Db).GetAsync<List<IngestFailure>>(Ingest.FailedKey, Ct));
        Assert.Equal(1, (await New(g).RunOnceAsync(Ct)).Created);
    }

    [Theory]
    [InlineData("22P05", true)]  // unsupported Unicode in jsonb
    [InlineData("54000", true)]  // too large for an index or tsvector
    [InlineData("40001", false)] // serialization failure
    [InlineData("55P03", false)] // lock not available
    [InlineData("57P01", false)] // admin shutdown
    [InlineData("53300", false)] // too many connections
    public void Only_the_incidents_own_data_counts_as_its_failure(string sqlState, bool data) =>
        Assert.Equal(data, Ingest.IsDataError(new Npgsql.PostgresException("x", "ERROR", "ERROR", sqlState)));

    [DbFact]
    public async Task Incidents_that_share_the_cursors_timestamp_or_show_up_late_are_not_skipped()
    {
        var at = DateTimeOffset.UtcNow.AddMinutes(-10);
        await StartAsync(at.AddHours(-1));
        var g = new FakeGraph();
        g.Incidents.Add(Incident("81040", at));
        await New(g).RunOnceAsync(Ct);
        g.Incidents.Add(Incident("81041", at));                 // same timestamp as the cursor
        g.Incidents.Add(Incident("81042", at.AddMinutes(-2)));  // older, but Graph only shows it now
        var r = await New(g).RunOnceAsync(Ct);
        Assert.Equal(2, r.Created);
        // The overlap costs nothing once they are stored: not fetched into the board again, no repeated posts.
        r = await New(g).RunOnceAsync(Ct);
        Assert.Equal((0, 0, 0, 0), (r.Fetched, r.Created, r.Updated, r.Unchanged));
    }

    [DbFact]
    public async Task A_burst_inside_the_overlap_window_still_moves_on()
    {
        var at = DateTimeOffset.UtcNow.AddMinutes(-20);
        await StartAsync(at.AddHours(-1));
        var g = new FakeGraph();
        for (var i = 0; i < 620; i++) g.Incidents.Add(Incident((82000 + i).ToString(), at.AddMilliseconds(i)));
        await New(g).RunOnceAsync(Ct);
        await New(g).RunOnceAsync(Ct);
        Assert.Equal(620, await t.ScalarAsync("select count(*) from incidents where graph_id like '82___'"));
    }

    [DbFact]
    public async Task Incidents_graph_keeps_refusing_do_not_take_every_retry_place()
    {
        await StartAsync(DateTimeOffset.UtcNow.AddMinutes(-1));
        var g = new FakeGraph();
        var old = DateTimeOffset.UtcNow.AddHours(-3);
        IngestFailure Waiting(string id, int minutesAgo) => new(id, old, "refused", 1, old, DateTimeOffset.UtcNow.AddMinutes(-minutesAgo));
        for (var i = 0; i < 5; i++) g.Refused.Add($"9950{i}");
        g.Incidents.Add(Incident("99510", old));
        await new KvState(t.Db).SetAsync(Ingest.FailedKey, g.Refused.Select(id => Waiting(id, 30)).Append(Waiting("99510", 5)).ToList(), Ct);
        await New(g).RunOnceAsync(Ct); // the five refused ones are the oldest
        await New(g).RunOnceAsync(Ct);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from incidents where graph_id = '99510'"));
        Assert.Equal(5, (await new KvState(t.Db).GetAsync<List<IngestFailure>>(Ingest.FailedKey, Ct))!.Count(f => f.Attempts == 2 && f.NextAttemptAt > DateTimeOffset.UtcNow));
    }

    [DbFact]
    public async Task Verdict_feedback_missed_by_a_crash_after_the_commit_is_recorded_next_run()
    {
        var at = DateTimeOffset.UtcNow;
        await StartAsync(at.AddMinutes(-2));
        var g = new FakeGraph();
        await New(g).UpsertAsync(JsonSerializer.SerializeToElement(Incident("99520", at.AddMinutes(-1))), Ct);
        var verdict = await t.Board.PostAsync(await t.As("agent"), new PostInput("incidents", "Malicious.", "verdict", A1.El(new { classification = "truePositive", confidence = 0.9 }), Incident: "99520"), ct: Ct);
        var resolved = Incident("99520", at.AddMinutes(1));
        (resolved["status"], resolved["classification"]) = ("resolved", "falsePositive");
        g.Incidents.Add(resolved);
        await New(g).UpsertAsync(JsonSerializer.SerializeToElement(resolved), Ct); // no feedback service: stored, then "crashed"
        Task<long> Recorded() => t.ScalarAsync("select count(*) from agent_feedback where message_id = @m and verdict = 'incorrect'", ("m", verdict.Id));
        Assert.Equal(0, await Recorded());
        var ms = new MsClient(new HttpClient(g), origins: new MsOrigins("http://graph.test", "http://mde.test", Mocked: true));
        var ingest = new Ingest(t.Db, t.Board, ms, t.System, t.Settings, t.Runner, new Blueboard.Api.Agents.AgentFeedback(t.Db, t.Audit));
        Assert.Equal(1, (await ingest.RunOnceAsync(Ct)).Fetched);
        Assert.Equal(1, await Recorded());
        Assert.Equal(0, (await ingest.RunOnceAsync(Ct)).Fetched); // and it is finished with
    }
}

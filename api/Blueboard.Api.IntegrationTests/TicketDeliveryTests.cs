using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Blueboard.Api.Actions;
using Blueboard.Api.Board;
using Blueboard.Api.Connectors;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Contracts;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>Tickets and their updates arrive once: no duplicate when an answer is lost, nothing dropped in an outage.</summary>
public sealed class TicketDeliveryTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Ticket(string id, string incident)
    {
        public string Id = id, Incident = incident;
        public List<string> Notes = [];
        public bool Done;
    }

    /// <summary>ServiceNow and Jira in memory. Lose* does the work, then drops the answer; Down answers 503 to everything.</summary>
    private sealed class Vendor : HttpMessageHandler
    {
        public readonly List<Ticket> Tickets = [];
        public bool LoseCreate, LoseWrite, SearchFails, Down, TransitionInvalid;
        public int Transitions;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            if (Down) return Answer(HttpStatusCode.ServiceUnavailable, new { errorMessages = new[] { "down" } });
            var path = req.RequestUri!.AbsolutePath;
            var query = Uri.UnescapeDataString(req.RequestUri.Query);
            var body = req.Content is null ? null : JsonNode.Parse(await req.Content.ReadAsStringAsync(ct));
            var get = req.Method == HttpMethod.Get;
            if (path is "/api/now/table/incident" or "/rest/api/3/search/jql" or "/rest/api/3/issue")
            {
                var jira = path.StartsWith("/rest", StringComparison.Ordinal);
                if (get)
                {
                    if (SearchFails) return Answer(HttpStatusCode.InternalServerError, new { });
                    var hits = Tickets.Where(x => query.Contains(x.Incident, StringComparison.Ordinal)).Take(1);
                    return jira ? Answer(HttpStatusCode.OK, new { issues = hits.Select(x => new { id = x.Id, key = "SOC-" + x.Id }) })
                        : Answer(HttpStatusCode.OK, new { result = hits.Select(x => new { sys_id = x.Id, number = "INC" + x.Id, correlation_id = x.Incident }) });
                }
                var incident = jira ? body!["fields"]!["labels"]!.AsArray().Select(l => l!.GetValue<string>()).Single(l => l.StartsWith("blueboard-", StringComparison.Ordinal))["blueboard-".Length..]
                    : body!["correlation_id"]!.GetValue<string>();
                var made = new Ticket((1000 + Tickets.Count).ToString(), incident);
                Tickets.Add(made);
                if (LoseCreate) throw new HttpRequestException("connection reset");
                return jira ? Answer(HttpStatusCode.Created, new { id = made.Id, key = "SOC-" + made.Id }) : Answer(HttpStatusCode.Created, new { result = new { sys_id = made.Id, number = "INC" + made.Id } });
            }
            var seg = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            var ticket = Tickets.FirstOrDefault(x => seg.Contains(x.Id));
            if (ticket is null) return Answer(HttpStatusCode.NotFound, new { errorMessages = new[] { "Issue does not exist" } });
            object result;
            if (path.EndsWith("/comment", StringComparison.Ordinal))
            {
                if (get) return Answer(HttpStatusCode.OK, new
                {
                    total = ticket.Notes.Count,
                    comments = Enumerable.Reverse(ticket.Notes).Skip(int.Parse(System.Web.HttpUtility.ParseQueryString(req.RequestUri.Query)["startAt"] ?? "0")).Take(100).Select(n => new { body = JiraClient.Adf(n) }),
                });
                ticket.Notes.Add(JiraClient.TextOf(JsonSerializer.SerializeToElement(body!["body"]))!);
                result = new { id = "1" };
            }
            else if (path.EndsWith("/transitions", StringComparison.Ordinal))
            {
                Transitions++;
                if (TransitionInvalid) return Answer(HttpStatusCode.BadRequest, new { errorMessages = new[] { "transition is not valid" } });
                ticket.Done = true;
                result = new { };
            }
            else if (path.StartsWith("/rest", StringComparison.Ordinal))
                return Answer(HttpStatusCode.OK, new { fields = new { status = new { statusCategory = new { key = ticket.Done ? "done" : "new" } } } });
            else
            {
                if (get) return Answer(HttpStatusCode.OK, new { result = new { work_notes = string.Join("\n\n", ticket.Notes) } });
                ticket.Notes.Add(body!["work_notes"]!.GetValue<string>());
                result = new { result = new { sys_id = ticket.Id } };
            }
            if (LoseWrite) throw new HttpRequestException("connection reset");
            return Answer(HttpStatusCode.OK, result);
        }

        private static HttpResponseMessage Answer(HttpStatusCode s, object o) => new(s) { Content = new StringContent(JsonSerializer.Serialize(o), Encoding.UTF8, "application/json") };
    }

    private async Task<(ConnectorHub Hub, Vendor V, Guid Incident)> StartAsync(string system, string graphId, string minSeverity = "high", bool transition = true)
    {
        await t.Db.Command("delete from kv_state where key like 'connectors.%'").ExecuteNonQueryAsync(Ct);
        await t.Db.Command("delete from ticket_links").ExecuteNonQueryAsync(Ct);
        await t.Db.Command("update incidents set severity = 'low'").ExecuteNonQueryAsync(Ct);
        await t.Ingest.UpsertAsync(TestBoard.SampleIncident(graphId), Ct);
        var v = new Vendor();
        var c = new ConnectorSettings
        {
            ServiceNow = system == "servicenow" ? new ServiceNowSettings { InstanceUrl = "http://sn.test" } : new(),
            Jira = system == "jira" ? new JiraSettings { BaseUrl = "http://jira.test", ProjectKey = "SOC", ResolveTransitionId = transition ? "31" : null } : new(),
            Tickets = new TicketRules { MinSeverity = minSeverity }, Mocked = true,
        };
        ITicketClient client = system == "jira" ? new JiraClient(c.Jira, new HttpClient(v), mocked: true) : new ServiceNowClient(c.ServiceNow, new HttpClient(v), mocked: true);
        var hub = new ConnectorHub(t.Db, t.Audit, t.Board, t.System, t.Settings with { Connectors = c }, new Policy(), null, null, [client]);
        return (hub, v, (await t.Board.ResolveIncidentAsync(graphId, Ct))!.Value);
    }

    /// <summary>Everything waiting for a retry is due now.</summary>
    private Task RetryNowAsync() => t.Db.Command("""
        update kv_state set value = (select coalesce(jsonb_agg(x - 'next_at' order by n), '[]') from jsonb_array_elements(value) with ordinality e(x, n)) where key = @k
        """).With("k", ConnectorHub.OutboxKey).ExecuteNonQueryAsync(Ct);

    private Task<long> Waiting() => t.ScalarAsync("select coalesce((select jsonb_array_length(value) from kv_state where key = @k), 0)", ("k", ConnectorHub.OutboxKey));

    private async Task<Message> VerdictAsync(string graphId) => await t.Board.PostAsync(await t.As("agent"),
        new PostInput("triage", "Looks real", "verdict", A1.El(new { classification = "truePositive", confidence = 0.9 }), null, graphId), ct: Ct);

    [DbTheory]
    [InlineData("servicenow", "83001")]
    [InlineData("jira", "83002")]
    public async Task A_ticket_whose_create_answer_was_lost_is_found_not_made_again(string system, string graphId)
    {
        var (hub, v, incident) = await StartAsync(system, graphId);
        v.LoseCreate = true;
        await hub.SyncOnceAsync(Ct);
        Assert.Single(v.Tickets);
        Assert.Equal(0, await t.ScalarAsync("select count(*) from ticket_links where incident_id = @i", ("i", incident)));

        // The search fails: nothing is created on a guess.
        v.LoseCreate = false;
        v.SearchFails = true;
        await hub.SyncOnceAsync(Ct);
        Assert.Single(v.Tickets);

        v.SearchFails = false;
        await hub.SyncOnceAsync(Ct);
        Assert.Single(v.Tickets);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ticket_links where incident_id = @i and external_id = '1000'", ("i", incident)));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from kv_state where key like 'connectors.ticket_attempt:%'"));
    }

    [DbFact]
    public async Task A_create_with_no_answer_and_no_ticket_waits_before_trying_again()
    {
        var (hub, v, incident) = await StartAsync("jira", "83003");
        var key = $"connectors.ticket_attempt:jira:{incident}";
        await new KvState(t.Db).SetAsync(key, DateTimeOffset.UtcNow.AddMinutes(-1), Ct);
        await hub.SyncOnceAsync(Ct);
        Assert.Empty(v.Tickets); // Jira's search may not show it yet
        await new KvState(t.Db).SetAsync(key, DateTimeOffset.UtcNow.AddMinutes(-6), Ct);
        await hub.SyncOnceAsync(Ct);
        Assert.Single(v.Tickets);
    }

    [DbTheory]
    [InlineData("servicenow", "83011")]
    [InlineData("jira", "83012")]
    public async Task Updates_in_an_outage_arrive_afterwards_and_only_once(string system, string graphId)
    {
        var (hub, v, _) = await StartAsync(system, graphId);
        await hub.SyncOnceAsync(Ct); // opens the ticket; the event cursor starts now
        var ticket = Assert.Single(v.Tickets);
        v.Down = true;
        var first = await VerdictAsync(graphId);
        await hub.SyncOnceAsync(Ct);
        var second = await VerdictAsync(graphId);
        await hub.SyncOnceAsync(Ct);
        Assert.Empty(ticket.Notes);
        Assert.Equal(2, await Waiting());

        // Back, but the answer to the first write is lost: it is recognised on the ticket, not written again.
        (v.Down, v.LoseWrite) = (false, true);
        await RetryNowAsync();
        await hub.SyncOnceAsync(Ct);
        v.LoseWrite = false;
        await RetryNowAsync();
        await hub.SyncOnceAsync(Ct);
        Assert.Equal(2, ticket.Notes.Count);
        Assert.Contains(first.Id.ToString(), ticket.Notes[0]);
        Assert.Contains(second.Id.ToString(), ticket.Notes[1]);
        Assert.Equal(0, await Waiting());
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ticket_links where last_error is null"));
    }

    [DbFact]
    public async Task A_deleted_ticket_is_given_up_on_and_audited_without_holding_up_the_others()
    {
        var (hub, v, _) = await StartAsync("jira", "83020");
        await t.Ingest.UpsertAsync(TestBoard.SampleIncident("83021"), Ct);
        await hub.SyncOnceAsync(Ct);
        Assert.Equal(2, v.Tickets.Count);
        await VerdictAsync("83020");
        await VerdictAsync("83021");
        v.Tickets.RemoveAt(0);
        await hub.SyncOnceAsync(Ct);
        Assert.Single(v.Tickets[0].Notes);
        Assert.Equal(0, await Waiting());
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'connector.ticket_update_dropped' and subject = '1000'"));
    }

    private async Task ResolveAsync(string graphId) =>
        await t.Db.Command("update incidents set status = 'resolved', classification = 'truePositive' where graph_id = @g").With("g", graphId).ExecuteNonQueryAsync(Ct);

    [DbFact]
    public async Task Jira_resolution_that_cannot_transition_comments_once_and_stops()
    {
        var (hub, v, incident) = await StartAsync("jira", "83030");
        await hub.SyncOnceAsync(Ct);
        await ResolveAsync("83030");
        v.TransitionInvalid = true;
        for (var i = 0; i < 3; i++) { await RetryNowAsync(); await hub.SyncOnceAsync(Ct); }
        Assert.Single(v.Tickets[0].Notes);
        Assert.Equal(1, v.Transitions);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ticket_links where incident_id = @i and resolved_synced_at is not null and last_error like '%not transitioned%'", ("i", incident)));
    }

    [DbFact]
    public async Task Jira_issue_a_person_closed_first_is_not_transitioned_again()
    {
        var (hub, v, _) = await StartAsync("jira", "83031");
        await hub.SyncOnceAsync(Ct);
        await ResolveAsync("83031");
        v.Tickets[0].Done = true;
        await hub.SyncOnceAsync(Ct);
        Assert.Equal(0, v.Transitions);
        Assert.Single(v.Tickets[0].Notes);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ticket_links where resolved_synced_at is not null and last_error is null"));
    }

    [DbTheory]
    [InlineData("servicenow", "83032")]
    [InlineData("jira", "83033")]
    public async Task Resolution_whose_answers_are_lost_is_written_once(string system, string graphId)
    {
        var (hub, v, _) = await StartAsync(system, graphId);
        await hub.SyncOnceAsync(Ct);
        await ResolveAsync(graphId);
        v.LoseWrite = true;
        for (var i = 0; i < 3; i++) { await RetryNowAsync(); await hub.SyncOnceAsync(Ct); }
        v.LoseWrite = false;
        await RetryNowAsync();
        await hub.SyncOnceAsync(Ct);
        Assert.Single(v.Tickets[0].Notes);
        Assert.True(v.Transitions <= 1);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ticket_links where resolved_synced_at is not null"));
    }

    [DbFact]
    public async Task Resolutions_of_a_system_that_was_turned_off_do_not_block_the_one_in_use()
    {
        var (hub, v, incident) = await StartAsync("jira", "83040");
        await hub.SyncOnceAsync(Ct);
        await t.Db.Command("""
            insert into incidents (graph_id, display_name, severity, status, data, last_synced_at)
            select 'sn-' || n, 'old', 'low', 'resolved', '{}', now() - interval '1 day' from generate_series(1, 25) n
            """).ExecuteNonQueryAsync(Ct);
        await t.Db.Command("""
            insert into ticket_links (incident_id, system, external_id, external_key, reason)
            select id, 'servicenow', graph_id, graph_id, 'test' from incidents where graph_id like 'sn-%'
            """).ExecuteNonQueryAsync(Ct);
        await ResolveAsync("83040");
        await hub.SyncOnceAsync(Ct);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ticket_links where incident_id = @i and resolved_synced_at is not null", ("i", incident)));
        Assert.Single(v.Tickets[0].Notes);
    }

    [DbFact]
    public async Task A_resolution_waiting_for_an_incident_that_was_reopened_is_dropped_and_sent_when_it_resolves_again()
    {
        var (hub, v, _) = await StartAsync("jira", "83040");
        await hub.SyncOnceAsync(Ct);
        await ResolveAsync("83040");
        v.Down = true;
        await hub.SyncOnceAsync(Ct);
        Assert.Equal(1, await Waiting());
        await t.Db.Command("update incidents set status = 'active' where graph_id = '83040'").ExecuteNonQueryAsync(Ct);
        v.Down = false;
        await RetryNowAsync();
        await hub.SyncOnceAsync(Ct);
        Assert.Equal((0, 0, 0L), (v.Transitions, v.Tickets[0].Notes.Count, await Waiting()));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ticket_links where resolved_synced_at is null"));
        await ResolveAsync("83040");
        await hub.SyncOnceAsync(Ct);
        Assert.Equal((1, 1), (v.Transitions, v.Tickets[0].Notes.Count));
    }

    [DbFact]
    public async Task A_jira_comment_already_there_is_recognised_behind_many_newer_ones()
    {
        var (hub, v, _) = await StartAsync("jira", "83041");
        await hub.SyncOnceAsync(Ct);
        var verdict = await VerdictAsync("83041");
        v.LoseWrite = true;
        await hub.SyncOnceAsync(Ct);
        v.LoseWrite = false;
        for (var i = 0; i < 230; i++) v.Tickets[0].Notes.Add($"note {i} from a person");
        await RetryNowAsync();
        await hub.SyncOnceAsync(Ct);
        Assert.Single(v.Tickets[0].Notes, n => n.Contains(verdict.Id.ToString()));
        Assert.Equal(0, await Waiting());
    }

    [DbFact]
    public async Task Retention_removes_updates_waiting_for_a_purged_incident_and_keeps_the_others()
    {
        var (hub, v, purged) = await StartAsync("jira", "83042");
        await t.Ingest.UpsertAsync(TestBoard.SampleIncident("83043"), Ct);
        await hub.SyncOnceAsync(Ct);
        await VerdictAsync("83042");
        await VerdictAsync("83043");
        v.Down = true;
        await hub.SyncOnceAsync(Ct);
        Assert.Equal(2, await Waiting());
        var kept = await t.ScalarAsync("select external_id::bigint from ticket_links where incident_id <> @i", ("i", purged));
        await t.OwnerExecAsync($"update incidents set status = 'resolved', updated_at_src = now() - interval '90 days', first_seen_at = now() - interval '90 days', last_synced_at = now() - interval '90 days' where id = '{purged}'; update messages set created_at = now() - interval '90 days' where incident_id = '{purged}'");
        await new Blueboard.Api.Ops.Retention(t.Db, t.Audit, t.System, t.Settings).RunAsync(dryRun: false, days: 30, ct: Ct);
        Assert.Equal(0, await t.ScalarAsync("select count(*) from incidents where id = @i", ("i", purged)));
        Assert.Equal(1, await Waiting());
        Assert.Equal(kept, await t.ScalarAsync("select (value->0->>'ticket_id')::bigint from kv_state where key = @k", ("k", ConnectorHub.OutboxKey)));
    }
}

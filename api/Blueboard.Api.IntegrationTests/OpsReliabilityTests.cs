using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Ops;
using Blueboard.Contracts;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>Quiet hours per approver, evidence kept with its open incident, and refused calls that cost nothing.</summary>
public sealed class OpsReliabilityTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private Notifier New(Receiver rx) => new(new HttpClient(rx), t.Db, t.Audit, t.Ms, t.Settings with
    {
        NotifyWebhookUrl = "https://hooks.example.com/blueboard", NotifyWebhookSecret = new string('s', 40), NotifyAllowedHosts = ["hooks.example.com"],
    });

    private async Task QuietAsync(string who, double fromHours, double toHours)
    {
        string At(double h) => DateTimeOffset.UtcNow.AddHours(h).ToString("HH:mm", System.Globalization.CultureInfo.InvariantCulture);
        await New(new Receiver()).PutMineAsync(await t.As(who), JsonDocument.Parse(Json.Serialize(new
        {
            quiet_hours = new { enabled = true, start = At(fromHours), end = At(toHours), time_zone = "UTC", except_high_severity = false },
        })).RootElement, Ct);
    }

    private async Task AwakeAsync(string who) => await New(new Receiver()).PutMineAsync(await t.As(who), JsonDocument.Parse("null").RootElement, Ct);

    private static string[] To(string body) => JsonDocument.Parse(body).RootElement.GetProperty("recipients").EnumerateArray().Select(r => r.GetProperty("handle").GetString()!).ToArray();

    [DbFact]
    public async Task A_held_approval_goes_only_to_approvers_whose_quiet_hours_are_over()
    {
        try
        {
            await QuietAsync("analyst", -2, 1);
            await QuietAsync("analyst2", -2, 3);
            var app = A1.Build(t, new Policy());
            var a = await app.Broker.RequestAsync(await t.As("agent"), A1.Isolate(), Ct);
            var rx = new Receiver();
            await New(rx).RunOnceAsync(Ct);
            Assert.Empty(rx.Got);
            Assert.True(await t.ScalarAsync("select count(*) from notifications where action_id = @a and status = 'held'", ("a", a.Id)) >= 1);

            // The first window ends (analyst's); analyst2 is still in theirs.
            await AwakeAsync("analyst");
            await t.Db.Command("update notifications set send_after = now() - interval '1 second' where action_id = @a and status = 'held'").With("a", a.Id).ExecuteNonQueryAsync(Ct);
            await New(rx).RunOnceAsync(Ct);
            Assert.Equal(["analyst"], To(Assert.Single(rx.Got).Body));
        }
        finally { await AwakeAsync("analyst"); await AwakeAsync("analyst2"); }
    }

    [DbFact]
    public async Task Agent_alerts_wait_for_quiet_hours_too()
    {
        try
        {
            await QuietAsync("analyst", -2, 1);
            var rx = new Receiver();
            // One approver is awake: they get it, the other doesn't.
            Assert.Equal(1, await New(rx).AlertApproversAsync("agent.budget_exceeded", "over budget", "agent", "daily", "/agents", Ct));
            Assert.Equal(["analyst2"], To(rx.Got.Single().Body));

            await QuietAsync("analyst2", -2, 3);
            rx = new Receiver();
            Assert.Equal(0, await New(rx).AlertApproversAsync("agent.risk_alert", "risk 80", "agent", "detail", "/admin/participants", Ct));
            Assert.Empty(rx.Got);
            await AwakeAsync("analyst");
            await t.Db.Command("update kv_state set value = jsonb_set(value, '{until}', to_jsonb(now() - interval '1 second')) where key like 'notify.held_alert:%'").ExecuteNonQueryAsync(Ct);
            await New(rx).RunOnceAsync(Ct);
            var sent = rx.Got.Single(g => g.Body.Contains("agent.risk_alert"));
            Assert.Equal(["analyst"], To(sent.Body));
            Assert.Equal(0, await t.ScalarAsync("select count(*) from kv_state where key like 'notify.held_alert:%'"));
        }
        finally { await AwakeAsync("analyst"); await AwakeAsync("analyst2"); }
    }

    [DbFact]
    public async Task Retention_keeps_a_thread_that_holds_evidence_for_an_open_incident()
    {
        await t.Ingest.UpsertAsync(TestBoard.SampleIncident("84001"), Ct);
        var me = await t.As("analyst");
        var root = await t.Board.PostAsync(me, new PostInput("general", "seen this host before?", "chat"), ct: Ct);
        var evidence = await t.Board.PostAsync(me, new PostInput("general", "Yes: same C2 as last week.", "finding", null, root.Id, "84001"), ct: Ct);
        await t.OwnerExecAsync($"update messages set created_at = now() - interval '200 days' where id in ('{root.Id}', '{evidence.Id}') or incident_id = (select id from incidents where graph_id = '84001')");
        await t.OwnerExecAsync("update incidents set updated_at_src = now() - interval '200 days', first_seen_at = now() - interval '200 days', last_synced_at = now() - interval '200 days' where graph_id = '84001'");
        var retention = new Retention(t.Db, t.Audit, t.System, t.Settings with { RetentionDays = 90 });
        await retention.RunAsync(dryRun: false, ct: Ct);
        Assert.Equal(2, await t.ScalarAsync("select count(*) from messages where id in (@a, @b)", ("a", root.Id), ("b", evidence.Id)));

        // Once the incident is resolved and old, the thread goes with it.
        await t.OwnerExecAsync("update incidents set status = 'resolved' where graph_id = '84001'");
        await retention.RunAsync(dryRun: false, ct: Ct);
        Assert.Equal(0, await t.ScalarAsync("select count(*) from messages where id in (@a, @b)", ("a", root.Id), ("b", evidence.Id)));
    }

    [DbFact]
    public async Task Calls_the_budget_refuses_are_counted_but_not_charged()
    {
        var app = A1.Build(t, new Policy());
        var tools = A1.Tools(app);
        var agent = await t.As("agent2");
        await app.Budgets.SetBudgetAsync(await t.As("analyst"), agent.Handle, new BudgetInput(DailyUsd: 0.015, MonthlyUsd: 1, Reason: "integration test budget"), Ct);
        for (var i = 0; i < 2; i++) Assert.DoesNotContain("error", await tools.ReadFeed(A1.Mcp("read_feed", agent.Handle)));
        for (var i = 0; i < 5; i++) Assert.StartsWith("error: budget exceeded", await tools.ReadFeed(A1.Mcp("read_feed", agent.Handle)));
        Assert.Equal(7, await t.ScalarAsync("select calls from agent_metered_daily where principal_id = @p and tool = 'read_feed'", ("p", agent.Id)));
        Assert.Equal(20, await t.ScalarAsync("select (cost_usd * 1000)::bigint from agent_metered_daily where principal_id = @p and tool = 'read_feed'", ("p", agent.Id)));
    }
}

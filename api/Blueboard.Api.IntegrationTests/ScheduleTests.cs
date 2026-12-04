using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Graph;
using Blueboard.Api.Intel;
using Blueboard.Api.Ops;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>Recurring schedules (/schedules): who may manage them, and how runs are recorded.</summary>
public sealed class ScheduleTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private ScheduleService Service(HttpClient? http = null, MsOrigins? origins = null)
    {
        var ms = new MsClient(http ?? new HttpClient(), origins: origins);
        var runner = new PlaybookRunner(t.Db, t.Board, t.System, t.Playbooks);
        var enrich = new Enrichment(t.Db, t.Audit, t.Board, ms);
        var watchlists = new WatchlistService(t.Db, t.Audit, ms, t.Settings, NullLogger<WatchlistService>.Instance);
        return new ScheduleService(t.Db, t.Audit, t.Board, t.System, runner, t.Playbooks, enrich, watchlists, t.Settings, NullLogger<ScheduleService>.Instance);
    }

    private static ScheduleInput Prompt(string name = "Morning triage sweep", string cron = "0 8 * * 1-5") =>
        new(name, null, "agent_prompt", cron, "UTC", "triage", A1.El(new { prompt = "Review overnight incidents and summarise anything still open." }), true);

    [DbFact]
    public async Task Agents_cannot_create_or_run_schedules_even_with_hunt()
    {
        var s = Service();
        var agent = await t.As("agent");
        Assert.True(agent.Has(Roles.Hunter));
        var ex = await Assert.ThrowsAsync<BoardException>(() => s.CreateAsync(agent, Prompt(), Ct));
        Assert.Equal(403, ex.Status);

        var mine = await s.CreateAsync(await t.As("analyst"), Prompt("Agent-proof schedule"), Ct);
        foreach (var call in new Func<Task>[]
        {
            () => s.UpdateAsync(agent, mine.Id, Prompt("Renamed by an agent"), Ct),
            () => s.SetEnabledAsync(agent, mine.Id, false, Ct),
            () => s.RunNowAsync(agent, mine.Id, Ct),
            () => s.DeleteAsync(agent, mine.Id, Ct),
        })
            Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(call)).Status);
        Assert.NotNull(await s.GetAsync(mine.Id, Ct));
    }

    [DbFact]
    public async Task A_cron_that_never_fires_is_refused()
    {
        var me = await t.As("analyst");
        var ex = await Assert.ThrowsAsync<BoardException>(() => Service().CreateAsync(me, Prompt("Thirtieth of February", "0 0 30 2 *"), Ct));
        Assert.Contains("never fires", ex.Message);
    }

    [DbFact]
    public async Task A_failed_run_records_a_safe_error_and_a_cancelled_run_is_not_left_running()
    {
        var s = Service();
        var me = await t.As("analyst");
        // A watchlist_sync schedule whose watchlist was deleted after it was created: the run fails with a board error.
        var row = await s.CreateAsync(me, Prompt("Run recording check"), Ct);
        await using (var c = t.Db.Command("update schedules set kind = 'watchlist_sync', config = '{\"alias\":\"gone\"}'::jsonb where id = @id").With("id", row.Id))
            await c.ExecuteNonQueryAsync(Ct);
        var run = await s.RunNowAsync(me, row.Id, Ct);
        Assert.Equal("error", run.Status);
        Assert.Equal("watchlist 'gone' not found", run.Error);
        Assert.NotNull(run.FinishedAt);

        // A transport failure (connection refused, DNS) carries hosts and ports: only its type is stored and shown.
        var broken = Service(new HttpClient(new Throws(new HttpRequestException("Connection refused (internal-proxy.corp.local:3128)"))), MsOrigins.Real with { Mocked = true });
        var failing = await broken.CreateAsync(me, new ScheduleInput("Unreachable hunt", null, "kql_hunt", "0 8 * * *", "UTC", "triage",
            A1.El(new { query = "DeviceProcessEvents | take 1", target = "defender" }), true), Ct);
        run = await broken.RunNowAsync(me, failing.Id, Ct);
        Assert.Equal("error", run.Status);
        Assert.Equal("HttpRequestException", run.Error);
        Assert.DoesNotContain("corp.local", (await broken.GetAsync(failing.Id, Ct))!.LastError);

        // Cancelled mid-run (host shutdown while the hunting query is in flight): the run is closed, not left running.
        using var cts = new CancellationTokenSource();
        var hunting = Service(new HttpClient(new CancelOnSend(cts)), MsOrigins.Real with { Mocked = true });
        var hunt = await hunting.CreateAsync(me, new ScheduleInput("Cancelled hunt", null, "kql_hunt", "0 8 * * *", "UTC", "triage",
            A1.El(new { query = "DeviceProcessEvents | take 1", target = "defender" }), true), Ct);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => hunting.RunNowAsync(me, hunt.Id, cts.Token));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from schedule_runs where schedule_id = @s and status = 'running'", ("s", hunt.Id)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from schedule_runs where schedule_id = @s and status = 'error' and error = 'cancelled before it finished'", ("s", hunt.Id)));
    }

    [DbFact]
    public async Task A_schedule_runs_in_its_time_zone_and_free_text_labels_are_refused()
    {
        var s = Service();
        var me = await t.As("analyst");
        var label = await Assert.ThrowsAsync<BoardException>(() => s.CreateAsync(me, Prompt("Old style label") with { Timezone = "UTC (AEST +10)" }, Ct));
        Assert.Contains("IANA", label.Message);

        var row = await s.CreateAsync(me, Prompt("Sydney weekday sweep", "0 7 * * 1-5") with { Timezone = "Australia/Sydney" }, Ct);
        Assert.Equal("Australia/Sydney", row.Timezone);
        Assert.Equal("Weekdays at 07:00 Australia/Sydney", row.CronDescription);
        var sydney = TimeZoneInfo.FindSystemTimeZoneById("Australia/Sydney");
        var local = TimeZoneInfo.ConvertTime(row.NextRunAt!.Value, sydney);
        Assert.Equal((7, 0), (local.Hour, local.Minute));
        Assert.InRange((int)local.DayOfWeek, 1, 5);
    }

    [DbFact]
    public async Task A_run_a_stopped_host_left_running_is_closed_and_run_once_more_only_if_it_posted_nothing()
    {
        var s = Service();
        var me = await t.As("analyst");
        var quiet = await s.CreateAsync(me, Prompt("Interrupted before posting"), Ct);
        var posted = await s.CreateAsync(me, Prompt("Interrupted after posting"), Ct);
        var manual = await s.CreateAsync(me, Prompt("Interrupted manual run"), Ct);

        async Task<Guid> Stale(Guid schedule, string by)
        {
            await using var c = t.Db.Command("""
                insert into schedule_runs (schedule_id, triggered_by, status, started_at) values (@s, @t, 'running', now() - interval '40 minutes') returning id
                """).With("s", schedule).With("t", by);
            return (Guid)(await c.ExecuteScalarAsync(Ct))!;
        }
        var quietRun = await Stale(quiet.Id, "timer");
        var postedRun = await Stale(posted.Id, "timer");
        var manualRun = await Stale(manual.Id, "@analyst");
        // This one's host got as far as posting the task before it stopped: re-running would post it twice.
        await t.Board.PostAsync(await t.System.GetAsync(Ct), new PostInput("triage", "Scheduled task", "question",
            A1.El(new { state = "scheduled_prompt", schedule_id = posted.Id })), system: true, Ct);

        await s.RunDueAsync(Ct);

        foreach (var id in new[] { quietRun, postedRun, manualRun })
            Assert.Equal(1, await t.ScalarAsync("select count(*) from schedule_runs where id = @r and status = 'error' and error = @e and finished_at is not null",
                ("r", id), ("e", ScheduleService.InterruptedError)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from schedule_runs where schedule_id = @s and triggered_by = 'timer (catch-up)' and status = 'ok'", ("s", quiet.Id)));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from schedule_runs where schedule_id = @s and triggered_by = 'timer (catch-up)'", ("s", posted.Id)));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from schedule_runs where schedule_id = @s and triggered_by = 'timer (catch-up)'", ("s", manual.Id)));
        Assert.Equal(ScheduleService.InterruptedError, (await s.GetAsync(posted.Id, Ct))!.LastError);

        // A second sweep finds nothing left to recover.
        await s.RunDueAsync(Ct);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from schedule_runs where schedule_id = @s and triggered_by = 'timer (catch-up)'", ("s", quiet.Id)));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from schedule_runs where status = 'running' and schedule_id = any(@s)", ("s", new[] { quiet.Id, posted.Id, manual.Id })));
    }

    [DbFact]
    public async Task A_due_schedule_is_claimed_with_its_run_row_and_advanced()
    {
        var s = Service();
        var me = await t.As("analyst");
        var row = await s.CreateAsync(me, Prompt("Due right now"), Ct);
        await using (var c = t.Db.Command("update schedules set next_run_at = now() - interval '1 minute' where id = @id").With("id", row.Id))
            await c.ExecuteNonQueryAsync(Ct);
        await s.RunDueAsync(Ct);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from schedule_runs where schedule_id = @s and triggered_by = 'timer' and status = 'ok'", ("s", row.Id)));
        Assert.True((await s.GetAsync(row.Id, Ct))!.NextRunAt > DateTimeOffset.UtcNow);
    }

    [DbFact]
    public async Task A_schedule_an_agent_made_before_the_upgrade_does_not_run_on_the_timer()
    {
        var s = Service();
        var made = await s.CreateAsync(await t.As("analyst"), Prompt("Legacy agent schedule"), Ct);
        // Before agents were refused, an agent could own a schedule; the upgrade left those rows as they were.
        var agent = await t.As("agent");
        await using (var c = t.Db.Command("update schedules set created_by = @a, next_run_at = now() - interval '1 minute' where id = @id")
                         .With("a", agent.Id).With("id", made.Id))
            await c.ExecuteNonQueryAsync(Ct);
        await s.RunDueAsync(Ct);
        var run = (await s.ListRunsAsync(made.Id, 1, Ct)).Single();
        Assert.Equal("error", run.Status);
        Assert.Contains("no longer runs", run.Error);
        Assert.Null(run.MessageId);

        // A person who may manage schedules can still run it by hand.
        Assert.Equal("ok", (await s.RunNowAsync(await t.As("analyst"), made.Id, Ct)).Status);
    }

    [DbFact]
    public async Task A_timer_hunt_rechecks_its_query_and_runs_as_its_owner_while_they_may()
    {
        await using (var c = t.Db.Command("insert into principals (handle, display_name, kind, roles) values ('hunt-owner', 'Hunt Owner', 'human', '{poster,hunter}') on conflict do nothing"))
            await c.ExecuteNonQueryAsync(Ct);
        var owner = await t.As("hunt-owner");
        var s = Service(new HttpClient(new Returns("""{"schema":[],"results":[{"DeviceName":"ws-042"}]}""")), MsOrigins.Real with { Mocked = true });
        var hunt = await s.CreateAsync(owner, new ScheduleInput("Owner hunt", null, "kql_hunt", "0 8 * * *", "UTC", "triage",
            A1.El(new { query = "DeviceProcessEvents | take 1", target = "defender" }), true), Ct);
        async Task<ScheduleService.ScheduleRunRow> Due()
        {
            await using (var c = t.Db.Command("update schedules set next_run_at = now() - interval '1 minute' where id = @id").With("id", hunt.Id))
                await c.ExecuteNonQueryAsync(Ct);
            await s.RunDueAsync(Ct);
            return (await s.ListRunsAsync(hunt.Id, 1, Ct)).Single();
        }

        // Runs as the person who made it: audited (and rate-limited) as them, not as the board.
        Assert.Equal("ok", (await Due()).Status);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'enrich.hunt' and actor_id = @p", ("p", owner.Id)));

        // A query edited in the database (or saved before a rule tightened) is checked again before it runs.
        await using (var c = t.Db.Command("""update schedules set config = jsonb_set(config, '{query}', '".set-or-append T <| DeviceProcessEvents"') where id = @id""").With("id", hunt.Id))
            await c.ExecuteNonQueryAsync(Ct);
        var refused = await Due();
        Assert.Equal("error", refused.Status);
        Assert.Equal("management commands are not allowed", refused.Error);

        // Once the owner is disabled, the schedule stops hunting instead of carrying on as the board.
        await using (var c = t.Db.Command("""update schedules set config = jsonb_set(config, '{query}', '"DeviceProcessEvents | take 1"') where id = @id""").With("id", hunt.Id))
            await c.ExecuteNonQueryAsync(Ct);
        await using (var c = t.Db.Command("update principals set enabled = false where id = @p").With("p", owner.Id))
            await c.ExecuteNonQueryAsync(Ct);
        var stopped = await Due();
        Assert.Equal("error", stopped.Status);
        Assert.Contains("@hunt-owner may not manage schedules", stopped.Error);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'enrich.hunt' and actor_id = @p", ("p", owner.Id)));
    }

    [DbFact]
    public async Task Overview_tells_an_agent_it_cannot_edit()
    {
        var s = Service();
        var overview = A1.El(await s.OverviewAsync(await t.As("agent"), Ct));
        Assert.False(overview.GetProperty("can_edit").GetBoolean());
        overview = A1.El(await s.OverviewAsync(await t.As("analyst"), Ct));
        Assert.True(overview.GetProperty("can_edit").GetBoolean());
    }

    private sealed class Returns(string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json") });
    }

    private sealed class Throws(Exception ex) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromException<HttpResponseMessage>(ex);
    }

    private sealed class CancelOnSend(CancellationTokenSource cts) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            await cts.CancelAsync();
            ct.ThrowIfCancellationRequested();
            throw new OperationCanceledException(cts.Token);
        }
    }
}

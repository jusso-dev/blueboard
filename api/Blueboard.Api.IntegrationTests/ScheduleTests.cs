using Blueboard.Api.Board;
using Blueboard.Api.Core;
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

    private ScheduleService Service()
    {
        var ms = new MsClient(new HttpClient());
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
    public async Task Overview_tells_an_agent_it_cannot_edit()
    {
        var s = Service();
        var overview = A1.El(await s.OverviewAsync(await t.As("agent"), Ct));
        Assert.False(overview.GetProperty("can_edit").GetBoolean());
        overview = A1.El(await s.OverviewAsync(await t.As("analyst"), Ct));
        Assert.True(overview.GetProperty("can_edit").GetBoolean());
    }
}

using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Intel;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>Threat intel finding triage: who may close a finding.</summary>
public sealed class IntelFindingStatusTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private IntelService Intel() => new(t.Db, new IntelStore(t.Db), new TiFetcher(new PgFetchCache(t.Db), t.Settings.Ti),
        new MicrosoftIntel(new Blueboard.Api.Graph.Enrichment(t.Db, t.Audit, t.Board, t.Ms), t.Ms, t.Settings),
        t.Board, new Search(t.Db, t.Board), t.System, t.Settings, NullLogger<IntelService>.Instance);

    private static TiFindingInput Finding(string title) => new(title, "Exploited in the wild against edge appliances.", "critical", "Vendor advisory", PostToChannel: false);

    [DbFact]
    public async Task An_agent_cannot_dismiss_a_finding_someone_else_posted()
    {
        var intel = Intel();
        var agent = await t.As("agent");
        var persons = await intel.PostFindingAsync(await t.As("analyst"), Finding("Edge appliance RCE under attack"), Ct);

        var ex = await Assert.ThrowsAsync<BoardException>(() => intel.UpdateFindingStatusAsync(agent, persons.Id, "dismissed", Ct));
        Assert.Equal(403, ex.Status);
        var other = await intel.PostFindingAsync(await t.As("agent2"), Finding("Second agent's finding"), Ct);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() => intel.UpdateFindingStatusAsync(agent, other.Id, "mitigated", Ct))).Status);

        // An agent still triages its own findings, and people triage any.
        var own = await intel.PostFindingAsync(agent, Finding("Agent's own finding"), Ct);
        Assert.Equal("dismissed", (await intel.UpdateFindingStatusAsync(agent, own.Id, "dismissed", Ct)).Status);
        Assert.Equal("mitigated", (await intel.UpdateFindingStatusAsync(await t.As("reader"), persons.Id, "mitigated", Ct)).Status);
    }
}

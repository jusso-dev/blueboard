using Blueboard.Api.Board;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>Putting a playbook on an incident by hand is audited like the other ways a playbook starts.</summary>
public sealed class PlaybookAttachAuditTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [DbFact]
    public async Task Attaching_a_playbook_by_hand_writes_an_audit_row_naming_who_and_which()
    {
        const string graphId = "77001";
        await t.Ingest.UpsertAsync(TestBoard.SampleIncident(graphId), Ct);
        var agent = await t.As("agent");
        var incidentId = (await t.Board.ResolveIncidentAsync(graphId, Ct))!.Value;
        // Ingest may have matched a playbook already; this test is about the manual path.
        await t.OwnerExecAsync($"delete from incident_playbooks where incident_id = '{incidentId}'");

        await t.Runner.AttachByIdAsync(agent, graphId, "phishing", Ct);

        Assert.Equal(1, await t.ScalarAsync("""
            select count(*) from audit_log
            where event = 'playbook.attached' and actor_id = @a and subject = @i and detail->>'playbook' = 'phishing'
            """, ("a", agent.Id), ("i", incidentId.ToString())));
    }
}

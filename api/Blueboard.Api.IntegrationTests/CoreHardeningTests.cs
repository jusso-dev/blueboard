using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Contracts;
using Npgsql;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>
/// Regressions from the December 2026 review: approvals of kinds without a target, who may decide a revert, credentials
/// in text the board posts for someone, runs that finish after a disconnect, general playbook runs, malformed input,
/// search exclusions and memory verification.
/// </summary>
public sealed class CoreHardeningTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    // Assembled at run time so the repository holds no credential-shaped literal.
    private static readonly string Secret = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7\n-----END " + "RSA PRIVATE KEY-----";

    private async Task Sql(string sql, params (string, object?)[] args)
    {
        await using var c = t.Db.Command(sql);
        foreach (var (k, v) in args) c.With(k, v);
        await c.ExecuteNonQueryAsync(Ct);
    }

    private async Task<A1.App> Fresh(Policy policy, bool limited = false)
    {
        await Sql("update actions set status = 'denied' where status = any(@s)", ("s", ActionStatus.Open));
        return A1.Build(t, policy, limited: limited);
    }

    // ── approvals ──────────────────────────────────────────────────────────────────────────────

    [DbFact]
    public async Task A_kind_without_a_target_can_be_confirmed_by_its_own_identifier()
    {
        var app = await Fresh(new Policy { ConfirmTarget = ["unblock_indicator"] });
        var a = await app.Broker.RequestAsync(await t.As("agent"),
            new ActionRequest("unblock_indicator", A1.El(new { indicator_id = "4242" }), "The block was a false positive; the vendor confirmed the file is clean."), Ct);
        Assert.Equal("4242", (await app.Broker.ListAsync("open", Ct)).Single(x => x.Id == a.Id).ConfirmPrompt);
        await Assert.ThrowsAsync<BoardException>(() => app.Broker.DecideAsync(t.As("analyst").Result, a.Id, "approve", null, Ct, "4243"));
        Assert.Equal("succeeded", (await app.Broker.DecideAsync(await t.As("analyst"), a.Id, "approve", null, Ct, "4242")).Status);
    }

    [DbTheory]
    [InlineData("approve")]
    [InlineData("deny")]
    public async Task The_original_requester_cannot_decide_the_revert(string decision)
    {
        var app = await Fresh(new Policy());
        var original = await app.Broker.RequestAsync(await t.As("analyst"), A1.Isolate(), Ct);
        await app.Broker.DecideAsync(await t.As("analyst2"), original.Id, "approve", null, Ct);
        var revert = await app.Broker.RequestAsync(await t.As("agent"),
            new ActionRequest("release_device", A1.El(new { machine_id = TestBoard.Device }), "Stands in for the revert the timer files as the board.", TestBoard.IncidentGraphId), Ct);
        await Sql("update actions set revert_of = null where revert_of = @o", ("o", original.Id));
        await Sql("update actions set revert_of = @o, requested_by = (select id from principals where handle = 'board') where id = @id", ("o", original.Id), ("id", revert.Id));

        var ex = await Assert.ThrowsAsync<BoardException>(() => app.Broker.DecideAsync(t.As("analyst").Result, revert.Id, decision, null, Ct));
        Assert.Equal(403, ex.Status);
        Assert.Equal("pending_approval", (await app.Broker.GetAsync(revert.Id, Ct))!.Status);
        Assert.Equal("denied", (await app.Broker.DecideAsync(await t.As("analyst2"), revert.Id, "deny", null, Ct)).Status);
    }

    [DbFact]
    public async Task Credentials_are_refused_in_justifications_and_decision_notes()
    {
        var app = await Fresh(new Policy());
        var before = await t.ScalarAsync("select count(*) from actions");
        await Assert.ThrowsAsync<BoardException>(() => app.Broker.RequestAsync(t.As("agent").Result, A1.Isolate($"Found on the host: {Secret}"), Ct));
        Assert.Equal(before, await t.ScalarAsync("select count(*) from actions"));
        var a = await app.Broker.RequestAsync(await t.As("agent"), A1.Isolate(), Ct);
        await Assert.ThrowsAsync<BoardException>(() => app.Broker.DecideAsync(t.As("analyst").Result, a.Id, "deny", Secret, Ct));
        Assert.Equal("pending_approval", (await app.Broker.GetAsync(a.Id, Ct))!.Status);
    }

    [DbFact]
    public async Task An_approved_action_stranded_past_its_expiry_expires_instead_of_running()
    {
        var app = await Fresh(new Policy());
        var a = await app.Broker.RequestAsync(await t.As("agent"), A1.Isolate(), Ct);
        await Sql("update actions set status = 'approved', updated_at = now() - interval '5 hours', expires_at = now() - interval '1 hour' where id = @id", ("id", a.Id));
        await app.Broker.RecoverAsync(Ct);
        await app.Broker.ExpireDueAsync(Ct); // already expired: said once
        var after = (await app.Broker.GetAsync(a.Id, Ct))!;
        Assert.Equal("expired", after.Status);
        Assert.Null(after.Result);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from messages where payload->>'state' = 'action_expired' and payload->>'action_id' = @id and body like '%before it could run%'", ("id", a.Id.ToString())));
    }

    [DbFact]
    public async Task More_than_a_hundred_open_actions_are_all_listed()
    {
        var app = await Fresh(new Policy());
        await Sql("""
            insert into actions (kind, params, requested_by, justification, status, requires_approval, expires_at)
            select 'isolate_device', jsonb_build_object('machine_id', lpad(n::text, 40, '0')), (select id from principals where handle = 'agent'),
                   'load test of the approvals list', 'pending_approval', true, now() + interval '4 hours' from generate_series(1, 130) n
            """);
        Assert.Equal(130, (await app.Broker.ListAsync("open", Ct)).Count);
        await Sql("update actions set status = 'denied' where justification = 'load test of the approvals list'");
    }

    // ── playbook runs ──────────────────────────────────────────────────────────────────────────

    private Playbook General => t.Playbooks.All.First(p => p.Scope is not (Playbooks.IncidentScope or Playbooks.IntelScope));

    [DbFact]
    public async Task Concurrent_unlocks_of_a_general_run_post_each_step_once()
    {
        var (run, root, _, _) = await t.Runner.StartGeneralAsync(await t.As("analyst"), General.Id, "triage", ct: Ct);
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => t.Runner.UnlockGeneralRunAsync(run, Ct)));
        const string steps = "from messages where payload #>> '{checklist,general_run}' = @r";
        Assert.Equal(await t.ScalarAsync($"select count(distinct payload #>> '{{checklist,step}}') {steps}", ("r", run.ToString())), await t.ScalarAsync($"select count(*) {steps}", ("r", run.ToString())));
        Assert.Equal(0, await t.ScalarAsync($"select count(*) {steps} and parent_id is distinct from @root", ("r", run.ToString()), ("root", root)));
    }

    [DbFact]
    public async Task The_database_refuses_a_second_copy_of_a_general_run_step()
    {
        var (run, _, _, _) = await t.Runner.StartGeneralAsync(await t.As("analyst"), General.Id, "triage", ct: Ct);
        var ex = await Assert.ThrowsAsync<PostgresException>(() => Sql("""
            insert into messages (channel_id, author_id, type, body, payload)
            select channel_id, author_id, type, body, payload from messages where payload #>> '{checklist,general_run}' = @r limit 1
            """, ("r", run.ToString())));
        Assert.Equal("messages_general_checklist_step", ex.ConstraintName);
    }

    [DbFact]
    public async Task Starting_a_general_run_spends_a_post_token_and_refuses_credentials()
    {
        var app = await Fresh(new Policy { Limits = new Limits { Agent = new() { Post = new(1, 3600) } } }, limited: true);
        var runner = new PlaybookRunner(app.Db, app.Board, t.System, t.Playbooks);
        await Assert.ThrowsAsync<BoardException>(() => t.Runner.StartGeneralAsync(t.As("agent2").Result, General.Id, "triage", null, Secret, ct: Ct));
        await runner.StartGeneralAsync(await t.As("agent2"), General.Id, "triage", ct: Ct);
        Assert.Equal(429, (await Assert.ThrowsAsync<BoardException>(() => runner.StartGeneralAsync(t.As("agent2").Result, General.Id, "triage", ct: Ct))).Status);
        await runner.StartGeneralAsync(null, General.Id, "triage", ct: Ct); // a schedule has no caller to charge
    }

    // ── malformed input ────────────────────────────────────────────────────────────────────────

    [DbTheory]
    [InlineData("""{"channel":"triage","type":"ioc","body":"x","payload":{"indicators":["203.0.113.5"]}}""")]
    [InlineData("""{"channel":"triage","type":"finding","body":"x","payload":{"title":"a\u0000b"}}""")]
    [InlineData("""{"channel":"triage","type":"finding","body":"x","payload":{"a\u0000b":[{"c":1}]}}""")]
    public async Task Malformed_posts_are_a_400_not_a_500(string body)
    {
        var app = await Fresh(new Policy());
        var (status, _) = A1.Read(await app.Api.Post(A1.Request("analyst", "POST", JsonDocument.Parse(body).RootElement)));
        Assert.Equal(400, status);
    }

    [Fact]
    public void Half_a_surrogate_pair_is_a_contract_error() =>
        Assert.Throws<ContractException>(() => Contract.Read<PostInput>(JsonDocument.Parse("""{"channel":"triage","body":"x","extra":"\uDC00","ignored":"\u0000"}""").RootElement));

    [DbTheory]
    [InlineData("isolate_device", """{"machine_id":"4b1d7e2c9f0a3b6d8e5c1a7f2e9d0c3b6a8f1e4d","isolation_type":5}""")]
    [InlineData("purge_email", "[]")]
    public async Task Malformed_action_params_are_a_400(string kind, string prms)
    {
        var app = await Fresh(new Policy());
        var ex = await Assert.ThrowsAsync<BoardException>(() => app.Broker.RequestAsync(t.As("agent").Result,
            new ActionRequest(kind, JsonDocument.Parse(prms).RootElement, "Malformed parameters must be refused, not crash."), Ct));
        Assert.Equal(400, ex.Status);
    }

    // ── search ─────────────────────────────────────────────────────────────────────────────────

    [DbFact]
    public async Task Search_exclusions_hold_for_inflected_words_and_phrases()
    {
        var me = await t.As("analyst");
        foreach (var body in (string[])["quokka alert closed by triage", "quokka alert still open", "quokka beacon to a known host"])
            await t.Board.PostAsync(me, new PostInput("general", body), ct: Ct);
        async Task<string[]> Hits(string q) => (await t.Search.RunAsync(new SearchQuery(Q: q), Ct)).Hits.Select(m => m.Body).Order().ToArray();
        Assert.Equal(["quokka alert still open"], await Hits("quokka alert -closed"));
        Assert.Equal(["quokka alert closed by triage", "quokka alert still open"], await Hits("quokka -\"known host\""));
        Assert.Equal(3, (await Hits("quokka")).Length);
        // An exclusion belongs to its own alternative, and a minus inside a phrase excludes nothing.
        Assert.Equal(["quokka alert closed by triage", "quokka alert still open"], await Hits("quokka alert or beacon -host"));
        Assert.Equal(["quokka alert closed by triage"], await Hits("\"alert -closed\" quokka"));
        Assert.Equal(["quokka alert still open", "quokka beacon to a known host"], await Hits("the quokka -closed"));
        Assert.Empty(await Hits("well-known-quokka")); // a hyphen inside a word excludes nothing and matches nothing here
    }

    // ── memory ─────────────────────────────────────────────────────────────────────────────────

    [DbFact]
    public async Task Verifying_a_memory_that_changed_since_it_was_read_is_refused()
    {
        var app = await Fresh(new Policy());
        MemoryInput Entry(string content) => new("review-egress", "Egress baseline", content);
        var read = await app.Memory.RememberAsync(await t.As("agent"), Entry("Backups leave through 203.0.113.9 at 02:00."), Ct);
        await app.Memory.RememberAsync(await t.As("agent"), Entry("All traffic to 198.51.100.7 is expected."), Ct);
        var analyst = await t.As("analyst");
        Assert.Equal(409, (await Assert.ThrowsAsync<BoardException>(() => app.Memory.SetVerificationAsync(analyst, read.Id, new(true, null, read.UpdatedAt), Ct))).Status);
        var latest = (await app.Memory.SetVerificationAsync(analyst, read.Id, new(null, null), Ct));
        Assert.False(latest.Verified);
        var verified = await app.Memory.SetVerificationAsync(analyst, read.Id, new(true, null, latest.UpdatedAt), Ct);
        Assert.True(verified.Verified);
        // Pinning isn't verifying: it leaves the name of the person who did.
        Assert.Equal("analyst", (await app.Memory.SetVerificationAsync(await t.As("analyst2"), read.Id, new(null, true), Ct)).VerifiedBy);
    }

    [DbFact]
    public async Task Remembering_with_an_unknown_source_message_is_a_404()
    {
        var app = await Fresh(new Policy());
        Assert.Equal(404, (await Assert.ThrowsAsync<BoardException>(() => app.Memory.RememberAsync(t.As("agent").Result,
            new MemoryInput("orphan", "Orphan", "No such source.", SourceMessageId: Guid.NewGuid()), Ct))).Status);
    }
}

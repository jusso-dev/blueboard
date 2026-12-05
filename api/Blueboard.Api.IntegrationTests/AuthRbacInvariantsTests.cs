using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Auth;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Graph;
using Blueboard.Api.Intel;
using Blueboard.Api.Ops;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>
/// Auth, session, RBAC, and tenant isolation invariants against real PostgreSQL:
/// token claim classification and role stripping, dev-auth refusal in production mode,
/// concurrent first-time sign-in idempotency and handle-clash recovery, disabled principal enforcement,
/// per-role service boundaries, on-demand incident sync rate limits and audit, and watchlist pagination bounds.
/// </summary>
public sealed class AuthRbacInvariantsTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private Authenticator Auth(Settings? settings = null) =>
        new(settings ?? t.Settings, new TokenValidator(settings ?? t.Settings), t.Db, t.Audit);

    // ── Token & tenant isolation invariants ──────────────────────────────────────────────────────

    [Fact]
    public void Token_claims_isolate_clients_scopes_and_strip_privileged_roles_from_agents()
    {
        // Mapped URI scope claim (e.g. from older claim mappings) must classify a user as human, not agent.
        var mappedScope = new ClaimsIdentity([
            new Claim("oid", "11111111-1111-1111-1111-111111111111"),
            new Claim("azp", "client-web-app"),
            new Claim("name", "Ana"),
            new Claim("http://schemas.microsoft.com/identity/claims/scope", "openid Board.Access"),
            new Claim("roles", "Board.Post"),
        ]);
        Assert.True(TokenValidator.HasScope(mappedScope, TokenValidator.BoardScope));
        var human = TokenValidator.FromClaims(mappedScope);
        Assert.Equal("human", human.Kind);
        Assert.Equal([Roles.Poster], human.Roles);

        // App-only token (idtyp=app) can never receive approver or admin roles, even if granted in Entra.
        var privilegedApp = new ClaimsIdentity([
            new Claim("oid", "22222222-2222-2222-2222-222222222222"),
            new Claim("idtyp", "app"),
            new Claim("azp", "agent-app-id"),
            new Claim("roles", "Board.Post"),
            new Claim("roles", "Board.Hunt"),
            new Claim("roles", "Board.RequestActions"),
            new Claim("roles", "Board.Approve"),
            new Claim("roles", "Board.Admin"),
            new Claim("roles", "Board.Approve"), // duplicate
            new Claim("roles", "Unknown.Role"),
        ]);
        var agent = TokenValidator.FromClaims(privilegedApp);
        Assert.Equal("agent", agent.Kind);
        Assert.DoesNotContain(Roles.Approver, agent.Roles);
        Assert.DoesNotContain(Roles.Admin, agent.Roles);
        Assert.Equal([Roles.Hunter, Roles.Poster, Roles.Requester], agent.Roles);

        // Client isolation: delegated tokens must come from the board's own client app.
        Assert.True(TokenValidator.IsFromClient("abc-123", "ABC-123"));
        Assert.False(TokenValidator.IsFromClient("other-app", "abc-123"));
        Assert.False(TokenValidator.IsFromClient(null, "abc-123"));
        Assert.True(TokenValidator.IsFromClient("any", null));

        // Missing oid is refused with 401.
        var noOid = new ClaimsIdentity([new Claim("scp", "Board.Access")]);
        var ex = Assert.Throws<BoardException>(() => TokenValidator.FromClaims(noOid));
        Assert.Equal(401, ex.Status);
    }

    [DbFact]
    public async Task Dev_auth_headers_and_tokens_are_refused_when_dev_auth_is_off()
    {
        var prodAuth = Auth(t.Settings with { DevAuth = false, TenantId = null, ApiAudience = null });

        // x-dev-principal is ignored when DEV_AUTH=false.
        var ex1 = await Assert.ThrowsAsync<BoardException>(() =>
            prodAuth.AuthenticateAsync(new Dictionary<string, string> { ["x-dev-principal"] = "analyst" }, Ct));
        Assert.Equal(401, ex1.Status);

        // Bearer dev:<handle> falls through to Entra validation and fails 401 when DEV_AUTH=false.
        var ex2 = await Assert.ThrowsAsync<BoardException>(() =>
            prodAuth.AuthenticateAsync(new Dictionary<string, string> { ["authorization"] = "Bearer dev:analyst" }, Ct));
        Assert.Equal(401, ex2.Status);

        // Missing auth header is 401 even when DEV_AUTH=true.
        var ex3 = await Assert.ThrowsAsync<BoardException>(() =>
            Auth().AuthenticateAsync(new Dictionary<string, string>(), Ct));
        Assert.Equal(401, ex3.Status);

        // Unknown dev principal is 401.
        var ex4 = await Assert.ThrowsAsync<BoardException>(() =>
            Auth().AuthenticateAsync(new Dictionary<string, string> { ["authorization"] = "Bearer dev:ghost-user" }, Ct));
        Assert.Equal(401, ex4.Status);
    }

    // ── Concurrent first-time sign-in & disabled principal invariants ────────────────────────────

    [DbFact]
    public async Task Concurrent_first_sign_in_for_same_oid_creates_one_principal_and_one_joined_audit()
    {
        var oid = Guid.NewGuid().ToString();
        var identity = new CallerIdentity(oid, "web-client", "human", "Sam Concurrent", "sam.concurrent@contoso.com", [Roles.Poster]);
        var auth = Auth();

        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => auth.UpsertAsync(identity, Ct)));

        Assert.Single(results.Select(r => r.Id).Distinct());
        Assert.Single(results.Select(r => r.Handle).Distinct());
        Assert.Equal(1, await t.ScalarAsync("select count(*) from principals where entra_oid = @o", ("o", oid)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'principal.joined' and actor_id = @id", ("id", results[0].Id)));
    }

    [DbFact]
    public async Task Concurrent_first_sign_in_with_colliding_handle_prefix_resolves_without_500()
    {
        var prefix = $"clash{Guid.NewGuid():N}"[..12];
        var auth = Auth();
        var identities = Enumerable.Range(0, 6).Select(i =>
        {
            var oid = Guid.NewGuid().ToString();
            return new CallerIdentity(oid, "web-client", "human", $"Clash User {i}", $"{prefix}@tenant{i}.example", [Roles.Poster]);
        }).ToArray();

        var results = await Task.WhenAll(identities.Select(id => auth.UpsertAsync(id, Ct)));

        Assert.Equal(6, results.Select(r => r.Id).Distinct().Count());
        Assert.Equal(6, results.Select(r => r.Handle).Distinct().Count());
        Assert.All(results, p => Assert.True(p.Handle.Length <= 32));
    }

    [DbFact]
    public async Task Disabled_principal_is_refused_in_dev_auth_and_concurrent_entra_upserts_without_mutating_roles()
    {
        var oid = Guid.NewGuid().ToString();
        var handle = $"disabled-{oid[..6]}";
        var id = new CallerIdentity(oid, "web-client", "human", "Disabled User", $"{handle}@contoso.com", [Roles.Poster]);
        var auth = Auth();
        var p = await auth.UpsertAsync(id, Ct);

        // Disable the principal.
        await using (var cmd = t.Db.Command("update principals set enabled = false, last_seen_at = now() - interval '2 hours' where id = @id").With("id", p.Id))
            await cmd.ExecuteNonQueryAsync(Ct);

        // Dev auth refuses disabled principal with 403.
        var devEx = await Assert.ThrowsAsync<BoardException>(() =>
            auth.AuthenticateAsync(new Dictionary<string, string> { ["authorization"] = $"Bearer dev:{p.Handle}" }, Ct));
        Assert.Equal(403, devEx.Status);

        // Entra auth with escalated roles refuses disabled principal (including under concurrency) and leaves roles untouched.
        var escalated = id with { Roles = [Roles.Poster, Roles.Admin] };
        var errors = await Task.WhenAll(Enumerable.Range(0, 5).Select(async _ =>
            await Assert.ThrowsAsync<BoardException>(() => auth.UpsertAsync(escalated, Ct))));
        Assert.All(errors, ex => Assert.Equal(403, ex.Status));

        // Stored roles were never updated to Admin, and no role-change audit row was written.
        await using var check = t.Db.Command("select roles from principals where id = @id").With("id", p.Id);
        var storedRoles = (string[])(await check.ExecuteScalarAsync(Ct))!;
        Assert.Equal([Roles.Poster], storedRoles);
        Assert.Equal(0, await t.ScalarAsync("select count(*) from audit_log where event = 'principal.roles_changed' and actor_id = @id", ("id", p.Id)));
    }

    [DbFact]
    public async Task Stored_kind_reconciles_on_validated_sign_in_for_enabled_principals_only()
    {
        var oid = Guid.NewGuid().ToString();
        var auth = Auth();
        // Simulate an existing row previously misclassified as agent (e.g. from mapped scope claim).
        var initial = await auth.UpsertAsync(new CallerIdentity(oid, "web-client", "agent", "Mapped Scope User", null, [Roles.Poster]), Ct);
        Assert.Equal("agent", initial.Kind);

        // Re-signing in as a validated human updates stored kind to human.
        var healed = await auth.UpsertAsync(new CallerIdentity(oid, "web-client", "human", "Mapped Scope User", "mapped@contoso.com", [Roles.Poster]), Ct);
        Assert.Equal("human", healed.Kind);
        await using (var chk = t.Db.Command("select kind from principals where id = @id").With("id", initial.Id))
            Assert.Equal("human", (string)(await chk.ExecuteScalarAsync(Ct))!);

        // Disabled principal's stored kind is never modified.
        await using (var dis = t.Db.Command("update principals set enabled = false, kind = 'agent' where id = @id").With("id", initial.Id))
            await dis.ExecuteNonQueryAsync(Ct);
        var ex = await Assert.ThrowsAsync<BoardException>(() =>
            auth.UpsertAsync(new CallerIdentity(oid, "web-client", "human", "Mapped Scope User", "mapped@contoso.com", [Roles.Poster]), Ct));
        Assert.Equal(403, ex.Status);
        await using (var chk2 = t.Db.Command("select kind from principals where id = @id").With("id", initial.Id))
            Assert.Equal("agent", (string)(await chk2.ExecuteScalarAsync(Ct))!);
    }

    // ── Service-level RBAC boundary matrix ───────────────────────────────────────────────────────

    [DbFact]
    public async Task Rbac_enforces_human_only_and_role_boundaries_across_privileged_operations()
    {
        var reader = await t.As("reader"); // human: poster only
        var agent = await t.As("agent");   // agent: poster, hunter, requester
        var analyst = await t.As("analyst"); // human: all roles
        var nobody = new Principal(reader.Id, reader.Handle, reader.DisplayName, "human", []);

        // Unprivileged caller (no roles) cannot post, claim, hunt, or request actions.
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            t.Board.PostAsync(nobody, new PostInput("general", "hello"), ct: Ct))).Status);

        var q = await t.Board.PostAsync(reader, new PostInput("triage", "Check host?", "question"), ct: Ct);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            t.Board.ClaimAsync(nobody, q.Id, ct: Ct))).Status);

        // Poster-only human cannot hunt, request actions, approve actions, pause broker, create watchlists, or read audit log.
        var enrich = new Enrichment(t.Db, t.Audit, t.Board, t.Ms);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            enrich.HuntAsync(reader, "DeviceProcessEvents | take 1", "P1D", Ct))).Status);

        var reqInput = new ActionRequest("isolate_device", Json.Element(new { machine_id = TestBoard.Device }),
            "Suspicious lateral movement confirmed by triage alerts on ws-042.", TestBoard.IncidentGraphId);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            t.Broker.RequestAsync(reader, reqInput, Ct))).Status);

        var action = await t.Broker.RequestAsync(agent, reqInput, Ct);
        // Poster-only human and agent cannot decide actions.
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            t.Broker.DecideAsync(reader, action.Id, "approve", null, Ct))).Status);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            t.Broker.DecideAsync(agent, action.Id, "approve", null, Ct))).Status);
        // Even an agent somehow holding the Approver role in memory is still refused because !IsHuman.
        var forgedApproverAgent = agent with { Roles = [Roles.Poster, Roles.Approver, Roles.Admin] };
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            t.Broker.DecideAsync(forgedApproverAgent, action.Id, "approve", null, Ct))).Status);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            t.Broker.SetPauseAsync(forgedApproverAgent, true, "trying to pause", Ct))).Status);

        // Non-admin human cannot pause broker or read audit log.
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            t.Broker.SetPauseAsync(reader, true, "not an admin", Ct))).Status);
        var auditLog = new AuditLog(t.Db, t.Audit);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            auditLog.QueryAsync(reader, new AuditQuery(), Ct))).Status);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            auditLog.ExportCsvAsync(forgedApproverAgent, new AuditQuery(), Ct))).Status);

        // Poster-only human cannot create watchlists (needs Hunter).
        var watchlists = new WatchlistService(t.Db, t.Audit, t.Ms, t.Settings, NullLogger<WatchlistService>.Instance);
        Assert.Equal(403, (await Assert.ThrowsAsync<BoardException>(() =>
            watchlists.CreateAsync(reader, new WatchlistCreateInput("rbac-test", "RBAC Test", null, "generic", "val", null, null, false), Ct))).Status);

        // Admin human can pause and resume cleanly.
        var paused = await t.Broker.SetPauseAsync(analyst, true, "maintenance window", Ct);
        Assert.True(paused.Paused);
        var resumed = await t.Broker.SetPauseAsync(analyst, false, "maintenance complete", Ct);
        Assert.False(resumed.Paused);
    }

    // ── On-demand incident sync rate limiting & audit + watchlist offset clamping ────────────────

    private sealed class FakeGraphIncident(string graphId) : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            var json = TestBoard.SampleIncident(graphId).GetRawText();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") });
        }
    }

    [DbFact]
    public async Task On_demand_incident_sync_is_rate_limited_and_audited()
    {
        var graphId = "991234";
        var fake = new FakeGraphIncident(graphId);
        var policy = new Policy { Limits = new Limits { Agent = new LimitSet { Lookup = new RateLimit(2, 3600) } } };
        var limiter = new RateLimiter(t.Db, t.Audit, policy);
        var ms = new MsClient(new HttpClient(fake), credential: null, origins: new MsOrigins("http://graph.test", "http://mde.test", Mocked: true));
        var ingest = new Ingest(t.Db, t.Board, ms, t.System, t.Settings, t.Runner, null, limiter, t.Audit);

        var agent = await t.As("agent");
        var (o1, id1) = await ingest.SyncOneAsync(graphId, agent, Ct);
        Assert.Equal(UpsertOutcome.Created, o1);
        Assert.Equal(graphId, id1);

        var (o2, _) = await ingest.SyncOneAsync(graphId, agent, Ct);
        Assert.Equal(UpsertOutcome.Unchanged, o2);

        // 3rd call hits the lookup rate limit BEFORE reaching Microsoft Graph.
        var callsBefore = fake.Calls;
        var ex = await Assert.ThrowsAsync<BoardException>(() => ingest.SyncOneAsync(graphId, agent, Ct));
        Assert.Equal(429, ex.Status);
        Assert.Equal(callsBefore, fake.Calls);

        // Both successful syncs were audited with actor and graph_id.
        Assert.Equal(2, await t.ScalarAsync("select count(*) from audit_log where event = 'incident.synced' and actor_id = @a and subject = @g",
            ("a", agent.Id), ("g", graphId)));
    }

    [DbFact]
    public async Task Watchlist_detail_clamps_offset_between_zero_and_ten_thousand()
    {
        var hunter = await t.As("analyst");
        var wl = new WatchlistService(t.Db, t.Audit, t.Ms, t.Settings, NullLogger<WatchlistService>.Instance);
        var alias = $"offset-{Guid.NewGuid():N}"[..16];
        await wl.CreateAsync(hunter, new WatchlistCreateInput(alias, "Offset Clamp Test", null, "generic", "val", null, null, false), Ct);

        var high = JsonSerializer.SerializeToElement(await wl.GetDetailAsync(alias, offset: 999_999, ct: Ct));
        Assert.Equal(10_000, high.GetProperty("offset").GetInt32());

        var low = JsonSerializer.SerializeToElement(await wl.GetDetailAsync(alias, offset: -50, ct: Ct));
        Assert.Equal(0, low.GetProperty("offset").GetInt32());
    }
}

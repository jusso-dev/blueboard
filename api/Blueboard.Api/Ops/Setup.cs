using Blueboard.Contracts;
using System.Globalization;
using Blueboard.Api.Actions;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Graph;

namespace Blueboard.Api.Ops;

public static class CheckStatus
{
    public const string Ok = "ok";
    public const string Warning = "warning";
    public const string Failed = "failed";
}

/// <summary>One line on the setup page / in `blueboard doctor`. Status is always a word, Fix names the script or setting.</summary>
public sealed record Check(string Id, string Name, string Status, string Detail, string? Fix = null, IReadOnlyList<string>? Lines = null);

public sealed record SetupReport(DateTimeOffset CheckedAt, bool Ok, IReadOnlyList<Check> Checks);

/// <summary>What the shell banner needs on every page: cheap, no Microsoft calls.</summary>
public sealed record BoardStatus(string Broker, string? PausedBy, DateTimeOffset? PausedAt, string Policy, int Held, int SessionIdleMinutes = 0,
    bool AutomationPaused = false, string? AutomationPausedBy = null, int PendingPolicyChanges = 0);

/// <summary>
/// The setup checklist (issue #2): is the board ready, in plain words, with what to do next for each failing line.
/// Shared by GET /api/setup and `blueboard doctor`. Microsoft checks are harmless reads only (GETs plus one
/// runHuntingQuery POST); write permissions are read from the managed identity token's roles claim, never by
/// calling a write endpoint. Results never include tokens, URLs with secrets or policy contents beyond counts.
/// </summary>
public sealed class Setup(Db db, Settings settings, Policy policy, MsClient ms, Notifier notifier, Connectors.ConnectorHub? connectors = null)
{
    private static readonly TimeSpan CacheFor = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(15);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private SetupReport? _cached;

    /// <summary>The report, cached for 60 seconds so the page can't be used to hammer Graph.</summary>
    public async Task<SetupReport> GetAsync(CancellationToken ct = default)
    {
        if (_cached is { } c && DateTimeOffset.UtcNow - c.CheckedAt < CacheFor) return c;
        await _gate.WaitAsync(ct);
        try
        {
            if (_cached is { } c2 && DateTimeOffset.UtcNow - c2.CheckedAt < CacheFor) return c2;
            return _cached = await RunAsync(ct);
        }
        finally { _gate.Release(); }
    }

    public void Invalidate() => _cached = null;

    public async Task<SetupReport> RunAsync(CancellationToken ct = default)
    {
        var checks = new List<Check> { await DatabaseAsync(ct), Auth(), await IngestAsync(ct) };
        checks.AddRange(await MicrosoftAsync(ct));
        checks.Add(await BrokerAsync(ct));
        checks.Add(PolicyCheck());
        checks.Add(await AccessAsync(ct));
        checks.Add(await AgentsAsync(ct));
        checks.Add(await NotificationsAsync(ct));
        checks.Add(await AuditExportAsync(ct));
        checks.Add(await RetentionAsync(ct));
        checks.Add(await ConnectorsAsync(ct));
        checks.Add(Jobs(settings));
        return new SetupReport(DateTimeOffset.UtcNow, checks.All(c => c.Status != CheckStatus.Failed), checks);
    }

    // 1. database ----------------------------------------------------------------------------------
    private async Task<Check> DatabaseAsync(CancellationToken ct)
    {
        const string name = "Database";
        try
        {
            var applied = new HashSet<string>();
            await using (var cmd = db.Command("select name from schema_migrations"))
            await using (var r = await cmd.ExecuteReaderAsync(ct))
                while (await r.ReadAsync(ct)) applied.Add(r.GetString(0));
            var dir = Path.Combine(AppContext.BaseDirectory, "migrations");
            var files = Directory.Exists(dir) ? Directory.GetFiles(dir, "*.sql").Select(Path.GetFileName).OfType<string>().Order(StringComparer.Ordinal).ToList() : [];
            var pending = files.Where(f => !applied.Contains(f)).ToList();
            if (files.Count == 0) return new("database", name, CheckStatus.Warning, "Reachable, but no migration files ship with this build, so currency can't be checked.");
            if (pending.Count == 0)
            {
                // db/migrations/009: requests should run as a member of blueboard_app that can't rewrite audit_log.
                await using var roleCmd = db.Command("""
                    select current_user::text,
                           case when exists (select 1 from pg_roles where rolname = 'blueboard_app')
                                then pg_has_role(current_user, 'blueboard_app', 'member') else false end,
                           has_table_privilege(current_user, 'audit_log', 'UPDATE')
                    """);
                await using var rr = await roleCmd.ExecuteReaderAsync(ct);
                await rr.ReadAsync(ct);
                var (role, member, canUpdate) = (rr.GetString(0), rr.GetBoolean(1), rr.GetBoolean(2));
                return member && !canUpdate
                    ? new("database", name, CheckStatus.Ok, $"Reachable. All {files.Count} migrations applied. Requests run as {role} (blueboard_app: audit_log is append-only).")
                    : new("database", name, CheckStatus.Warning,
                        $"Reachable. All {files.Count} migrations applied, but requests run as {role}, which owns the schema: a bug or stolen token could change tables. audit_log still refuses updates and deletes.",
                        "Deploy with the separate database identity (main.bicep dbRuntimeRole=true, the default), or set PG_MIGRATE_USER and a PGUSER that is a member of blueboard_app. See docs/SECURITY.md.");
            }
            return pending.Count == 0
                ? new("database", name, CheckStatus.Ok, $"Reachable. All {files.Count} migrations applied.")
                : new("database", name, CheckStatus.Failed, $"Reachable, but {pending.Count} migration(s) not applied: {string.Join(", ", pending)}.",
                    "Restart the Function App (migrations run at start-up) or run `blueboard migrate`, then check Application Insights for 'database migration failed'.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new("database", name, CheckStatus.Failed, $"Not reachable ({ex.GetType().Name}).",
                "Check PGHOST / DATABASE_URL, the PostgreSQL firewall or private endpoint, and that PGUSER exists on the server (blueboard-id-db is created by the migration identity, the Entra admin, on first start; see docs/OPERATIONS.md § Database roles).");
        }
    }

    // 2. auth --------------------------------------------------------------------------------------
    private Check Auth()
    {
        const string name = "Sign-in";
        if (settings.DevAuth)
            return new("auth", name, CheckStatus.Warning, "DEV_AUTH is on: anyone who can reach the API can pick an identity. Local development only (refused in Azure).",
                "Unset DEV_AUTH everywhere except your own machine.");
        if (settings.TenantId is null || settings.ApiAudience is null)
            return new("auth", name, CheckStatus.Failed, "Entra bearer tokens can't be validated: AZURE_TENANT_ID or BOARD_API_AUDIENCE is not set.",
                "Run ./infra/entra-app.sh, then redeploy with ./infra/deploy.sh (it sets both).");
        return new("auth", name, CheckStatus.Ok, $"Entra bearer tokens for {settings.ApiAudience} (people with the Board.Access scope, agents app-only).");
    }

    // 3. ingest ------------------------------------------------------------------------------------
    public sealed record IngestRun(DateTimeOffset At, int Fetched = 0, string? Error = null);

    private async Task<Check> IngestAsync(CancellationToken ct)
    {
        const string name = "Incident ingest";
        var kv = new KvState(db);
        IngestRun? ok = null, err = null;
        List<IngestFailure> stuck = [];
        try
        {
            ok = await kv.GetAsync<IngestRun>(KvState.IngestLastSuccess, ct);
            err = await kv.GetAsync<IngestRun>(KvState.IngestLastError, ct);
            stuck = await kv.GetAsync<List<IngestFailure>>(Ingest.FailedKey, ct) ?? [];
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { /* the database check reports it */ }
        if (!settings.IngestEnabled)
            return new("ingest", name, CheckStatus.Warning, "Off (INGEST_ENABLED is not true): no incidents are posted from Defender.",
                "Redeploy with INGEST_ENABLED=true (the default for ./infra/deploy.sh).");
        if (err is not null && (ok is null || err.At > ok.At))
            return new("ingest", name, CheckStatus.Failed, $"Last run failed {Ago(err.At)}: {err.Error}",
                "Check SecurityIncident.Read.All and SecurityAlert.Read.All on the board identity (./infra/grant-permissions.sh).");
        if (stuck.Count > 0)
            return new("ingest", name, CheckStatus.Failed, $"{stuck.Count} incident(s) could not be stored and are not on the board: {string.Join(", ", stuck.Take(10).Select(f => f.GraphId))}. Other incidents are still ingested.",
                "Work these in the Defender portal for now. The board tries each again at least hourly; the reason is below and in Application Insights (ingest-incidents).",
                stuck.Take(20).Select(f => $"Incident {f.GraphId}: {f.Error} (first {Ago(f.FirstAt)}, {f.Attempts} attempt(s))").ToList());
        if (ok is null)
            return new("ingest", name, CheckStatus.Warning, "On, but no successful run yet (it runs every minute).", "Wait a minute and reload; if it stays empty, check Application Insights for the ingest-incidents function.");
        if (DateTimeOffset.UtcNow - ok.At > TimeSpan.FromMinutes(10))
            return new("ingest", name, CheckStatus.Warning, $"Last successful run {Ago(ok.At)}: it should run every minute.", "Check that the Function App is running and its timer triggers are enabled.");
        return new("ingest", name, CheckStatus.Ok, $"Last successful run {Ago(ok.At)} ({ok.Fetched} incident(s) fetched).");
    }

    // 4 + 5. Microsoft reads and write permissions ---------------------------------------------------
    /// <summary>Harmless read probes, then write permissions from the token's roles claim. Public for the no-write test.</summary>
    public async Task<IReadOnlyList<Check>> MicrosoftAsync(CancellationToken ct = default)
    {
        if (settings.DevAuth)
            return
            [
                new("reads", "Read permissions", CheckStatus.Warning, "Skipped in local development (DEV_AUTH): the probes would run as your own Azure sign-in, not the board's identity."),
                new("writes", "Write permissions", CheckStatus.Warning, "Skipped in local development (DEV_AUTH)."),
            ];
        return [await ReadsAsync(ct), await WritesAsync(ct)];
    }

    private static readonly (string Label, MsApi Api, string Path, string Permission)[] Probes =
    [
        ("List 1 incident", MsApi.Graph, "/v1.0/security/incidents?$top=1&$select=id", "SecurityIncident.Read.All"),
        ("Hunting query DeviceInfo | take 1", MsApi.Graph, "/v1.0/security/runHuntingQuery", "ThreatHunting.Read.All"),
        ("Read 1 user", MsApi.Graph, "/v1.0/users?$top=1&$select=id", "User.Read.All"),
        ("List 1 machine", MsApi.Defender, "/api/machines?$top=1", "Machine.Read.All"),
    ];

    private async Task<Check> ReadsAsync(CancellationToken ct)
    {
        var lines = new List<string>();
        var missing = new List<string>();
        foreach (var (label, api, path, perm) in Probes)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(ProbeTimeout);
            try
            {
                // runHuntingQuery is a POST, but KQL can't write: the one non-GET these checks make.
                if (path.EndsWith("/runHuntingQuery", StringComparison.Ordinal))
                    await ms.SendAsync(api, path, HttpMethod.Post, new { query = "DeviceInfo | take 1" }, timeout.Token);
                else
                    await ms.SendAsync(api, path, HttpMethod.Get, null, timeout.Token);
                lines.Add($"OK: {label} ({perm})");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                missing.Add(perm);
                lines.Add($"Failed: {label}: {Short(ex)} (needs {perm})");
            }
        }
        return missing.Count == 0
            ? new("reads", "Read permissions", CheckStatus.Ok, "Every harmless read worked.", null, lines)
            : new("reads", "Read permissions", CheckStatus.Failed, $"{missing.Count} of {Probes.Length} reads failed: {string.Join(", ", missing)}.",
                "Run ./infra/grant-permissions.sh (Privileged Role Administrator), then restart the Function App so it gets a fresh token.", lines);
    }

    private async Task<Check> WritesAsync(CancellationToken ct)
    {
        const string name = "Write permissions";
        var roles = new Dictionary<MsApi, string[]>();
        foreach (var api in new[] { MsApi.Graph, MsApi.Defender })
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(ProbeTimeout);
            try { roles[api] = await ms.TokenRolesAsync(api, timeout.Token); }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                return new("writes", name, CheckStatus.Failed, $"Couldn't get a token for the board's managed identity ({ex.GetType().Name}).",
                    "Check AZURE_CLIENT_ID matches the Function App's user-assigned identity (infra/main.bicep).");
            }
        }
        var lines = new List<string>();
        var missing = new SortedSet<string>(StringComparer.Ordinal);
        var kinds = Catalog.All.Keys.Where(k => !policy.Disabled.Contains(k)).Order(StringComparer.Ordinal).ToList();
        foreach (var k in kinds.Where(Permissions.AzureRoleFor.ContainsKey))
            lines.Add($"Not checked here: {k} needs the Azure role {Permissions.AzureRoleFor[k]} (see docs/THREAT_INTEL.md)");
        foreach (var k in kinds.Where(Permissions.ConnectorScopeFor.ContainsKey))
            lines.Add($"Not checked here: {k} runs with the connector's own credential ({Permissions.ConnectorScopeFor[k]}); see the Connectors check");
        foreach (var k in kinds.Where(Permissions.AlsoAzureRoleFor.ContainsKey))
            lines.Add($"Not checked here: {k} also needs the Azure role {Permissions.AlsoAzureRoleFor[k]}");
        foreach (var group in kinds.Where(Permissions.WriteFor.ContainsKey).GroupBy(k => Permissions.WriteFor[k]))
        {
            var perm = group.Key;
            var has = roles[perm.Api].Contains(perm.Name);
            if (!has) missing.Add(perm.Name);
            lines.Add(has
                ? $"Granted: {perm.Name} ({perm.ApiName}) for {string.Join(", ", group)}"
                : $"Not granted: brokered actions will fail: {perm.Name} ({perm.ApiName}) for {string.Join(", ", group)}");
        }
        if (kinds.Any(k => Catalog.Get(k).TracksMachineAction) && !roles[MsApi.Defender].Contains("Machine.ReadWrite.All"))
        {
            missing.Add("Machine.ReadWrite.All");
            lines.Add("Machine.ReadWrite.All is required to confirm Defender machine-action outcomes.");
        }
        if (notifier.Sinks().Any(s => s.Sink == "mail"))
        {
            var has = roles[MsApi.Graph].Contains(Permissions.MailSend.Name);
            if (!has) missing.Add(Permissions.MailSend.Name);
            lines.Add(has ? "Granted: Mail.Send (Microsoft Graph) for approver email" : "Not granted: approver email will fail: Mail.Send (Microsoft Graph)");
        }
        if (missing.Count == 0) return new("writes", name, CheckStatus.Ok, "Every action the policy allows has its permission.", null, lines);
        // Missing writes with the broker live is a failure; in dry run (or READ_ONLY=1 on purpose) it's a warning.
        return new("writes", name, settings.BrokerExecute ? CheckStatus.Failed : CheckStatus.Warning,
            $"Not granted: brokered actions will fail: {string.Join(", ", missing)}.",
            "Run ACTIONS=\"<kinds>\" ./infra/grant-permissions.sh for the actions you broker (Privileged Role Administrator), or list unused kinds under \"disabled\" in policy.json.",
            lines);
    }

    // 6. broker ------------------------------------------------------------------------------------
    public async Task<BoardStatus> StatusAsync(CancellationToken ct = default)
    {
        // Single round-trip for the 4-second polled /api/status banner (previously 4 sequential DB queries).
        await using var cmd = db.Command("""
            select
              (select value::text from kv_state where key = @bk) as broker_pause,
              (select value::text from kv_state where key = @ak) as auto_pause,
              (select count(*)::int from actions where status = 'approved' and held_at is not null) as held,
              (select count(*)::int from policy_changes where status = 'pending' and expires_at > now()) as pending
            """).With("bk", KvState.BrokerPaused).With("ak", PolicyStore.PauseKey);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        var pause = r.IsDBNull(0) ? null : Json.Deserialize<BrokerPause>(r.GetString(0));
        var auto = r.IsDBNull(1) ? null : Json.Deserialize<AutomationPause>(r.GetString(1));
        var held = r.GetInt32(2);
        var pending = r.GetInt32(3);
        var broker = pause?.Paused == true ? "paused" : settings.BrokerExecute ? "live" : "dry_run";
        return new BoardStatus(broker, pause?.Paused == true ? pause.By : null, pause?.Paused == true ? pause.At : null, PolicyState, held, settings.SessionIdleMinutes,
            auto?.Paused == true, auto?.Paused == true ? auto.By : null, pending);
    }

    private string PolicyState => policy.Missing ? "missing" : policy.Source is null ? "default" : "loaded";

    private async Task<Check> BrokerAsync(CancellationToken ct)
    {
        const string name = "Broker";
        BoardStatus s;
        try { s = await StatusAsync(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new("broker", name, CheckStatus.Failed, "Couldn't read the broker state from the database.");
        }
        var held = s.Held > 0 ? $" {s.Held} approved action(s) are held, waiting for Run now." : "";
        return s.Broker switch
        {
            "paused" => new("broker", name, CheckStatus.Warning, $"Paused by @{s.PausedBy} {Ago(s.PausedAt!.Value)}: approved actions are held, nothing runs.{held}",
                "Resume it on Admin → Participants when it's safe."),
            "dry_run" => new("broker", name, CheckStatus.Warning, $"Dry run (BROKER_EXECUTE=false): approved actions are recorded but never sent to Defender or Entra.{held}",
                "When policy.json is reviewed and every action is tested in a non-production tenant, redeploy with BROKER_EXECUTE=true."),
            _ => new("broker", name, CheckStatus.Ok, $"Live: approved actions run against your tenant.{held}"),
        };
    }

    // 7. policy ------------------------------------------------------------------------------------
    private Check PolicyCheck()
    {
        const string name = "Policy";
        var counts = $"{policy.ProtectedUsers.Length} protected user(s), {policy.ProtectedDevices.Length} device(s), {policy.ProtectedIndicators.Length} indicator(s); "
                     + $"{policy.AutoApprove.Length} auto-approved kind(s), {policy.Disabled.Length} disabled.";
        if (policy.Missing)
            return new("policy", name, CheckStatus.Failed, $"A policy is configured but its file wasn't found, so the built-in default is in force. {counts}",
                "Check BLUEBOARD_POLICY_FILE, or redeploy with POLICY_FILE=policy.json ./infra/deploy.sh.");
        if (policy.Source is null)
            return new("policy", name, CheckStatus.Warning, $"Default policy (no policy file): nothing is protected. {counts}",
                "Write policy.json (see docs/SECURITY.md § Action policy) and redeploy with POLICY_FILE=policy.json ./infra/deploy.sh.");
        var empty = policy.ProtectedUsers.Length + policy.ProtectedDevices.Length + policy.ProtectedIndicators.Length == 0;
        return empty
            ? new("policy", name, CheckStatus.Warning, $"Loaded from {policy.Source}, but every protected list is empty. {counts}",
                "Add break-glass accounts, domain controllers and your own domains to policy.json.")
            : new("policy", name, CheckStatus.Ok, $"Loaded from {policy.Source}. {counts}");
    }

    // 8. agents ------------------------------------------------------------------------------------
    private async Task<Check> AgentsAsync(CancellationToken ct)
    {
        const string name = "Agents";
        var lines = new List<string>();
        DateTimeOffset? latest = null;
        try
        {
            await using var cmd = db.Command("select handle, last_seen_at, enabled from principals where kind = 'agent' order by last_seen_at desc nulls last limit 50");
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var seen = r.Get<DateTimeOffset?>("last_seen_at");
                if (r.GetBoolean(2) && seen is { } s && (latest is null || s > latest)) latest = s;
                lines.Add($"@{r.GetString(0)}: {(seen is { } t ? $"last seen {Ago(t)}" : "never seen")}{(r.GetBoolean(2) ? "" : " (disabled)")}");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new("agents", name, CheckStatus.Failed, "Couldn't read principals from the database.");
        }
        if (lines.Count == 0)
            return new("agents", name, CheckStatus.Warning, "No agent has signed in yet.",
                "Give each agent identity Board.Post, Board.Hunt, Board.RequestActions (./infra/assign-roles.sh) and point it at /runtime/webhooks/mcp.");
        if (latest is null || DateTimeOffset.UtcNow - latest > TimeSpan.FromMinutes(15))
            return new("agents", name, CheckStatus.Warning, $"No agent seen in the last 15 minutes ({lines.Count} known).",
                "Check the agents are running and their tokens are for the board API audience.", lines);
        return new("agents", name, CheckStatus.Ok, $"Last agent check-in {Ago(latest.Value)} ({lines.Count} known).", null, lines);
    }

    // access: separation of duties --------------------------------------------------------------
    private async Task<Check> AccessAsync(CancellationToken ct)
    {
        var people = new List<(string Handle, string[] Roles)>();
        try
        {
            await using var cmd = db.Command("select handle, roles from principals where kind = 'human' and enabled order by handle limit 500");
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct)) people.Add((r.GetString(0), r.GetFieldValue<string[]>(1)));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new("access", AccessName, CheckStatus.Failed, "Couldn't read principals from the database.");
        }
        return Access(people, policy.RequireTwoApprovers.Length > 0);
    }

    internal const string AccessName = "Access (separation of duties)";

    /// <summary>
    /// Nobody approves their own request, and two-approver kinds need two people besides the requester. Counts the
    /// enabled people whose last token carried Board.Approve / Board.Admin. Roles are refreshed at each sign-in, so a
    /// person added to the approvers group appears here after their first visit.
    /// </summary>
    internal static Check Access(IReadOnlyList<(string Handle, string[] Roles)> people, bool twoApproverKinds)
    {
        var approvers = people.Where(p => p.Roles.Contains(Roles.Approver)).Select(p => "@" + p.Handle).ToList();
        var admins = people.Where(p => p.Roles.Contains(Roles.Admin)).Select(p => "@" + p.Handle).ToList();
        var needed = twoApproverKinds ? 3 : 2;
        var lines = new List<string>
        {
            $"Approvers ({approvers.Count}): {(approvers.Count == 0 ? "none signed in yet" : string.Join(", ", approvers.Take(20)))}",
            $"Admins ({admins.Count}): {(admins.Count == 0 ? "none signed in yet" : string.Join(", ", admins.Take(20)))}",
        };
        const string groups = "Add people to the approvers group (infra/entra-groups.sh, docs/ENTERPRISE-ACCESS.md); they appear here after they first sign in.";
        if (approvers.Count == 0)
            return new("access", AccessName, CheckStatus.Warning, "No approver has signed in: approval requests will wait with nobody to decide them.", groups, lines);
        if (approvers.Count < needed)
            return new("access", AccessName, CheckStatus.Warning,
                twoApproverKinds
                    ? $"{approvers.Count} approver(s): actions that need two approvers can stall when one of them requested it or is away. Have at least {needed}."
                    : $"Only {approvers.Count} approver: nobody can approve their own request, so their requests (and anything while they're away) wait. Have at least {needed}.",
                groups, lines);
        if (admins.Count == 0)
            return new("access", AccessName, CheckStatus.Warning, $"{approvers.Count} approvers, but no admin has signed in.", "Add at least one person to the admins group.", lines);
        return new("access", AccessName, CheckStatus.Ok, $"{approvers.Count} approvers and {admins.Count} admin(s); requesters never approve their own actions.", null, lines);
    }

    // notifications (#3) -----------------------------------------------------------------------------
    private async Task<Check> NotificationsAsync(CancellationToken ct)
    {
        const string name = "Notifications";
        var sinks = notifier.Sinks();
        if (sinks.Count == 0)
            return new("notify", name, CheckStatus.Warning, "Nobody is notified outside the board (approvals, questions, mentions, verdicts): no Teams, email, webhook, ntfy or iOS push (APNs) is configured.",
                "Set NOTIFY_TEAMS_WEBHOOK_URL, NOTIFY_MAIL_FROM + NOTIFY_MAIL_TO, NOTIFY_WEBHOOK_URL, NOTIFY_NTFY_URL or the APNS_* settings (docs/OPERATIONS.md).");
        IReadOnlyDictionary<string, (string Status, DateTimeOffset At, string? Error)> last;
        try { last = await notifier.LastDeliveryAsync(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { last = new Dictionary<string, (string, DateTimeOffset, string?)>(); }
        var lines = sinks.Select(s => s.Problem is { } p ? $"{s.Sink}: not usable: {p}"
            : last.TryGetValue(s.Sink, out var l) ? $"{s.Sink}: ready; last delivery {l.Status} {Ago(l.At)}{(l.Error is null ? "" : $" ({l.Error})")}"
            : $"{s.Sink}: ready; nothing sent yet").ToList();
        var broken = sinks.Where(s => s.Problem is not null).ToList();
        if (broken.Count > 0)
            return new("notify", name, CheckStatus.Failed, $"{broken.Count} sink(s) can't send: {string.Join(", ", broken.Select(b => b.Sink))}.",
                "Fix the settings named below (docs/OPERATIONS.md § Notifications), then use Send test notification.", lines);
        var failing = sinks.Where(s => last.TryGetValue(s.Sink, out var l) && l.Status == "failed").Select(s => s.Sink).ToList();
        if (failing.Count > 0)
            return new("notify", name, CheckStatus.Warning, $"Last delivery failed for {string.Join(", ", failing)}: people may not have been told.",
                "Check the receiving end (Teams workflow, mailbox, webhook receiver, ntfy server and its token, APNs key) and NOTIFY_ALLOWED_HOSTS, then use Send test notification.", lines);
        return new("notify", name, CheckStatus.Ok, $"{string.Join(", ", sinks.Select(s => s.Sink))}, approval reminders every {settings.NotifyRemindMinutes} minutes; which events go to whom is set under Settings → Notifications.", null, lines);
    }

    // audit export (#26) -------------------------------------------------------------------------------
    private async Task<Check> AuditExportAsync(CancellationToken ct)
    {
        const string name = "Audit export to Sentinel";
        if (settings.AuditDceEndpoint is null || settings.AuditDcrId is null)
            return new("audit_export", name, CheckStatus.Warning, "Off: audit_log stays in PostgreSQL only.",
                "Deploy with BB_PROFILE=production (Data Collection Rule + BlueboardAudit_CL), see docs/OPERATIONS.md.");
        if (AuditExporter.EndpointProblem(settings.AuditDceEndpoint) is { } problem)
            return new("audit_export", name, CheckStatus.Failed, problem, "Set AUDIT_DCE_ENDPOINT to the Data Collection Endpoint's logs ingestion URL.");
        try
        {
            var mark = await new KvState(db).GetAsync<AuditExporter.Mark>(KvState.AuditExportMark, ct);
            await using var cmd = db.Command("select count(*) from audit_export_pending");
            var behind = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture);
            if (mark?.Error is { } e && (mark.SentAt is null || mark.ErrorAt > mark.SentAt))
                return new("audit_export", name, CheckStatus.Failed, $"Last export failed {Ago(mark.ErrorAt!.Value)}: {e}. {behind} row(s) waiting.",
                    "Check the board identity has Monitoring Metrics Publisher on the Data Collection Rule (infra/main.bicep, production profile).");
            return behind > 1000
                ? new("audit_export", name, CheckStatus.Warning, $"{behind} audit rows waiting to be sent.", "Check Application Insights for the export-audit function.")
                : new("audit_export", name, CheckStatus.Ok, mark?.SentAt is { } at ? $"Last batch sent {Ago(at)}; {behind} row(s) waiting." : $"On; nothing sent yet ({behind} row(s) waiting).");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new("audit_export", name, CheckStatus.Failed, "Couldn't read the export state from the database.");
        }
    }

    // data retention ------------------------------------------------------------------------------
    private async Task<Check> RetentionAsync(CancellationToken ct)
    {
        RetentionResult? last;
        try { last = await new KvState(db).GetAsync<RetentionResult>(Retention.LastRunKey, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new("retention", RetentionName, CheckStatus.Failed, "Couldn't read the last retention run from the database.");
        }
        return RetentionCheck(settings.RetentionDays, last, DateTimeOffset.UtcNow);
    }

    internal const string RetentionName = "Data retention";

    // connectors (Okta, ServiceNow, Jira) ------------------------------------------------------------------
    private async Task<Check> ConnectorsAsync(CancellationToken ct)
    {
        const string name = "Connectors (Okta, ServiceNow, Jira)";
        if (connectors is null || !connectors.AnyEnabled)
            return new("connectors", name, CheckStatus.Ok, "None configured (optional). See docs/INTEGRATIONS.md to add Okta context and ticketing.");
        var lines = new List<string>();
        var failing = new List<string>();
        try
        {
            await using var cmd = db.Command("select connector, last_ok_at, last_error_at, last_error from connector_status");
            await using var r = await cmd.ExecuteReaderAsync(ct);
            var rows = new Dictionary<string, (DateTimeOffset? Ok, DateTimeOffset? Err, string? Msg)>();
            while (await r.ReadAsync(ct)) rows[r.GetString(0)] = (r.Get<DateTimeOffset?>("last_ok_at"), r.Get<DateTimeOffset?>("last_error_at"), r.Get<string>("last_error"));
            var c = settings.Connectors;
            foreach (var (id, on, auth) in new[]
            {
                ("okta", c.Okta.Enabled, c.Okta.AuthMode == "ssws" ? "SSWS token (less preferred than private_key_jwt)" : "private_key_jwt"),
                ("servicenow", c.ServiceNow.Enabled, c.ServiceNow.WebhookSecret is null ? "outbound only" : "outbound + signed inbound"),
                ("jira", c.Jira.Enabled, c.Jira.WebhookSecret is null ? "outbound only" : "outbound + signed inbound"),
            })
            {
                if (!on) continue;
                var st = rows.GetValueOrDefault(id);
                if (st.Err is { } e && (st.Ok is null || e > st.Ok)) { failing.Add(id); lines.Add($"Failing: {id} ({auth}) since {Ago(e)}: {st.Msg}"); }
                else lines.Add(st.Ok is { } ok ? $"OK: {id} ({auth}), last success {Ago(ok)}" : $"Not used yet: {id} ({auth}); use Test on Admin → Connectors");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new("connectors", name, CheckStatus.Failed, "Couldn't read connector health from the database.");
        }
        return failing.Count > 0
            ? new("connectors", name, CheckStatus.Warning, $"{failing.Count} connector(s) failing: {string.Join(", ", failing)}.",
                "Open Admin → Connectors, run Test, and check the credential (docs/admin/admin-sops.md SOP-15).", lines)
            : new("connectors", name, CheckStatus.Ok, $"{lines.Count} configured.", null, lines);
    }

    /// <summary>A timer whose schedule setting is missing never starts, and nothing else on the board would say so.</summary>
    internal static Check Jobs(Settings settings)
    {
        const string name = "Background job schedules";
        var missing = new List<string>();
        if (settings.AgentWakeupSchedule is null) missing.Add("AGENT_WAKEUP_SCHEDULE (follow-ups and agent webhooks)");
        if (settings.NotifySchedule is null) missing.Add("NOTIFY_SCHEDULE (notifications)");
        return missing.Count == 0
            ? new("jobs", name, CheckStatus.Ok, $"Agent wake-ups: {ScheduleService.Cadence(settings.AgentWakeupSchedule).ToLowerInvariant()}. Notifications: {ScheduleService.Cadence(settings.NotifySchedule).ToLowerInvariant()}.")
            : new("jobs", name, settings.DevAuth ? CheckStatus.Warning : CheckStatus.Failed, $"Not running, because the app setting is missing: {string.Join(", ", missing)}.",
                "Redeploy with ./infra/deploy.sh (main.bicep sets both). Running locally: copy them from api/Blueboard.Api/local.settings.example.json.");
    }

    internal static Check RetentionCheck(int days, RetentionResult? last, DateTimeOffset now)
    {
        if (days <= 0)
            return new("retention", RetentionName, CheckStatus.Warning, "Off: incidents, messages and actions are kept forever.",
                "Set your retention period (for example RETENTION_DAYS=365 ./infra/deploy.sh) after checking your records obligations. Preview it first: blueboard retention --days 365.");
        if (last is null)
            return new("retention", RetentionName, CheckStatus.Ok, $"{days} days. The first run is tonight (daily at 02:00 Sydney standard time).");
        if (last.Error is { } e)
            return new("retention", RetentionName, CheckStatus.Failed, $"{days} days, but the last run failed {Ago(last.At)}: {e}",
                "Check Application Insights for the retention function, then run blueboard retention --days " + days + " to preview.");
        if (now - last.At > TimeSpan.FromHours(50))
            return new("retention", RetentionName, CheckStatus.Warning, $"{days} days, but the last run was {Ago(last.At)}: it should run daily.",
                "Check that the Function App is running and its timer triggers are enabled.");
        return new("retention", RetentionName, CheckStatus.Ok,
            $"{days} days. Last run {Ago(last.At)}: removed {last.Incidents} incident(s), {last.Messages} message(s), {last.Actions} action(s), {last.Deliveries} delivery record(s). audit_log is kept.");
    }

    // helpers --------------------------------------------------------------------------------------
    private static string Short(Exception ex) => ex switch
    {
        BoardException b => b.Message.Length > 200 ? b.Message[..200] : b.Message,
        OperationCanceledException => "timed out",
        _ => ex.GetType().Name,
    };

    internal static string Ago(DateTimeOffset t)
    {
        var s = (DateTimeOffset.UtcNow - t).TotalSeconds;
        if (s < 90) return "just now";
        if (s < 5400) return $"{Math.Round(s / 60)} minutes ago";
        if (s < 172800) return $"{Math.Round(s / 3600)} hours ago";
        return $"{Math.Round(s / 86400)} days ago";
    }

    /// <summary>`blueboard doctor` output: one line per check, then detail lines and "How to fix".</summary>
    public static string Format(SetupReport report)
    {
        var sb = new System.Text.StringBuilder();
        foreach (var c in report.Checks)
        {
            sb.Append(c.Status switch { CheckStatus.Ok => "OK      ", CheckStatus.Warning => "WARNING ", _ => "FAILED  " })
              .Append(c.Name).Append(": ").AppendLine(c.Detail);
            foreach (var l in c.Lines ?? []) sb.Append("          ").AppendLine(l);
            if (c.Fix is not null && c.Status != CheckStatus.Ok) sb.Append("          How to fix: ").AppendLine(c.Fix);
        }
        sb.AppendLine(report.Ok ? "blueboard doctor: no failures" : "blueboard doctor: at least one check failed");
        return sb.ToString();
    }
}

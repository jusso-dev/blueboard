using System.Diagnostics;
using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Graph;
using Blueboard.Api.Intel;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Blueboard.Api.Ops;

/// <summary>
/// Recurring SOC schedules (/schedules), run history, pending one-shot follow-ups, scheduled action auto-reverts,
/// and built-in system timer visibility. Schedules never execute brokered write actions: they only run read-only
/// hunts/syncs or post claimable playbook steps / prompts onto the board.
/// </summary>
public sealed class ScheduleService(
    Db db, Audit audit, BoardService board, SystemPrincipal system, PlaybookRunner playbooks, PlaybookSet playbookSet,
    Enrichment enrichment, WatchlistService watchlists, Settings settings, ILogger<ScheduleService> log)
{
    public const int MaxSchedules = 50;

    /// <summary>
    /// A run still "running" after this long outlived any host: the Functions timeout is 30 minutes on Flex Consumption.
    /// </summary>
    internal static readonly TimeSpan StaleRunAfter = TimeSpan.FromMinutes(35);

    /// <summary>An interrupted timer run that posted nothing is re-run once, if it was due within this window.</summary>
    internal static readonly TimeSpan CatchUpWithin = TimeSpan.FromHours(6);

    internal const string InterruptedError = "interrupted: the host stopped before the run finished";
    public static readonly string[] Kinds = ["playbook", "kql_hunt", "watchlist_sync", "agent_prompt"];

    public sealed record ScheduleRow(
        Guid Id, string Name, string? Description, string Kind, string CronExpr, string CronDescription, string Timezone,
        string Channel, JsonElement Config, bool Enabled, DateTimeOffset? NextRunAt, DateTimeOffset? LastRunAt,
        string? LastStatus, string? LastError, Guid? LastMessageId, string? CreatedBy, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

    public sealed record ScheduleRunRow(
        Guid Id, Guid ScheduleId, string TriggeredBy, DateTimeOffset StartedAt, DateTimeOffset? FinishedAt,
        string Status, string? Summary, Guid? MessageId, string? Error);

    public sealed record FollowupView(
        Guid Id, string Principal, Guid MessageId, string Channel, Guid? IncidentId, string? IncidentGraphId,
        string Note, DateTimeOffset DueAt, DateTimeOffset CreatedAt);

    public sealed record RevertView(
        Guid ActionId, string Kind, string TargetSummary, string? IncidentGraphId, Guid? IncidentId,
        string RequestedBy, DateTimeOffset RevertAt, string? ReverseKind);

    public sealed record SystemJobView(
        string Id, string Name, string Cadence, string Description, bool Enabled, string? Flag,
        DateTimeOffset? LastRunAt, string? LastStatus, int? LastDurationMs, string? LastSummary, string? LastError);

    // ── Overview (/api/schedules) ────────────────────────────────────────────────────────────────

    public async Task<object> OverviewAsync(Principal me, CancellationToken ct = default)
    {
        var schedules = await ListAsync(ct);
        var followups = await ListFollowupsAsync(me, ct);
        var reverts = await ListPendingRevertsAsync(ct);
        var systemJobs = await ListSystemJobsAsync(ct);
        return new
        {
            can_edit = CanEdit(me),
            can_approve = me.Has(Roles.Approver) && me.Kind == "human",
            schedules,
            followups,
            reverts,
            system_jobs = systemJobs,
        };
    }

    public async Task<IReadOnlyList<ScheduleRow>> ListAsync(CancellationToken ct = default)
    {
        await using var cmd = db.Command("""
            select s.id, s.name, s.description, s.kind, s.cron_expr, s.timezone, s.channel, s.config::text,
                   s.enabled, s.next_run_at, s.last_run_at, s.last_status, s.last_error, s.last_message_id,
                   p.handle, s.created_at, s.updated_at
            from schedules s left join principals p on p.id = s.created_by
            order by s.enabled desc, s.next_run_at asc nulls last, s.name asc
            """);
        var list = new List<ScheduleRow>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadSchedule(r));
        return list;
    }

    public async Task<ScheduleRow?> GetAsync(Guid id, CancellationToken ct = default)
    {
        await using var cmd = db.Command("""
            select s.id, s.name, s.description, s.kind, s.cron_expr, s.timezone, s.channel, s.config::text,
                   s.enabled, s.next_run_at, s.last_run_at, s.last_status, s.last_error, s.last_message_id,
                   p.handle, s.created_at, s.updated_at
            from schedules s left join principals p on p.id = s.created_by
            where s.id = @id
            """).With("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadSchedule(r) : null;
    }

    public async Task<IReadOnlyList<ScheduleRunRow>> ListRunsAsync(Guid scheduleId, int limit = 25, CancellationToken ct = default)
    {
        limit = Math.Clamp(limit, 1, 100);
        await using var cmd = db.Command("""
            select id, schedule_id, triggered_by, started_at, finished_at, status, summary, message_id, error
            from schedule_runs where schedule_id = @id order by started_at desc limit @lim
            """).With("id", scheduleId).With("lim", limit);
        var list = new List<ScheduleRunRow>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new ScheduleRunRow(r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetFieldValue<DateTimeOffset>(3),
                r.Get<DateTimeOffset?>("finished_at"), r.GetString(5), r.Get<string>("summary"), r.Get<Guid?>("message_id"), r.Get<string>("error")));
        return list;
    }

    // ── CRUD ─────────────────────────────────────────────────────────────────────────────────────

    public async Task<ScheduleRow> CreateAsync(Principal me, ScheduleInput input, CancellationToken ct = default)
    {
        RequireEditor(me);
        await using (var cnt = db.Command("select count(*) from schedules"))
            if ((long)(await cnt.ExecuteScalarAsync(ct))! >= MaxSchedules)
                throw new BoardException($"at most {MaxSchedules} schedules per board");

        var (name, desc, kind, cron, tz, channel, cfg) = await ValidateInputAsync(input, ct);
        var next = input.Enabled ? cron.NextUtc(DateTimeOffset.UtcNow, ZoneOf(tz)) : null;

        await using var cmd = db.Command("""
            insert into schedules (name, description, kind, cron_expr, timezone, channel, config, enabled, next_run_at, created_by)
            values (@n, @d, @k, @c, @tz, @ch, @cfg::jsonb, @en, @next, @by)
            returning id
            """).With("n", name).With("d", desc).With("k", kind).With("c", cron.Expression).With("tz", tz)
            .With("ch", channel).With("cfg", cfg.GetRawText()).With("en", input.Enabled).With("next", next).With("by", me.Id);
        var id = (Guid)(await cmd.ExecuteScalarAsync(ct))!;
        await audit.WriteAsync(me.Id, "schedule.created", id.ToString(), new { name, kind, cron = cron.Expression, channel, enabled = input.Enabled }, ct);
        return (await GetAsync(id, ct))!;
    }

    public async Task<ScheduleRow> UpdateAsync(Principal me, Guid id, ScheduleInput input, CancellationToken ct = default)
    {
        RequireEditor(me);
        var existing = await GetAsync(id, ct) ?? throw BoardException.NotFound("schedule");
        var (name, desc, kind, cron, tz, channel, cfg) = await ValidateInputAsync(input, ct);
        var next = input.Enabled ? cron.NextUtc(DateTimeOffset.UtcNow, ZoneOf(tz)) : null;

        await using var cmd = db.Command("""
            update schedules
            set name = @n, description = @d, kind = @k, cron_expr = @c, timezone = @tz, channel = @ch,
                config = @cfg::jsonb, enabled = @en, next_run_at = @next, updated_at = now()
            where id = @id
            """).With("n", name).With("d", desc).With("k", kind).With("c", cron.Expression).With("tz", tz)
            .With("ch", channel).With("cfg", cfg.GetRawText()).With("en", input.Enabled).With("next", next).With("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
        await audit.WriteAsync(me.Id, "schedule.updated", id.ToString(), new { name, kind, cron = cron.Expression, enabled = input.Enabled }, ct);
        return (await GetAsync(id, ct))!;
    }

    public async Task<ScheduleRow> SetEnabledAsync(Principal me, Guid id, bool enabled, CancellationToken ct = default)
    {
        RequireEditor(me);
        var existing = await GetAsync(id, ct) ?? throw BoardException.NotFound("schedule");
        var next = enabled ? CronSchedule.Parse(existing.CronExpr).NextUtc(DateTimeOffset.UtcNow, ZoneOf(existing.Timezone)) : null;
        await using var cmd = db.Command("update schedules set enabled = @en, next_run_at = @next, updated_at = now() where id = @id")
            .With("en", enabled).With("next", next).With("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
        await audit.WriteAsync(me.Id, enabled ? "schedule.enabled" : "schedule.paused", id.ToString(), new { name = existing.Name }, ct);
        return (await GetAsync(id, ct))!;
    }

    public async Task<object> DeleteAsync(Principal me, Guid id, CancellationToken ct = default)
    {
        RequireEditor(me);
        await using var cmd = db.Command("delete from schedules where id = @id").With("id", id);
        if (await cmd.ExecuteNonQueryAsync(ct) == 0) throw BoardException.NotFound("schedule");
        await audit.WriteAsync(me.Id, "schedule.deleted", id.ToString(), null, ct);
        return new { id, deleted = true };
    }

    // ── Execution (manual Run Now + 1-minute Timer sweep) ────────────────────────────────────────

    public async Task<ScheduleRunRow> RunNowAsync(Principal me, Guid id, CancellationToken ct = default)
    {
        RequireEditor(me);
        var s = await GetAsync(id, ct) ?? throw BoardException.NotFound("schedule");
        await audit.WriteAsync(me.Id, "schedule.triggered_manually", id.ToString(), new { name = s.Name, kind = s.Kind }, ct);
        return await ExecuteOneAsync(s, $"@{me.Handle}", me, ct);
    }

    /// <summary>
    /// Called every minute by the run-schedules timer. Closes runs a stopped host left behind, then claims due schedules
    /// with SKIP LOCKED and executes each. The claim advances next_run_at and files the run row in one transaction, so
    /// a crash after the claim leaves a "running" row that the next sweep finds, instead of silently skipping the
    /// occurrence.
    /// </summary>
    public async Task<int> RunDueAsync(CancellationToken ct = default)
    {
        var catchUp = await RecoverInterruptedAsync(ct);

        var due = new List<(ScheduleRow Schedule, Guid RunId)>();
        await using (var conn = await db.OpenAsync(ct))
        await using (var tx = await conn.BeginTransactionAsync(ct))
        {
            var picked = new List<ScheduleRow>();
            await using (var pick = new NpgsqlCommand("""
                select s.id, s.name, s.description, s.kind, s.cron_expr, s.timezone, s.channel, s.config::text,
                       s.enabled, s.next_run_at, s.last_run_at, s.last_status, s.last_error, s.last_message_id,
                       p.handle, s.created_at, s.updated_at
                from schedules s left join principals p on p.id = s.created_by
                where s.enabled and s.next_run_at is not null and s.next_run_at <= now()
                order by s.next_run_at asc
                limit 10 for update of s skip locked
                """, conn, tx))
            await using (var r = await pick.ExecuteReaderAsync(ct))
                while (await r.ReadAsync(ct)) picked.Add(ReadSchedule(r));

            var now = DateTimeOffset.UtcNow;
            foreach (var s in picked)
            {
                var next = CronSchedule.Parse(s.CronExpr).NextUtc(now, ZoneOf(s.Timezone));
                await using (var adv = new NpgsqlCommand("update schedules set next_run_at = @n, updated_at = now() where id = @id", conn, tx)
                    .With("n", next).With("id", s.Id))
                    await adv.ExecuteNonQueryAsync(ct);
                await using var ins = new NpgsqlCommand("insert into schedule_runs (schedule_id, triggered_by, status) values (@s, 'timer', 'running') returning id", conn, tx)
                    .With("s", s.Id);
                due.Add((s, (Guid)(await ins.ExecuteScalarAsync(ct))!));
            }
            await tx.CommitAsync(ct);
        }

        foreach (var s in catchUp)
            await RunLoggedAsync(s, "timer (catch-up)", null, ct);
        foreach (var (s, runId) in due)
            await RunLoggedAsync(s, "timer", runId, ct);
        return due.Count + catchUp.Count;
    }

    private async Task RunLoggedAsync(ScheduleRow s, string triggeredBy, Guid? runId, CancellationToken ct)
    {
        try { await ExecuteOneAsync(s, triggeredBy, null, ct, runId); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "scheduled job {ScheduleId} ({Name}) failed", s.Id, s.Name);
        }
    }

    /// <summary>
    /// Closes runs left "running" by a host that stopped mid-run (crash, deployment, timeout) as interrupted errors.
    /// Returns the enabled schedules whose interrupted timer run was recent and posted nothing, to run once more:
    /// a run that did post is never repeated, so a crash can't double-post a hunt or a task.
    /// </summary>
    internal async Task<IReadOnlyList<ScheduleRow>> RecoverInterruptedAsync(CancellationToken ct)
    {
        var interrupted = new List<(Guid ScheduleId, string TriggeredBy, bool Posted, DateTimeOffset StartedAt)>();
        await using (var cmd = db.Command("""
            update schedule_runs r set status = 'error', finished_at = now(), error = @e, summary = 'Failed: ' || @e
            where r.status = 'running' and r.started_at < now() - make_interval(secs => @stale)
            returning r.schedule_id, r.triggered_by, r.started_at,
                      exists (select 1 from messages m where m.payload->>'schedule_id' = r.schedule_id::text and m.created_at >= r.started_at)
            """).With("e", InterruptedError).With("stale", StaleRunAfter.TotalSeconds))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct))
                interrupted.Add((r.GetGuid(0), r.GetString(1), r.GetBoolean(3), r.GetFieldValue<DateTimeOffset>(2)));
        if (interrupted.Count == 0) return [];

        var again = new List<ScheduleRow>();
        foreach (var run in interrupted.GroupBy(x => x.ScheduleId))
        {
            await using (var upd = db.Command("""
                update schedules set last_status = 'error', last_error = @e, updated_at = now()
                where id = @id and (last_run_at is null or last_run_at <= @at)
                """).With("e", InterruptedError).With("id", run.Key).With("at", run.Max(x => x.StartedAt)))
                await upd.ExecuteNonQueryAsync(ct);
            log.LogWarning("closed {Count} interrupted run(s) of schedule {ScheduleId}", run.Count(), run.Key);

            var timer = run.Where(x => x.TriggeredBy == "timer").ToList();
            if (timer.Count == 0 || timer.Any(x => x.Posted) || timer.Max(x => x.StartedAt) < DateTimeOffset.UtcNow - CatchUpWithin) continue;
            if (await GetAsync(run.Key, ct) is { Enabled: true } s) again.Add(s);
        }
        return again;
    }

    private async Task<ScheduleRunRow> ExecuteOneAsync(ScheduleRow s, string triggeredBy, Principal? actor, CancellationToken ct, Guid? claimedRun = null)
    {
        Guid runId;
        if (claimedRun is { } claimed) runId = claimed;
        else
            await using (var ins = db.Command("insert into schedule_runs (schedule_id, triggered_by, status) values (@s, @t, 'running') returning id")
                .With("s", s.Id).With("t", triggeredBy))
                runId = (Guid)(await ins.ExecuteScalarAsync(ct))!;

        var status = "ok";
        string? summary = null;
        string? error = null;
        Guid? msgId = null;
        OperationCanceledException? cancelled = null;

        try
        {
            // A timer run needs an owner who may still manage schedules. Agents can't make schedules any more, but one an
            // agent made before that, or one whose creator was disabled or lost the role, must not keep running as the
            // board (TM-12). A person who may can still run it by hand, or recreate it as their own.
            if (actor is null) await RunnableOwnerAsync(s.Id, ct);
            switch (s.Kind)
            {
                case "playbook":
                {
                    var pbId = J.Str(s.Config, "playbook_id") ?? throw new BoardException("missing playbook_id");
                    var ctx = J.Str(s.Config, "context");
                    var res = await playbooks.StartGeneralAsync(actor, pbId, s.Channel, s.Name, ctx, s.Id, ct);
                    msgId = res.RootMessageId;
                    summary = $"Started playbook '{pbId}' in #{s.Channel} ({res.StepsPosted} of {res.TotalSteps} step(s) posted).";
                    break;
                }
                case "watchlist_sync":
                {
                    var alias = J.Str(s.Config, "alias") ?? throw new BoardException("missing watchlist alias");
                    var wl = await watchlists.SyncAsync(actor, alias, ct);
                    summary = $"Synced watchlist '{wl.Alias}' ({wl.RowCount} rows via {wl.SourceKind}).";
                    if (s.Config.TryGetProperty("post_summary", out var ps) && ps.ValueKind == JsonValueKind.True)
                    {
                        var posted = await board.PostAsync(await system.GetAsync(ct), new PostInput(s.Channel,
                            $"**Scheduled watchlist sync — {IncidentSummary.Md(s.Name)}:** synced `{wl.Alias}` ({wl.RowCount} rows from `{wl.SourceKind}`).",
                            "status", Json.Element(new { state = "schedule_ran", schedule_id = s.Id, watchlist = wl.Alias, rows = wl.RowCount })), system: true, ct);
                        msgId = posted.Id;
                    }
                    break;
                }
                case "kql_hunt":
                {
                    var target = J.Str(s.Config, "target") ?? "defender";
                    var query = J.Str(s.Config, "query") ?? throw new BoardException("missing KQL query");
                    var timespan = J.Str(s.Config, "timespan") ?? "P1D";
                    var postOnlyIfHits = !s.Config.TryGetProperty("post_only_if_hits", out var po) || po.ValueKind != JsonValueKind.False;
                    // Checked again at run time, not only when saved: the rules may have tightened since.
                    Enrichment.ValidateKql(query, timespan);
                    var runner = actor ?? await HuntOwnerAsync(s.Id, ct);
                    var runPrincipal = new Principal(runner.Id, runner.Handle, runner.DisplayName, runner.Kind, [.. runner.Roles.Append(Roles.Hunter).Distinct()]);
                    var result = target == "sentinel"
                        ? await enrichment.SentinelQueryAsync(runPrincipal, query, timespan, ct)
                        : await enrichment.HuntAsync(runPrincipal, query, timespan, ct);
                    var json = JsonSerializer.SerializeToElement(result, Json.Options);
                    var total = json.TryGetProperty("total", out var t) && t.TryGetInt32(out var tv) ? tv : 0;
                    if (total > 0 || !postOnlyIfHits)
                    {
                        var snippet = query.Length > 300 ? query[..300] + "…" : query;
                        var body = $"**Scheduled hunt — {IncidentSummary.Md(s.Name)}** ({target}, `{timespan}`): **{total}** matching row(s).\n\n```kql\n{snippet}\n```";
                        var posted = await board.PostAsync(await system.GetAsync(ct), new PostInput(s.Channel, body, total > 0 ? "finding" : "status",
                            Json.Element(new { state = "scheduled_hunt", schedule_id = s.Id, target, timespan, total })), system: true, ct);
                        msgId = posted.Id;
                        summary = $"Ran {target} KQL hunt ({timespan}): {total} hit(s), posted to #{s.Channel}.";
                    }
                    else
                    {
                        status = "skipped";
                        summary = $"Ran {target} KQL hunt ({timespan}): 0 hits (post_only_if_hits enabled).";
                    }
                    break;
                }
                case "agent_prompt":
                {
                    var prompt = J.Str(s.Config, "prompt") ?? throw new BoardException("missing prompt");
                    var mentions = s.Config.TryGetProperty("mentions", out var ma) && ma.ValueKind == JsonValueKind.Array
                        ? ma.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!.Trim().TrimStart('@')).Where(x => x.Length > 0).Take(5).ToArray()
                        : [];
                    var prefix = mentions.Length > 0 ? string.Join(" ", mentions.Select(m => "@" + m)) + " " : "";
                    var body = $"{prefix}**Scheduled task — {IncidentSummary.Md(s.Name)}**\n\n{prompt}\n\nClaim this task, post your findings in thread, and mark it done.";
                    var posted = await board.PostAsync(await system.GetAsync(ct), new PostInput(s.Channel, body, "question",
                        Json.Element(new { state = "scheduled_prompt", schedule_id = s.Id })), system: true, ct);
                    msgId = posted.Id;
                    summary = $"Posted claimable task in #{s.Channel}" + (mentions.Length > 0 ? $" mentioning {string.Join(", ", mentions.Select(m => "@" + m))}" : "") + ".";
                    break;
                }
                default:
                    throw new BoardException($"unsupported schedule kind '{s.Kind}'");
            }
        }
        catch (OperationCanceledException ex)
        {
            // Host shutdown or an aborted Run now: record it, so the run doesn't show "running" for ever.
            cancelled = ex;
            status = "error";
            error = "cancelled before it finished";
            summary = $"Failed: {error}";
        }
        catch (Exception ex)
        {
            if (ex is not BoardException) log.LogWarning(ex, "schedule {ScheduleId} ({Name}) failed", s.Id, s.Name);
            status = "error";
            error = ErrorText.Safe(ex, 400);
            summary = $"Failed: {error}";
        }

        await using (var updRun = db.Command("""
            update schedule_runs set finished_at = now(), status = @st, summary = @sum, message_id = @m, error = @e
            where id = @id
            """).With("st", status).With("sum", summary).With("m", msgId).With("e", error).With("id", runId))
            await updRun.ExecuteNonQueryAsync(CancellationToken.None);

        await using (var updSched = db.Command("""
            update schedules set last_run_at = now(), last_status = @st, last_error = @e,
                last_message_id = coalesce(@m, last_message_id), updated_at = now()
            where id = @id
            """).With("st", status).With("e", error).With("m", msgId).With("id", s.Id))
            await updSched.ExecuteNonQueryAsync(CancellationToken.None);

        if (cancelled is not null) throw cancelled;
        return (await ListRunsAsync(s.Id, 1, ct)).First();
    }

    /// <summary>Refuses a timer run whose creator is gone, disabled, an agent, or no longer has Board.Hunt or Board.Admin.</summary>
    private async Task RunnableOwnerAsync(Guid scheduleId, CancellationToken ct)
    {
        await using var cmd = db.Command("""
            select p.handle, p.kind, p.enabled, p.roles from schedules s left join principals p on p.id = s.created_by where s.id = @id
            """).With("id", scheduleId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct) || r.IsDBNull(0))
            throw new BoardException("this schedule no longer runs on the timer: its creator no longer exists (recreate it to run it on the timer; Run now still works)");
        var handle = r.GetString(0);
        var may = r.GetString(1) == "human" && r.GetBoolean(2) && r.GetFieldValue<string[]>(3) is var roles
                  && (roles.Contains(Roles.Hunter) || roles.Contains(Roles.Admin));
        if (!may)
            throw new BoardException($"this schedule no longer runs on the timer: @{handle} may not manage schedules (recreate it to run it on the timer; Run now still works)");
    }

    /// <summary>
    /// Who a timer hunt runs as: the person who created the schedule, while they are still enabled and may manage
    /// schedules. The hunt is audited and rate-limited as them. A schedule whose owner was disabled, removed or lost
    /// Board.Hunt and Board.Admin stops hunting until someone who may recreates it.
    /// </summary>
    private async Task<Principal> HuntOwnerAsync(Guid scheduleId, CancellationToken ct)
    {
        await using var cmd = db.Command("""
            select p.id, p.handle, p.display_name, p.kind, p.roles, p.enabled
            from schedules s join principals p on p.id = s.created_by where s.id = @id
            """).With("id", scheduleId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) throw new BoardException("this hunt's owner no longer exists: recreate the schedule to run it");
        var owner = new Principal(r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetFieldValue<string[]>(4));
        if (!r.GetBoolean(5) || !CanEdit(owner))
            throw new BoardException($"@{owner.Handle} can no longer run hunts (disabled, or no Board.Hunt or Board.Admin): recreate the schedule to run it");
        return owner;
    }

    // ── Follow-ups & Scheduled Auto-Reverts ──────────────────────────────────────────────────────

    public async Task<IReadOnlyList<FollowupView>> ListFollowupsAsync(Principal me, CancellationToken ct = default)
    {
        var admin = me.Has(Roles.Admin);
        await using var cmd = db.Command($"""
            select f.id, p.handle, f.message_id, c.name, m.incident_id, i.graph_id, f.note, f.due_at, f.created_at
            from followups f
            join principals p on p.id = f.principal_id
            join messages m on m.id = f.message_id
            join channels c on c.id = m.channel_id
            left join incidents i on i.id = m.incident_id
            where f.fired_at is null {(admin ? "" : "and f.principal_id = @p")}
            order by f.due_at asc limit 100
            """);
        if (!admin) cmd.With("p", me.Id);
        var list = new List<FollowupView>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new FollowupView(r.GetGuid(0), r.GetString(1), r.GetGuid(2), r.GetString(3),
                r.Get<Guid?>("incident_id"), r.Get<string>("graph_id"), r.GetString(6),
                r.GetFieldValue<DateTimeOffset>(7), r.GetFieldValue<DateTimeOffset>(8)));
        return list;
    }

    public async Task<object> CancelFollowupAsync(Principal me, Guid id, CancellationToken ct = default)
    {
        me.Require(Roles.Poster);
        var admin = me.Has(Roles.Admin);
        await using var cmd = db.Command($"""
            update followups set fired_at = now()
            where id = @id and fired_at is null {(admin ? "" : "and principal_id = @p")}
            """).With("id", id);
        if (!admin) cmd.With("p", me.Id);
        if (await cmd.ExecuteNonQueryAsync(ct) == 0) throw BoardException.NotFound("pending follow-up");
        await audit.WriteAsync(me.Id, "followup.cancelled", id.ToString(), null, ct);
        return new { id, cancelled = true };
    }

    public async Task<IReadOnlyList<RevertView>> ListPendingRevertsAsync(CancellationToken ct = default)
    {
        await using var cmd = db.Command("""
            select a.id, a.kind, a.params::text, i.graph_id, a.incident_id, p.handle, a.revert_at
            from actions a
            join principals p on p.id = a.requested_by
            left join incidents i on i.id = a.incident_id
            where a.status = 'succeeded' and a.revert_at is not null and a.revert_state = 'scheduled'
            order by a.revert_at asc limit 50
            """);
        var list = new List<RevertView>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var kind = r.GetString(1);
            var targetSummary = ExtractTargetSummary(r.GetString(2));
            Blueboard.Api.Actions.Reversal.ReverseKind.TryGetValue(kind, out var revKind);
            list.Add(new RevertView(r.GetGuid(0), kind, targetSummary, r.Get<string>("graph_id"),
                r.Get<Guid?>("incident_id"), r.GetString(5), r.GetFieldValue<DateTimeOffset>(6), revKind));
        }
        return list;
    }

    // ── Built-in System Jobs heartbeat & catalog ─────────────────────────────────────────────────

    public async Task RecordSystemJobAsync(string jobId, Func<Task<string?>> work, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var summary = await work();
            sw.Stop();
            await UpsertSystemJobAsync(jobId, "ok", (int)sw.ElapsedMilliseconds, summary, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            await UpsertSystemJobAsync(jobId, "error", (int)sw.ElapsedMilliseconds, null, ErrorText.Safe(ex));
            throw;
        }
    }

    private async Task UpsertSystemJobAsync(string jobId, string status, int durationMs, string? summary, string? error)
    {
        try
        {
            await using var cmd = db.Command("""
                insert into system_job_status (job_id, last_run_at, last_status, last_duration_ms, last_summary, last_error, updated_at)
                values (@id, now(), @st, @ms, @sum, @err, now())
                on conflict (job_id) do update set
                  last_run_at = now(), last_status = excluded.last_status, last_duration_ms = excluded.last_duration_ms,
                  last_summary = excluded.last_summary, last_error = excluded.last_error, updated_at = now()
                """).With("id", jobId).With("st", status).With("ms", durationMs).With("sum", summary).With("err", error);
            await cmd.ExecuteNonQueryAsync(CancellationToken.None);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "could not record system_job_status for {Job}", jobId);
        }
    }

    public async Task<IReadOnlyList<SystemJobView>> ListSystemJobsAsync(CancellationToken ct = default)
    {
        var recorded = new Dictionary<string, (DateTimeOffset? At, string? Status, int? Ms, string? Summary, string? Error)>();
        await using (var cmd = db.Command("select job_id, last_run_at, last_status, last_duration_ms, last_summary, last_error from system_job_status"))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct))
                recorded[r.GetString(0)] = (r.Get<DateTimeOffset?>("last_run_at"), r.Get<string>("last_status"),
                    r.Get<int?>("last_duration_ms"), r.Get<string>("last_summary"), r.Get<string>("last_error"));

        var defs = new (string Id, string Name, string Cadence, string Desc, bool Enabled, string? Flag)[]
        {
            ("ingest-incidents", "Incident ingest (Defender XDR / Sentinel)", "Every 1 minute", "Polls Microsoft Graph Security incidents and posts new or updated cases into #incidents.", settings.IngestEnabled, "INGEST_ENABLED"),
            ("run-schedules", "Recurring SOC schedules", "Every 1 minute", "Evaluates enabled user-configured schedules on this page and dispatches due runs.", true, null),
            ("recover-actions", "Action recovery, expiry & auto-reverts", "Every 1 minute", "Recovers interrupted broker writes, expires undecided approvals and files due automatic reverts.", true, null),
            ("unlock-playbook-steps", "Playbook progressive step unlock", "Every 1 minute", "Unlocks checklist steps whose prerequisite steps are marked done across incidents and runs.", true, null),
            ("agent-wakeups", "Agent webhooks & follow-ups", Cadence(settings.AgentWakeupSchedule), "Fires due one-shot follow-up reminders and delivers signed webhook events to subscribed agents.", true, "WEBHOOK_ALLOWED_HOSTS"),
            ("notify-approvers", "Notifications dispatch", Cadence(settings.NotifySchedule), "Delivers Teams, email, webhook and ntfy notices for approvals, mentions and findings.", settings.NotifyTeamsWebhookUrl is not null || settings.NotifyWebhookUrl is not null || settings.NotifyMailFrom is not null || settings.NotifyNtfyUrl is not null, "NOTIFY_*"),
            ("connector-sync", "Okta / ServiceNow / Jira connector sync", "Every 1 minute", "Enriches new incidents from Okta, syncs board events to tickets and purges expired inbound nonces.", settings.Connectors.Okta.Enabled || settings.Connectors.ServiceNow.Enabled || settings.Connectors.Jira.Enabled, "OKTA_ORG_URL / SERVICENOW_* / JIRA_*"),
            ("export-audit", "Sentinel audit export (BlueboardAudit_CL)", "Every 1 minute", "Streams append-only audit_log rows to Microsoft Sentinel via Azure Monitor Logs Ingestion.", settings.AuditDceEndpoint is not null && settings.AuditDcrId is not null, "AUDIT_DCE_ENDPOINT"),
            ("agent-observability", "Agent budgets, risk scores & trace retention", "Every 10 minutes", "Refreshes daily/monthly agent budgets, recomputes 0–100 risk scores and purges expired tool traces.", true, null),
            ("ti-feeds", "External TI feeds (pwn.watch & CISA KEV)", "Every 15 minutes", "Fetches enabled threat intel feeds and posts watchlist matches to #intel.", settings.Ti.PwnWatch || settings.Ti.Kev, "TI_PWNWATCH_ENABLED / TI_KEV_ENABLED"),
            ("ti-sentinel-auto", "Sentinel TI indicator auto-enrichment", "Every 2 minutes", "Checks open incident IOCs against the tenant's Sentinel ThreatIntelIndicators table.", settings.Ti.Sentinel, "TI_SENTINEL_ENABLED"),
            ("ti-daily", "Daily EPSS & Defender inventory watches", "Daily 17:30 UTC", "Refreshes FIRST EPSS probabilities and syncs Defender Vulnerability Management software inventory.", settings.Ti.Epss || settings.Ti.Exposure, "TI_EPSS_ENABLED / TI_EXPOSURE_ENABLED"),
            ("retention", "Lifecycle & data retention sweep", "Daily 16:00 UTC", "Disables inactive accounts (if set) and purges resolved threads older than RETENTION_DAYS.", settings.RetentionDays > 0 || settings.InactiveDisableDays > 0, "RETENTION_DAYS / INACTIVE_DISABLE_DAYS"),
        };

        return defs.Select(d =>
        {
            recorded.TryGetValue(d.Id, out var rec);
            return new SystemJobView(d.Id, d.Name, d.Cadence, d.Desc, d.Enabled, d.Flag, rec.At, rec.Status, rec.Ms, rec.Summary, rec.Error);
        }).ToList();
    }

    // ── Validation & mapping helpers ─────────────────────────────────────────────────────────────

    /// <summary>A timer's cron setting in words, for the two shapes infra/main.bicep writes; anything else is shown as written.</summary>
    internal static string Cadence(string? cron) => cron?.Split(' ', StringSplitOptions.RemoveEmptyEntries) switch
    {
        null or [] => "Not scheduled (setting missing)",
        [['*', '/', .. var n], "*", "*", "*", "*", "*"] when int.TryParse(n, out var secs) => secs == 1 ? "Every second" : $"Every {secs} seconds",
        [var s, "*/1", "*", "*", "*", "*"] when int.TryParse(s, out _) => "Every 1 minute",
        _ => cron,
    };

    /// <summary>
    /// People with Board.Hunt or Board.Admin. Never an agent: a schedule posts as the board itself and keeps running on
    /// the timer with no actor, so an agent-created schedule would outlive the agent being disabled.
    /// </summary>
    internal static bool CanEdit(Principal me) => me.IsHuman && (me.Has(Roles.Hunter) || me.Has(Roles.Admin));

    /// <summary>A stored schedule's zone. Rows are validated on save; a zone this host doesn't know runs in UTC.</summary>
    internal static TimeZoneInfo ZoneOf(string? tz) => CronSchedule.TryZone(tz) ?? TimeZoneInfo.Utc;

    private static void RequireEditor(Principal me)
    {
        if (!me.IsHuman) throw BoardException.Forbidden("only people can manage schedules");
        if (!CanEdit(me)) throw BoardException.Forbidden("managing schedules requires Board.Hunt or Board.Admin");
    }

    private async Task<(string Name, string? Description, string Kind, CronSchedule Cron, string Timezone, string Channel, JsonElement Config)>
        ValidateInputAsync(ScheduleInput input, CancellationToken ct)
    {
        var name = WatchlistCsv.CleanCell(input.Name, 140);
        if (name.Length < 3) throw new BoardException("name must be 3–140 characters");
        var desc = string.IsNullOrWhiteSpace(input.Description) ? null : WatchlistCsv.CleanCell(input.Description, 1000);
        var kind = input.Kind.Trim().ToLowerInvariant();
        if (!Kinds.Contains(kind)) throw new BoardException($"kind must be one of {string.Join(", ", Kinds)}");
        var cron = CronSchedule.Parse(input.CronExpr);
        var zone = CronSchedule.TryZone(input.Timezone)
                   ?? throw new BoardException("timezone must be UTC or an IANA time zone such as Australia/Sydney");
        if (cron.NextUtc(DateTimeOffset.UtcNow, zone) is null)
            throw new BoardException($"cron_expr '{cron.Expression}' never fires (check the day and month)");
        var minGap = cron.MinIntervalMinutes(DateTimeOffset.UtcNow, zone);
        if (kind is "kql_hunt" or "watchlist_sync" && minGap < 15)
            throw new BoardException($"{kind} schedules must run at most once every 15 minutes");
        if (minGap < 5)
            throw new BoardException("schedules must run at most once every 5 minutes");

        var tz = zone.Id;
        var channel = string.IsNullOrWhiteSpace(input.Channel) ? "triage" : input.Channel.Trim().TrimStart('#').ToLowerInvariant();
        await board.ResolveChannelAsync(channel, ct);

        var cfg = input.Config is { ValueKind: JsonValueKind.Object } c ? c : Json.Element(new { });
        switch (kind)
        {
            case "playbook":
            {
                var pbId = J.Str(cfg, "playbook_id") ?? throw new BoardException("config.playbook_id is required");
                if (playbookSet.Get(pbId) is null) throw new BoardException($"unknown playbook '{pbId}'");
                break;
            }
            case "watchlist_sync":
            {
                var alias = J.Str(cfg, "alias") ?? throw new BoardException("config.alias is required");
                var wl = await watchlists.GetByAliasAsync(alias, ct) ?? throw new BoardException($"unknown watchlist '{alias}'");
                if (wl.SourceKind is not ("sentinel_arm" or "sentinel_kql"))
                    throw new BoardException($"watchlist '{alias}' is not Sentinel-synced (source: {wl.SourceKind})");
                break;
            }
            case "kql_hunt":
            {
                var target = J.Str(cfg, "target") ?? "defender";
                if (target is not ("defender" or "sentinel")) throw new BoardException("config.target must be 'defender' or 'sentinel'");
                var query = J.Str(cfg, "query") ?? throw new BoardException("config.query is required");
                var timespan = J.Str(cfg, "timespan") ?? "P1D";
                Enrichment.ValidateKql(query, timespan);
                break;
            }
            case "agent_prompt":
            {
                var prompt = J.Str(cfg, "prompt") ?? throw new BoardException("config.prompt is required");
                if (prompt.Trim().Length is < 5 or > 2000) throw new BoardException("config.prompt must be 5–2000 characters");
                if (BoardService.DetectSecretLeak(prompt) is not null) throw new BoardException("refusing secret or credential in schedule prompt");
                break;
            }
        }
        return (name, desc, kind, cron, tz, channel, cfg);
    }

    private static ScheduleRow ReadSchedule(NpgsqlDataReader r)
    {
        var expr = r.GetString(4);
        return new ScheduleRow(
            r.GetGuid(0), r.GetString(1), r.Get<string>("description"), r.GetString(3), expr, CronSchedule.Describe(expr, r.GetString(5)),
            r.GetString(5), r.GetString(6), Json.ParseElement(r.GetString(7)),
            r.GetBoolean(8), r.Get<DateTimeOffset?>("next_run_at"), r.Get<DateTimeOffset?>("last_run_at"),
            r.Get<string>("last_status"), r.Get<string>("last_error"), r.Get<Guid?>("last_message_id"),
            r.Get<string>("handle"), r.GetFieldValue<DateTimeOffset>(15), r.GetFieldValue<DateTimeOffset>(16));
    }

    private static string ExtractTargetSummary(string paramsJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(paramsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return "";
            foreach (var k in new[] { "machine_id", "user_id", "user", "indicator", "app_id", "service_principal_id", "name", "managed_device_id" })
                if (doc.RootElement.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String)
                    return v.GetString()!;
        }
        catch { }
        return "";
    }
}

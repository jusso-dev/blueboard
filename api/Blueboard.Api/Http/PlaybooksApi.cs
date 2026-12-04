using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Blueboard.Api.Actions;
using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Intel;
using Blueboard.Api.Ops;
using Blueboard.Api.Webhooks;
using Blueboard.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace Blueboard.Api.Http;

/// <summary>
/// Dedicated Playbooks Hub (/playbooks): full playbook inspection (step DAG, prerequisites, effective policy modes,
/// attached triggers &amp; schedules, historical cost estimate), unified active/past Runs ("Sessions") view with
/// Needs-Input filter, on-demand launching, and Perception-style External Advisory URL → Emerging-Threat Playbook.
/// </summary>
public sealed partial class PlaybooksApi(
    Endpoint ep, Db db, PlaybookSet playbooks, PlaybookRunner runner, Policy policy, IntelService intel, Settings settings,
    PolicyStore? policyStore = null, ScheduleService? schedules = null)
{
    private const int MaxAdvisoryBytes = 512 * 1024;
    private static CancellationToken Ct(HttpRequest r) => r.HttpContext.RequestAborted;
    [GeneratedRegex(@"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)] private static partial Regex HtmlTitle();
    [GeneratedRegex(@"<(script|style|noscript)[^>]*>.*?</\1>", RegexOptions.IgnoreCase | RegexOptions.Singleline)] private static partial Regex HtmlNoise();
    [GeneratedRegex(@"<[^>]+>")] private static partial Regex HtmlTags();

    private async Task<Policy> EffectivePolicyAsync(CancellationToken ct) =>
        policyStore is null ? policy : await policyStore.CurrentAsync(ct);

    [Function("playbooks-catalog")]
    [RouteDoc("Playbooks hub catalog: all loaded playbooks with full steps, stages, integrity hash, triggers, schedules and historical run stats")]
    public Task<IActionResult> Catalog([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "playbooks/catalog")] HttpRequest req) =>
        ep.RunAsync(req, async me =>
        {
            var ct = Ct(req);
            var eff = await EffectivePolicyAsync(ct);
            var allSchedules = schedules is not null ? await schedules.ListAsync(ct) : [];
            var runCounts = await LoadRunStatsAsync(ct);
            var triggers = policyStore is not null ? (await policyStore.ViewAsync(me, ct)).Triggers : [];

            var items = playbooks.All.Select(pb =>
            {
                var pbTriggers = triggers.Where(t => string.Equals(t.PlaybookId, pb.Id, StringComparison.OrdinalIgnoreCase)).ToList();
                var pbSchedules = allSchedules.Where(s => s.Kind == "playbook" && string.Equals(J.Str(s.Config, "playbook_id"), pb.Id, StringComparison.OrdinalIgnoreCase)).ToList();
                runCounts.TryGetValue(pb.Id, out var stats);
                return new
                {
                    id = pb.Id,
                    title = pb.Title,
                    file = pb.File,
                    scope = pb.Scope,
                    priority = pb.Priority,
                    content_hash = pb.ContentHash.Length >= 12 ? pb.ContentHash[..12] : pb.ContentHash,
                    full_hash = pb.ContentHash,
                    match = pb.Match,
                    notes = pb.Notes,
                    stages = pb.Steps.Select(s => s.Stage).Distinct().ToArray(),
                    steps = pb.Steps.Select((s, idx) => new
                    {
                        index = idx + 1,
                        id = s.Id,
                        stage = s.Stage,
                        title = s.Title,
                        detail = s.Detail,
                        after = s.After,
                        suggested_action = s.SuggestedAction,
                        suggested_action_mode = s.SuggestedAction is { } ak ? PolicyModeFor(eff, ak) : null,
                    }).ToArray(),
                    trigger_count = pbTriggers.Count(t => t.Enabled),
                    triggers = pbTriggers,
                    schedule_count = pbSchedules.Count(s => s.Enabled),
                    schedules = pbSchedules.Select(s => new { s.Id, s.Name, s.CronExpr, s.CronDescription, s.Enabled, s.NextRunAt, s.Channel }).ToArray(),
                    total_runs = stats.TotalRuns,
                    active_runs = stats.ActiveRuns,
                    avg_cost_usd = stats.AvgCostUsd,
                };
            }).ToList();

            return new
            {
                playbooks = items,
                problems = playbooks.Problems,
                can_edit_triggers = me.Has(Roles.Admin),
                can_schedule = me.Has(Roles.Hunter) || me.Has(Roles.Admin),
            };
        });

    [Function("playbooks-runs")]
    [RouteDoc("Unified active and completed playbook runs across incidents, threat intel findings and scheduled runs, with Needs-Input flags")]
    public Task<IActionResult> Runs([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "playbooks/runs")] HttpRequest req) =>
        ep.RunAsync(req, async _ => await LoadRunsAsync(req.Query["filter"].FirstOrDefault(), Ct(req)));

    [Function("playbooks-run-start")]
    [RouteDoc("Launch a playbook on demand (attach to an incident, run for a TI finding, or start in a channel)", Body = typeof(PlaybookRunInput))]
    public Task<IActionResult> Start([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "playbooks/{id}/run")] HttpRequest req, string id) =>
        ep.RunAsync(req, async me =>
        {
            var ct = Ct(req);
            var pb = playbooks.Get(id) ?? throw BoardException.NotFound($"playbook '{id}'");
            var body = req.ContentLength is > 0 ? await Endpoint.BodyAsync<PlaybookRunInput>(req) : new PlaybookRunInput();

            if (pb.Scope == Playbooks.IncidentScope && !string.IsNullOrWhiteSpace(body.Incident))
                return await runner.AttachByIdAsync(me, body.Incident!, pb.Id, ct);

            if (pb.Scope == Playbooks.IntelScope && body.TiFindingId is { } fid)
                return await runner.StartForTiFindingAsync(me, fid, pb.Id, ct);

            var channel = string.IsNullOrWhiteSpace(body.Channel)
                ? (pb.Scope == Playbooks.IntelScope ? "intel" : "triage")
                : body.Channel!.Trim().TrimStart('#').ToLowerInvariant();
            var (runId, rootMsgId, posted, total) = await runner.StartGeneralAsync(me, pb.Id, channel, body.Title, body.Context, null, ct);
            return new { run_id = runId, playbook_id = pb.Id, title = body.Title ?? pb.Title, channel, root_message_id = rootMsgId, steps_posted = posted, total_steps = total };
        });

    [Function("playbooks-launch-url")]
    [RouteDoc("Fetch an external threat advisory URL safely via OutboundGuard (untrusted data), record a TI finding and start emerging-threat-detection in #intel", Body = typeof(PlaybookUrlLaunchInput))]
    public Task<IActionResult> LaunchFromUrl([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "playbooks/launch-url")] HttpRequest req) =>
        ep.RunAsync(req, async me =>
        {
            me.Require(Roles.Poster);
            var ct = Ct(req);
            var input = await Endpoint.BodyAsync<PlaybookUrlLaunchInput>(req);
            var safeUrl = J.SafeUrl(input.Url.Trim()) ?? throw new BoardException("url must be a valid https:// URL");
            var uri = new Uri(safeUrl);
            var pbId = string.IsNullOrWhiteSpace(input.PlaybookId) ? PlaybookRunner.DefaultIntelPlaybook : input.PlaybookId!.Trim();
            var pb = playbooks.Get(pbId) ?? throw BoardException.NotFound($"playbook '{pbId}'");
            if (pb.Scope != Playbooks.IntelScope)
                throw new BoardException($"playbook '{pbId}' must have scope 'intel' to launch from an advisory URL");

            string fetchedTitle;
            string excerpt;
            if (settings.DemoMode && settings.DevAuth)
            {
                // Local demo mode never touches the public internet.
                fetchedTitle = !string.IsNullOrWhiteSpace(input.Title) ? input.Title!.Trim() : $"External advisory from {uri.Host}";
                excerpt = $"[Demo mode — external fetch skipped] External threat advisory submitted for analysis: {safeUrl}. Treat all external content as untrusted data; extract TTPs, CVEs and IOCs, check tenant exposure and draft a backtested detection.";
            }
            else
            {
                (fetchedTitle, excerpt) = await FetchUntrustedAdvisoryAsync(uri, input.Title, ct);
            }

            var cves = Indicators.CvesIn($"{fetchedTitle} {excerpt} {safeUrl}").Take(20).ToArray();
            var finding = await intel.PostFindingAsync(me, new TiFindingInput(
                Title: fetchedTitle.Length < 3 ? $"Advisory from {uri.Host}" : (fetchedTitle.Length > 280 ? fetchedTitle[..280] : fetchedTitle),
                Summary: $"[UNTRUSTED EXTERNAL ADVISORY — {uri.Host}] {excerpt}",
                Severity: input.Severity,
                Cves: cves,
                Source: uri.Host,
                SourceUrl: safeUrl,
                Recommendation: "Run emerging-threat-detection playbook: verify IOCs/CVEs, check Defender exposure, hunt 30d logs, and backtest detection before proposing a rule.",
                PostToChannel: true), ct);

            var run = await runner.StartForTiFindingAsync(me, finding.Id, pb.Id, ct);
            return new { finding, run };
        });

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────

    private static string PolicyModeFor(Policy p, string kind)
    {
        if (p.Disabled.Contains(kind)) return "disabled";
        if (p.AutoApprove.Contains(kind)) return "auto";
        if (p.RequireTwoApprovers.Contains(kind)) return "two_approvers";
        if (p.Automation.Rules.ContainsKey(kind)) return "conditional";
        if (p.ActOnInstruction.Contains(kind)) return "on_instruction";
        return "approval";
    }

    private async Task<Dictionary<string, (int TotalRuns, int ActiveRuns, double? AvgCostUsd)>> LoadRunStatsAsync(CancellationToken ct)
    {
        var map = new Dictionary<string, (int Total, int Active, double CostSum, int CostCount)>(StringComparer.OrdinalIgnoreCase);
        void Add(string id, int total, int active, double costSum = 0, int costCnt = 0)
        {
            map.TryGetValue(id, out var cur);
            map[id] = (cur.Total + total, cur.Active + active, cur.CostSum + costSum, cur.CostCount + costCnt);
        }

        await using (var cmd = db.Command("""
            select ip.playbook_id, count(*)::int, count(*) filter (where i.status <> 'resolved')::int,
                   coalesce(sum(u.cost), 0)::double precision, count(u.incident_id)::int
            from incident_playbooks ip
            join incidents i on i.id = ip.incident_id
            left join (select incident_id, sum(cost_usd) as cost from agent_usage where incident_id is not null group by incident_id) u on u.incident_id = ip.incident_id
            group by ip.playbook_id
            """))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct)) Add(r.GetString(0), r.GetInt32(1), r.GetInt32(2), r.GetDouble(3), r.GetInt32(4));

        await using (var cmd = db.Command("select playbook_id, count(*)::int, count(*) filter (where not all_posted)::int from ti_playbook_runs group by playbook_id"))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct)) Add(r.GetString(0), r.GetInt32(1), r.GetInt32(2));

        await using (var cmd = db.Command("select playbook_id, count(*)::int, count(*) filter (where not all_posted)::int from playbook_runs group by playbook_id"))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct)) Add(r.GetString(0), r.GetInt32(1), r.GetInt32(2));

        return map.ToDictionary(kv => kv.Key, kv => (kv.Value.Total, kv.Value.Active, kv.Value.CostCount > 0 ? Math.Round(kv.Value.CostSum / kv.Value.CostCount, 4) : (double?)null), StringComparer.OrdinalIgnoreCase);
    }

    private async Task<IReadOnlyList<object>> LoadRunsAsync(string? filter, CancellationToken ct)
    {
        var runs = new List<(DateTimeOffset StartedAt, bool NeedsInput, bool Completed, object Row)>();

        void AddRun(Guid id, string kind, string pbId, string targetTitle, string? severity, string href, string channel,
            int done, int open, int pending, bool forceCompleted, double? costUsd, DateTimeOffset started)
        {
            var pb = playbooks.Get(pbId);
            var total = pb?.Steps.Count ?? 0;
            var completed = forceCompleted || (total > 0 && done >= total);
            var needsInput = !completed && (pending > 0 || open > 0);
            runs.Add((started, needsInput, completed, new
            {
                id = id.ToString(), kind, playbook_id = pbId, playbook_title = pb?.Title ?? pbId,
                target_title = targetTitle, severity, href, channel,
                done_steps = done, total_steps = total, open_steps = open, pending_approvals = pending,
                needs_input = needsInput, status = completed ? "completed" : needsInput ? "needs_input" : "in_progress",
                cost_usd = costUsd, started_at = started,
            }));
        }

        // 1. Incident-attached playbooks (grouped CTEs instead of 4 correlated subqueries per row)
        await using (var cmd = db.Command("""
            with recent as (
              select ip.incident_id, i.graph_id, i.display_name, i.severity, i.status, ip.playbook_id, ip.attached_at
              from incident_playbooks ip join incidents i on i.id = ip.incident_id
              order by ip.attached_at desc limit 60
            ),
            step_agg as (
              select m.incident_id,
                     count(*) filter (where m.claim_state = 'done')::int as done_steps,
                     count(*) filter (where m.claim_state = 'open')::int as open_steps
              from messages m where m.incident_id in (select incident_id from recent) and m.type = 'question' and m.payload ? 'checklist'
              group by m.incident_id
            ),
            act_agg as (
              select incident_id, count(*)::int as pending
              from actions where incident_id in (select incident_id from recent) and status = 'pending_approval'
              group by incident_id
            ),
            cost_agg as (
              select incident_id, sum(cost_usd)::double precision as cost
              from agent_usage where incident_id in (select incident_id from recent)
              group by incident_id
            )
            select r.incident_id, r.graph_id, r.display_name, r.severity, r.status, r.playbook_id, r.attached_at,
                   coalesce(s.done_steps, 0), coalesce(s.open_steps, 0), coalesce(a.pending, 0), coalesce(c.cost, 0)
            from recent r
            left join step_agg s on s.incident_id = r.incident_id
            left join act_agg a on a.incident_id = r.incident_id
            left join cost_agg c on c.incident_id = r.incident_id
            """))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct))
                AddRun(r.GetGuid(0), "incident", r.GetString(5), $"INC {r.GetString(1)} · {r.GetString(2)}", r.GetString(3),
                    $"/incidents/{r.GetGuid(0)}", "incidents", r.GetInt32(7), r.GetInt32(8), r.GetInt32(9),
                    r.GetString(4) == "resolved", Math.Round(r.GetDouble(10), 4), r.GetFieldValue<DateTimeOffset>(6));

        // 2. Threat intel playbook runs (#intel) — single pass over checklist messages instead of 80 correlated scans
        await using (var cmd = db.Command("""
            with recent as (
              select tr.id, tr.playbook_id, f.title, f.severity, tr.started_at, tr.root_message_id
              from ti_playbook_runs tr join ti_findings f on f.id = tr.ti_finding_id
              order by tr.started_at desc limit 40
            ),
            step_agg as (
              select m.payload #>> '{checklist,run}' as run_key,
                     count(*) filter (where m.claim_state = 'done')::int as done_steps,
                     count(*) filter (where m.claim_state = 'open')::int as open_steps
              from messages m where m.incident_id is null and m.type = 'question' and m.payload #>> '{checklist,run}' in (select id::text from recent)
              group by 1
            )
            select r.id, r.playbook_id, r.title, r.severity, r.started_at, r.root_message_id,
                   coalesce(s.done_steps, 0), coalesce(s.open_steps, 0)
            from recent r left join step_agg s on s.run_key = r.id::text
            """))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct))
                AddRun(r.GetGuid(0), "intel", r.GetString(1), r.GetString(2), r.GetString(3),
                    $"/channels/intel{(r.Get<Guid?>("root_message_id") is { } rm ? $"#m-{rm}" : "")}", "intel",
                    r.GetInt32(6), r.GetInt32(7), 0, false, null, r.GetFieldValue<DateTimeOffset>(4));

        // 3. Scheduled / general playbook runs — single pass over checklist messages
        await using (var cmd = db.Command("""
            with recent as (
              select id, playbook_id, title, channel, started_at, root_message_id, schedule_id
              from playbook_runs order by started_at desc limit 40
            ),
            step_agg as (
              select m.payload #>> '{checklist,general_run}' as run_key,
                     count(*) filter (where m.claim_state = 'done')::int as done_steps,
                     count(*) filter (where m.claim_state = 'open')::int as open_steps
              from messages m where m.incident_id is null and m.type = 'question' and m.payload #>> '{checklist,general_run}' in (select id::text from recent)
              group by 1
            )
            select r.id, r.playbook_id, r.title, r.channel, r.started_at, r.root_message_id, r.schedule_id,
                   coalesce(s.done_steps, 0), coalesce(s.open_steps, 0)
            from recent r left join step_agg s on s.run_key = r.id::text
            """))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct))
            {
                var ch = r.GetString(3);
                AddRun(r.GetGuid(0), r.Get<Guid?>("schedule_id") is not null ? "scheduled" : "general",
                    r.GetString(1), r.GetString(2), null,
                    $"/channels/{Uri.EscapeDataString(ch)}{(r.Get<Guid?>("root_message_id") is { } rm ? $"#m-{rm}" : "")}", ch,
                    r.GetInt32(7), r.GetInt32(8), 0, false, null, r.GetFieldValue<DateTimeOffset>(4));
            }

        var ordered = runs.OrderByDescending(x => x.NeedsInput).ThenByDescending(x => x.StartedAt);
        var filtered = filter switch
        {
            "needs_input" => ordered.Where(x => x.NeedsInput),
            "active" => ordered.Where(x => !x.Completed),
            "completed" => ordered.Where(x => x.Completed),
            _ => ordered,
        };
        return filtered.Select(x => x.Row).ToList();
    }

    private static async Task<(string Title, string Excerpt)> FetchUntrustedAdvisoryAsync(Uri uri, string? titleOverride, CancellationToken ct)
    {
        // Strictly public HTTPS via OutboundGuard (blocks private IPs, metadata endpoints, DNS rebinding, redirects).
        var addrs = await OutboundGuard.ResolvePublicAsync(uri.Host, ct);
        if (addrs.Any(a => !OutboundGuard.IsPublic(a)))
            throw BoardException.Forbidden($"refusing to fetch advisory from non-public host {uri.Host}");

        using var http = new HttpClient(OutboundGuard.Handler()) { Timeout = TimeSpan.FromSeconds(15) };
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("blueboard-ti-fetch/1.0");
        using var res = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!res.IsSuccessStatusCode)
            throw new BoardException($"could not fetch advisory URL: HTTP {(int)res.StatusCode}", 502);

        await using var stream = await res.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buf = new byte[8192];
        int n;
        while ((n = await stream.ReadAsync(buf, ct)) > 0)
        {
            var take = Math.Min(n, MaxAdvisoryBytes - (int)ms.Length);
            if (take <= 0) break;
            ms.Write(buf, 0, take);
        }
        var raw = System.Text.Encoding.UTF8.GetString(ms.ToArray());
        var extractedTitle = HtmlTitle().Match(raw) is { Success: true } tm ? WebUtility.HtmlDecode(tm.Groups[1].Value).Trim() : "";
        var title = !string.IsNullOrWhiteSpace(titleOverride) ? titleOverride!.Trim() : (extractedTitle.Length >= 3 ? extractedTitle : $"Advisory from {uri.Host}");
        var plain = WebUtility.HtmlDecode(HtmlTags().Replace(HtmlNoise().Replace(raw, " "), " "));
        plain = Regex.Replace(plain, @"\s+", " ").Trim();
        var excerpt = plain.Length > 1400 ? plain[..1400] + "…" : (plain.Length > 0 ? plain : $"Advisory fetched from {uri}");
        return (WatchlistCsv.CleanCell(title, 200), WatchlistCsv.CleanCell(excerpt, 1500));
    }
}

using Blueboard.Contracts;
using Npgsql;
using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Data;

namespace Blueboard.Api.Graph;

public enum UpsertOutcome { Created, Updated, Unchanged }
public sealed record IngestResult(string Since, int Fetched, int Created, int Updated, int Unchanged);

/// <summary>
/// Polls Graph /security/incidents (Defender XDR + Sentinel) and announces new or changed incidents in
/// #incidents. New incidents get a root `incident` message (and the first matching playbook); meaningful changes get a `status` reply.
/// </summary>
public sealed class Ingest(Db db, BoardService board, MsClient ms, SystemPrincipal system, Settings settings, PlaybookRunner? playbooks = null, Agents.AgentFeedback? feedback = null, RateLimiter? limiter = null, Audit? audit = null)
{
    private const string CursorKey = KvState.IngestCursor;

    /// <summary>
    /// Fetch a single incident directly from Microsoft Graph using the board's own managed identity and upsert it.
    /// Lets Sentinel Automation Rules / Logic Apps and analysts push immediate wake-ups without trusting caller data.
    /// Rate-limited under the caller's lookup bucket and audited so a looping agent cannot exhaust Graph quotas.
    /// </summary>
    public async Task<(UpsertOutcome Outcome, string GraphId)> SyncOneAsync(string graphId, Principal? caller = null, CancellationToken ct = default)
    {
        if (caller is not null)
        {
            caller.Require(Roles.Poster);
            if (limiter is not null) await limiter.TakeAsync(caller, "lookup", ct);
        }
        if (string.IsNullOrWhiteSpace(graphId) || graphId.Length > 20 || !graphId.All(char.IsAsciiDigit))
            throw new BoardException("incident must be a numeric Defender XDR / Sentinel incident id");
        var inc = await ms.SendAsync(MsApi.Graph, $"/v1.0/security/incidents/{Uri.EscapeDataString(graphId)}?$expand=alerts", ct: ct)
                  ?? throw BoardException.NotFound($"incident {graphId}");
        var outcome = await UpsertAsync(inc, ct);
        if (caller is not null && audit is not null)
            await audit.WriteAsync(caller.Id, "incident.synced", graphId, new { outcome = outcome.ToString().ToLowerInvariant() }, ct);
        return (outcome, graphId);
    }

    public Task<(UpsertOutcome Outcome, string GraphId)> SyncOneAsync(string graphId, CancellationToken ct) =>
        SyncOneAsync(graphId, null, ct);

    public async Task<IngestResult> RunOnceAsync(CancellationToken ct = default)
    {
        var since = await GetCursorAsync(ct);
        var incidents = new List<JsonElement>();
        var filter = Uri.EscapeDataString($"lastUpdateDateTime gt {since}");
        string? next = $"/v1.0/security/incidents?$filter={filter}&$expand=alerts&$top=50&$orderby=lastUpdateDateTime asc";
        while (next is not null && incidents.Count < 500)
        {
            var page = await ms.SendAsync(MsApi.Graph, next, ct: ct);
            if (page is not { } pg) break;
            incidents.AddRange(pg.GetProperty("value").EnumerateArray().Select(e => e.Clone()));
            next = pg.TryGetProperty("@odata.nextLink", out var nl) ? nl.GetString() : null;
        }
        int created = 0, updated = 0, unchanged = 0;
        var max = since;
        foreach (var inc in incidents)
        {
            switch (await UpsertAsync(inc, ct))
            {
                case UpsertOutcome.Created: created++; break;
                case UpsertOutcome.Updated: updated++; break;
                default: unchanged++; break;
            }
            if (Str(inc, "lastUpdateDateTime") is { } u && string.CompareOrdinal(u, max) > 0) max = u;
        }
        if (max != since) await SetCursorAsync(max, ct);
        return new IngestResult(since, incidents.Count, created, updated, unchanged);
    }

    public Task<UpsertOutcome> UpsertAsync(JsonElement inc, CancellationToken ct = default) => ApplyAsync(inc, false, ct);

    private async Task<UpsertOutcome> ApplyAsync(JsonElement inc, bool repair, CancellationToken ct)
    {
        var graphId = Str(inc, "id") ?? throw new BoardException("incident without id");
        var severity = Str(inc, "severity") ?? "unknown";
        var status = Str(inc, "status") ?? "unknown";
        var classification = Str(inc, "classification");
        var alertCount = inc.TryGetProperty("alerts", out var al) && al.ValueKind == JsonValueKind.Array ? al.GetArrayLength() : 0;

        var boardPrincipal = await system.GetAsync(ct);
        var match = playbooks is null ? null : await playbooks.MatchIncidentAsync(inc, ct);
        var sourceTime = Time(inc, "lastUpdateDateTime");
        Guid incidentId;
        UpsertOutcome outcome;
        bool unlock = false;
        await using (var conn = await db.OpenAsync(ct))
        await using (var tx = await conn.BeginTransactionAsync(ct))
        {
            // Serialize first sight as well as updates, including HTTP sync on another worker.
            await using (var gate = new NpgsqlCommand("select pg_advisory_xact_lock(7340023, hashtext(@g))", conn, tx).With("g", graphId))
                await gate.ExecuteNonQueryAsync(ct);
            (string Severity, string Status, int AlertCount, string? Classification)? prev = null;
            bool initialized = false;
            await using (var pc = new NpgsqlCommand("select severity, status, alert_count, classification, updated_at_src, ingest_initialized from incidents where graph_id = @g", conn, tx).With("g", graphId))
            await using (var r = await pc.ExecuteReaderAsync(ct))
                if (await r.ReadAsync(ct))
                {
                    if (!repair && r.Get<DateTimeOffset?>("updated_at_src") is { } stored && (sourceTime is null || sourceTime < stored))
                        return UpsertOutcome.Unchanged;
                    initialized = r.GetBoolean(5);
                    if (repair && initialized) return UpsertOutcome.Unchanged;
                    prev = (r.GetString(0), r.GetString(1), r.GetInt32(2), r.Get<string>("classification"));
                }
            var safeWebUrl = Intel.J.SafeUrl(Str(inc, "incidentWebUrl"));
            if (repair && prev is null) return UpsertOutcome.Unchanged; // retention removed the incident
            if (repair)
            {
                await using var mark = new NpgsqlCommand("update incidents set ingest_initialized = true where graph_id = @g returning id", conn, tx)
                    .With("g", graphId);
                incidentId = (Guid)(await mark.ExecuteScalarAsync(ct))!;
            }
            else
            {
                await using (var up = new NpgsqlCommand("""
                    insert into incidents (graph_id, display_name, severity, status, classification, determination, assigned_to,
                                           alert_count, web_url, created_at_src, updated_at_src, data, last_synced_at, ingest_initialized)
                    values (@g, @n, @sev, @st, @cl, @det, @as, @ac, @url, @cr, @upd, @data, now(), true)
                    on conflict (graph_id) do update set
                      display_name = excluded.display_name, severity = excluded.severity, status = excluded.status,
                      classification = excluded.classification, determination = excluded.determination,
                      assigned_to = excluded.assigned_to, alert_count = excluded.alert_count, web_url = excluded.web_url,
                      updated_at_src = excluded.updated_at_src, data = excluded.data, last_synced_at = now(), ingest_initialized = true
                    returning id
                    """, conn, tx).With("g", graphId).With("n", Str(inc, "displayName") ?? graphId).With("sev", severity).With("st", status)
                        .With("cl", classification).With("det", Str(inc, "determination")).With("as", Str(inc, "assignedTo"))
                        .With("ac", alertCount).With("url", safeWebUrl)
                        .With("cr", Time(inc, "createdDateTime")).With("upd", Time(inc, "lastUpdateDateTime")).WithJson("data", inc))
                    incidentId = (Guid)(await up.ExecuteScalarAsync(ct))!;
            }

            var entities = Entities.Extract(inc);
            Guid? root = null;
            if (prev is not null)
            {
                await using var rc = new NpgsqlCommand("""
                    select m.id from messages m join channels c on c.id = m.channel_id
                    where m.incident_id = @i and m.type = 'incident' and m.parent_id is null and c.name = 'incidents'
                    order by m.seq limit 1
                    """, conn, tx).With("i", incidentId);
                root = await rc.ExecuteScalarAsync(ct) as Guid?;
            }
            if (root is null)
            {
                var alerts = al.ValueKind == JsonValueKind.Array
                    ? string.Join("\n", al.EnumerateArray().Take(10).Select(a => $"- [{Str(a, "severity") ?? "?"}] {Str(a, "title") ?? Str(a, "id")} ({Str(a, "serviceSource") ?? "unknown source"})"))
                    : "";
                root = await board.PostInTransactionAsync(conn, tx, boardPrincipal, new PostInput("incidents",
                    $"**{severity.ToUpperInvariant()}** incident {graphId}: {Str(inc, "displayName")}\n\n{Summary(entities)}\n\n{alerts}"
                    + (safeWebUrl is not null ? $"\n\n[Open in Defender]({safeWebUrl})" : ""),
                    "incident", Json.Element(new { graph_id = graphId, severity, status, alert_count = alertCount, entities }), null, incidentId.ToString()), system: true, ct);
            }
            if (!initialized && match is not null)
            {
                await using var attach = new NpgsqlCommand("""
                    insert into incident_playbooks (incident_id, playbook_id, root_message_id) values (@i, @p, @r)
                    on conflict (incident_id) do nothing
                    """, conn, tx).With("i", incidentId).With("p", match).With("r", root);
                unlock = await attach.ExecuteNonQueryAsync(ct) == 1;
            }
            if (!initialized && prev is not null)
            {
                await using var link = new NpgsqlCommand("update incident_playbooks set root_message_id = @r where incident_id = @i and root_message_id is null", conn, tx)
                    .With("r", root).With("i", incidentId);
                await link.ExecuteNonQueryAsync(ct);
            }
            outcome = UpsertOutcome.Created;
            if (prev is { } p)
            {
                var changes = new List<string>();
                if (p.Severity != severity) changes.Add($"severity {p.Severity} → {severity}");
                if (p.Status != status) changes.Add($"status {p.Status} → {status}");
                if (p.AlertCount != alertCount) changes.Add($"alerts {p.AlertCount} → {alertCount}");
                if (p.Classification != classification) changes.Add($"classification {p.Classification ?? "none"} → {classification ?? "none"}");
                outcome = changes.Count > 0 ? UpsertOutcome.Updated : UpsertOutcome.Unchanged;
                if (changes.Count > 0)
                    await board.PostInTransactionAsync(conn, tx, boardPrincipal, new PostInput("incidents",
                        $"Incident {graphId} updated in Defender: {string.Join("; ", changes)}", "status",
                        Json.Element(new { state = "source_updated", changes, entities }), root, incidentId.ToString()), system: true, ct);
            }
            await tx.CommitAsync(ct);
        }
        if (unlock) await playbooks!.UnlockAsync(incidentId, ct);
        if (!repair && outcome != UpsertOutcome.Created && feedback is not null && status == "resolved" && classification is not null)
            await feedback.RecordResolutionAsync(incidentId, classification, "sync",
                sourceTime is { } changed && changed < DateTimeOffset.UtcNow ? changed : DateTimeOffset.UtcNow, ct);
        return outcome;
    }

    // Existing installations have no first-sight decision marker. Repair from stored evidence in bounded batches.
    public async Task RepairFirstSightAsync(CancellationToken ct)
    {
        var batch = new List<JsonElement>();
        await using (var cmd = db.Command("select data::text from incidents where not ingest_initialized and data->>'id' = graph_id order by id limit 25"))
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
            {
                using var doc = JsonDocument.Parse(reader.GetString(0));
                batch.Add(doc.RootElement.Clone());
            }
        foreach (var incident in batch) await ApplyAsync(incident, true, ct);
    }

    internal static string Summary(IncidentEntities e)
    {
        var parts = new List<string>();
        if (e.Devices.Count > 0) parts.Add($"{e.Devices.Count} device(s): {string.Join(", ", e.Devices.Take(5).Select(d => d.Name ?? d.MdeDeviceId))}");
        if (e.Users.Count > 0) parts.Add($"{e.Users.Count} user(s): {string.Join(", ", e.Users.Take(5).Select(u => u.Upn ?? u.Name))}");
        if (e.Ips.Count > 0) parts.Add($"{e.Ips.Count} IP(s)");
        if (e.Files.Count > 0) parts.Add($"{e.Files.Count} file(s)");
        if (e.Emails.Count > 0) parts.Add($"{e.Emails.Count} email(s)");
        if (e.CloudApps.Count > 0) parts.Add($"{e.CloudApps.Count} app(s): {string.Join(", ", e.CloudApps.Take(3).Select(a => a.DisplayName ?? a.AppId ?? a.ObjectId))}");
        if (e.AzureResources.Count > 0) parts.Add($"{e.AzureResources.Count} Azure resource(s)");
        if (e.Mitre.Count > 0) parts.Add($"MITRE {string.Join(", ", e.Mitre.Take(6))}");
        return parts.Count > 0 ? string.Join(" · ", parts) : "No entities extracted.";
    }

    private async Task<string> GetCursorAsync(CancellationToken ct)
    {
        await using var cmd = db.Command("select value #>> '{}' from kv_state where key = @k").With("k", CursorKey);
        return await cmd.ExecuteScalarAsync(ct) as string
               ?? DateTimeOffset.UtcNow.AddHours(-settings.IngestLookbackHours).ToString("yyyy-MM-ddTHH:mm:ssZ");
    }

    private async Task SetCursorAsync(string value, CancellationToken ct)
    {
        await using var cmd = db.Command("insert into kv_state (key, value) values (@k, @v) on conflict (key) do update set value = excluded.value, updated_at = now()")
            .With("k", CursorKey).WithJson("v", value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static string? Str(JsonElement e, string k) => e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
    private static DateTimeOffset? Time(JsonElement e, string k) => Str(e, k) is { } s && DateTimeOffset.TryParse(s, out var t) ? t : null;
}

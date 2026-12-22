using Blueboard.Contracts;
using Npgsql;
using System.Globalization;
using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Data;

namespace Blueboard.Api.Graph;

public enum UpsertOutcome { Created, Updated, Unchanged }
/// <summary>Failed: incidents that could not be stored this run (graph id and why). They are kept in kv_state and retried.</summary>
public sealed record IngestResult(string Since, int Fetched, int Created, int Updated, int Unchanged, IReadOnlyList<IngestFailure>? Failed = null);
/// <summary>An incident the board could not store: shown on the setup page and retried with backoff until it is stored or gone from Defender.</summary>
public sealed record IngestFailure(string GraphId, DateTimeOffset? SourceUpdatedAt, string Error, int Attempts, DateTimeOffset FirstAt, DateTimeOffset NextAttemptAt);

/// <summary>
/// Polls Graph /security/incidents (Defender XDR + Sentinel) and announces new or changed incidents in
/// #incidents. New incidents get a root `incident` message (and the first matching playbook); meaningful changes get a `status` reply.
/// </summary>
public sealed class Ingest(Db db, BoardService board, MsClient ms, SystemPrincipal system, Settings settings, PlaybookRunner? playbooks = null, Agents.AgentFeedback? feedback = null, RateLimiter? limiter = null, Audit? audit = null)
{
    private const string CursorKey = KvState.IngestCursor;
    /// <summary>kv_state: incidents that could not be stored (IngestFailure list).</summary>
    public const string FailedKey = "ingest.failed";
    /// <summary>More failures than this isn't a few bad incidents: the run stops and the cursor stays where it is.</summary>
    internal const int MaxFailed = 100;
    /// <summary>Each run reads again from this far before the cursor: Graph can show an incident late or two can share a timestamp.</summary>
    internal static readonly TimeSpan Overlap = TimeSpan.FromMinutes(5);
    private const int MaxPerRun = 500;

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

    /// <summary>
    /// One poll. An incident the board can't store (its data is the problem) is recorded in kv_state and the rest carry on;
    /// a database, network or cancellation failure stops the run and leaves the cursor where it was.
    /// </summary>
    public async Task<IngestResult> RunOnceAsync(CancellationToken ct = default)
    {
        var since = await GetCursorAsync(ct);
        var start = Parse(since) is { } c ? (c - Overlap).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture) : since;
        var incidents = new List<JsonElement>();
        var filter = Uri.EscapeDataString($"lastUpdateDateTime ge {start}");
        string? next = $"/v1.0/security/incidents?$filter={filter}&$expand=alerts&$top=50&$orderby=lastUpdateDateTime asc";
        var newest = (Text: since, At: Parse(since));
        while (next is not null && incidents.Count < MaxPerRun)
        {
            var page = await ms.SendAsync(MsApi.Graph, next, ct: ct);
            if (page is not { } pg) break;
            var rows = pg.GetProperty("value").EnumerateArray().ToList();
            foreach (var row in rows)
                if (Str(row, "lastUpdateDateTime") is { } u && Parse(u) is { } at && (newest.At is null || at > newest.At)) newest = (u, at);
            // The overlap brings back incidents already stored: they don't count towards the cap, so a run always moves on.
            incidents.AddRange((await NotStoredAsync(rows, ct)).Select(e => e.Clone()));
            next = pg.TryGetProperty("@odata.nextLink", out var nl) ? nl.GetString() : null;
        }

        int created = 0, updated = 0, unchanged = 0;
        void Count(UpsertOutcome o) { if (o == UpsertOutcome.Created) created++; else if (o == UpsertOutcome.Updated) updated++; else unchanged++; }
        var kv = new KvState(db);
        var before = await kv.GetAsync<List<IngestFailure>>(FailedKey, ct) ?? [];
        var failed = await StillFailedAsync(before, ct);
        var failedNow = new List<IngestFailure>();
        var seen = new HashSet<string>();
        foreach (var inc in incidents)
        {
            var graphId = Str(inc, "id") ?? "(no id)";
            seen.Add(graphId);
            // Read again only because of the overlap: it waits for its next attempt like the older failures.
            if (failed.TryGetValue(graphId, out var known) && known.SourceUpdatedAt == Time(inc, "lastUpdateDateTime") && known.NextAttemptAt > DateTimeOffset.UtcNow) continue;
            try
            {
                Count(await UpsertAsync(inc, ct));
                failed.Remove(graphId);
            }
            catch (Exception ex) when (IsDataError(ex))
            {
                failedNow.Add(failed[graphId] = Failure(failed.GetValueOrDefault(graphId), graphId, Time(inc, "lastUpdateDateTime"), ex));
                if (failed.Count > MaxFailed) throw new BoardException($"more than {MaxFailed} incidents could not be stored; stopped without moving on. Latest, {graphId}: {ErrorText.Safe(ex, 150)}");
            }
        }
        foreach (var f in failed.Values.Where(f => !seen.Contains(f.GraphId) && f.NextAttemptAt <= DateTimeOffset.UtcNow).OrderBy(f => f.NextAttemptAt).Take(5).ToList())
        {
            // The version being tried: what a failure below is about.
            var version = f.SourceUpdatedAt;
            try
            {
                var inc = await ms.SendAsync(MsApi.Graph, $"/v1.0/security/incidents/{Uri.EscapeDataString(f.GraphId)}?$expand=alerts", ct: ct);
                if (inc is not { } found) { failed[f.GraphId] = Later(f); continue; }
                version = Time(found, "lastUpdateDateTime") ?? version;
                Count(await UpsertAsync(found, ct));
                failed.Remove(f.GraphId);
            }
            catch (BoardException ex) when (ex.UpstreamStatus is not null)
            {
                // Deleted or merged in Defender: there is nothing left to store. Any other answer: ask again later, so a few
                // that Graph keeps refusing don't take every run's places.
                if (ex.UpstreamStatus == 404) failed.Remove(f.GraphId);
                else failed[f.GraphId] = Later(f);
            }
            catch (Exception ex) when (IsDataError(ex)) { failedNow.Add(failed[f.GraphId] = Failure(f, f.GraphId, version, ex)); }
        }
        // Before the cursor moves: a crash between the two reads the incident again rather than forgetting it.
        if (failed.Count > 0 || before.Count > 0) await kv.SetAsync(FailedKey, failed.Values.OrderBy(f => f.FirstAt).ToList(), ct);
        if (newest.Text != since) await SetCursorAsync(newest.Text, ct);
        return new IngestResult(since, incidents.Count, created, updated, unchanged, failedNow);
    }

    private static IngestFailure Failure(IngestFailure? prev, string graphId, DateTimeOffset? sourceUpdated, Exception ex)
    {
        var attempts = (prev?.Attempts ?? 0) + 1;
        var now = DateTimeOffset.UtcNow;
        return new IngestFailure(graphId, sourceUpdated?.ToUniversalTime(), ErrorText.Safe(ex), attempts, prev?.FirstAt ?? now, now.AddMinutes(Math.Min(60, Math.Pow(2, attempts))));
    }

    private static IngestFailure Later(IngestFailure f) =>
        f with { Attempts = f.Attempts + 1, NextAttemptAt = DateTimeOffset.UtcNow.AddMinutes(Math.Min(60, Math.Pow(2, f.Attempts + 1))) };

    /// <summary>
    /// The incident itself can't be stored: refused by validation, an unexpected shape, or a value PostgreSQL rejects (data
    /// exception, constraint, size limit). Everything else (connection, lock, shutdown, cancellation) can succeed later.
    /// </summary>
    internal static bool IsDataError(Exception ex) => ex switch
    {
        PostgresException pg => pg.SqlState.StartsWith("22", StringComparison.Ordinal) || pg.SqlState.StartsWith("23", StringComparison.Ordinal) || pg.SqlState.StartsWith("54", StringComparison.Ordinal),
        BoardException or JsonException or FormatException or ArgumentException => true,
        _ => false,
    };

    /// <summary>The rows that aren't stored yet at this lastUpdateDateTime (PostgreSQL keeps microseconds, Graph sends 100 ns).</summary>
    private async Task<List<JsonElement>> NotStoredAsync(List<JsonElement> rows, CancellationToken ct)
    {
        var stored = await StoredAsync(rows.Select(r => Str(r, "id")).OfType<string>(), feedback is not null, ct);
        return rows.Where(r => !(Str(r, "id") is { } id && Time(r, "lastUpdateDateTime") is { } at && stored.TryGetValue(id, out var have) && have.UtcTicks / 10 == at.UtcTicks / 10)).ToList();
    }

    /// <summary>Failures still worth keeping: one stored since (a later update, or an on-demand sync) is dropped.</summary>
    private async Task<Dictionary<string, IngestFailure>> StillFailedAsync(List<IngestFailure> failures, CancellationToken ct)
    {
        var stored = await StoredAsync(failures.Select(f => f.GraphId), false, ct);
        return failures.Where(f => !(stored.TryGetValue(f.GraphId, out var have) && (f.SourceUpdatedAt is not { } at || have.UtcTicks / 10 >= at.UtcTicks / 10))).ToDictionary(f => f.GraphId);
    }

    /// <summary>
    /// When each stored incident was last updated at the source. <paramref name="withFeedback"/> leaves out a resolved
    /// incident whose agent verdicts haven't been compared with the outcome: that runs after the incident commits, so a
    /// crash in between must bring it back.
    /// </summary>
    private async Task<Dictionary<string, DateTimeOffset>> StoredAsync(IEnumerable<string> graphIds, bool withFeedback, CancellationToken ct)
    {
        var ids = graphIds.Where(i => !i.Contains('\0')).Distinct().ToArray();
        var map = new Dictionary<string, DateTimeOffset>();
        if (ids.Length == 0) return map;
        await using var cmd = db.Command("""
            select graph_id, updated_at_src from incidents i
            where graph_id = any(@ids) and updated_at_src is not null and ingest_initialized
              and not (@fb and status = 'resolved' and classification in ('truePositive', 'falsePositive', 'informationalExpectedActivity')
                       and exists (select 1 from messages m where m.incident_id = i.id and m.type = 'verdict' and m.created_at < i.updated_at_src)
                       and not exists (select 1 from agent_resolution_checks c where c.incident_id = i.id and c.classification = i.classification))
            """).With("ids", ids).With("fb", withFeedback);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) map[r.GetString(0)] = r.GetFieldValue<DateTimeOffset>(1);
        return map;
    }

    public Task<UpsertOutcome> UpsertAsync(JsonElement inc, CancellationToken ct = default) => ApplyAsync(inc, false, ct);

    private async Task<UpsertOutcome> ApplyAsync(JsonElement inc, bool repair, CancellationToken ct)
    {
        IncidentEntities entities;
        JsonElement shown;
        try
        {
            // PostgreSQL can't store NUL in text or jsonb, and evidence (registry values, command lines) can carry one.
            inc = StripNul(inc);
            entities = Entities.Extract(inc);
            shown = Entities.ForMessage(entities);
        }
        catch (InvalidOperationException) { throw new BoardException("the incident's evidence has a shape the board can't read"); }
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
                root = await board.PostInTransactionAsync(conn, tx, boardPrincipal, new PostInput("incidents", Body(
                    $"**{severity.ToUpperInvariant()}** incident {graphId}: {Str(inc, "displayName")}\n\n{Summary(entities)}\n\n{alerts}"
                    + (safeWebUrl is not null ? $"\n\n[Open in Defender]({safeWebUrl})" : "")),
                    "incident", Json.Element(new { graph_id = graphId, severity, status, alert_count = alertCount, entities = shown }), null, incidentId.ToString()), system: true, ct);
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
                        Body($"Incident {graphId} updated in Defender: {string.Join("; ", changes)}"), "status",
                        Json.Element(new { state = "source_updated", changes, entities = shown }), root, incidentId.ToString()), system: true, ct);
            }
            await tx.CommitAsync(ct);
        }
        if (unlock) await playbooks!.UnlockAsync(incidentId, ct);
        if (!repair && outcome != UpsertOutcome.Created && feedback is not null && status == "resolved" && classification is not null)
            await feedback.RecordResolutionAsync(incidentId, classification, "sync",
                sourceTime is { } changed && changed < DateTimeOffset.UtcNow ? changed : DateTimeOffset.UtcNow, ct);
        return outcome;
    }

    /// <summary>A board message holds 20,000 characters; titles come from the source, so cut rather than refuse the incident.</summary>
    private static string Body(string s) => s.Length <= 19_900 ? s : s[..(char.IsHighSurrogate(s[19_899]) ? 19_899 : 19_900)] + "…";

    /// <summary>The same JSON without NUL characters in names or values (unchanged, and not copied, when there are none).</summary>
    internal static JsonElement StripNul(JsonElement e)
    {
        if (!e.GetRawText().Contains("\\u0000", StringComparison.Ordinal)) return e;
        var buffer = new System.Buffers.ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer)) Copy(e, w);
        return Json.ParseElement(System.Text.Encoding.UTF8.GetString(buffer.WrittenSpan));

        static void Copy(JsonElement v, Utf8JsonWriter w)
        {
            switch (v.ValueKind)
            {
                case JsonValueKind.Object:
                    w.WriteStartObject();
                    foreach (var p in v.EnumerateObject()) { w.WritePropertyName(p.Name.Replace("\0", "")); Copy(p.Value, w); }
                    w.WriteEndObject();
                    break;
                case JsonValueKind.Array:
                    w.WriteStartArray();
                    foreach (var i in v.EnumerateArray()) Copy(i, w);
                    w.WriteEndArray();
                    break;
                case JsonValueKind.String: w.WriteStringValue(v.GetString()!.Replace("\0", "")); break;
                default: v.WriteTo(w); break;
            }
        }
    }

    // Existing installations have no first-sight decision marker. Repair from stored evidence in bounded batches.
    // Returns the incidents that couldn't be repaired, so one of them never stops the others or the playbook sweep after it.
    public async Task<IReadOnlyList<(string GraphId, string Error)>> RepairFirstSightAsync(CancellationToken ct)
    {
        var failed = new List<(string, string)>();
        var batch = new List<JsonElement>();
        await using (var cmd = db.Command("select data::text from incidents where not ingest_initialized and data->>'id' = graph_id order by id limit 25"))
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
            {
                using var doc = JsonDocument.Parse(reader.GetString(0));
                batch.Add(doc.RootElement.Clone());
            }
        foreach (var incident in batch)
            try { await ApplyAsync(incident, true, ct); }
            catch (Exception ex) when (IsDataError(ex)) { failed.Add((Str(incident, "id") ?? "(no id)", ErrorText.Safe(ex))); }
        return failed;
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
    private static DateTimeOffset? Parse(string s) => DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t : null;
}

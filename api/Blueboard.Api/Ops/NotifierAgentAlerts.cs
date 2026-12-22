using System.Text.Json;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging;

namespace Blueboard.Api.Ops;

/// <summary>
/// Agent observability alerts (WS3): an agent hit its hard budget, crossed its soft budget alert, or its risk score
/// crossed the admin threshold. Sent straight to approvers on every ready sink (they decide budgets and quarantine),
/// best effort: a failed sink is logged and audited like any other notice, never thrown to the caller. Quiet hours apply
/// as for approval notices: approvers who are awake get it; when all are in quiet hours it waits (kv_state) for the first
/// window to end. The board message in #general is the durable record; this is the nudge.
/// </summary>
public sealed partial class Notifier
{
    private const string HeldAlertPrefix = "notify.held_alert:";
    internal sealed record HeldAlert(string Event, string Headline, string Agent, string Detail, string Path, string Sink, DateTimeOffset Until);

    /// <summary>Sends one agent alert to approvers who have approval notices on. Returns notices sent.</summary>
    public async Task<int> AlertApproversAsync(string evt, string headline, string agentHandle, string detail, string path, CancellationToken ct = default)
    {
        var sent = 0;
        foreach (var sink in ReadySinks().ToArray())
            if (await AlertSinkAsync(evt, headline, agentHandle, detail, path, sink, ct)) sent++;
        return sent;
    }

    private async Task<bool> AlertSinkAsync(string evt, string headline, string agentHandle, string detail, string path, string sink, CancellationToken ct)
    {
        var defaults = await DefaultsAsync(ct);
        var (_, to, hold) = NotificationRules.Approvals(await PeopleAsync(defaults, ct), defaults, sink, null, DateTimeOffset.UtcNow);
        if (to.Count == 0) return false;
        if (hold is { } until)
        {
            await new KvState(db).SetAsync(HeldAlertPrefix + Guid.NewGuid().ToString("N"), new HeldAlert(evt, headline, agentHandle, detail, path, sink, until), ct);
            return false;
        }
        var notice = new Notice(evt, null, headline, detail, agentHandle, null, null, null, 0,
            Base() is { } b ? $"{b}{path}" : null, "alert", to.Select(p => p.Recipient).ToList());
        try
        {
            await SendAsync(sink, Render(notice), ct);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            var error = SafeError(ex);
            _log.LogWarning(ex, "agent alert to {Sink} failed: {Error}", sink, error);
            await audit.WriteAsync(null, "notify.failed", agentHandle, new { sink, @event = evt, error }, CancellationToken.None);
            return false;
        }
    }

    /// <summary>Agent alerts whose quiet hours are over. Each is claimed by deleting its row, then decided afresh.</summary>
    private async Task<int> HeldAlertsAsync(CancellationToken ct)
    {
        List<HeldAlert> due;
        await using (var cmd = db.Command("""
            delete from kv_state where key in (select key from kv_state where starts_with(key, @p) and (value->>'until')::timestamptz <= now()
                                               order by key limit 50 for update skip locked)
            returning value::text
            """).With("p", HeldAlertPrefix))
            due = await cmd.QueryAsync(r => JsonSerializer.Deserialize<HeldAlert>(r.GetString(0), Json.Options)!, ct);
        var sent = 0;
        foreach (var a in due)
            if (ReadySinks().Contains(a.Sink) && await AlertSinkAsync(a.Event, a.Headline, a.Agent, a.Detail, a.Path, a.Sink, ct)) sent++;
        return sent;
    }
}

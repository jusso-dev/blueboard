using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Blueboard.Api.Core;

namespace Blueboard.Api.Connectors;

public sealed record TicketRef(string Id, string Key, string? Url);

/// <summary>One ticketing system (ServiceNow or Jira). The board writes structured text only; it never forwards raw board messages.</summary>
public interface ITicketClient
{
    string System { get; }
    Task<TicketRef> CreateAsync(string title, string description, string severity, string boardIncidentId, CancellationToken ct);
    /// <summary>The ticket an earlier create made for this board incident, or null. For a create whose answer was lost.</summary>
    Task<TicketRef?> FindAsync(string boardIncidentId, CancellationToken ct);
    /// <summary>
    /// Adds the comment unless the ticket already has one carrying <paramref name="marker"/> (which is part of the text), so
    /// repeating a call whose answer was lost doesn't comment twice. Throws, and writes nothing, when it can't check.
    /// </summary>
    Task CommentAsync(string ticketId, string text, string marker, CancellationToken ct);
    /// <summary>
    /// Close or transition the ticket when the board incident resolves (if configured); otherwise just a note. Safe to repeat,
    /// like CommentAsync. Returns why the ticket was left open when the system refused the change for good, else null.
    /// </summary>
    Task<string?> ResolveAsync(string ticketId, string text, string marker, CancellationToken ct);
    Task ProbeAsync(CancellationToken ct);
}

/// <summary>
/// ServiceNow Table API with OAuth 2.0 client credentials (POST /oauth_token.do; needs the instance property
/// glide.oauth.inbound.client.credential.grant_type.enabled and an OAuth application user with only the itil-style role
/// needed for the table). Token cached until a minute before expiry. Ticket = a row in SERVICENOW_TABLE.
/// </summary>
public sealed class ServiceNowClient(ServiceNowSettings s, HttpClient http, bool mocked) : ITicketClient
{
    private readonly ConnectorHttp _http = new(http, s.InstanceUrl!, "ServiceNow");
    private readonly SemaphoreSlim _gate = new(1, 1);
    private (string Token, DateTimeOffset Expires)? _token;

    public string System => "servicenow";

    private async Task<AuthenticationHeaderValue?> AuthAsync(CancellationToken ct)
    {
        if (mocked) return null;
        if (_token is { } t && t.Expires > DateTimeOffset.UtcNow.AddMinutes(1)) return new("Bearer", t.Token);
        await _gate.WaitAsync(ct);
        try
        {
            if (_token is { } t2 && t2.Expires > DateTimeOffset.UtcNow.AddMinutes(1)) return new("Bearer", t2.Token);
            var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["client_id"] = s.ClientId!, ["client_secret"] = s.ClientSecret!,
            });
            var (_, json, _) = await _http.SendAsync(HttpMethod.Post, "/oauth_token.do", null, form, ct);
            var access = json?.TryGetProperty("access_token", out var a) == true ? a.GetString() : null;
            if (access is null) throw new BoardException("ServiceNow token response had no access_token", 502);
            var secs = json!.Value.TryGetProperty("expires_in", out var e) && e.TryGetInt32(out var n) ? n : 1800;
            _token = (access, DateTimeOffset.UtcNow.AddSeconds(secs));
            return new("Bearer", access);
        }
        finally { _gate.Release(); }
    }

    private string TablePath(string? sysId = null) => $"/api/now/table/{s.Table}{(sysId is null ? "" : "/" + Uri.EscapeDataString(sysId))}";

    public async Task<TicketRef> CreateAsync(string title, string description, string severity, string boardIncidentId, CancellationToken ct)
    {
        var (impact, urgency) = severity.ToLowerInvariant() switch { "high" => ("1", "1"), "medium" => ("2", "2"), _ => ("3", "3") };
        var body = new Dictionary<string, string>
        {
            ["short_description"] = Clip(title, 160),
            ["description"] = Clip(description, 4000),
            ["impact"] = impact,
            ["urgency"] = urgency,
            ["correlation_id"] = boardIncidentId,
            ["correlation_display"] = "blueboard",
        };
        if (s.AssignmentGroup is { } g) body["assignment_group"] = g;
        var (_, json, _) = await _http.SendAsync(HttpMethod.Post, TablePath() + "?sysparm_fields=sys_id,number", await AuthAsync(ct), ConnectorHttp.JsonBody(body), ct);
        var r = json?.TryGetProperty("result", out var res) == true ? res : default;
        var sysId = OktaClient.Str(r, "sys_id") ?? throw new BoardException("ServiceNow create returned no sys_id", 502);
        var number = OktaClient.Str(r, "number") ?? sysId;
        return new TicketRef(sysId, number, $"{s.InstanceUrl}/{s.Table}.do?sys_id={Uri.EscapeDataString(sysId)}");
    }

    public async Task<TicketRef?> FindAsync(string boardIncidentId, CancellationToken ct)
    {
        var (_, json, _) = await _http.SendAsync(HttpMethod.Get, TablePath() + $"?sysparm_query={Uri.EscapeDataString($"correlation_id={boardIncidentId}^ORDERBYsys_created_on")}&sysparm_fields=sys_id,number,correlation_id&sysparm_limit=1",
            await AuthAsync(ct), null, ct);
        if (json?.TryGetProperty("result", out var rows) != true || rows.ValueKind != JsonValueKind.Array) throw new BoardException("ServiceNow ticket search gave no result list", 502);
        // The id is compared here too: ServiceNow ignores a query on a field it doesn't know and returns any row.
        var hit = rows.EnumerateArray().FirstOrDefault(r => OktaClient.Str(r, "correlation_id") == boardIncidentId);
        return OktaClient.Str(hit, "sys_id") is { } sysId
            ? new TicketRef(sysId, OktaClient.Str(hit, "number") ?? sysId, $"{s.InstanceUrl}/{s.Table}.do?sys_id={Uri.EscapeDataString(sysId)}") : null;
    }

    /// <summary>Work notes are a journal: the display value is every entry, newest first.</summary>
    private async Task<bool> HasNoteAsync(string ticketId, string marker, CancellationToken ct)
    {
        var (_, json, _) = await _http.SendAsync(HttpMethod.Get, TablePath(ticketId) + "?sysparm_fields=work_notes&sysparm_display_value=true", await AuthAsync(ct), null, ct);
        if (json?.TryGetProperty("result", out var row) != true) throw new BoardException("ServiceNow ticket read gave no result", 502);
        return OktaClient.Str(row, "work_notes")?.Contains(marker, StringComparison.Ordinal) == true;
    }

    public async Task CommentAsync(string ticketId, string text, string marker, CancellationToken ct)
    {
        if (await HasNoteAsync(ticketId, marker, ct)) return;
        await _http.SendAsync(HttpMethod.Patch, TablePath(ticketId) + "?sysparm_fields=sys_id", await AuthAsync(ct),
            ConnectorHttp.JsonBody(new Dictionary<string, string> { ["work_notes"] = Clip(text, 4000) }), ct);
    }

    public async Task<string?> ResolveAsync(string ticketId, string text, string marker, CancellationToken ct)
    {
        // One PATCH writes the note and the state together, so the note is proof of both.
        if (await HasNoteAsync(ticketId, marker, ct)) return null;
        var body = new Dictionary<string, string> { ["work_notes"] = Clip(text, 4000) };
        if (s.ResolveState is { } state)
        {
            body["state"] = state;
            body["close_notes"] = Clip(text, 4000);
            if (s.CloseCode is { } code) body["close_code"] = code;
        }
        await _http.SendAsync(HttpMethod.Patch, TablePath(ticketId) + "?sysparm_fields=sys_id", await AuthAsync(ct), ConnectorHttp.JsonBody(body), ct);
        return null;
    }

    public async Task ProbeAsync(CancellationToken ct) =>
        await _http.SendAsync(HttpMethod.Get, TablePath() + "?sysparm_limit=1&sysparm_fields=sys_id", await AuthAsync(ct), null, ct);

    internal static string Clip(string s, int max) => s.Length <= max ? s : s[..max];
}

/// <summary>
/// Jira Cloud REST API v3 with an Atlassian API token (Basic email:token) for a dedicated integration account limited
/// to one project. Descriptions and comments are Atlassian Document Format (plain paragraphs: nothing is rendered as markup).
/// </summary>
public sealed class JiraClient(JiraSettings s, HttpClient http, bool mocked) : ITicketClient
{
    private readonly ConnectorHttp _http = new(http, s.BaseUrl!, "Jira");

    public string System => "jira";

    private AuthenticationHeaderValue? Auth() =>
        mocked ? null : new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{s.Email}:{s.ApiToken}")));

    /// <summary>Plain text as ADF: one paragraph per line, text nodes only (no marks, links or mentions).</summary>
    internal static object Adf(string text) => new
    {
        type = "doc",
        version = 1,
        content = text.Split('\n').Select(line => line.Length == 0
            ? (object)new { type = "paragraph", content = Array.Empty<object>() }
            : new { type = "paragraph", content = new object[] { new { type = "text", text = line } } }).ToArray(),
    };

    public async Task<TicketRef> CreateAsync(string title, string description, string severity, string boardIncidentId, CancellationToken ct)
    {
        var body = new
        {
            fields = new
            {
                project = new { key = s.ProjectKey },
                issuetype = new { name = s.IssueType },
                summary = ServiceNowClient.Clip(title.Replace('\n', ' '), 250),
                description = Adf(ServiceNowClient.Clip(description, 8000)),
                labels = new[] { "blueboard", $"severity-{severity.ToLowerInvariant()}", IncidentLabel(boardIncidentId) },
            },
        };
        var (_, json, _) = await _http.SendAsync(HttpMethod.Post, "/rest/api/3/issue", Auth(), ConnectorHttp.JsonBody(body), ct);
        var id = json is { } j ? OktaClient.Str(j, "id") : null;
        var key = json is { } k ? OktaClient.Str(k, "key") : null;
        if (id is null || key is null) throw new BoardException("Jira create returned no id/key", 502);
        return new TicketRef(id, key, $"{s.BaseUrl}/browse/{Uri.EscapeDataString(key)}");
    }

    /// <summary>A label on the issue that names the board incident, so a create whose answer was lost can be found.</summary>
    private static string IncidentLabel(string boardIncidentId) => $"blueboard-{boardIncidentId}";

    public async Task<TicketRef?> FindAsync(string boardIncidentId, CancellationToken ct)
    {
        var label = IncidentLabel(boardIncidentId);
        var jql = $"project = \"{s.ProjectKey}\" AND labels = \"{label}\" ORDER BY created ASC";
        var (_, json, _) = await _http.SendAsync(HttpMethod.Get, $"/rest/api/3/search/jql?jql={Uri.EscapeDataString(jql)}&fields=labels&maxResults=1", Auth(), null, ct);
        if (json?.TryGetProperty("issues", out var issues) != true || issues.ValueKind != JsonValueKind.Array) throw new BoardException("Jira issue search gave no issue list", 502);
        var hit = issues.EnumerateArray().FirstOrDefault();
        return OktaClient.Str(hit, "id") is { } id && OktaClient.Str(hit, "key") is { } key ? new TicketRef(id, key, $"{s.BaseUrl}/browse/{Uri.EscapeDataString(key)}") : null;
    }

    public async Task CommentAsync(string ticketId, string text, string marker, CancellationToken ct)
    {
        var path = $"/rest/api/3/issue/{Uri.EscapeDataString(ticketId)}/comment";
        // Every page: people may have added any number of comments since an attempt whose answer was lost.
        for (var at = 0; ;)
        {
            var (_, json, _) = await _http.SendAsync(HttpMethod.Get, $"{path}?orderBy=-created&startAt={at}&maxResults=100", Auth(), null, ct);
            if (json?.TryGetProperty("comments", out var comments) != true || comments.ValueKind != JsonValueKind.Array) throw new BoardException("Jira comment list gave no comments", 502);
            if (comments.EnumerateArray().Any(c => c.TryGetProperty("body", out var b) && TextOf(b)?.Contains(marker, StringComparison.Ordinal) == true)) return;
            at += comments.GetArrayLength();
            if (comments.GetArrayLength() == 0 || !json.Value.TryGetProperty("total", out var total) || !total.TryGetInt32(out var all) || at >= all) break;
        }
        await _http.SendAsync(HttpMethod.Post, path, Auth(), ConnectorHttp.JsonBody(new { body = Adf(ServiceNowClient.Clip(text, 8000)) }), ct);
    }

    public async Task<string?> ResolveAsync(string ticketId, string text, string marker, CancellationToken ct)
    {
        string? leftOpen = null;
        if (s.ResolveTransitionId is { } tid && !await IsDoneAsync(ticketId, ct))
            try
            {
                await _http.SendAsync(HttpMethod.Post, $"/rest/api/3/issue/{Uri.EscapeDataString(ticketId)}/transitions", Auth(),
                    ConnectorHttp.JsonBody(new { transition = new { id = tid } }), ct);
            }
            // The issue's workflow has no such transition from where it is now: asking again won't change that.
            catch (BoardException ex) when (ex.UpstreamStatus is 400 or 409 or 422) { leftOpen = $"the issue was not transitioned, close it in Jira: {ex.Message}"; }
        await CommentAsync(ticketId, text, marker, ct);
        return leftOpen;
    }

    /// <summary>Already in a done status: someone closed it first, or our own transition worked and its answer was lost.</summary>
    private async Task<bool> IsDoneAsync(string ticketId, CancellationToken ct)
    {
        var (_, json, _) = await _http.SendAsync(HttpMethod.Get, $"/rest/api/3/issue/{Uri.EscapeDataString(ticketId)}?fields=status", Auth(), null, ct);
        return json is { } j && j.TryGetProperty("fields", out var f) && f.TryGetProperty("status", out var st) && st.TryGetProperty("statusCategory", out var cat)
               && OktaClient.Str(cat, "key") == "done";
    }

    public async Task ProbeAsync(CancellationToken ct) =>
        await _http.SendAsync(HttpMethod.Get, $"/rest/api/3/project/{Uri.EscapeDataString(s.ProjectKey)}", Auth(), null, ct);

    /// <summary>The text of a Jira comment body: a plain string, or the text nodes of an ADF document.</summary>
    internal static string? TextOf(JsonElement body)
    {
        if (body.ValueKind == JsonValueKind.String) return body.GetString();
        if (body.ValueKind != JsonValueKind.Object) return null;
        var sb = new StringBuilder();
        void Walk(JsonElement n, int depth)
        {
            if (depth > 20 || sb.Length > 8000) return;
            if (n.ValueKind != JsonValueKind.Object) return;
            if (OktaClient.Str(n, "type") == "text" && OktaClient.Str(n, "text") is { } t) sb.Append(t);
            if (n.TryGetProperty("content", out var c) && c.ValueKind == JsonValueKind.Array)
            {
                foreach (var child in c.EnumerateArray()) Walk(child, depth + 1);
                if (OktaClient.Str(n, "type") == "paragraph") sb.Append('\n');
            }
        }
        Walk(body, 0);
        return sb.ToString().Trim();
    }
}

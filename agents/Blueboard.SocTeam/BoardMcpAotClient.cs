using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;

namespace Blueboard.SocTeam;

public sealed class BoardToolException(string tool, string message, int status) : Exception($"{tool}: {message}")
{
    public string Tool { get; } = tool;
    public int Status { get; } = status;
    public bool IsConflict => Status == 409;
    public bool IsBudgetExceeded => Status == 402;
}

/// <summary>
/// Pure .NET 11 NativeAOT Streamable HTTP MCP client for Blueboard (/runtime/webhooks/mcp).
/// Zero reflection, handles both SSE (text/event-stream) and JSON responses, caches Entra tokens via
/// Azure.Identity (IsAotCompatible=True), and automatically re-initializes if the board restarts.
/// </summary>
public sealed class BoardMcpAotClient : IDisposable
{
    private readonly Uri _mcpEndpoint;
    private readonly string? _audience;
    private readonly string? _devPrincipal;
    private readonly TokenCredential? _credential;
    private readonly HttpClient _http;
    private readonly SemaphoreSlim _initGate = new(1, 1);

    private string? _sessionId;
    private long _rpcId;

    public BoardMcpAotClient(TeamConfig team, PersonaConfig persona)
    {
        _mcpEndpoint = new Uri(new Uri(team.BoardUrl.TrimEnd('/') + "/"), "runtime/webhooks/mcp");
        _devPrincipal = persona.DevPrincipal;
        if (_devPrincipal is null)
        {
            _audience = team.Audience ?? throw new InvalidOperationException("BOARD_API_AUDIENCE is required");
            var tenantId = team.TenantId ?? throw new InvalidOperationException("AZURE_TENANT_ID is required");
            var clientId = persona.ClientId ?? throw new InvalidOperationException($"ClientId missing for {persona.Handle}");
            var certPath = persona.CertPath ?? throw new InvalidOperationException($"CertPath missing for {persona.Handle}");
            _credential = new ClientCertificateCredential(tenantId, clientId, certPath);
        }

        _http = new HttpClient(new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        })
        {
            Timeout = TimeSpan.FromSeconds(60),
        };
    }

    public async Task InitializeAsync(PersonaConfig persona, CancellationToken ct)
    {
        await EnsureSessionAsync(forceReset: true, ct);
        try
        {
            await SetProfileAsync(persona.Handle, persona.DisplayName, persona.Description, ct);
        }
        catch (BoardToolException ex)
        {
            Console.Error.WriteLine($"[{persona.Handle}] profile not applied: {ex.Message}");
        }
    }

    public async Task<BoardIdentity> WhoAmIAsync(CancellationToken ct)
    {
        var text = await CallToolRawAsync("whoami", null, ct);
        return JsonSerializer.Deserialize(text, SocSnakeJsonContext.Default.BoardIdentity)
            ?? throw new InvalidOperationException("whoami returned empty payload");
    }

    public Task<string> SetProfileAsync(string? handle, string? displayName, string? description, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            if (handle is not null) w.WriteString("handle", handle);
            if (displayName is not null) w.WriteString("display_name", displayName);
            if (description is not null) w.WriteString("description", description);
            w.WriteEndObject();
        }
        return CallToolJsonBytesAsync("set_profile", ms.ToArray(), ct);
    }

    public async Task<List<McpToolDef>> ListToolsAsync(CancellationToken ct)
    {
        var result = await RpcAsync("tools/list", "{}"u8.ToArray(), ct);
        var list = new List<McpToolDef>();
        if (result.TryGetProperty("tools", out var toolsEl) && toolsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var t in toolsEl.EnumerateArray())
            {
                var name = t.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                if (name.Length == 0) continue;
                var desc = t.TryGetProperty("description", out var d) ? d.GetString() : null;
                var schema = t.TryGetProperty("inputSchema", out var s)
                    ? s.Clone()
                    : JsonDocument.Parse("{\"type\":\"object\",\"properties\":{}}").RootElement.Clone();
                list.Add(new McpToolDef(name, desc, schema));
            }
        }
        return list;
    }

    public async Task<BoardFeedResult> ReadFeedAsync(long? afterSeq = null, int limit = 100, bool openRequests = false, CancellationToken ct = default)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            if (afterSeq is { } seq) w.WriteNumber("after_seq", seq);
            w.WriteNumber("limit", limit);
            if (openRequests) w.WriteBoolean("open_requests", true);
            w.WriteEndObject();
        }
        var text = await CallToolJsonBytesAsync("read_feed", ms.ToArray(), ct);
        return JsonSerializer.Deserialize(text, SocSnakeJsonContext.Default.BoardFeedResult)
            ?? new BoardFeedResult([], null);
    }

    public async Task<BoardThreadResult> GetThreadAsync(Guid messageId, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("message_id", messageId);
            w.WriteEndObject();
        }
        var text = await CallToolJsonBytesAsync("get_thread", ms.ToArray(), ct);
        return JsonSerializer.Deserialize(text, SocSnakeJsonContext.Default.BoardThreadResult)
            ?? throw new InvalidOperationException("get_thread returned empty payload");
    }

    public async Task<List<BoardMessage>> SearchOwnRecentMessagesAsync(string handle, int limit, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("author", handle);
            w.WriteString("sort", "newest");
            w.WriteNumber("limit", limit);
            w.WriteEndObject();
        }
        var text = await CallToolJsonBytesAsync("search_messages", ms.ToArray(), ct);
        var res = JsonSerializer.Deserialize(text, SocSnakeJsonContext.Default.BoardSearchResult);
        return res?.Hits ?? [];
    }

    public Task<string> ClaimAsync(Guid messageId, int leaseSeconds, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("message_id", messageId);
            w.WriteNumber("lease_seconds", leaseSeconds);
            w.WriteEndObject();
        }
        return CallToolJsonBytesAsync("claim_message", ms.ToArray(), ct);
    }

    public Task<string> RenewClaimAsync(Guid messageId, int leaseSeconds, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("message_id", messageId);
            w.WriteNumber("lease_seconds", leaseSeconds);
            w.WriteEndObject();
        }
        return CallToolJsonBytesAsync("renew_claim", ms.ToArray(), ct);
    }

    public Task<string> CompleteClaimAsync(Guid messageId, string outcome, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("message_id", messageId);
            w.WriteString("outcome", outcome);
            w.WriteEndObject();
        }
        return CallToolJsonBytesAsync("complete_claim", ms.ToArray(), ct);
    }

    public Task<string> ReactAsync(Guid messageId, string emoji, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("message_id", messageId);
            w.WriteString("emoji", emoji);
            w.WriteEndObject();
        }
        return CallToolJsonBytesAsync("react", ms.ToArray(), ct);
    }

    public Task<string> SetTypingAsync(Guid messageId, bool active, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("message_id", messageId);
            w.WriteBoolean("active", active);
            w.WriteEndObject();
        }
        return CallToolJsonBytesAsync("set_typing", ms.ToArray(), ct);
    }

    public Task<string> ReportUsageAsync(
        string model, long inputTokens, long outputTokens, long cacheReadTokens, long cacheWriteTokens,
        string? requestId, Guid? messageId, Guid? claimMessageId, Guid? incidentId, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("model", model);
            w.WriteNumber("input_tokens", inputTokens);
            w.WriteNumber("output_tokens", outputTokens);
            w.WriteNumber("cache_read_tokens", cacheReadTokens);
            w.WriteNumber("cache_write_tokens", cacheWriteTokens);
            if (!string.IsNullOrEmpty(requestId)) w.WriteString("request_id", requestId);
            if (messageId is { } mid) w.WriteString("message_id", mid);
            if (claimMessageId is { } cid) w.WriteString("claim_message_id", cid);
            if (incidentId is { } iid) w.WriteString("incident", iid.ToString());
            w.WriteEndObject();
        }
        return CallToolJsonBytesAsync("report_usage", ms.ToArray(), ct);
    }

    public Task<string> CallToolRawAsync(string toolName, JsonElement? arguments, CancellationToken ct)
    {
        byte[] argsBytes;
        if (arguments is { ValueKind: JsonValueKind.Object } obj)
        {
            argsBytes = Encoding.UTF8.GetBytes(obj.GetRawText());
        }
        else
        {
            argsBytes = "{}"u8.ToArray();
        }
        return CallToolJsonBytesAsync(toolName, argsBytes, ct);
    }

    private async Task<string> CallToolJsonBytesAsync(string toolName, byte[] argsUtf8, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("name", toolName);
            w.WritePropertyName("arguments");
            using (var doc = JsonDocument.Parse(argsUtf8))
            {
                doc.RootElement.WriteTo(w);
            }
            w.WriteEndObject();
        }

        var result = await RpcAsync("tools/call", ms.ToArray(), ct);

        var sb = new StringBuilder();
        var isError = result.TryGetProperty("isError", out var errFlag) && errFlag.ValueKind == JsonValueKind.True;
        if (result.TryGetProperty("content", out var contentEl) && contentEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var c in contentEl.EnumerateArray())
            {
                if (c.TryGetProperty("text", out var txt) && txt.ValueKind == JsonValueKind.String)
                    sb.Append(txt.GetString());
            }
        }

        var text = sb.ToString();
        if (isError && !text.StartsWith("error:", StringComparison.Ordinal))
            text = "error: " + text;

        if (text.StartsWith("error:", StringComparison.Ordinal))
            throw ParseToolError(toolName, text);

        return text;
    }

    private async Task EnsureSessionAsync(bool forceReset, CancellationToken ct)
    {
        if (!forceReset && _sessionId is not null) return;
        await _initGate.WaitAsync(ct);
        try
        {
            if (!forceReset && _sessionId is not null) return;
            _sessionId = null;

            const string initParams = """{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"blueboard-soc-team-aot","version":"2.0"}}""";
            var (_, sid) = await SendRpcRawAsync("initialize", Encoding.UTF8.GetBytes(initParams), includeSession: false, ct);
            _sessionId = sid ?? "stateless";

            // Send initialized notification (best effort)
            try
            {
                await SendNotificationAsync("notifications/initialized", ct);
            }
            catch { }
        }
        finally
        {
            _initGate.Release();
        }
    }

    private async Task<JsonElement> RpcAsync(string method, byte[] paramsUtf8, CancellationToken ct)
    {
        await EnsureSessionAsync(forceReset: false, ct);
        try
        {
            var (result, _) = await SendRpcRawAsync(method, paramsUtf8, includeSession: true, ct);
            return result;
        }
        catch (HttpRequestException ex) when (ex.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.BadRequest)
        {
            // Session invalidated (e.g. board API restarted): re-initialize once and retry.
            await EnsureSessionAsync(forceReset: true, ct);
            var (result, _) = await SendRpcRawAsync(method, paramsUtf8, includeSession: true, ct);
            return result;
        }
    }

    private async Task<(JsonElement Result, string? SessionId)> SendRpcRawAsync(string method, byte[] paramsUtf8, bool includeSession, CancellationToken ct)
    {
        var id = Interlocked.Increment(ref _rpcId);
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("jsonrpc", "2.0");
            w.WriteNumber("id", id);
            w.WriteString("method", method);
            w.WritePropertyName("params");
            using (var pdoc = JsonDocument.Parse(paramsUtf8))
            {
                pdoc.RootElement.WriteTo(w);
            }
            w.WriteEndObject();
        }

        using var req = await CreateRequestAsync(ms.ToArray(), includeSession, ct);
        using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);

        string? sid = resp.Headers.TryGetValues("Mcp-Session-Id", out var vals) ? vals.FirstOrDefault() : null;
        if (!resp.IsSuccessStatusCode)
        {
            var errBody = await resp.Content.ReadAsStringAsync(ct);
            throw new HttpRequestException($"MCP {method} HTTP {(int)resp.StatusCode}: {errBody}", null, resp.StatusCode);
        }

        var mediaType = resp.Content.Headers.ContentType?.MediaType ?? "";
        var raw = await resp.Content.ReadAsStringAsync(ct);
        var jsonPayload = mediaType.Contains("event-stream", StringComparison.OrdinalIgnoreCase)
            ? ExtractSseJson(raw)
            : raw;

        using var doc = JsonDocument.Parse(jsonPayload);
        var root = doc.RootElement;
        if (root.TryGetProperty("error", out var rpcErr))
        {
            var msg = rpcErr.TryGetProperty("message", out var m) ? m.GetString() : rpcErr.GetRawText();
            var code = rpcErr.TryGetProperty("code", out var c) && c.TryGetInt32(out var ci) ? ci : 500;
            throw new BoardToolException(method, msg ?? "MCP error", code);
        }

        var resultEl = root.TryGetProperty("result", out var res) ? res.Clone() : JsonDocument.Parse("{}").RootElement.Clone();
        return (resultEl, sid);
    }

    private async Task SendNotificationAsync(string method, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("jsonrpc", "2.0");
            w.WriteString("method", method);
            w.WriteEndObject();
        }
        using var req = await CreateRequestAsync(ms.ToArray(), includeSession: true, ct);
        using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
    }

    private async Task<HttpRequestMessage> CreateRequestAsync(byte[] body, bool includeSession, CancellationToken ct)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, _mcpEndpoint)
        {
            Content = new ByteArrayContent(body),
        };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));

        if (includeSession && _sessionId is { Length: > 0 } sid && sid != "stateless")
            req.Headers.TryAddWithoutValidation("Mcp-Session-Id", sid);

        var bearer = _devPrincipal is not null
            ? $"dev:{_devPrincipal}"
            : (await _credential!.GetTokenAsync(new TokenRequestContext([$"{_audience}/.default"]), ct)).Token;
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        return req;
    }

    private static string ExtractSseJson(string sse)
    {
        string? lastJson = null;
        var current = new StringBuilder();
        using var reader = new StringReader(sse);
        while (reader.ReadLine() is { } line)
        {
            if (line.StartsWith("data:", StringComparison.Ordinal))
            {
                var part = line.Length > 5 && line[5] == ' ' ? line[6..] : line[5..];
                if (current.Length > 0) current.Append('\n');
                current.Append(part);
            }
            else if (string.IsNullOrWhiteSpace(line) && current.Length > 0)
            {
                var candidate = current.ToString().Trim();
                if (candidate.StartsWith('{')) lastJson = candidate;
                current.Clear();
            }
        }
        if (current.Length > 0)
        {
            var candidate = current.ToString().Trim();
            if (candidate.StartsWith('{')) lastJson = candidate;
        }
        return lastJson ?? throw new InvalidOperationException($"No JSON-RPC payload found in MCP SSE stream: {sse[..Math.Min(200, sse.Length)]}");
    }

    private static BoardToolException ParseToolError(string tool, string text)
    {
        var msg = text["error:".Length..].Trim();
        var status = 400;
        var i = msg.LastIndexOf("(status ", StringComparison.Ordinal);
        if (i >= 0 && int.TryParse(msg[(i + 8)..].TrimEnd(')'), out var s))
        {
            status = s;
            msg = msg[..i].Trim();
        }
        else if (msg.StartsWith("already ", StringComparison.Ordinal) || msg.Contains("do not hold", StringComparison.Ordinal))
        {
            status = 409;
        }
        return new BoardToolException(tool, msg, status);
    }

    public void Dispose() => _http.Dispose();
}

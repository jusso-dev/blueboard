using System.Text.Json;
using System.Text.Json.Nodes;
using Blueboard.Api.Board;

namespace Blueboard.Api.Agents;

/// <summary>
/// Turns MCP tool arguments into a small, redacted summary for the trace. Never stores secrets or result payloads:
/// any string the board's secret-leak detector flags is replaced (bearer and bare JWTs, vendor keys, connection-string
/// keys and passwords, SAS signatures), keys that name credentials are dropped, strings are
/// cut to a short excerpt, lists and depth are capped, and the whole summary is capped at <see cref="MaxBytes"/>.
/// KQL for hunting tools is kept in full (up to 10,000 characters) unless it carries a secret.
/// </summary>
public static class TraceRedactor
{
    public const int MaxBytes = 4096;
    public const int MaxString = 160;
    public const int MaxItems = 10;
    public const int MaxDepth = 3;
    public const string Redacted = "[redacted: secret]";

    /// <summary>Tools whose "query" argument is KQL worth showing in the trace.</summary>
    public static readonly HashSet<string> KqlTools = ["run_hunting_query", "run_sentinel_query"];

    /// <summary>Key names that hold a credential anywhere in the name (substring, case-insensitive).</summary>
    private static readonly string[] SensitiveKeyParts = ["secret", "password", "passwd", "token", "authorization", "credential", "apikey", "privatekey",
        "signing", "cookie", "sessionkey", "accesskey", "accountkey", "sharedaccesskey", "connectionstring"];
    /// <summary>Short words that name a credential only as a whole word of the key (so "auth" but not "author", "oauth_app").</summary>
    private static readonly string[] SensitiveKeyWords = ["auth", "pwd", "sig", "pat", "jwt", "bearer"];

    /// <summary>
    /// True for argument names that hold credentials, case-insensitive: x-api-key, api_key, access_key, auth,
    /// authorization, client_secret, private_key, cookie, password, sig… Separators (_ - . space) are ignored for the
    /// substring check, and short words match only as a whole segment.
    /// </summary>
    public static bool IsSensitiveKey(string key)
    {
        if (key.Length == 0) return false;
        Span<char> joinedBuf = key.Length <= 128 ? stackalloc char[key.Length] : new char[key.Length];
        var jLen = 0;
        for (var i = 0; i < key.Length; i++)
        {
            var c = key[i];
            if (char.IsAsciiLetterOrDigit(c))
                joinedBuf[jLen++] = char.ToLowerInvariant(c);
        }
        var joined = joinedBuf[..jLen];
        foreach (var part in SensitiveKeyParts)
            if (joined.Contains(part.AsSpan(), StringComparison.Ordinal)) return true;

        Span<char> lowerBuf = key.Length <= 128 ? stackalloc char[key.Length] : new char[key.Length];
        for (var i = 0; i < key.Length; i++) lowerBuf[i] = char.ToLowerInvariant(key[i]);
        ReadOnlySpan<char> lower = lowerBuf;

        bool hasApi = false, hasPrivate = false, hasAccess = false, hasKey = false;
        var pos = 0;
        while (pos < lower.Length)
        {
            while (pos < lower.Length && IsSep(lower[pos])) pos++;
            var start = pos;
            while (pos < lower.Length && !IsSep(lower[pos])) pos++;
            if (pos == start) break;
            var word = lower[start..pos];
            foreach (var sw in SensitiveKeyWords)
                if (word.SequenceEqual(sw.AsSpan())) return true;
            if (word.SequenceEqual("api")) hasApi = true;
            else if (word.SequenceEqual("private")) hasPrivate = true;
            else if (word.SequenceEqual("access")) hasAccess = true;
            else if (word.SequenceEqual("key")) hasKey = true;
        }
        return hasKey && (hasApi || hasPrivate || hasAccess);
    }

    private static bool IsSep(char c) => c is '_' or '-' or '.' or ' ';

    /// <summary>The redacted argument summary (null for no arguments).</summary>
    public static JsonObject? Summarise(JsonElement? args)
    {
        if (args is not { ValueKind: JsonValueKind.Object } a) return null;
        var o = (JsonObject)Node(a, 0)!;
        if (o.Count == 0) return null;
        var totalLen = o.ToJsonString().Length;
        if (totalLen <= MaxBytes) return o;

        // Compute per-entry sizes once (O(K) instead of O(K^2)) and drop largest fields until within budget.
        var sized = new List<(string Key, int EntryLen)>(o.Count);
        foreach (var kv in o)
        {
            var valLen = kv.Value?.ToJsonString().Length ?? 4; // "null"
            // Approximate serialized contribution: `"key":val,`
            sized.Add((kv.Key, kv.Key.Length + 4 + valLen));
        }
        sized.Sort((x, y) => y.EntryLen.CompareTo(x.EntryLen));

        var remaining = totalLen + 19; // reserve for `,"_truncated":true`
        var dropped = 0;
        for (var i = 0; i < sized.Count && remaining > MaxBytes; i++)
        {
            o.Remove(sized[i].Key);
            remaining -= sized[i].EntryLen;
            dropped = i + 1;
        }
        o["_truncated"] = true;

        // Exact check for escaped keys/values that made estimate slightly off.
        while (o.ToJsonString().Length > MaxBytes && dropped < sized.Count)
        {
            o.Remove(sized[dropped++].Key);
        }
        return o;
    }

    /// <summary>The KQL text of a hunting call, or null (other tools, or the query carries a secret).</summary>
    public static string? Kql(string tool, JsonElement? args)
    {
        if (!KqlTools.Contains(tool) || args is not { ValueKind: JsonValueKind.Object } a) return null;
        if (!a.TryGetProperty("query", out var q) || q.ValueKind != JsonValueKind.String) return null;
        var text = q.GetString()!;
        if (BoardService.DetectSecretLeak(text) is not null) return null;
        return text.Length > 10_000 ? text[..10_000] : text;
    }

    private static JsonNode? Node(JsonElement e, int depth)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                if (depth >= MaxDepth) return $"{{object, {e.EnumerateObject().Count()} keys}}";
                var o = new JsonObject();
                var count = 0;
                foreach (var p in e.EnumerateObject())
                {
                    if (count++ >= 30) break;
                    o[p.Name] = IsSensitiveKey(p.Name) ? "[redacted]" : Node(p.Value, depth + 1);
                }
                return o;
            case JsonValueKind.Array:
                var len = e.GetArrayLength();
                if (depth >= MaxDepth) return $"[list, {len} items]";
                var arr = new JsonArray();
                var idx = 0;
                foreach (var x in e.EnumerateArray())
                {
                    if (idx++ >= MaxItems) break;
                    arr.Add(Node(x, depth + 1));
                }
                if (len > MaxItems) arr.Add($"… {len - MaxItems} more");
                return arr;
            case JsonValueKind.String:
                return Text(e.GetString()!);
            case JsonValueKind.Number:
                return JsonNode.Parse(e.GetRawText());
            case JsonValueKind.True:
            case JsonValueKind.False:
                return e.GetBoolean();
            default:
                return null;
        }
    }

    /// <summary>A short, single-line, secret-free excerpt of a string argument.</summary>
    public static string Text(string s)
    {
        if (BoardService.DetectSecretLeak(s) is not null) return Redacted;
        var take = Math.Min(s.Length, MaxString);
        var hasCtrl = false;
        for (var i = 0; i < take; i++)
        {
            if (char.IsControl(s[i])) { hasCtrl = true; break; }
        }
        string slice;
        if (!hasCtrl)
        {
            if (s.Length <= MaxString) return s;
            slice = s[..MaxString];
        }
        else
        {
            slice = string.Create(take, s, static (dst, src) =>
            {
                for (var i = 0; i < dst.Length; i++)
                    dst[i] = char.IsControl(src[i]) ? ' ' : src[i];
            });
        }
        return s.Length <= MaxString ? slice : $"{slice}… ({s.Length} chars)";
    }
}

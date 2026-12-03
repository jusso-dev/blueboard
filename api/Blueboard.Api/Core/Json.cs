using System.Text.Json;
using Blueboard.Contracts;

namespace Blueboard.Api.Core;

public static class Json
{
    /// <summary>snake_case on the wire, matching the database and the agents' tool schemas (shared with the agent SDK).</summary>
    public static JsonSerializerOptions Options => BoardJson.Options;

    /// <summary>Shared indented serializer options (avoids per-call JsonSerializerOptions allocation &amp; metadata cache misses).</summary>
    public static readonly JsonSerializerOptions Indented = new(BoardJson.Options) { WriteIndented = true };

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);
    public static T? Deserialize<T>(string json) => JsonSerializer.Deserialize<T>(json, Options);
    public static JsonElement Element<T>(T value) => JsonSerializer.SerializeToElement(value, Options);

    /// <summary>Parses a JSON string into a detached <see cref="JsonElement"/> without leaking the pooled <see cref="JsonDocument"/> buffer.</summary>
    public static JsonElement ParseElement(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    public static JsonElement? ParseElementOrNull(string? json) => json is null ? null : ParseElement(json);
}

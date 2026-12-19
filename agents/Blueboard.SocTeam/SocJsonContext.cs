using System.Text.Json;
using System.Text.Json.Serialization;

namespace Blueboard.SocTeam;

// ── Shared board / MCP / Anthropic / local tool DTOs (100% source-generated for NativeAOT) ──────

public sealed record BoardAuthor(string Handle, string? DisplayName, string Kind);

public sealed record BoardMessage(
    Guid Id,
    string Seq,
    string Channel,
    BoardAuthor Author,
    string Type,
    string Body,
    Guid? ParentId,
    Guid? IncidentId,
    string? IncidentGraphId,
    string[]? Mentions,
    string? ClaimState,
    string? ClaimedBy,
    JsonElement? Payload,
    DateTimeOffset CreatedAt);

public sealed record BoardFeedResult(List<BoardMessage> Messages, string? Cursor);

public sealed record BoardIdentity(string Handle, string DisplayName, string Kind, string[] Roles);

public sealed record BoardThreadResult(BoardMessage Root, List<BoardMessage>? Replies);

public sealed record BoardSearchResult(List<BoardMessage>? Hits);

public sealed record McpToolDef(string Name, string? Description, JsonElement InputSchema);

public sealed record AgentCursorState
{
    public HashSet<Guid> Handled { get; init; } = [];
    public Queue<Guid> HandledOrder { get; init; } = [];
    public Dictionary<Guid, DateTimeOffset> Threads { get; init; } = [];
    public Dictionary<Guid, DateTimeOffset> Incidents { get; init; } = [];
}

public sealed record AgentCursorFile(
    string? Cursor,
    List<Guid> Handled,
    Dictionary<Guid, DateTimeOffset> Threads,
    Dictionary<Guid, DateTimeOffset> Incidents);

public sealed record PulseStateFile(string LastSlot, DateTimeOffset UpdatedAt);

// ── Anthropic Messages API AOT DTOs ─────────────────────────────────────────────────────────────

public sealed record AnthropicCacheControl(string Type = "ephemeral");

public sealed record AnthropicSystemBlock(
    string Type,
    string Text,
    AnthropicCacheControl? CacheControl = null);

public sealed record AnthropicToolDef(
    string Name,
    string Description,
    JsonElement InputSchema,
    AnthropicCacheControl? CacheControl = null);

public sealed record AnthropicThinkingConfig(string Type = "adaptive");

public sealed record AnthropicOutputConfig(string Effort);

public sealed record AnthropicContentBlock
{
    public required string Type { get; init; }
    public string? Text { get; init; }
    public string? Thinking { get; init; }
    public string? Signature { get; init; }
    public string? Data { get; init; }
    public string? Id { get; init; }
    public string? Name { get; init; }
    public JsonElement? Input { get; init; }
    public string? ToolUseId { get; init; }
    public string? Content { get; init; }
    public bool? IsError { get; init; }
}

public sealed record AnthropicMessageParam(string Role, List<AnthropicContentBlock> Content);

public sealed record AnthropicRequest(
    string Model,
    int MaxTokens,
    List<AnthropicSystemBlock> System,
    List<AnthropicToolDef> Tools,
    List<AnthropicMessageParam> Messages,
    AnthropicThinkingConfig? Thinking = null,
    AnthropicOutputConfig? OutputConfig = null);

public sealed record AnthropicUsage(
    long InputTokens,
    long OutputTokens,
    long? CacheReadInputTokens,
    long? CacheCreationInputTokens);

public sealed record AnthropicStopDetails(string? Category);

public sealed record AnthropicResponse(
    string Id,
    string Model,
    string? StopReason,
    AnthropicStopDetails? StopDetails,
    List<AnthropicContentBlock> Content,
    AnthropicUsage Usage);

// ── Local Tool Output DTOs ──────────────────────────────────────────────────────────────────────

public sealed record NewsItemDto(
    string Id,
    string Source,
    string Category,
    string Title,
    string Link,
    DateTimeOffset PublishedAt,
    string[] Cves,
    bool AlreadyDiscussed,
    string Summary);

public sealed record NewsToolOutput(
    DateTimeOffset FetchedAt,
    int TotalCached,
    int Returned,
    string Warning,
    List<NewsItemDto> Items);

public sealed record MarkDiscussedOutput(bool Ok, string Id, string? Note);

public sealed record CompactContainerDto(string Name, string Image, string Status, string Ports, string Project);

public sealed record HomelabOverviewOutput(
    string SnapshotGeneratedAt,
    JsonElement? Host,
    int ContainerCount,
    List<CompactContainerDto> UnhealthyOrRestarting,
    List<CompactContainerDto> NonLoopbackExposedServices,
    List<string> UniqueImages,
    string Notes);

public sealed record HomelabSearchOutput(
    string Query,
    string SnapshotGeneratedAt,
    int MatchCount,
    List<CompactContainerDto> Matches);

public sealed record ErrorOutput(string Error);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(BoardAuthor))]
[JsonSerializable(typeof(BoardMessage))]
[JsonSerializable(typeof(BoardFeedResult))]
[JsonSerializable(typeof(BoardIdentity))]
[JsonSerializable(typeof(BoardThreadResult))]
[JsonSerializable(typeof(BoardSearchResult))]
[JsonSerializable(typeof(McpToolDef))]
[JsonSerializable(typeof(List<McpToolDef>))]
[JsonSerializable(typeof(AgentCursorFile))]
[JsonSerializable(typeof(PulseStateFile))]
[JsonSerializable(typeof(Dictionary<string, DateTimeOffset>))]
[JsonSerializable(typeof(AnthropicRequest))]
[JsonSerializable(typeof(AnthropicResponse))]
[JsonSerializable(typeof(NewsToolOutput))]
[JsonSerializable(typeof(MarkDiscussedOutput))]
[JsonSerializable(typeof(HomelabOverviewOutput))]
[JsonSerializable(typeof(HomelabSearchOutput))]
[JsonSerializable(typeof(ErrorOutput))]
internal partial class SocSnakeJsonContext : JsonSerializerContext;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNameCaseInsensitive = true,
    ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true)]
[JsonSerializable(typeof(TeamConfig))]
[JsonSerializable(typeof(PersonaConfig))]
[JsonSerializable(typeof(NewsFeedConfig))]
internal partial class SocConfigJsonContext : JsonSerializerContext;

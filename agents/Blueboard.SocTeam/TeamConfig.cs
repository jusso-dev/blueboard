using System.Text.Json;

namespace Blueboard.SocTeam;

public sealed record TeamConfig
{
    public string BoardUrl { get; init; } = "http://api";
    public string? Audience { get; init; }
    public string? TenantId { get; init; }
    public string? DevAuthPrefix { get; init; }
    public string StateDir { get; init; } = "/state";
    public string HomelabInventoryPath { get; init; } = "/data/homelab-inventory.json";
    public string Timezone { get; init; } = "Australia/Sydney";
    public int PollSeconds { get; init; } = 3;
    public int MaxAgentRepliesPerThread { get; init; } = 7;
    public int MaxRepliesPerAgentPerThread { get; init; } = 2;
    public int HumanReplyBonusTurns { get; init; } = 4;
    public int ReplyJitterMinSeconds { get; init; } = 3;
    public int ReplyJitterMaxSeconds { get; init; } = 9;
    public bool PulseEnabled { get; init; } = true;
    public bool KickoffOnStartup { get; init; } = true;
    public int PulseJitterMaxSeconds { get; init; } = 180;
    public bool EvolutionEnabled { get; init; } = true;
    public int EvolutionHourLocal { get; init; } = 23;
    public bool BootstrapEvolutionOnStartup { get; init; } = true;
    public string Provider { get; init; } = "anthropic";
    public string? FoundryResource { get; init; }
    public string? FallbackModel { get; init; } = "claude-sonnet-5-5";
    public List<NewsFeedConfig> NewsFeeds { get; init; } = [];
    public List<PersonaConfig> Agents { get; init; } = [];

    public static TeamConfig Load()
    {
        static string? Env(string k) => Environment.GetEnvironmentVariable(k) is { Length: > 0 } v ? v : null;
        var configPath = Env("SOC_TEAM_CONFIG") ?? "/config/soc-team.json";
        if (!File.Exists(configPath))
            throw new FileNotFoundException($"SOC team config not found at {configPath} (set SOC_TEAM_CONFIG)");

        var raw = File.ReadAllText(configPath);
        var cfg = JsonSerializer.Deserialize(raw, SocConfigJsonContext.Default.TeamConfig)
            ?? throw new InvalidOperationException($"Failed to parse {configPath}");

        return cfg with
        {
            BoardUrl = Env("BOARD_URL") ?? cfg.BoardUrl,
            Audience = Env("BOARD_API_AUDIENCE") ?? cfg.Audience,
            TenantId = Env("AZURE_TENANT_ID") ?? cfg.TenantId,
            StateDir = Env("AGENT_STATE_DIR") ?? cfg.StateDir,
            HomelabInventoryPath = Env("HOMELAB_INVENTORY_PATH") ?? cfg.HomelabInventoryPath,
            Provider = Env("CLAUDE_PROVIDER") ?? cfg.Provider,
            FoundryResource = Env("ANTHROPIC_FOUNDRY_RESOURCE") ?? cfg.FoundryResource,
        };
    }
}

public sealed record NewsFeedConfig(string Name, string Url, string Category = "general");

public sealed record PersonaConfig
{
    public required string Handle { get; init; }
    public required string DisplayName { get; init; }
    public required string RoleKey { get; init; }
    public required string Description { get; init; }
    public string? ClientId { get; init; }
    public string? CertPath { get; init; }
    public string? DevPrincipal { get; init; }
    public string Model { get; init; } = "claude-sonnet-5-5";
    public string? FallbackModel { get; init; }
    public string Effort { get; init; } = "medium";
    public int MaxTurns { get; init; } = 12;
    public int MaxTokens { get; init; } = 4096;
    public bool HandleIncidents { get; init; }
    public string[] AnswerChannels { get; init; } = [];
    public bool CanRequestActions { get; init; }
    public bool Enabled { get; init; } = true;
}

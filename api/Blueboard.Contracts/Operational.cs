using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;

namespace Blueboard.Contracts;

// ── Watchlists (/watchlists) ─────────────────────────────────────────────────────────────────────

public sealed record WatchlistCreateInput(
    [Description("Unique lowercase slug alias (e.g. 'vip-users', 'high-value-assets')")]
    [StringLength(63, MinimumLength = 2)] string Alias,
    [Description("Human display name (e.g. 'VIP & Executive Users')")]
    [StringLength(120, MinimumLength = 2)] string Name,
    [Description("Optional description of what this watchlist tracks and how the SOC uses it")]
    [StringLength(1000)] string? Description = null,
    [Description("Entity type matched by search_key: user | device | ip | domain | app | cve | stack | generic")]
    [AllowedValues("user", "device", "ip", "domain", "app", "cve", "stack", "generic")] string EntityKind = "generic",
    [Description("Primary column name used to index and match rows (e.g. 'upn', 'hostname', 'ip')")]
    [StringLength(80, MinimumLength = 1)] string SearchKey = "value",
    [Description("Optional list of column names (derived from imported rows if omitted)")]
    string[]? Columns = null,
    [Description("Optional starter template id (e.g. 'vip-users', 'high-value-assets')")]
    [StringLength(64)] string? TemplateId = null,
    [Description("When creating from a template, include its illustrative sample rows")]
    bool IncludeSampleRows = false);

public sealed record WatchlistUpdateInput(
    [StringLength(120, MinimumLength = 2)] string? Name = null,
    [StringLength(1000)] string? Description = null,
    [AllowedValues("user", "device", "ip", "domain", "app", "cve", "stack", "generic")] string? EntityKind = null,
    bool? Enabled = null);

public sealed record WatchlistImportInput(
    [Description("csv | json")]
    [AllowedValues("csv", "json")] string Format,
    [Description("Raw CSV text (header row first) or JSON array of objects")]
    string Content,
    [Description("replace (default, replaces all rows) | merge (upserts by search_key and keeps existing rows)")]
    [AllowedValues("replace", "merge")] string Mode = "replace",
    [Description("Column to use as search_key (overrides the watchlist's current search_key when creating or changing schema)")]
    [StringLength(80)] string? SearchKey = null,
    [Description("When true, returns diff preview and sample rows without saving anything")]
    bool DryRun = false);

public sealed record WatchlistItemUpsertInput(
    [Description("Row key/value map matching the watchlist columns (must include search_key)")]
    Dictionary<string, string?> Data);

public sealed record WatchlistSentinelImportInput(
    [Description("Sentinel watchlist alias from discover (e.g. 'VIPUsers')")]
    [StringLength(64, MinimumLength = 1)] string SentinelAlias,
    [Description("Optional local blueboard alias (defaults to lowercased Sentinel alias)")]
    [StringLength(63)] string? Alias = null,
    [Description("Optional display name override")]
    [StringLength(120)] string? Name = null,
    [Description("Entity kind for incident & graph matching")]
    [AllowedValues("user", "device", "ip", "domain", "app", "cve", "stack", "generic")] string EntityKind = "generic",
    [Description("Optional search_key override (defaults to Sentinel's itemsSearchKey or first column)")]
    [StringLength(80)] string? SearchKey = null,
    [Description("Optional sync mode: auto (default: ARM then KQL fallback) | arm | kql")]
    [AllowedValues("auto", "arm", "kql")] string SourceMode = "auto",
    [Description("Optional recurring sync cron (e.g. '0 */6 * * *') to also create a schedule automatically")]
    [StringLength(64)] string? SyncCron = null);

public sealed record WatchlistLookupInput(
    [Description("Optional watchlist alias to narrow lookup (omit to search across all enabled watchlists)")]
    [StringLength(63)] string? Alias = null,
    [Description("Exact entity value (UPN, hostname, IP, domain, app id, CVE) or substring query")]
    [StringLength(320)] string? Query = null,
    [Description("Maximum matching rows to return (1-100, default 25)")]
    [Range(1, 100)] int Limit = 25);

// ── Schedules (/schedules) ───────────────────────────────────────────────────────────────────────

public sealed record ScheduleInput(
    [Description("Human-readable schedule name (e.g. 'Morning Threat Brief')")]
    [StringLength(140, MinimumLength = 3)] string Name,
    [Description("Optional description of what this schedule checks or posts")]
    [StringLength(1000)] string? Description = null,
    [Description("playbook | kql_hunt | watchlist_sync | agent_prompt")]
    [AllowedValues("playbook", "kql_hunt", "watchlist_sync", "agent_prompt")] string Kind = "playbook",
    [Description("Standard 5-field cron expression in the schedule's time zone: 'minute hour day-of-month month day-of-week' (e.g. '0 7 * * 1-5')")]
    [StringLength(64, MinimumLength = 9)] string CronExpr = "0 21 * * *",
    [Description("Time zone the cron expression runs in: 'UTC' or an IANA id such as 'Australia/Sydney' (follows daylight saving)")]
    [StringLength(64)] string Timezone = "UTC",
    [Description("Target board channel (e.g. 'triage', 'intel', 'general')")]
    [StringLength(64)] string Channel = "triage",
    [Description("Kind-specific configuration object (playbook_id, query/target/timespan, alias, or prompt/mentions)")]
    JsonElement? Config = null,
    [Description("Whether the schedule is active")]
    bool Enabled = true);

public sealed record ScheduleToggleInput(
    [Description("Enable or pause this schedule")]
    bool Enabled);

// ── Playbooks Hub (/playbooks) ───────────────────────────────────────────────────────────────────

public sealed record PlaybookRunInput(
    [Description("Target channel for general/scheduled playbooks (default 'triage' or 'intel')")]
    [StringLength(64)] string? Channel = null,
    [Description("Optional incident id/graph_id when launching an incident-scoped playbook")]
    [StringLength(100)] string? Incident = null,
    [Description("Optional threat intel finding id when launching an intel-scoped playbook")]
    Guid? TiFindingId = null,
    [Description("Optional run title or focus context (e.g. threat actor, CVE, or focus scope)")]
    [StringLength(200)] string? Title = null,
    [Description("Optional starting notes or instructions for agents claiming the steps")]
    [StringLength(2000)] string? Context = null);

public sealed record PlaybookUrlLaunchInput(
    [Description("Public https:// URL of an external threat advisory, vendor bulletin, or security blog post")]
    [StringLength(1000, MinimumLength = 10)] string Url,
    [Description("Optional title override (auto-extracted from page <title> if omitted)")]
    [StringLength(200)] string? Title = null,
    [Description("Severity for the created threat intel finding: critical | high | medium | low | informational")]
    [AllowedValues("critical", "high", "medium", "low", "informational")] string Severity = "high",
    [Description("Playbook id to launch (default 'emerging-threat-detection')")]
    [StringLength(41)] string? PlaybookId = null);

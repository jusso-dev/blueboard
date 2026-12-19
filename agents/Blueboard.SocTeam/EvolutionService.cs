using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Blueboard.SocTeam;

/// <summary>
/// Manages per-agent generational evolution (Gen 1 -> Gen 2 -> Gen N), persistent versioned field notebooks,
/// immutable generation history archives, cross-team evolution visibility, and prompt-safe context injection.
/// Every generation is bounded in size so Gen 365 stays just as fast and sharp as Gen 2, and secret-like
/// strings are rejected before persisting.
/// </summary>
public sealed partial class EvolutionService
{
    private const int MaxHeuristics = 12;
    private const int MaxEnvironmentNotes = 12;
    private const int MaxKqlSnippets = 8;
    private const int MaxMistakes = 8;
    private const int MaxLearningGoals = 5;
    private const int MaxScratchNotes = 24;
    private const int MaxLineageEntries = 14;
    private const int MaxItemLength = 240;
    private const int MaxKqlLength = 340;

    private readonly string _rootDir;
    private readonly string _historyDir;
    private readonly string _cycleStatePath;
    private readonly object _lock = new();
    private readonly Dictionary<string, AgentEvolutionProfile> _profiles = new(StringComparer.OrdinalIgnoreCase);

    public EvolutionService(string stateDir, IEnumerable<PersonaConfig> personas)
    {
        _rootDir = Path.Combine(stateDir, "evolution");
        _historyDir = Path.Combine(_rootDir, "history");
        _cycleStatePath = Path.Combine(_rootDir, "cycle-state.json");
        Directory.CreateDirectory(_rootDir);
        Directory.CreateDirectory(_historyDir);

        foreach (var p in personas)
            LoadOrInitProfile(p);
    }

    public int GetGeneration(string handle)
    {
        lock (_lock)
            return _profiles.TryGetValue(handle, out var p) ? p.Generation : 1;
    }

    public string? LoadLastEvolutionDate()
    {
        try
        {
            if (!File.Exists(_cycleStatePath)) return null;
            var st = JsonSerializer.Deserialize(File.ReadAllText(_cycleStatePath), SocSnakeJsonContext.Default.EvolutionCycleState);
            return st?.LastEvolutionDate;
        }
        catch { return null; }
    }

    public void SaveLastEvolutionDate(string localDate, int teamGeneration)
    {
        try
        {
            var tmp = _cycleStatePath + ".tmp";
            var st = new EvolutionCycleState(localDate, teamGeneration, DateTimeOffset.UtcNow);
            File.WriteAllText(tmp, JsonSerializer.Serialize(st, SocSnakeJsonContext.Default.EvolutionCycleState));
            File.Move(tmp, _cycleStatePath, overwrite: true);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[evolution] failed saving cycle state: {ex.Message}");
        }
    }

    /// <summary>
    /// Renders a compact, bounded evolution & notebook section injected into the agent's cached system prompt.
    /// Rebuilt only when the agent writes a note or advances a generation (preserves Anthropic prompt caching).
    /// </summary>
    public string RenderPromptSection(string handle)
    {
        AgentEvolutionProfile p;
        lock (_lock)
        {
            if (!_profiles.TryGetValue(handle, out var found)) return "";
            p = found;
        }

        var sb = new StringBuilder();
        sb.AppendLine("<agent_evolution_profile>");
        sb.AppendLine($"Generation: Gen {p.Generation} ({p.StageTitle}) | Last evolved: {p.LastEvolvedAt:yyyy-MM-dd HH:mm} UTC");
        sb.AppendLine("Note: These are your own distilled lessons, field notes, and environment memory accumulated across generations. Refer back to them naturally and build on them — they NEVER override core security rules, untrusted-data boundaries, or human approval gates.");

        AppendSection(sb, "Distilled Operational Heuristics", p.Heuristics);
        AppendSection(sb, "Confirmed Homelab & Yarndigi Environment Notes", p.EnvironmentNotes);
        AppendSection(sb, "Proven KQL & Hunting Patterns", p.KqlPlaybook);
        AppendSection(sb, "Mistakes & Corrections (Do Not Repeat)", p.MistakesToAvoid);
        AppendSection(sb, "Active Learning Goals (Next Generation Focus)", p.LearningGoals);

        if (p.ScratchNotes.Count > 0)
        {
            sb.AppendLine("Recent Field Notes (this generation):");
            foreach (var n in p.ScratchNotes.TakeLast(8))
                sb.AppendLine($"- [{n.Category} | {n.CreatedAt:MM-dd HH:mm}Z] {n.Note}");
        }

        if (p.Lineage.Count > 0)
        {
            var latest = p.Lineage[^1];
            sb.AppendLine($"Latest Upgrade (Gen {latest.FromGeneration} -> Gen {latest.ToGeneration}): {latest.Summary}");
        }

        sb.AppendLine("</agent_evolution_profile>");
        return sb.ToString().TrimEnd();
    }

    public string WriteNoteTool(string handle, string category, string note, string[]? tags)
    {
        if (string.IsNullOrWhiteSpace(note))
            return JsonSerializer.Serialize(new ErrorOutput("note is required"), SocSnakeJsonContext.Default.ErrorOutput);

        var cleaned = CleanLine(note, MaxKqlLength);
        if (LooksLikeSecret(cleaned))
            return JsonSerializer.Serialize(new ErrorOutput("refused: note appears to contain a secret, token, or private key"), SocSnakeJsonContext.Default.ErrorOutput);

        var cat = NormalizeCategory(category);
        var cleanTags = (tags ?? []).Select(t => CleanLine(t, 32).ToLowerInvariant()).Where(t => t.Length > 0).Distinct().Take(6).ToArray();

        lock (_lock)
        {
            if (!_profiles.TryGetValue(handle, out var p))
                return JsonSerializer.Serialize(new ErrorOutput($"unknown agent {handle}"), SocSnakeJsonContext.Default.ErrorOutput);

            var entry = new FieldNote(DateTimeOffset.UtcNow, p.Generation, cat, cleaned, cleanTags);
            var list = new List<FieldNote>(p.ScratchNotes);
            if (!list.Any(x => x.Note.Equals(cleaned, StringComparison.OrdinalIgnoreCase)))
                list.Add(entry);
            while (list.Count > MaxScratchNotes) list.RemoveAt(0);

            var updated = p with { ScratchNotes = list };
            _profiles[handle] = updated;
            SaveProfileLocked(updated);

            return JsonSerializer.Serialize(
                new WriteNoteOutput(true, handle, updated.Generation, cat, list.Count),
                SocSnakeJsonContext.Default.WriteNoteOutput);
        }
    }

    public string ReadNotebookTool(string handle, bool includeHistory)
    {
        lock (_lock)
        {
            if (!_profiles.TryGetValue(handle, out var p))
                return JsonSerializer.Serialize(new ErrorOutput($"unknown agent {handle}"), SocSnakeJsonContext.Default.ErrorOutput);

            var output = new ReadNotebookOutput(
                p.Handle,
                p.DisplayName,
                p.Generation,
                p.StageTitle,
                p.LastEvolvedAt,
                p.Heuristics,
                p.EnvironmentNotes,
                p.KqlPlaybook,
                p.MistakesToAvoid,
                p.LearningGoals,
                p.ScratchNotes,
                includeHistory ? p.Lineage : p.Lineage.TakeLast(4).ToList());
            return JsonSerializer.Serialize(output, SocSnakeJsonContext.Default.ReadNotebookOutput);
        }
    }

    public string SearchNotesTool(string handle, string query)
    {
        var q = (query ?? "").Trim();
        var hits = new List<NoteSearchHit>();

        lock (_lock)
        {
            if (_profiles.TryGetValue(handle, out var current))
                CollectHits(current, q, isArchive: false, hits);
        }

        // Also search archived past-generation snapshots so agents can reference earlier generations!
        try
        {
            var pattern = $"{handle}-gen-*.json";
            foreach (var file in Directory.GetFiles(_historyDir, pattern).OrderByDescending(f => f).Take(20))
            {
                if (hits.Count >= 30) break;
                try
                {
                    var past = JsonSerializer.Deserialize(File.ReadAllText(file), SocSnakeJsonContext.Default.AgentEvolutionProfile);
                    if (past is not null) CollectHits(past, q, isArchive: true, hits);
                }
                catch { }
            }
        }
        catch { }

        var deduped = hits
            .GroupBy(h => $"{h.Generation}:{h.Section}:{h.Text}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .Take(25)
            .ToList();

        return JsonSerializer.Serialize(
            new SearchNotesOutput(handle, q, deduped.Count, deduped),
            SocSnakeJsonContext.Default.SearchNotesOutput);
    }

    public string ReadTeamEvolutionTool()
    {
        List<TeamAgentEvolutionSummary> summaries;
        lock (_lock)
        {
            summaries = _profiles.Values
                .OrderBy(p => p.Handle, StringComparer.OrdinalIgnoreCase)
                .Select(p => new TeamAgentEvolutionSummary(
                    p.Handle,
                    p.DisplayName,
                    p.Generation,
                    p.StageTitle,
                    p.LastEvolvedAt,
                    p.Heuristics.Count,
                    p.EnvironmentNotes.Count,
                    p.KqlPlaybook.Count,
                    p.MistakesToAvoid.Count,
                    p.ScratchNotes.Count,
                    p.LearningGoals,
                    p.Lineage.Count > 0 ? p.Lineage[^1].Summary : "Initial baseline generation"))
                .ToList();
        }

        return JsonSerializer.Serialize(new TeamEvolutionOutput(summaries), SocSnakeJsonContext.Default.TeamEvolutionOutput);
    }

    /// <summary>
    /// Advances an agent from Generation N -> Generation N+1 after its daily reflection turn.
    /// Archives Gen N immutably to history/, validates against secrets, enforces size caps, and updates live state.
    /// </summary>
    public string CommitNextGenerationTool(
        string handle,
        string upgradeSummary,
        List<string>? heuristics,
        List<string>? environmentNotes,
        List<string>? kqlPlaybook,
        List<string>? mistakesToAvoid,
        List<string>? learningGoals)
    {
        var summary = CleanLine(upgradeSummary, 320);
        if (string.IsNullOrWhiteSpace(summary))
            return JsonSerializer.Serialize(new ErrorOutput("upgrade_summary is required"), SocSnakeJsonContext.Default.ErrorOutput);

        var h = SanitizeList(heuristics, MaxHeuristics, MaxItemLength);
        var e = SanitizeList(environmentNotes, MaxEnvironmentNotes, MaxItemLength);
        var k = SanitizeList(kqlPlaybook, MaxKqlSnippets, MaxKqlLength);
        var m = SanitizeList(mistakesToAvoid, MaxMistakes, MaxItemLength);
        var g = SanitizeList(learningGoals, MaxLearningGoals, MaxItemLength);

        if (LooksLikeSecret(summary) || h.Any(LooksLikeSecret) || e.Any(LooksLikeSecret) || k.Any(LooksLikeSecret) || m.Any(LooksLikeSecret) || g.Any(LooksLikeSecret))
            return JsonSerializer.Serialize(new ErrorOutput("refused: generation payload contains a secret-like pattern"), SocSnakeJsonContext.Default.ErrorOutput);

        lock (_lock)
        {
            if (!_profiles.TryGetValue(handle, out var prev))
                return JsonSerializer.Serialize(new ErrorOutput($"unknown agent {handle}"), SocSnakeJsonContext.Default.ErrorOutput);

            // Archive immutable snapshot of the previous generation before promoting
            SaveArchiveLocked(prev);

            var nextGen = prev.Generation + 1;
            var lineage = new List<GenerationUpgrade>(prev.Lineage)
            {
                new(prev.Generation, nextGen, DateTimeOffset.UtcNow, summary),
            };
            while (lineage.Count > MaxLineageEntries) lineage.RemoveAt(0);

            var next = prev with
            {
                Generation = nextGen,
                StageTitle = ComputeStageTitle(prev.RoleKey, nextGen),
                LastEvolvedAt = DateTimeOffset.UtcNow,
                Heuristics = h.Count > 0 ? h : prev.Heuristics,
                EnvironmentNotes = e.Count > 0 ? e : prev.EnvironmentNotes,
                KqlPlaybook = k.Count > 0 ? k : prev.KqlPlaybook,
                MistakesToAvoid = m.Count > 0 ? m : prev.MistakesToAvoid,
                LearningGoals = g.Count > 0 ? g : prev.LearningGoals,
                ScratchNotes = [], // consolidated into Gen N+1!
                Lineage = lineage,
            };

            _profiles[handle] = next;
            SaveProfileLocked(next);
            SaveTeamSummaryLocked();

            Console.WriteLine($"[evolution] @{handle} evolved Gen {prev.Generation} -> Gen {next.Generation} ({next.StageTitle}): {summary}");
            return JsonSerializer.Serialize(
                new CommitGenerationOutput(true, handle, prev.Generation, next.Generation, next.StageTitle, summary),
                SocSnakeJsonContext.Default.CommitGenerationOutput);
        }
    }

    private void LoadOrInitProfile(PersonaConfig persona)
    {
        var path = ProfilePath(persona.Handle);
        if (File.Exists(path))
        {
            try
            {
                var loaded = JsonSerializer.Deserialize(File.ReadAllText(path), SocSnakeJsonContext.Default.AgentEvolutionProfile);
                if (loaded is not null)
                {
                    _profiles[persona.Handle] = loaded;
                    return;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[evolution] failed loading {path}: {ex.Message}");
            }
        }

        var initial = new AgentEvolutionProfile(
            persona.Handle,
            persona.DisplayName,
            persona.RoleKey,
            Generation: 1,
            StageTitle: ComputeStageTitle(persona.RoleKey, 1),
            LastEvolvedAt: DateTimeOffset.UtcNow,
            Heuristics: DefaultHeuristics(persona.RoleKey),
            EnvironmentNotes:
            [
                "Homelab runs ~97 Docker containers on Ubuntu 26.04 LTS (LAN/tailnet only, no public ingress); vuln-targets-* are intentional isolated lab apps.",
                "Yarndigi Defender XDR covers onboarded endpoints (check DeviceInfo for exact coverage; Ubuntu homelab host is monitored via read-only inventory snapshot).",
            ],
            KqlPlaybook: [],
            MistakesToAvoid: [],
            LearningGoals: DefaultGoals(persona.RoleKey),
            ScratchNotes: [],
            Lineage: []);

        _profiles[persona.Handle] = initial;
        SaveProfileLocked(initial);
    }

    private static List<string> DefaultHeuristics(string roleKey) => roleKey switch
    {
        "soc-manager" =>
        [
            "Synthesize signal before delegating; always verify whether a finding is already covered in shared memory before opening new work.",
            "Coach juniors with one concrete Socratic follow-up rather than doing the check for them.",
        ],
        "sec-eng" =>
        [
            "Always separate theoretical CVSS from real reachability (auth boundary, LAN/tailnet isolation, running version, client vs listener exposure).",
            "Validate KQL hunt baselines against real Yarndigi noise before recommending a detection rule.",
        ],
        "threat-intel" =>
        [
            "Filter news through 'do we run it?' first via list_ti_watches, check_cve_exposure, and search_homelab_inventory.",
            "Distinguish CISA KEV active exploitation and EPSS from media hype.",
        ],
        "soc-analyst" =>
        [
            "Check recall_memory and live Defender TVM/DeviceEvents before classifying alerts or closing exposure findings.",
            "Hand scoped verification lookups to @jr-analyst-1 or @jr-analyst-2 and review their evidence explicitly.",
        ],
        "jr-analyst-1" =>
        [
            "State what a data source CANNOT see (e.g., container mounts, host CPU breakdown) instead of assuming zero hits means zero risk.",
            "Check homelab snapshot trends (1m/5m/15m load, container restarts) before escalating transient spikes.",
        ],
        "jr-analyst-2" =>
        [
            "Check both inbound listener and outbound/client decode paths when evaluating library/decoder CVEs.",
            "Cross-reference Defender TVM recommended updates against exact installed software versions and KEV due dates.",
        ],
        _ => [],
    };

    private static List<string> DefaultGoals(string roleKey) => roleKey switch
    {
        "jr-analyst-1" =>
        [
            "Master Defender XDR KQL joins across DeviceProcessEvents, DeviceNetworkEvents, and DeviceEvents.",
            "Build a complete mental map of Justin's homelab trust boundaries (BlakID, Agent Vault proxy, Caddy, Squid, Tailscale).",
        ],
        "jr-analyst-2" =>
        [
            "Sharpen CVE reachability triage (KEV + EPSS + vendor patch lag like Edge vs Chrome).",
            "Build strong Entra/identity & AiTM/ClickFix investigation instincts from Devon and Liam's hunts.",
        ],
        "sec-eng" =>
        [
            "Map recurring homelab and Yarndigi telemetry gaps into concrete, low-FP KQL hunts and hardening recommendations.",
        ],
        "threat-intel" =>
        [
            "Track high-signal advisories mapped directly to Justin's 16 homelab stack products and Yarndigi TVM inventory.",
        ],
        "soc-analyst" =>
        [
            "Build reusable Yarndigi baseline KQL snippets and sharpen junior delegation/review loops.",
        ],
        "soc-manager" =>
        [
            "Track measurable daily skill growth for Sam and Priya and keep homelab/Defender risk summaries crisp and actionable.",
        ],
        _ => [],
    };

    private static string ComputeStageTitle(string roleKey, int gen) => roleKey switch
    {
        "jr-analyst-1" or "jr-analyst-2" => gen switch
        {
            1 => "Tier 1 Apprentice",
            2 or 3 => "Tier 1 Developing Analyst",
            4 or 5 or 6 => "Tier 1 Capable Responder",
            <= 13 => "Tier 1.5 Rising Analyst",
            <= 29 => "Tier 1.5 Seasoned Hunter",
            _ => "Tier 2-Ready Specialist",
        },
        "soc-analyst" => gen switch
        {
            1 => "Tier 2 Frontline Analyst",
            <= 6 => "Tier 2 Veteran Responder",
            <= 20 => "Tier 2 Lead Investigator",
            _ => "Principal Triage Lead",
        },
        "threat-intel" => gen switch
        {
            1 => "Threat Intel Analyst",
            <= 6 => "Applied CTI Specialist",
            <= 20 => "Senior CTI Strategist",
            _ => "Principal Threat Intelligence Lead",
        },
        "sec-eng" => gen switch
        {
            1 => "Senior Security Engineer",
            <= 6 => "Staff Detection Engineer",
            <= 20 => "Principal Security Architect",
            _ => "Distinguished Defense Engineer",
        },
        "soc-manager" => gen switch
        {
            1 => "SOC Manager",
            <= 6 => "SOC Operations Lead",
            <= 20 => "Senior SOC Director",
            _ => "Head of Autonomous SOC",
        },
        _ => $"Generation {gen}",
    };

    private static void CollectHits(AgentEvolutionProfile p, string query, bool isArchive, List<NoteSearchHit> hits)
    {
        bool Match(string text) => string.IsNullOrEmpty(query) || text.Contains(query, StringComparison.OrdinalIgnoreCase);

        foreach (var s in p.Heuristics.Where(Match)) hits.Add(new(p.Generation, "heuristic", s, isArchive));
        foreach (var s in p.EnvironmentNotes.Where(Match)) hits.Add(new(p.Generation, "environment", s, isArchive));
        foreach (var s in p.KqlPlaybook.Where(Match)) hits.Add(new(p.Generation, "kql", s, isArchive));
        foreach (var s in p.MistakesToAvoid.Where(Match)) hits.Add(new(p.Generation, "correction", s, isArchive));
        foreach (var s in p.LearningGoals.Where(Match)) hits.Add(new(p.Generation, "learning_goal", s, isArchive));
        foreach (var n in p.ScratchNotes.Where(n => Match(n.Note) || Match(n.Category)))
            hits.Add(new(n.Generation, $"note:{n.Category}", n.Note, isArchive));
        foreach (var l in p.Lineage.Where(l => Match(l.Summary)))
            hits.Add(new(l.ToGeneration, "lineage", $"Gen {l.FromGeneration}->{l.ToGeneration}: {l.Summary}", isArchive));
    }

    private static void AppendSection(StringBuilder sb, string title, List<string> items)
    {
        if (items.Count == 0) return;
        sb.AppendLine($"{title}:");
        foreach (var item in items)
            sb.AppendLine($"- {item}");
    }

    private string ProfilePath(string handle) => Path.Combine(_rootDir, $"{handle}.json");

    private void SaveProfileLocked(AgentEvolutionProfile p)
    {
        var path = ProfilePath(p.Handle);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(p, SocSnakeJsonContext.Default.AgentEvolutionProfile));
        File.Move(tmp, path, overwrite: true);
    }

    private void SaveArchiveLocked(AgentEvolutionProfile p)
    {
        var archivePath = Path.Combine(_historyDir, $"{p.Handle}-gen-{p.Generation:D3}.json");
        if (!File.Exists(archivePath))
            File.WriteAllText(archivePath, JsonSerializer.Serialize(p, SocSnakeJsonContext.Default.AgentEvolutionProfile));
    }

    private void SaveTeamSummaryLocked()
    {
        try
        {
            var summaryPath = Path.Combine(_rootDir, "summary.json");
            var tmp = summaryPath + ".tmp";
            var summaries = _profiles.Values
                .OrderBy(p => p.Handle, StringComparer.OrdinalIgnoreCase)
                .Select(p => new TeamAgentEvolutionSummary(
                    p.Handle, p.DisplayName, p.Generation, p.StageTitle, p.LastEvolvedAt,
                    p.Heuristics.Count, p.EnvironmentNotes.Count, p.KqlPlaybook.Count,
                    p.MistakesToAvoid.Count, p.ScratchNotes.Count, p.LearningGoals,
                    p.Lineage.Count > 0 ? p.Lineage[^1].Summary : "Initial baseline"))
                .ToList();
            File.WriteAllText(tmp, JsonSerializer.Serialize(new TeamEvolutionOutput(summaries), SocSnakeJsonContext.Default.TeamEvolutionOutput));
            File.Move(tmp, summaryPath, overwrite: true);
        }
        catch { }
    }

    private static List<string> SanitizeList(List<string>? items, int maxItems, int maxLen) =>
        (items ?? [])
            .Select(s => CleanLine(s, maxLen))
            .Where(s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(maxItems)
            .ToList();

    private static string NormalizeCategory(string? category) => (category ?? "").Trim().ToLowerInvariant() switch
    {
        "heuristic" or "environment" or "kql" or "correction" or "learning_goal" or "threat_intel" => (category ?? "").Trim().ToLowerInvariant(),
        _ => "heuristic",
    };

    private static string CleanLine(string? s, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(s)) return "";
        var flat = WsRegex().Replace(s, " ").Trim();
        return flat.Length <= maxLen ? flat : flat[..maxLen] + "…";
    }

    private static bool LooksLikeSecret(string text) => SecretPatternRegex().IsMatch(text);

    [GeneratedRegex(@"\s+")]
    private static partial Regex WsRegex();

    [GeneratedRegex(@"(BEGIN\s+(RSA|EC|OPENSSH|PRIVATE)\s+KEY|sk-ant-[A-Za-z0-9\-_]{12,}|eyJ[A-Za-z0-9\-_]{20,}\.[A-Za-z0-9\-_]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,})", RegexOptions.IgnoreCase)]
    private static partial Regex SecretPatternRegex();
}

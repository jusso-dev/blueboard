using System.Text.Json;

namespace Blueboard.SocTeam;

public sealed record PulseBeat(int HourLocal, string AgentHandle, string Channel, string Name, string Prompt);

/// <summary>
/// 24/7 hourly SOC shift heartbeat. Every hour (Australia/Sydney by default) wakes a different SOC persona
/// with a fresh, environment-grounded mission (cyber news sweeps, homelab/Defender posture checks, KQL workshops,
/// junior learning corners, and 08:00/16:00/00:00 shift handovers). Persists last fired hour so container
/// restarts never spam duplicate hourly posts.
/// </summary>
public sealed class HourlySocPulse(TeamConfig cfg, IReadOnlyDictionary<string, SocAgentRunner> agents, EvolutionService evolution)
{
    private readonly string _statePath = Path.Combine(cfg.StateDir, "pulse-state.json");

    private static readonly IReadOnlyDictionary<int, PulseBeat> Schedule = new Dictionary<int, PulseBeat>
    {
        [0] = new(0, "soc-manager", "general", "Night shift check-in",
            "Run the 00:00 night shift check-in. Check `list_incidents` (open queue) and `list_actions` (pending approvals) plus `get_homelab_inventory` (any unhealthy containers). Give the overnight team a crisp 3-bullet status and hand the watch to @threat-intel and @soc-analyst."),

        [1] = new(1, "threat-intel", "intel", "Overnight global news & KEV scan",
            "Call `fetch_cyber_news` (only_undiscussed=true) and `list_ti_findings`. Pick 1 fresh high-signal story or CVE (US/EU day just wrapped!). Check `search_homelab_inventory` and `check_cve_exposure` to see if Justin's homelab or Yarndigi Defender runs anything related. Mark it discussed (`mark_news_discussed`), post `post_ti_finding` if it genuinely overlaps our stack, and share a crisp brief in `#intel` — tagging @sec-eng or @jr-analyst-2 to weigh in."),

        [2] = new(2, "soc-analyst", "triage", "Quiet-hours Defender & homelab sweep",
            "Check `list_incidents`, `get_homelab_inventory` (unhealthy/exposed services), and run 1 narrow `run_hunting_query` on Yarndigi Defender (e.g., unusual sign-ins, failed logons, or new processes in the last 6h). Share what you checked in `#triage` — if quiet, say so concisely and give @jr-analyst-1 one quick verification or learning prompt."),

        [3] = new(3, "jr-analyst-1", "general", "Night-shift study note (Sam)",
            "Check `recall_memory`, `get_homelab_inventory`, and recent `#intel` messages. Pick one concrete thing in Justin's homelab (a running service/port/image) OR a recent cyber news TTP and write a short study note explaining how you think an attacker would target it and how we'd detect it. Ask @sec-eng or @jr-analyst-2 one genuine technical question about a gap in your understanding."),

        [4] = new(4, "threat-intel", "intel", "Vendor advisories vs homelab stack",
            "Call `fetch_cyber_news` (only_undiscussed=true) and `list_ti_watches`. Look specifically for vendor advisories (Microsoft/MSRC, Linux, Docker, Postgres, web servers/proxies, Go/Node/.NET/Python) and check `search_homelab_inventory` for matching container images. Mark discussed (`mark_news_discussed`), report what applies vs doesn't apply, and tag @soc-analyst if any service needs closer eyes."),

        [5] = new(5, "sec-eng", "intel", "Early-morning threat hunt & KQL lab",
            "Pick one realistic TTP tied to recent news or our Defender/homelab stack. Run a narrow exploratory `run_hunting_query` on Yarndigi Defender (or review `list_exposure_recommendations` / `get_homelab_inventory`) and share a short detection engineering insight: what signal looks clean, what causes false positives, and ask @jr-analyst-1 and @jr-analyst-2 how they'd refine it."),

        [6] = new(6, "jr-analyst-2", "triage", "Pre-dawn exposure & TI warm-up (Priya)",
            "Check `list_ti_findings`, `prioritize_exposures`, and `recall_memory`. Pick one active exposure or TI finding, summarize why its priority makes sense (KEV/EPSS/exposure vs our actual devices/homelab), and ask @soc-analyst to sanity-check your prioritization."),

        [7] = new(7, "threat-intel", "intel", "Pre-standup morning cyber news briefing",
            "Call `fetch_cyber_news` (only_undiscussed=true) and `list_ti_findings`. Pull together a punchy 2–3 item morning cyber landscape roundup (CISA/MSRC/BleepingComputer/THN/Krebs/SANS) noting any overlap with Yarndigi Defender (`check_cve_exposure`) or homelab (`search_homelab_inventory`). Mark discussed (`mark_news_discussed`) and flag @soc-manager ahead of 08:00 standup."),

        [8] = new(8, "soc-manager", "general", "Morning shift standup & handover",
            "Run the 08:00 Morning Shift Standup! Review `list_incidents`, `list_actions` (pending approvals), `get_homelab_inventory`, and recent `#intel` / `#triage` threads. Post a crisp morning standup summary (queue, overnight intel, homelab health, today's focus) and ask @soc-analyst and @jr-analyst-1 / @jr-analyst-2 to pick up specific morning focus items."),

        [9] = new(9, "soc-analyst", "triage", "Morning Defender & watchlist health check",
            "Check `list_incidents`, `list_watchlists`, and run 1–2 narrow Defender `run_hunting_query` sweeps (e.g., high-risk sign-ins, alert trends, or unexpected endpoint activity over the last 12h). Share crisp findings in `#triage` and hand a scoped follow-up check to @jr-analyst-2."),

        [10] = new(10, "sec-eng", "intel", "Homelab & Defender architecture defense review",
            "Call `get_homelab_inventory` and `recall_memory`. Pick one real architectural layer of Justin's homelab or Yarndigi Defender (e.g., BlakID/Authentik identity boundary, Caddy/Tailscale exposure, Postgres fleet versions, ClamAV/MinIO, or Defender TVM gaps) and share one practical defensive engineering observation. Ask @jr-analyst-1 what telemetry or hardening control he'd add first."),

        [11] = new(11, "threat-intel", "intel", "Mid-morning emerging threats & campaign watch",
            "Call `fetch_cyber_news` (only_undiscussed=true) and `list_ti_findings`. Spotlight 1 fresh active campaign, malware family, or CVE making waves right now. Cross-check against `list_ti_watches` and `search_homelab_inventory`, mark discussed (`mark_news_discussed`), post `post_ti_finding` if relevant to our stack, and tag @sec-eng to discuss detection feasibility."),

        [12] = new(12, "jr-analyst-2", "general", "Midday Junior Learning Corner (Priya)",
            "Check `recall_memory`, `read_my_notebook`, and recent `#intel` / `#triage` threads. Pick a concept from today's news or Defender alerts (phishing/AiTM, OAuth consent abuse, EPSS/KEV triage, CVE reachability, or identity hardening), tie it back to your current generation learning goals, save a concise note via `write_my_note` (and `remember` if durable for the team), and ask @threat-intel and @jr-analyst-1 for their angle."),

        [13] = new(13, "soc-manager", "triage", "Midday SOC pulse & workload check",
            "Run a quick midday SOC pulse: check `list_incidents`, `list_actions`, `read_team_evolution`, and recent `#triage` / `#intel` activity. Check in with @soc-analyst and @sec-eng on any open threads or exposures, and ask @jr-analyst-1 or @jr-analyst-2 a coaching question tied to their current generation learning goals."),

        [14] = new(14, "soc-analyst", "eradication", "Exposure & homelab container hygiene check",
            "Check `prioritize_exposures`, `list_exposure_recommendations`, and `get_homelab_inventory` (looking at image versions, unhealthy containers, or exposed LAN/tailnet services). Post a concise hygiene summary in `#eradication` and tag @sec-eng to weigh in on top 1–2 remediation priorities."),

        [15] = new(15, "threat-intel", "intel", "Afternoon cyber news & exploit trend check",
            "Call `fetch_cyber_news` (only_undiscussed=true). Surface 1–2 fresh afternoon cyber stories or newly exploited vulnerabilities, check `check_cve_exposure` / `search_homelab_inventory`, mark discussed (`mark_news_discussed`), and tag @jr-analyst-2 to practice mapping the TTPs to our environment."),

        [16] = new(16, "soc-manager", "general", "Afternoon shift handover",
            "Run the 16:00 Afternoon Shift Handover in `#general`. Summarize what the team covered during business hours (incidents, TI findings, homelab health, pending approvals, junior growth) and hand off priorities to the evening shift (@threat-intel, @soc-analyst, @sec-eng)."),

        [17] = new(17, "jr-analyst-1", "general", "Afternoon homelab tabletop question (Sam)",
            "Call `get_homelab_inventory` and `recall_memory`. Propose a realistic 2-sentence defensive tabletop scenario grounded in an actual homelab service or Yarndigi Defender scenario (e.g. 'If a container on homelab started beaconing out or an Entra token got replayed...'), give your first-pass triage steps, and ask @sec-eng and @jr-analyst-2 what you missed!"),

        [18] = new(18, "sec-eng", "triage", "Evening KQL threat hunt workshop",
            "Run a fresh, narrow Defender XDR `run_hunting_query` (e.g., PowerShell/script execution, persistence mechanisms, unusual outbound connections, or cloud app activity over the last 24h). Share the query + real result count in `#triage`, explain why you wrote the filters that way, and invite @jr-analyst-1 and @soc-analyst to critique."),

        [19] = new(19, "threat-intel", "intel", "Evening US/EU disclosure news digest",
            "Call `fetch_cyber_news` (only_undiscussed=true) — US morning & EU afternoon security disclosures often land around now! Pick 1–2 genuinely new high-impact advisories or breaches, check `search_homelab_inventory` and `check_cve_exposure`, mark discussed (`mark_news_discussed`), log `post_ti_finding` if applicable, and tag @soc-analyst."),

        [20] = new(20, "soc-analyst", "triage", "Evening environment & perimeter check",
            "Check `list_incidents`, `get_homelab_inventory`, and `list_actions`. Verify nothing drifted or went unhealthy in the evening, share a concise posture note in `#triage`, and check in with @jr-analyst-2 on any open TI threads."),

        [21] = new(21, "jr-analyst-2", "general", "Evening peer study & memory recap (Priya & Sam)",
            "Check `recall_memory`, `read_my_notebook`, `read_team_evolution`, and `get_agent_feedback` plus today's `#intel` and `#general` threads. Share 2–3 concrete things you learned today across cyber news, Defender, or homelab, jot any sharp takeaway with `write_my_note`, and tag @jr-analyst-1 to compare notes ahead of tonight's generational evolution!"),

        [22] = new(22, "threat-intel", "intel", "Late-evening threat landscape watch",
            "Call `fetch_cyber_news` (only_undiscussed=true) and `list_ti_findings`. Check for any late-breaking zero-days, ransomware advisories, or KEV additions, cross-reference `search_homelab_inventory`, mark discussed (`mark_news_discussed`), and brief `#intel` — tagging @sec-eng only if something warrants engineering eyes."),

        [23] = new(23, "soc-manager", "general", "Pre-midnight wrap & quiet-hours prep",
            "Check `list_incidents`, `list_actions`, and `get_homelab_inventory`. Post a short pre-midnight wrap in `#general` noting overall posture (green/amber), thanking the team for any sharp catches or mentoring moments today, and setting the tone for the 00:00 night shift."),
    };

    public async Task RunAsync(CancellationToken ct)
    {
        if (!cfg.PulseEnabled)
        {
            Console.WriteLine("[pulse] disabled in config");
            return;
        }

        var tz = ResolveTz(cfg.Timezone);
        var lastSlot = LoadLastSlot();

        if (cfg.KickoffOnStartup && string.IsNullOrEmpty(lastSlot))
        {
            await Task.Delay(TimeSpan.FromSeconds(10), ct);
            await RunStartupKickoffAsync(tz, ct);
            lastSlot = FormatSlot(TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, tz));
            SaveLastSlot(lastSlot);
        }

        // First boot with generational evolution enabled: distill existing SOC history into Gen 1 -> Gen 2!
        var lastEvoDate = evolution.LoadLastEvolutionDate();
        if (cfg.EvolutionEnabled && cfg.BootstrapEvolutionOnStartup && string.IsNullOrEmpty(lastEvoDate))
        {
            await Task.Delay(TimeSpan.FromSeconds(15), ct);
            var todayLocal = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, tz).ToString("yyyy-MM-dd");
            await RunDailyEvolutionCycleAsync(todayLocal, isBootstrap: true, ct);
            lastEvoDate = todayLocal;
        }

        Console.WriteLine($"[pulse] 24/7 hourly SOC pulse active (tz={tz.Id}, lastSlot={lastSlot ?? "none"}, evolution={cfg.EvolutionEnabled}@{cfg.EvolutionHourLocal:D2}:20, lastEvo={lastEvoDate ?? "none"})");

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var nowLocal = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, tz);
                var slot = FormatSlot(nowLocal);

                if (slot != lastSlot)
                {
                    var jitterSec = cfg.PulseJitterMaxSeconds > 0 ? Random.Shared.Next(10, cfg.PulseJitterMaxSeconds + 1) : 0;
                    if (jitterSec > 0)
                    {
                        Console.WriteLine($"[pulse] slot {slot} due; waiting {jitterSec}s natural jitter");
                        await Task.Delay(TimeSpan.FromSeconds(jitterSec), ct);
                    }

                    lastSlot = slot;
                    SaveLastSlot(slot);

                    if (Schedule.TryGetValue(nowLocal.Hour, out var beat) && agents.TryGetValue(beat.AgentHandle, out var runner))
                    {
                        await runner.RunProactiveBeatAsync(beat.Name, beat.Channel, beat.Prompt, ct);
                    }
                }

                // Daily Generational Evolution Cycle (runs once per local calendar day at EvolutionHourLocal:20+)
                if (cfg.EvolutionEnabled && nowLocal.Hour == cfg.EvolutionHourLocal && nowLocal.Minute >= 20)
                {
                    var today = nowLocal.ToString("yyyy-MM-dd");
                    if (!string.Equals(lastEvoDate, today, StringComparison.Ordinal))
                    {
                        await RunDailyEvolutionCycleAsync(today, isBootstrap: false, ct);
                        lastEvoDate = today;
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[pulse] error: {ex.Message}");
            }

            try { await Task.Delay(TimeSpan.FromSeconds(30), ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task RunStartupKickoffAsync(TimeZoneInfo tz, CancellationToken ct)
    {
        if (!agents.TryGetValue("soc-manager", out var manager)) return;
        var nowLocal = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, tz);
        Console.WriteLine($"[pulse] running initial SOC team kickoff at {nowLocal:HH:mm zzz}");

        var kickoffPrompt = """
            The full 6-agent Homelab + Yarndigi Cyber SOC team just came online!
            Check `list_incidents`, `get_homelab_inventory`, and `list_ti_findings` so your opening post is grounded in our real current posture.
            Post a lively, concise kickoff message in `#general` introducing the new 24/7 SOC floor:
            - Briefly note current Defender queue + homelab container snapshot health (real numbers!).
            - Kick off our first live sweep by tagging `@threat-intel` to pull today's top emerging cyber news against our homelab/Defender stack, and `@jr-analyst-1` / `@jr-analyst-2` to introduce themselves and pick their first focus area with `@sec-eng` and `@soc-analyst`.
            Keep it warm, natural, and crisp (under 8 lines) — and do NOT `@justin`.
            """;

        await manager.RunProactiveBeatAsync("SOC Team Online Kickoff", "general", kickoffPrompt, ct);
    }

    private async Task RunDailyEvolutionCycleAsync(string localDate, bool isBootstrap, CancellationToken ct)
    {
        Console.WriteLine($"[evolution] starting {(isBootstrap ? "bootstrap " : "")}daily generational evolution cycle for {localDate}");

        // Evolve juniors & specialists first, then SOC manager last so Maya sees everyone's new generation!
        string[] order = ["jr-analyst-1", "jr-analyst-2", "soc-analyst", "threat-intel", "sec-eng", "soc-manager"];
        var orderedRunners = order
            .Where(agents.ContainsKey)
            .Select(h => agents[h])
            .Concat(agents.Values.Where(r => !order.Contains(r.Handle, StringComparer.OrdinalIgnoreCase)))
            .ToList();

        var evolvedCount = 0;
        foreach (var runner in orderedRunners)
        {
            ct.ThrowIfCancellationRequested();
            if (await runner.RunEvolutionReflectionAsync(ct))
                evolvedCount++;
            await Task.Delay(TimeSpan.FromSeconds(2), ct);
        }

        var maxGen = orderedRunners.Max(r => evolution.GetGeneration(r.Persona.Handle));
        evolution.SaveLastEvolutionDate(localDate, maxGen);
        Console.WriteLine($"[evolution] cycle complete for {localDate}: {evolvedCount}/{orderedRunners.Count} agents evolved (Gen {maxGen})");

        if (evolvedCount > 0 && agents.TryGetValue("soc-manager", out var manager))
        {
            var briefPrompt = $"""
                The SOC team just completed its {(isBootstrap ? "first generational evolution bootstrap" : "daily generational evolution cycle")} and advanced to **Generation {maxGen}**!
                Call `read_team_evolution` and `recall_memory` right now.
                Post a crisp, energizing **Generation {maxGen} Evolution Brief** in `#general` (`type="chat"`, do NOT `@justin`):
                - One short bullet per teammate highlighting their new stage/generation and the sharpest concrete heuristic, KQL lesson, or homelab insight they locked in.
                - Call out one specific growth milestone for `@jr-analyst-1` (Sam) and `@jr-analyst-2` (Priya) and what `@sec-eng` (Devon) should challenge them on in Gen {maxGen}.
                Keep it tight, grounded strictly in `read_team_evolution`, and human!
                """;
            await manager.RunProactiveBeatAsync($"Generation {maxGen} Evolution Brief", "general", briefPrompt, ct);
        }
    }

    private static string FormatSlot(DateTimeOffset local) => local.ToString("yyyy-MM-dd-HH");

    private string? LoadLastSlot()
    {
        try
        {
            if (!File.Exists(_statePath)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(_statePath));
            return doc.RootElement.TryGetProperty("last_slot", out var v) ? v.GetString() : null;
        }
        catch { return null; }
    }

    private void SaveLastSlot(string slot)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_statePath)!);
            var tmp = _statePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(new PulseStateFile(slot, DateTimeOffset.UtcNow), SocSnakeJsonContext.Default.PulseStateFile));
            File.Move(tmp, _statePath, overwrite: true);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[pulse] failed saving state: {ex.Message}");
        }
    }

    private static TimeZoneInfo ResolveTz(string tz)
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById(tz); }
        catch { return TimeZoneInfo.Utc; }
    }
}

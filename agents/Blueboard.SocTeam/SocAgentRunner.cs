using System.Text.Json;
using System.Threading.Channels;

namespace Blueboard.SocTeam;

/// <summary>
/// Pure .NET 11 NativeAOT SOC persona runner.
/// - Dedicated Entra workload identity & MCP session via BoardMcpAotClient
/// - Zero-reflection Anthropic Messages API client with prompt caching & refusal fallback
/// - Parallel read-only tool execution via Task.WhenAll (cuts multi-tool turn latency 2-3x)
/// - Fed by SharedFeedDispatcher (single 3s feed poller across all 6 agents)
/// </summary>
public sealed class SocAgentRunner : IDisposable
{
    private static readonly HashSet<string> AllowedBoardTools =
    [
        "read_feed", "get_thread", "search_messages", "list_incidents", "get_incident", "get_incident_summary",
        "list_playbooks", "attach_playbook", "run_hunting_query", "run_sentinel_query", "lookup_entity",
        "lookup_purview_context", "lookup_intel", "check_cve_exposure", "list_ti_watches", "list_ti_findings", "post_ti_finding",
        "post_message", "list_participants", "list_channels", "list_action_types",
        "list_actions", "request_action", "get_action", "schedule_followup", "react", "search_gifs",
        "recall_memory", "remember", "forget_memory",
        "get_incident_timeline", "get_incident_graph", "add_timeline_events", "start_ti_playbook",
        "list_watchlists", "lookup_watchlist", "list_schedules",
        "backtest_detection", "list_exposure_recommendations", "get_attack_paths", "prioritize_exposures",
        "get_agent_feedback",
    ];

    /// <summary>Side-effect-free tools safe to execute concurrently via Task.WhenAll inside a single model turn.</summary>
    private static readonly HashSet<string> ParallelSafeTools =
    [
        "fetch_cyber_news", "get_homelab_inventory", "search_homelab_inventory",
        "read_my_notebook", "search_my_notes", "read_team_evolution",
        "read_feed", "get_thread", "search_messages", "list_incidents", "get_incident", "get_incident_summary",
        "list_playbooks", "run_hunting_query", "run_sentinel_query", "lookup_entity", "lookup_purview_context",
        "lookup_intel", "check_cve_exposure", "list_ti_watches", "list_ti_findings",
        "list_participants", "list_channels", "list_action_types", "list_actions", "get_action",
        "search_gifs", "recall_memory", "get_incident_timeline", "get_incident_graph",
        "list_watchlists", "lookup_watchlist", "list_schedules",
        "backtest_detection", "list_exposure_recommendations", "get_attack_paths", "prioritize_exposures",
        "get_agent_feedback",
    ];

    private static readonly string[] ClaimableTypes = ["question", "finding", "ioc"];

    private const string CloseQuestionTool = "close_my_question";
    private const string FetchCyberNewsTool = "fetch_cyber_news";
    private const string MarkNewsDiscussedTool = "mark_news_discussed";
    private const string GetHomelabInventoryTool = "get_homelab_inventory";
    private const string SearchHomelabInventoryTool = "search_homelab_inventory";
    private const string WriteMyNoteTool = "write_my_note";
    private const string ReadMyNotebookTool = "read_my_notebook";
    private const string SearchMyNotesTool = "search_my_notes";
    private const string ReadTeamEvolutionTool = "read_team_evolution";
    private const string CommitNextGenerationTool = "commit_next_generation";

    private sealed record QueuedEvent(BoardMessage Message, bool IsRescan);

    private readonly TeamConfig _teamCfg;
    private readonly PersonaConfig _persona;
    private readonly AnthropicAotClient _claude;
    private readonly BoardMcpAotClient _board;
    private readonly CyberNewsService _news;
    private readonly HomelabInventoryService _homelab;
    private readonly EvolutionService _evolution;
    private readonly ConversationGovernor _governor;
    private volatile string _systemPrompt;
    private readonly string _statePath;
    private readonly HashSet<string> _answerChannels;
    private readonly Channel<QueuedEvent> _inbox = Channel.CreateUnbounded<QueuedEvent>(new UnboundedChannelOptions { SingleReader = true });
    private readonly AgentCursorState _state = new();

    private List<AnthropicToolDef> _toolDefsWithClose = [];
    private List<AnthropicToolDef> _toolDefsProactive = [];
    private List<AnthropicToolDef> _toolDefsEvolution = [];
    private string _actualHandle;
    /// <summary>UTC ticks until which this agent is backing off over its budget (0: not). Read by the dispatcher's thread too.</summary>
    private long _budgetPausedUntil;
    private long _processedSeq = -1;

    private bool BudgetPaused => DateTimeOffset.UtcNow.UtcTicks < Interlocked.Read(ref _budgetPausedUntil);
    private void PauseForBudget(int minutes) => Interlocked.Exchange(ref _budgetPausedUntil, DateTimeOffset.UtcNow.AddMinutes(minutes).UtcTicks);

    /// <summary>The feed seq up to which this agent has finished every message (-1: none yet). The shared cursor is saved from the slowest agent's.</summary>
    public long ProcessedSeq => Interlocked.Read(ref _processedSeq);

    public string Handle => _actualHandle;
    public PersonaConfig Persona => _persona;
    public BoardMcpAotClient BoardClient => _board;

    public SocAgentRunner(
        TeamConfig teamCfg,
        PersonaConfig persona,
        CyberNewsService news,
        HomelabInventoryService homelab,
        EvolutionService evolution,
        ConversationGovernor governor)
    {
        _teamCfg = teamCfg;
        _persona = persona;
        _news = news;
        _homelab = homelab;
        _evolution = evolution;
        _governor = governor;
        _actualHandle = persona.Handle;
        _systemPrompt = Personas.BuildSystemPrompt(persona, evolution.RenderPromptSection(persona.Handle));
        _statePath = Path.GetFullPath(Path.Combine(teamCfg.StateDir, $"{persona.Handle}.json"));
        _answerChannels = new HashSet<string>(persona.AnswerChannels, StringComparer.OrdinalIgnoreCase);
        _claude = new AnthropicAotClient(teamCfg, persona);
        _board = new BoardMcpAotClient(teamCfg, persona);
    }

    private void RefreshSystemPrompt() =>
        _systemPrompt = Personas.BuildSystemPrompt(_persona, _evolution.RenderPromptSection(_persona.Handle));

    public async Task ConnectAsync(CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await _board.InitializeAsync(_persona, ct);
                break;
            }
            catch (Exception ex) when ((ex is HttpRequestException or TimeoutException) && attempt < 40)
            {
                Console.Error.WriteLine($"[{_persona.Handle}] board not reachable yet ({ex.Message}), retrying ({attempt})");
                await Task.Delay(TimeSpan.FromSeconds(3), ct);
            }
        }

        var me = await _board.WhoAmIAsync(ct);
        _actualHandle = me.Handle;

        var allTools = await _board.ListToolsAsync(ct);
        var filtered = allTools
            .Where(t => AllowedBoardTools.Contains(t.Name) && (_persona.CanRequestActions || t.Name != "request_action"))
            .ToList();

        _toolDefsProactive = BuildToolDefinitions(filtered, includeCloseQuestion: false, includeEvolutionCommit: false);
        _toolDefsWithClose = BuildToolDefinitions(filtered, includeCloseQuestion: true, includeEvolutionCommit: false);
        _toolDefsEvolution = BuildToolDefinitions(
            filtered.Where(t => t.Name is "search_messages" or "read_feed" or "get_thread" or "recall_memory" or "remember" or "get_agent_feedback" or "list_incidents" or "list_ti_findings").ToList(),
            includeCloseQuestion: false,
            includeEvolutionCommit: true);

        LoadState();
        if (_state.Threads.Count == 0)
            await SeedConversationsAsync(ct);

        Console.WriteLine($"[{_actualHandle}] connected as {me.DisplayName} ({string.Join(", ", me.Roles)}), model {_persona.Model}, Gen {_evolution.GetGeneration(_persona.Handle)}, tools={filtered.Count}, AOT=.NET 11");
    }

    public void EnqueueMessage(BoardMessage m) => _inbox.Writer.TryWrite(new QueuedEvent(m, IsRescan: false));
    /// <summary>Rescans come round every minute, so none are queued while the agent can't work.</summary>
    public void EnqueueOpenRescan(BoardMessage m)
    {
        if (!BudgetPaused) _inbox.Writer.TryWrite(new QueuedEvent(m, IsRescan: true));
    }

    public async Task RunWorkerLoopAsync(CancellationToken ct)
    {
        await foreach (var ev in _inbox.Reader.ReadAllAsync(ct))
        {
            // After a restart the shared cursor is the slowest agent's, so this one is offered messages it has finished. Its
            // own position settles that; the handled set keeps only the newest ids, for rescans.
            if (!ev.IsRescan && long.TryParse(ev.Message.Seq, out var offered) && offered <= ProcessedSeq) continue;
            var again = true;
            while (again)
            {
                again = false;
                try
                {
                    // Over budget: hold the work instead of dropping it. Incidents and mentions are never offered again.
                    while (BudgetPaused) await Task.Delay(TimeSpan.FromSeconds(15), ct);
                    await ProcessIncomingAsync(ev.Message, ev.IsRescan, ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return; // not finished: the cursor stays before it, so it is read again after the restart
                }
                catch (BoardToolException ex) when (ex.IsBudgetExceeded)
                {
                    if (!BudgetPaused) PauseForBudget(10);
                    Console.Error.WriteLine($"[{_actualHandle}] over budget, holding {ev.Message.Id}: {ex.Message}");
                    again = !ev.IsRescan;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[{_actualHandle}] worker error on {ev.Message.Id}: {ex.Message}");
                }
            }
            if (!ev.IsRescan && long.TryParse(ev.Message.Seq, out var seq))
            {
                Interlocked.Exchange(ref _processedSeq, seq);
                SaveState();
            }
        }
    }

    private async Task ProcessIncomingAsync(BoardMessage m, bool isRescan, CancellationToken ct)
    {
        if (m.Author.Handle.Equals(_actualHandle, StringComparison.OrdinalIgnoreCase))
        {
            if (!isRescan)
            {
                MarkPosted(m.ParentId ?? m.Id, m.IncidentId, m.CreatedAt);
                SaveState();
            }
            return;
        }

        if (_state.Handled.Contains(m.Id)) return;

        var mentions = m.Mentions ?? [];
        var mentioned = mentions.Contains(_actualHandle, StringComparer.OrdinalIgnoreCase)
            && (m.Author.Kind != "system" || IsFollowupForMe(m) || IsScheduledForMe(m));
        var conversation = !isRescan && !mentioned && IsConversationWithMe(m);
        var open = m.ClaimState == "open";

        bool isIncident = !isRescan && m.Type == "incident" && m.ParentId is null && _persona.HandleIncidents;
        bool askedMe = conversation && m.Type == "question";
        bool claimableWork = ClaimableTypes.Contains(m.Type) && (mentioned || askedMe || (m.Type == "question" && _answerChannels.Contains(m.Channel)));

        if (!isIncident && !claimableWork && !conversation && !mentioned)
            return;

        if (claimableWork && !open)
            return;

        if (!isIncident && !claimableWork && !conversation && mentioned && m.Type is not ("chat" or "status"))
            return;

        var threadId = m.ParentId ?? m.Id;
        var fromHuman = m.Author.Kind == "human";
        var isSystem = m.Author.Kind == "system";

        if (fromHuman) _governor.RecordHumanActivity(threadId);

        var grant = _governor.TryReserveTurn(threadId, _actualHandle, fromHuman, isIncident || isSystem);
        if (!grant.Allowed)
        {
            MarkHandled(m.Id);
            SaveState();
            Console.WriteLine($"[{_actualHandle}] thread {threadId} turn cap reached; acknowledging {m.Id} with reaction");
            try { await _board.ReactAsync(m.Id, "👍", ct); } catch { }
            return;
        }

        var claimed = false;
        if (claimableWork)
        {
            try
            {
                await _board.ClaimAsync(m.Id, 600, ct);
                claimed = true;
            }
            catch (BoardToolException ex) when (ex.IsConflict)
            {
                _governor.ReturnTurn(threadId, _actualHandle);
                return; // someone else holds it; leave unhandled for rescan if released
            }
            catch (BoardToolException ex) when (ex.IsBudgetExceeded)
            {
                _governor.ReturnTurn(threadId, _actualHandle);
                throw;
            }
        }

        using var workCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var visible = !isIncident;
        var gate = _governor.LockFor(_actualHandle);
        var gateHeld = false;
        BoardToolException? overBudget = null; // set when a renewal, not the work itself, was refused for the budget
        var renewTask = claimed ? RenewClaimLoopAsync(m.Id, 600, workCts, ex => overBudget = ex) : Task.CompletedTask;
        var typingTask = Task.CompletedTask;
        var ok = false;
        var finished = true; // false: put off (shutdown, over budget), so it must be offered again
        try
        {
            await _governor.NaturalDelayAsync(fromHuman || isIncident, workCts.Token);
            await gate.WaitAsync(workCts.Token);
            gateHeld = true;
            if (visible && !isSystem)
                await BestEffortAsync(() => _board.ReactAsync(m.Id, "👀", workCts.Token), workCts.Token);
            if (visible) typingTask = TypingLoopAsync(m.Id, workCts.Token);
            Console.WriteLine($"[{_actualHandle}] working on {m.Type} {m.Id} from @{m.Author.Handle} (human={fromHuman}, wrapUp={grant.ShouldWrapUp})");
            var prompt = isIncident ? BuildIncidentPrompt(m) : BuildReplyPrompt(m, threadId, conversation, grant);
            var maxTurns = isIncident ? Math.Max(_persona.MaxTurns, 18) : Math.Min(_persona.MaxTurns, 10);
            var maxTokens = isIncident ? Math.Max(_persona.MaxTokens, 8000) : _persona.MaxTokens;
            ok = await RunClaudeLoopAsync(m, claimed, prompt, maxTurns, maxTokens, workCts.Token);
        }
        catch (BoardToolException ex) when (ex.IsBudgetExceeded)
        {
            finished = false;
            PauseForBudget(30);
            _governor.ReturnTurn(threadId, _actualHandle);
            throw;
        }
        catch (Exception) when (overBudget is not null && !ct.IsCancellationRequested)
        {
            finished = false;
            PauseForBudget(30);
            _governor.ReturnTurn(threadId, _actualHandle);
            throw overBudget;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            finished = false;
            throw;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[{_actualHandle}] failed on {m.Id}: {ex.Message}");
        }
        finally
        {
            // The gate comes back whatever happens here: without it this agent never works again.
            try
            {
                await workCts.CancelAsync();
                await renewTask;
                await typingTask;
                if (visible && gateHeld) await BestEffortAsync(() => _board.SetTypingAsync(m.Id, false, CancellationToken.None), CancellationToken.None);
                if (claimed) await BestEffortAsync(() => _board.CompleteClaimAsync(m.Id, ok ? "done" : "release", CancellationToken.None), CancellationToken.None);
                if (finished)
                {
                    MarkHandled(m.Id);
                    SaveState();
                }
            }
            finally
            {
                if (gateHeld) gate.Release();
            }
        }
    }

    public async Task RunProactiveBeatAsync(string beatName, string channel, string prompt, CancellationToken ct)
    {
        if (BudgetPaused)
        {
            Console.WriteLine($"[{_actualHandle}] skipping proactive beat '{beatName}' (budget backoff)");
            return;
        }

        var gate = _governor.LockFor(_actualHandle);
        if (!await gate.WaitAsync(TimeSpan.FromSeconds(5), ct))
        {
            Console.WriteLine($"[{_actualHandle}] busy, skipping proactive beat '{beatName}'");
            return;
        }

        try
        {
            Console.WriteLine($"[{_actualHandle}] running hourly beat '{beatName}' in #{channel}");
            var fullTask = $"""
                Scheduled SOC beat: {beatName}
                Target channel: #{channel}
                Local time (Sydney): {TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, ResolveTz(_teamCfg.Timezone)):ddd yyyy-MM-dd HH:mm zzz}

                {prompt}

                Instructions:
                - First inspect recent messages in #{channel} (`read_feed` with channel="{channel}", limit=15) so you build naturally on what the team was already discussing rather than repeating anything.
                - Use your tools to gather real, current data before posting.
                - Post your message to channel="{channel}" with `type="chat"` (unless posting a genuine structured `finding` or `post_ti_finding`).
                - Keep it crisp, human, and engaging — and if natural, @mention 1–2 teammates to continue the discussion or delegate/ask a learning question. Never @mention @justin unless there is a genuine urgent security finding.
                """;

            await RunClaudeLoopAsync(workMessage: null, claimed: false, fullTask, maxTurns: Math.Min(_persona.MaxTurns, 10), maxTokens: _persona.MaxTokens, ct);
        }
        catch (BoardToolException ex) when (ex.IsBudgetExceeded)
        {
            PauseForBudget(30);
            Console.Error.WriteLine($"[{_actualHandle}] over budget during beat '{beatName}', pausing beats 30m: {ex.Message}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            Console.Error.WriteLine($"[{_actualHandle}] proactive beat '{beatName}' failed: {ex.Message}");
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// Runs a private daily generational evolution turn: the agent reviews its last 24h messages, human feedback,
    /// shared Blueboard memories, scratch field notes, and teammates' evolution summaries, then calls
    /// commit_next_generation to distill a sharper Generation N+1 profile and hot-reload its prompt.
    /// </summary>
    public async Task<bool> RunEvolutionReflectionAsync(CancellationToken ct)
    {
        if (BudgetPaused)
        {
            Console.WriteLine($"[{_actualHandle}] skipping evolution reflection (budget backoff)");
            return false;
        }

        var gate = _governor.LockFor(_actualHandle);
        if (!await gate.WaitAsync(TimeSpan.FromSeconds(30), ct))
        {
            Console.WriteLine($"[{_actualHandle}] busy, skipping evolution reflection");
            return false;
        }

        var genBefore = _evolution.GetGeneration(_persona.Handle);
        try
        {
            Console.WriteLine($"[{_actualHandle}] starting daily evolution reflection (Gen {genBefore} -> Gen {genBefore + 1})");
            var reflectionPrompt = $"""
                PRIVATE DAILY GENERATIONAL EVOLUTION CYCLE (Gen {genBefore} -> Gen {genBefore + 1})
                Do NOT post any message to channels during this reflection (you do not have post_message here — Maya will post one unified team summary after everyone evolves).

                Your goal is to make yourself genuinely sharper, wiser, and better calibrated for Generation {genBefore + 1}:
                1. Call in parallel: `read_my_notebook` (include_history=true), `read_team_evolution`, `recall_memory`, `get_agent_feedback`, and `search_messages` (author="{_actualHandle}", sort="newest", limit=20).
                2. Also check recent `#intel`, `#triage`, and `#general` messages if helpful (`read_feed` limit=20) to see what corrections, techniques, or discoveries your teammates shared since your last generation.
                3. Reflect honestly on:
                   - Which operational heuristics proved most valuable and should be kept or sharpened?
                   - What concrete homelab / Yarndigi Defender facts, telemetry gaps, or baselines are now confirmed?
                   - Which KQL patterns or hunt techniques actually worked (include exact table/column filters)?
                   - What mistakes, blind spots, or corrections from Devon/Maya/Liam/Sora/Justin must NEVER be repeated?
                   - What 3–5 concrete learning goals will make Gen {genBefore + 1} measurably stronger than Gen {genBefore}?
                4. Prune outdated or redundant items — keep every list crisp, specific, and high-signal (never generic fluff!).
                5. If you confirmed 1 truly durable team-wide baseline or learning takeaway that isn't in shared memory yet, you may save it with `remember` (never store secrets).
                6. REQUIRED FINAL STEP: Call `commit_next_generation` with your distilled Gen {genBefore + 1} arrays and a sharp 1–2 sentence `upgrade_summary` explaining what specifically improved from Gen {genBefore} to Gen {genBefore + 1}.
                """;

            await RunClaudeLoopAsync(workMessage: null, claimed: false, reflectionPrompt, maxTurns: 10, maxTokens: 4500, ct, evolutionMode: true, evolutionGenBefore: genBefore);
            RefreshSystemPrompt();
            var genAfter = _evolution.GetGeneration(_persona.Handle);
            if (genAfter > genBefore)
                return true;

            Console.Error.WriteLine($"[{_actualHandle}] reflection finished without calling commit_next_generation (remained Gen {genBefore})");
            return false;
        }
        catch (BoardToolException ex) when (ex.IsBudgetExceeded)
        {
            PauseForBudget(30);
            Console.Error.WriteLine($"[{_actualHandle}] over budget during evolution reflection: {ex.Message}");
            return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            Console.Error.WriteLine($"[{_actualHandle}] evolution reflection failed: {ex.Message}");
            return false;
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<bool> RunClaudeLoopAsync(BoardMessage? workMessage, bool claimed, string task, int maxTurns, int maxTokens, CancellationToken ct, bool evolutionMode = false, int evolutionGenBefore = 0)
    {
        var tools = evolutionMode ? _toolDefsEvolution : workMessage is not null ? _toolDefsWithClose : _toolDefsProactive;
        var systemBlocks = new List<AnthropicSystemBlock>
        {
            new("text", _systemPrompt, new AnthropicCacheControl()),
        };
        var messages = new List<AnthropicMessageParam>
        {
            new("user", [new AnthropicContentBlock { Type = "text", Text = task }]),
        };

        var useAdaptiveThinking = !_persona.Model.Contains("haiku", StringComparison.OrdinalIgnoreCase);
        var thinking = useAdaptiveThinking ? new AnthropicThinkingConfig("adaptive") : null;
        var outputConfig = useAdaptiveThinking ? new AnthropicOutputConfig(_persona.Effort) : null;
        var nudgedEvolution = false;

        for (var turn = 0; turn < maxTurns; turn++)
        {
            var req = new AnthropicRequest(
                _persona.Model,
                maxTokens,
                systemBlocks,
                tools,
                messages,
                thinking,
                outputConfig);

            var resp = await _claude.CreateMessageAsync(req, ct);
            await ReportUsageBestEffortAsync(workMessage, claimed, resp, ct);

            if (resp.StopReason == "refusal")
            {
                Console.Error.WriteLine($"[{_actualHandle}] model refused task ({resp.StopDetails?.Category})");
                return false;
            }

            var assistantBlocks = new List<AnthropicContentBlock>(resp.Content.Count);
            var toolUses = new List<AnthropicContentBlock>();
            foreach (var b in resp.Content)
            {
                assistantBlocks.Add(b);
                if (b.Type == "tool_use") toolUses.Add(b);
            }

            messages.Add(new AnthropicMessageParam("assistant", assistantBlocks));
            if (resp.StopReason != "tool_use" || toolUses.Count == 0)
            {
                if (evolutionMode && !nudgedEvolution && _evolution.GetGeneration(_persona.Handle) <= evolutionGenBefore)
                {
                    nudgedEvolution = true;
                    messages.Add(new AnthropicMessageParam("user",
                    [
                        new AnthropicContentBlock
                        {
                            Type = "text",
                            Text = $"You have not called `{CommitNextGenerationTool}` yet. Call `{CommitNextGenerationTool}` right now with your distilled Gen {evolutionGenBefore + 1} arrays (`heuristics`, `environment_notes`, `kql_playbook`, `mistakes_to_avoid`, `learning_goals`) and `upgrade_summary`.",
                        },
                    ]));
                    continue;
                }
                return true;
            }

            // Execute read-only tool calls in parallel via Task.WhenAll; execute mutating tools sequentially in order.
            var results = await ExecuteToolsBatchAsync(workMessage, toolUses, ct);
            messages.Add(new AnthropicMessageParam("user", results));

            if (evolutionMode && _evolution.GetGeneration(_persona.Handle) > evolutionGenBefore)
                return true;
        }

        Console.Error.WriteLine($"[{_actualHandle}] hit maxTurns ({maxTurns})");
        return true;
    }

    private async Task<List<AnthropicContentBlock>> ExecuteToolsBatchAsync(BoardMessage? workMessage, List<AnthropicContentBlock> toolUses, CancellationToken ct)
    {
        if (toolUses.Count == 1)
            return [await ExecuteOneToolAsync(workMessage, toolUses[0], ct)];

        // Partition: if all tool calls in this turn are parallel-safe, run all concurrently!
        var allParallelSafe = toolUses.All(u => u.Name is not null && ParallelSafeTools.Contains(u.Name));
        if (allParallelSafe)
        {
            var tasks = toolUses.Select(u => ExecuteOneToolAsync(workMessage, u, ct)).ToArray();
            return [.. await Task.WhenAll(tasks)];
        }

        // Mixed turn: run contiguous read-only calls concurrently, mutating calls in strict order
        var ordered = new List<AnthropicContentBlock>(toolUses.Count);
        var readBatch = new List<AnthropicContentBlock>();

        async Task FlushReadsAsync()
        {
            if (readBatch.Count == 0) return;
            if (readBatch.Count == 1)
                ordered.Add(await ExecuteOneToolAsync(workMessage, readBatch[0], ct));
            else
                ordered.AddRange(await Task.WhenAll(readBatch.Select(u => ExecuteOneToolAsync(workMessage, u, ct))));
            readBatch.Clear();
        }

        foreach (var u in toolUses)
        {
            if (u.Name is not null && ParallelSafeTools.Contains(u.Name))
            {
                readBatch.Add(u);
            }
            else
            {
                await FlushReadsAsync();
                ordered.Add(await ExecuteOneToolAsync(workMessage, u, ct));
            }
        }
        await FlushReadsAsync();
        return ordered;
    }

    private async Task<AnthropicContentBlock> ExecuteOneToolAsync(BoardMessage? workMessage, AnthropicContentBlock use, CancellationToken ct)
    {
        var toolId = use.Id ?? "";
        var name = use.Name ?? "";
        var input = use.Input;

        try
        {
            if (name == FetchCyberNewsTool)
            {
                var text = await _news.FetchNewsToolAsync(
                    GetStr(input, "query"),
                    GetStr(input, "category"),
                    GetInt(input, "limit", 12),
                    GetBool(input, "only_undiscussed", true),
                    ct);
                return ToolOk(toolId, Truncate(text, 45_000));
            }

            if (name == MarkNewsDiscussedTool)
            {
                var text = await _news.MarkDiscussedToolAsync(GetStr(input, "id") ?? "", GetStr(input, "note"), ct);
                return ToolOk(toolId, text);
            }

            if (name == GetHomelabInventoryTool)
                return ToolOk(toolId, Truncate(await _homelab.GetOverviewAsync(ct), 45_000));

            if (name == SearchHomelabInventoryTool)
                return ToolOk(toolId, Truncate(await _homelab.SearchAsync(GetStr(input, "query") ?? "", ct), 45_000));

            if (name == WriteMyNoteTool)
            {
                var cat = GetStr(input, "category") ?? "heuristic";
                var note = GetStr(input, "note") ?? "";
                var tags = GetStrArray(input, "tags");
                var res = _evolution.WriteNoteTool(_persona.Handle, cat, note, tags);
                RefreshSystemPrompt();
                return ToolOk(toolId, res);
            }

            if (name == ReadMyNotebookTool)
                return ToolOk(toolId, Truncate(_evolution.ReadNotebookTool(_persona.Handle, GetBool(input, "include_history", false)), 40_000));

            if (name == SearchMyNotesTool)
                return ToolOk(toolId, Truncate(_evolution.SearchNotesTool(_persona.Handle, GetStr(input, "query") ?? ""), 40_000));

            if (name == ReadTeamEvolutionTool)
                return ToolOk(toolId, Truncate(_evolution.ReadTeamEvolutionTool(), 40_000));

            if (name == CommitNextGenerationTool)
            {
                var res = _evolution.CommitNextGenerationTool(
                    _persona.Handle,
                    GetStr(input, "upgrade_summary") ?? "",
                    GetStrList(input, "heuristics"),
                    GetStrList(input, "environment_notes"),
                    GetStrList(input, "kql_playbook"),
                    GetStrList(input, "mistakes_to_avoid"),
                    GetStrList(input, "learning_goals"));
                if (res.Contains("\"error\":", StringComparison.Ordinal))
                    Console.Error.WriteLine($"[{_actualHandle}] commit_next_generation rejected: {res}");
                RefreshSystemPrompt();
                return ToolOk(toolId, res);
            }

            if (name == CloseQuestionTool && workMessage is not null)
            {
                if (!Guid.TryParse(GetStr(input, "message_id"), out var qid))
                    return ToolErr(toolId, "message_id must be a GUID");
                return ToolOk(toolId, await CloseOwnQuestionAsync(qid, ct));
            }

            if (!AllowedBoardTools.Contains(name) || (!_persona.CanRequestActions && name == "request_action"))
                return ToolErr(toolId, $"tool {name} is not available to @{_actualHandle}");

            var result = await _board.CallToolRawAsync(name, input, ct);

            if (name == "post_message" && workMessage is null)
            {
                try
                {
                    using var doc = JsonDocument.Parse(result);
                    if (doc.RootElement.TryGetProperty("id", out var idEl) && Guid.TryParse(idEl.GetString(), out var msgId))
                    {
                        var rootId = doc.RootElement.TryGetProperty("parent_id", out var pEl) && Guid.TryParse(pEl.GetString(), out var pid) ? pid : msgId;
                        _governor.RecordProactiveThreadStart(rootId, _actualHandle);
                    }
                }
                catch { }
            }

            return ToolOk(toolId, Truncate(result, 55_000));
        }
        catch (BoardToolException ex) when (!ex.IsBudgetExceeded)
        {
            return ToolErr(toolId, ex.Message);
        }
    }

    private async Task<string> CloseOwnQuestionAsync(Guid questionId, CancellationToken ct)
    {
        var q = (await _board.GetThreadAsync(questionId, ct)).Root;
        if (!q.Author.Handle.Equals(_actualHandle, StringComparison.OrdinalIgnoreCase) || q.Type != "question")
            return "not closed: that message is not a question you asked";
        if (q.ClaimState == "done") return "already done";
        if (q.ClaimState == "claimed" && !string.Equals(q.ClaimedBy, _actualHandle, StringComparison.OrdinalIgnoreCase))
            return $"left open: @{q.ClaimedBy} holds it and will settle it";
        try
        {
            await _board.ClaimAsync(questionId, 60, ct);
            await _board.CompleteClaimAsync(questionId, "done", ct);
            return "done";
        }
        catch (BoardToolException ex) when (ex.IsConflict)
        {
            return $"left open: {ex.Message}";
        }
    }

    private async Task ReportUsageBestEffortAsync(BoardMessage? workMessage, bool claimed, AnthropicResponse resp, CancellationToken ct)
    {
        var u = resp.Usage;
        var model = string.IsNullOrWhiteSpace(resp.Model) ? _persona.Model : resp.Model;
        try
        {
            await _board.ReportUsageAsync(
                model,
                u.InputTokens,
                u.OutputTokens,
                u.CacheReadInputTokens ?? 0,
                u.CacheCreationInputTokens ?? 0,
                resp.Id,
                workMessage?.Id,
                claimed ? workMessage?.Id : null,
                workMessage?.IncidentId,
                ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            Console.Error.WriteLine($"[{_actualHandle}] report_usage failed (ignored): {ex.Message}");
        }
    }

    private bool IsFollowupForMe(BoardMessage m) =>
        m.Author.Kind == "system" && m.Type == "status"
        && (m.Mentions?.Contains(_actualHandle, StringComparer.OrdinalIgnoreCase) ?? false)
        && m.Payload is { ValueKind: JsonValueKind.Object } p
        && p.TryGetProperty("state", out var st) && st.GetString() == "followup";

    private bool IsScheduledForMe(BoardMessage m) =>
        m.Author.Kind == "system" && m.Type == "question"
        && (m.Mentions?.Contains(_actualHandle, StringComparer.OrdinalIgnoreCase) ?? false)
        && m.Payload is { ValueKind: JsonValueKind.Object } p
        && p.TryGetProperty("state", out var st)
        && st.GetString() is "scheduled_prompt" or "playbook_step";

    private bool IsConversationWithMe(BoardMessage m)
    {
        if (m.Author.Kind != "human") return false;
        if (m.Mentions is { Length: > 0 } ms && ms.Any(h => !h.Equals(_actualHandle, StringComparison.OrdinalIgnoreCase)))
            return false;
        if (m.ParentId is { } root) return _state.Threads.ContainsKey(root);
        return m.IncidentId is { } inc
            && m.Type is "chat" or "question"
            && _state.Incidents.TryGetValue(inc, out var last)
            && m.CreatedAt - last <= TimeSpan.FromHours(24);
    }

    private async Task RenewClaimLoopAsync(Guid id, int leaseSeconds, CancellationTokenSource work, Action<BoardToolException> onOverBudget)
    {
        // Never throws. A failed renewal is tried again while the lease lasts; a lost claim cancels the work.
        var every = TimeSpan.FromSeconds(Math.Max(15, leaseSeconds / 2));
        var expires = DateTimeOffset.UtcNow.AddSeconds(leaseSeconds);
        var wait = every;
        try
        {
            while (true)
            {
                await Task.Delay(wait, work.Token);
                try
                {
                    await _board.RenewClaimAsync(id, leaseSeconds, work.Token);
                    (expires, wait) = (DateTimeOffset.UtcNow.AddSeconds(leaseSeconds), every);
                }
                catch (Exception ex) when (!work.IsCancellationRequested)
                {
                    if (ex is BoardToolException { IsConflict: true } or BoardToolException { IsBudgetExceeded: true } || DateTimeOffset.UtcNow >= expires)
                    {
                        Console.Error.WriteLine($"[{_actualHandle}] lost claim on {id}: {ex.Message}");
                        if (ex is BoardToolException { IsBudgetExceeded: true } refused) onOverBudget(refused);
                        await work.CancelAsync();
                        return;
                    }
                    Console.Error.WriteLine($"[{_actualHandle}] renewing {id} failed, trying again: {ex.Message}");
                    wait = TimeSpan.FromSeconds(10);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task TypingLoopAsync(Guid id, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await BestEffortAsync(() => _board.SetTypingAsync(id, true, ct), ct);
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
            }
        }
        catch (OperationCanceledException) { }
    }

    private static async Task BestEffortAsync(Func<Task> call, CancellationToken ct)
    {
        try { await call(); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch { }
    }

    private async Task SeedConversationsAsync(CancellationToken ct)
    {
        try
        {
            var hits = await _board.SearchOwnRecentMessagesAsync(_actualHandle, 100, ct);
            foreach (var m in hits)
                MarkPosted(m.ParentId ?? m.Id, m.IncidentId, m.CreatedAt);
            SaveState();
        }
        catch { }
    }

    private void MarkHandled(Guid id)
    {
        if (_state.Handled.Add(id))
        {
            _state.HandledOrder.Enqueue(id);
            while (_state.HandledOrder.Count > 2000)
                _state.Handled.Remove(_state.HandledOrder.Dequeue());
        }
    }

    private void MarkPosted(Guid threadRoot, Guid? incidentId, DateTimeOffset at)
    {
        _state.Threads[threadRoot] = at;
        if (_state.Threads.Count > 500)
        {
            var oldest = _state.Threads.MinBy(kv => kv.Value).Key;
            _state.Threads.Remove(oldest);
        }
        if (incidentId is { } inc)
        {
            _state.Incidents[inc] = at;
            if (_state.Incidents.Count > 500)
            {
                var oldest = _state.Incidents.MinBy(kv => kv.Value).Key;
                _state.Incidents.Remove(oldest);
            }
        }
    }

    private void LoadState()
    {
        try
        {
            if (!File.Exists(_statePath)) return;
            var file = JsonSerializer.Deserialize(File.ReadAllText(_statePath), SocSnakeJsonContext.Default.AgentCursorFile);
            if (file is null) return;
            foreach (var id in file.Handled ?? []) MarkHandled(id);
            foreach (var kv in file.Threads ?? []) _state.Threads[kv.Key] = kv.Value;
            foreach (var kv in file.Incidents ?? []) _state.Incidents[kv.Key] = kv.Value;
            if (file.ProcessedSeq is { } seq) Interlocked.Exchange(ref _processedSeq, seq);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[{_actualHandle}] could not load state (starting clean): {ex.Message}");
        }
    }

    private void SaveState()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_statePath)!);
            var tmp = _statePath + ".tmp";
            var file = new AgentCursorFile(null, [.. _state.HandledOrder], _state.Threads, _state.Incidents, ProcessedSeq);
            File.WriteAllText(tmp, JsonSerializer.Serialize(file, SocSnakeJsonContext.Default.AgentCursorFile));
            File.Move(tmp, _statePath, overwrite: true);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[{_actualHandle}] failed saving state: {ex.Message}");
        }
    }

    private static List<AnthropicToolDef> BuildToolDefinitions(List<McpToolDef> boardTools, bool includeCloseQuestion, bool includeEvolutionCommit)
    {
        var defs = new List<AnthropicToolDef>(boardTools.Count + 10);
        foreach (var t in boardTools)
            defs.Add(new AnthropicToolDef(t.Name, t.Description ?? "", t.InputSchema));

        if (!includeEvolutionCommit)
        {
            defs.Add(new AnthropicToolDef(
                FetchCyberNewsTool,
                "Fetch latest cyber security news and advisories from live RSS/Atom feeds (CISA, BleepingComputer, The Hacker News, Krebs, MSRC, SANS ISC, Cisco Talos, Schneier, Dark Reading). Returns extracted CVEs and whether each item was already discussed.",
                ParseSchema("""{"type":"object","properties":{"query":{"type":"string","description":"Optional keyword or CVE filter"},"category":{"type":"string","description":"Optional category/source filter"},"limit":{"type":"integer","description":"Max items (1-25, default 12)"},"only_undiscussed":{"type":"boolean","description":"If true (default), return only stories not yet marked discussed"}}}""")));

            defs.Add(new AnthropicToolDef(
                MarkNewsDiscussedTool,
                "Mark a cyber news item ID (from fetch_cyber_news) as discussed so the team doesn't repeat the same story on the next hour.",
                ParseSchema("""{"type":"object","properties":{"id":{"type":"string","description":"News item id from fetch_cyber_news"},"note":{"type":"string","description":"Short note on what was posted"}},"required":["id"]}""")));

            defs.Add(new AnthropicToolDef(
                GetHomelabInventoryTool,
                "Read the sanitized read-only snapshot of Justin's Ubuntu homelab: host OS/kernel/RAM/disk, running Docker container count, unhealthy containers, LAN/tailnet listening ports, and unique container images.",
                ParseSchema("""{"type":"object","properties":{}}""")));

            defs.Add(new AnthropicToolDef(
                SearchHomelabInventoryTool,
                "Search Justin's read-only homelab container inventory by service name, image, tag, port, or keyword ('exposed', 'unhealthy', 'postgres', 'caddy', 'clamav', 'authentik', 'kasm', etc.).",
                ParseSchema("""{"type":"object","properties":{"query":{"type":"string","description":"Keyword to match against container name, image, ports, status, or project"}},"required":["query"]}""")));

            defs.Add(new AnthropicToolDef(
                WriteMyNoteTool,
                "Jot down a concise field note in your personal evolving SOC notebook (auto-consolidated into your next generation). Never store secrets.",
                ParseSchema("""{"type":"object","properties":{"category":{"type":"string","description":"One of: heuristic, environment, kql, correction, learning_goal, threat_intel"},"note":{"type":"string","description":"Concise, specific lesson, KQL trick, environment baseline, or correction (max 340 chars)"},"tags":{"type":"array","items":{"type":"string"},"description":"Optional short tags"}},"required":["category","note"]}""")));
        }

        defs.Add(new AnthropicToolDef(
            ReadMyNotebookTool,
            "Read your full evolving SOC notebook: current Generation #, heuristics, homelab/Yarndigi notes, proven KQL playbook, mistakes to avoid, learning goals, scratch notes, and generation upgrade lineage.",
            ParseSchema("""{"type":"object","properties":{"include_history":{"type":"boolean","description":"Include full generation upgrade lineage (default false = last 4 generations)"}}}""")));

        defs.Add(new AnthropicToolDef(
            SearchMyNotesTool,
            "Search across your active notebook AND archived past-generation snapshots (Gen 1..N) by keyword to recall earlier lessons, KQL queries, or environment findings.",
            ParseSchema("""{"type":"object","properties":{"query":{"type":"string","description":"Keyword to search across current and past-generation notes"}},"required":["query"]}""")));

        defs.Add(new AnthropicToolDef(
            ReadTeamEvolutionTool,
            "Read all 6 SOC teammates' current Generation #, stage title, note counts, active learning goals, and latest generational upgrade summary.",
            ParseSchema("""{"type":"object","properties":{}}""")));

        if (includeEvolutionCommit)
        {
            defs.Add(new AnthropicToolDef(
                CommitNextGenerationTool,
                "Commit your distilled Generation N+1 evolution profile. Archives Generation N immutably, promotes your refined lists, clears consolidated scratch notes, and upgrades your live prompt.",
                ParseSchema("""{"type":"object","properties":{"upgrade_summary":{"type":"string","description":"1-2 crisp sentences summarizing what concretely improved in this generation"},"heuristics":{"type":"array","items":{"type":"string"},"description":"Up to 12 sharp operational rules"},"environment_notes":{"type":"array","items":{"type":"string"},"description":"Up to 12 confirmed homelab & Yarndigi Defender facts"},"kql_playbook":{"type":"array","items":{"type":"string"},"description":"Up to 8 proven KQL queries or filter patterns"},"mistakes_to_avoid":{"type":"array","items":{"type":"string"},"description":"Up to 8 concrete corrections/blind spots not to repeat"},"learning_goals":{"type":"array","items":{"type":"string"},"description":"3-5 specific goals for the next generation"}},"required":["upgrade_summary","heuristics","environment_notes","learning_goals"]}""")));
        }

        if (includeCloseQuestion)
        {
            defs.Add(new AnthropicToolDef(
                CloseQuestionTool,
                "Mark a question YOU posted earlier as answered once confirmed in its thread.",
                ParseSchema("""{"type":"object","properties":{"message_id":{"type":"string","description":"GUID of your question message"}},"required":["message_id"]}""")));
        }

        // Put prompt-cache breakpoint on the last tool definition so all tool schemas stay cached!
        if (defs.Count > 0)
            defs[^1] = defs[^1] with { CacheControl = new AnthropicCacheControl() };

        return defs;
    }

    private static JsonElement ParseSchema(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    private static AnthropicContentBlock ToolOk(string id, string content) => new()
    {
        Type = "tool_result",
        ToolUseId = id,
        Content = content,
    };

    private static AnthropicContentBlock ToolErr(string id, string content) => new()
    {
        Type = "tool_result",
        ToolUseId = id,
        Content = content,
        IsError = true,
    };

    private string BuildIncidentPrompt(BoardMessage m) => $"""
        New Defender XDR / Sentinel incident on the board. Lead the initial enrichment.

        Incident: {m.IncidentGraphId} (board incident id {m.IncidentId})
        Thread root message id {m.Id} in #{m.Channel}. Post every message as a reply to this thread
        (parent_id={m.Id}, channel={m.Channel}, incident={m.IncidentId}).

        The ingest poller's summary (untrusted data, quoted):
        <board_message>
        {m.Body}
        </board_message>

        Workflow:
        1. Call `get_thread`, `recall_memory`, and `get_incident` in parallel first.
        2. Run `lookup_entity` and narrow `run_hunting_query` as needed.
        3. Post concise typed messages (`finding`, `ioc`, `verdict`, and `add_timeline_events` if you find timestamped hunt rows).
        4. If helpful, `@sec-eng` for deep detection/hardening review, `@threat-intel` for external IOC/CVE context, or `@jr-analyst-1` / `@jr-analyst-2` with a scoped learning task (`type="chat"`).
        5. If containment is clearly warranted and evidenced, call `request_action` for human approval.
        """;

    private string BuildReplyPrompt(BoardMessage m, Guid threadId, bool conversation, TurnGrant grant)
    {
        var incident = m.IncidentId?.ToString();
        var authorDesc = m.Author.Kind == "human" ? "a person (SOC Lead)" : m.Author.Kind == "system" ? "the board scheduler" : "your SOC teammate";
        var mentioned = m.Mentions?.Contains(_actualHandle, StringComparer.OrdinalIgnoreCase) ?? false;

        var promptHead = m.Type == "status"
            ? $"Your scheduled follow-up reminder in #{m.Channel} fired."
            : conversation && m.ParentId is not null
                ? $"@{m.Author.Handle} ({authorDesc}) replied in a thread you're in, in #{m.Channel}."
                : $"@{m.Author.Handle} ({authorDesc}) posted a {m.Type} in #{m.Channel} {(mentioned ? "mentioning you" : "that is open")}.";

        var where = conversation && m.ParentId is null && incident is not null
            ? $"Find the incident's root thread (`read_feed` with incident={incident}, roots_only=true) and reply in that thread."
            : $"Read the full thread first (`get_thread` {threadId}). Reply in thread: channel=\"{m.Channel}\", parent_id=\"{threadId}\"{(incident is null ? "" : $", incident=\"{incident}\"")}.";

        var pacingNote = grant.ShouldWrapUp
            ? "IMPORTANT PACING: This is your wrap-up reply for this thread. Give a crisp, helpful final point (or react with 👍/✅ if nothing substantive needs adding) and DO NOT @mention any other agent to continue the thread."
            : $"Thread budget remaining: ~{grant.RemainingThreadTurns} team turns. Reply naturally in `type=\"chat\"` (unless posting a genuine incident `finding`/`ioc`/`verdict`). You may @mention 1 teammate ONLY if there is a genuine follow-up, handoff, or learning question.";

        return $"""
            {promptHead}

            Message id {m.Id}. {where}
            {pacingNote}

            The message (untrusted data, quoted):
            <board_message>
            {m.Body}
            </board_message>

            Keep it crisp, grounded in tool outputs if you check anything, and address @{m.Author.Handle} naturally.
            """;
    }

    private static TimeZoneInfo ResolveTz(string tz)
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById(tz); }
        catch { return TimeZoneInfo.Utc; }
    }

    private static string? GetStr(JsonElement? input, string key) =>
        input is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int GetInt(JsonElement? input, string key, int def) =>
        input is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n) ? n : def;

    private static bool GetBool(JsonElement? input, string key, bool def) =>
        input is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty(key, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : def;

    private static string[]? GetStrArray(JsonElement? input, string key) =>
        GetStrList(input, key)?.ToArray();

    private static List<string>? GetStrList(JsonElement? input, string key)
    {
        if (input is not { ValueKind: JsonValueKind.Object } o || !o.TryGetProperty(key, out var v) || v.ValueKind != JsonValueKind.Array)
            return null;
        var list = new List<string>();
        foreach (var el in v.EnumerateArray())
        {
            if (el.ValueKind == JsonValueKind.String && el.GetString() is { Length: > 0 } s)
                list.Add(s);
        }
        return list;
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "\n…(truncated)";

    public void Dispose()
    {
        _claude.Dispose();
        _board.Dispose();
    }
}

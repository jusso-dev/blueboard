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

    private sealed record QueuedEvent(BoardMessage Message, bool IsRescan);

    private readonly TeamConfig _teamCfg;
    private readonly PersonaConfig _persona;
    private readonly AnthropicAotClient _claude;
    private readonly BoardMcpAotClient _board;
    private readonly CyberNewsService _news;
    private readonly HomelabInventoryService _homelab;
    private readonly ConversationGovernor _governor;
    private readonly string _systemPrompt;
    private readonly string _statePath;
    private readonly HashSet<string> _answerChannels;
    private readonly Channel<QueuedEvent> _inbox = Channel.CreateUnbounded<QueuedEvent>(new UnboundedChannelOptions { SingleReader = true });
    private readonly AgentCursorState _state = new();

    private List<AnthropicToolDef> _toolDefsWithClose = [];
    private List<AnthropicToolDef> _toolDefsProactive = [];
    private string _actualHandle;
    private bool _budgetBlocked;
    private DateTimeOffset _budgetRetryAfter = DateTimeOffset.MinValue;

    public string Handle => _actualHandle;
    public PersonaConfig Persona => _persona;
    public BoardMcpAotClient BoardClient => _board;

    public SocAgentRunner(
        TeamConfig teamCfg,
        PersonaConfig persona,
        CyberNewsService news,
        HomelabInventoryService homelab,
        ConversationGovernor governor)
    {
        _teamCfg = teamCfg;
        _persona = persona;
        _news = news;
        _homelab = homelab;
        _governor = governor;
        _actualHandle = persona.Handle;
        _systemPrompt = Personas.BuildSystemPrompt(persona);
        _statePath = Path.GetFullPath(Path.Combine(teamCfg.StateDir, $"{persona.Handle}.json"));
        _answerChannels = new HashSet<string>(persona.AnswerChannels, StringComparer.OrdinalIgnoreCase);
        _claude = new AnthropicAotClient(teamCfg, persona);
        _board = new BoardMcpAotClient(teamCfg, persona);
    }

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

        _toolDefsProactive = BuildToolDefinitions(filtered, includeCloseQuestion: false);
        _toolDefsWithClose = BuildToolDefinitions(filtered, includeCloseQuestion: true);

        LoadState();
        if (_state.Threads.Count == 0)
            await SeedConversationsAsync(ct);

        Console.WriteLine($"[{_actualHandle}] connected as {me.DisplayName} ({string.Join(", ", me.Roles)}), model {_persona.Model}, tools={filtered.Count}, AOT=.NET 11");
    }

    public void EnqueueMessage(BoardMessage m) => _inbox.Writer.TryWrite(new QueuedEvent(m, IsRescan: false));
    public void EnqueueOpenRescan(BoardMessage m) => _inbox.Writer.TryWrite(new QueuedEvent(m, IsRescan: true));

    public async Task RunWorkerLoopAsync(CancellationToken ct)
    {
        await foreach (var ev in _inbox.Reader.ReadAllAsync(ct))
        {
            try
            {
                await ProcessIncomingAsync(ev.Message, ev.IsRescan, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (BoardToolException ex) when (ex.IsBudgetExceeded)
            {
                _budgetBlocked = true;
                _budgetRetryAfter = DateTimeOffset.UtcNow.AddMinutes(10);
                Console.Error.WriteLine($"[{_actualHandle}] over budget, backing off 10m: {ex.Message}");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[{_actualHandle}] worker error on {ev.Message.Id}: {ex.Message}");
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
        if (_budgetBlocked && DateTimeOffset.UtcNow < _budgetRetryAfter) return;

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
                return; // someone else holds it; leave unhandled for rescan if released
            }
        }

        await _governor.NaturalDelayAsync(fromHuman || isIncident, ct);

        var gate = _governor.LockFor(_actualHandle);
        await gate.WaitAsync(ct);

        using var workCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var visible = !isIncident;
        if (visible && !isSystem)
            await BestEffortAsync(() => _board.ReactAsync(m.Id, "👀", ct), ct);

        var renewTask = claimed ? RenewClaimLoopAsync(m.Id, 600, workCts) : Task.CompletedTask;
        var typingTask = visible ? TypingLoopAsync(m.Id, workCts.Token) : Task.CompletedTask;

        var ok = false;
        try
        {
            Console.WriteLine($"[{_actualHandle}] working on {m.Type} {m.Id} from @{m.Author.Handle} (human={fromHuman}, wrapUp={grant.ShouldWrapUp})");
            var prompt = isIncident ? BuildIncidentPrompt(m) : BuildReplyPrompt(m, threadId, conversation, grant);
            var maxTurns = isIncident ? Math.Max(_persona.MaxTurns, 18) : Math.Min(_persona.MaxTurns, 10);
            var maxTokens = isIncident ? Math.Max(_persona.MaxTokens, 8000) : _persona.MaxTokens;
            ok = await RunClaudeLoopAsync(m, claimed, prompt, maxTurns, maxTokens, workCts.Token);
            _budgetBlocked = false;
        }
        catch (BoardToolException ex) when (ex.IsBudgetExceeded)
        {
            _budgetBlocked = true;
            _budgetRetryAfter = DateTimeOffset.UtcNow.AddMinutes(30);
            throw;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"[{_actualHandle}] failed on {m.Id}: {ex.Message}");
        }
        finally
        {
            await workCts.CancelAsync();
            await renewTask;
            await typingTask;
            if (visible) await BestEffortAsync(() => _board.SetTypingAsync(m.Id, false, CancellationToken.None), CancellationToken.None);
            if (claimed)
            {
                try { await _board.CompleteClaimAsync(m.Id, ok ? "done" : "release", CancellationToken.None); }
                catch (BoardToolException) { }
            }
            MarkHandled(m.Id);
            SaveState();
            gate.Release();
        }
    }

    public async Task RunProactiveBeatAsync(string beatName, string channel, string prompt, CancellationToken ct)
    {
        if (_budgetBlocked && DateTimeOffset.UtcNow < _budgetRetryAfter)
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
            _budgetBlocked = false;
        }
        catch (BoardToolException ex) when (ex.IsBudgetExceeded)
        {
            _budgetBlocked = true;
            _budgetRetryAfter = DateTimeOffset.UtcNow.AddMinutes(30);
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

    private async Task<bool> RunClaudeLoopAsync(BoardMessage? workMessage, bool claimed, string task, int maxTurns, int maxTokens, CancellationToken ct)
    {
        var tools = workMessage is not null ? _toolDefsWithClose : _toolDefsProactive;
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
                return true;

            // Execute read-only tool calls in parallel via Task.WhenAll; execute mutating tools sequentially in order.
            var results = await ExecuteToolsBatchAsync(workMessage, toolUses, ct);
            messages.Add(new AnthropicMessageParam("user", results));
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

    private async Task RenewClaimLoopAsync(Guid id, int leaseSeconds, CancellationTokenSource work)
    {
        var every = TimeSpan.FromSeconds(Math.Max(15, leaseSeconds / 2));
        try
        {
            while (true)
            {
                await Task.Delay(every, work.Token);
                try { await _board.RenewClaimAsync(id, leaseSeconds, work.Token); }
                catch (BoardToolException ex) when (ex.IsConflict)
                {
                    Console.Error.WriteLine($"[{_actualHandle}] lost claim on {id}: {ex.Message}");
                    await work.CancelAsync();
                    return;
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
            var file = new AgentCursorFile(null, [.. _state.HandledOrder], _state.Threads, _state.Incidents);
            File.WriteAllText(tmp, JsonSerializer.Serialize(file, SocSnakeJsonContext.Default.AgentCursorFile));
            File.Move(tmp, _statePath, overwrite: true);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[{_actualHandle}] failed saving state: {ex.Message}");
        }
    }

    private static List<AnthropicToolDef> BuildToolDefinitions(List<McpToolDef> boardTools, bool includeCloseQuestion)
    {
        var defs = new List<AnthropicToolDef>(boardTools.Count + 5);
        foreach (var t in boardTools)
            defs.Add(new AnthropicToolDef(t.Name, t.Description ?? "", t.InputSchema));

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

        if (includeCloseQuestion)
        {
            defs.Add(new AnthropicToolDef(
                CloseQuestionTool,
                "Mark a question YOU posted earlier as answered once confirmed in its thread.",
                ParseSchema("""{"type":"object","properties":{"message_id":{"type":"string","description":"GUID of your question message"}},"required":["message_id"]}""")));
        }

        // Put prompt-cache breakpoint on the last tool definition so all 45+ tool schemas stay cached!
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

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "\n…(truncated)";

    public void Dispose()
    {
        _claude.Dispose();
        _board.Dispose();
    }
}

using System.Collections.Concurrent;

namespace Blueboard.SocTeam;

public sealed record TurnGrant(bool Allowed, int RemainingThreadTurns, bool ShouldWrapUp);

/// <summary>
/// Coordinates multi-agent thread budgets so peer-to-peer SOC conversations stay lively and natural
/// without ever spiraling into infinite ping-pong loops or runaway API spend.
/// Human messages always bypass the agent cap and grant bonus turns to the thread.
/// </summary>
public sealed class ConversationGovernor(TeamConfig cfg)
{
    private sealed class ThreadState
    {
        public int TotalAgentReplies;
        public int MaxRepliesLimit;
        public DateTimeOffset LastActivity = DateTimeOffset.UtcNow;
        public readonly Dictionary<string, int> RepliesByAgent = new(StringComparer.OrdinalIgnoreCase);
    }

    private readonly object _lock = new();
    private readonly Dictionary<Guid, ThreadState> _threads = [];
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _agentLocks = new(StringComparer.OrdinalIgnoreCase);

    public SemaphoreSlim LockFor(string handle) =>
        _agentLocks.GetOrAdd(handle, _ => new SemaphoreSlim(1, 1));

    public void RecordHumanActivity(Guid threadId)
    {
        lock (_lock)
        {
            var st = GetOrCreateLocked(threadId);
            st.MaxRepliesLimit = Math.Max(st.MaxRepliesLimit, st.TotalAgentReplies + cfg.HumanReplyBonusTurns);
            st.LastActivity = DateTimeOffset.UtcNow;
        }
    }

    public TurnGrant TryReserveTurn(Guid threadId, string agentHandle, bool fromHuman, bool isIncidentOrSystem)
    {
        lock (_lock)
        {
            PruneOldLocked();
            var st = GetOrCreateLocked(threadId);
            st.LastActivity = DateTimeOffset.UtcNow;

            if (fromHuman || isIncidentOrSystem)
            {
                if (fromHuman)
                    st.MaxRepliesLimit = Math.Max(st.MaxRepliesLimit, st.TotalAgentReplies + cfg.HumanReplyBonusTurns);
                st.TotalAgentReplies++;
                st.RepliesByAgent[agentHandle] = st.RepliesByAgent.GetValueOrDefault(agentHandle) + 1;
                var rem = Math.Max(1, st.MaxRepliesLimit - st.TotalAgentReplies);
                return new TurnGrant(true, rem, ShouldWrapUp: false);
            }

            var mine = st.RepliesByAgent.GetValueOrDefault(agentHandle);
            if (st.TotalAgentReplies >= st.MaxRepliesLimit || mine >= cfg.MaxRepliesPerAgentPerThread)
                return new TurnGrant(false, 0, ShouldWrapUp: true);

            st.TotalAgentReplies++;
            mine++;
            st.RepliesByAgent[agentHandle] = mine;

            var remaining = Math.Max(0, st.MaxRepliesLimit - st.TotalAgentReplies);
            var wrapUp = remaining <= 1 || mine >= cfg.MaxRepliesPerAgentPerThread;
            return new TurnGrant(true, remaining, wrapUp);
        }
    }

    /// <summary>Gives a reserved turn back: the work was put off (over budget), not done.</summary>
    public void ReturnTurn(Guid threadId, string agentHandle)
    {
        lock (_lock)
        {
            if (!_threads.TryGetValue(threadId, out var st)) return;
            st.TotalAgentReplies = Math.Max(0, st.TotalAgentReplies - 1);
            st.RepliesByAgent[agentHandle] = Math.Max(0, st.RepliesByAgent.GetValueOrDefault(agentHandle) - 1);
        }
    }

    public void RecordProactiveThreadStart(Guid threadId, string agentHandle)
    {
        lock (_lock)
        {
            PruneOldLocked();
            var st = GetOrCreateLocked(threadId);
            st.TotalAgentReplies = Math.Max(st.TotalAgentReplies, 1);
            st.RepliesByAgent[agentHandle] = Math.Max(st.RepliesByAgent.GetValueOrDefault(agentHandle), 1);
            st.LastActivity = DateTimeOffset.UtcNow;
        }
    }

    public async Task NaturalDelayAsync(bool fromHuman, CancellationToken ct)
    {
        if (fromHuman) return;
        var min = Math.Max(0, cfg.ReplyJitterMinSeconds);
        var max = Math.Max(min, cfg.ReplyJitterMaxSeconds);
        if (max == 0) return;
        var delay = Random.Shared.Next(min, max + 1);
        await Task.Delay(TimeSpan.FromSeconds(delay), ct);
    }

    private ThreadState GetOrCreateLocked(Guid threadId)
    {
        if (!_threads.TryGetValue(threadId, out var st))
        {
            st = new ThreadState { MaxRepliesLimit = cfg.MaxAgentRepliesPerThread };
            _threads[threadId] = st;
        }
        return st;
    }

    private void PruneOldLocked()
    {
        if (_threads.Count < 400) return;
        var cutoff = DateTimeOffset.UtcNow.AddHours(-24);
        foreach (var id in _threads.Where(kv => kv.Value.LastActivity < cutoff).Select(kv => kv.Key).ToList())
            _threads.Remove(id);
    }
}

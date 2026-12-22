using Blueboard.Contracts;
using Xunit;

namespace Blueboard.Agent.Sdk.Tests;

/// <summary>A failed renew_claim or complete_claim call never makes the agent do finished work again.</summary>
public class ClaimRenewalTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bb-sdk-" + Guid.NewGuid().ToString("N"));
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    public void Dispose() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }

    /// <summary>The in-memory board with chosen tools failing: Fail returns the exception to throw, or null to answer.</summary>
    private sealed class Flaky(FakeBoard inner, Func<string, int, Exception?> fail) : IBoardTransport
    {
        private readonly Dictionary<string, int> _calls = [];
        public int Count(string tool) => _calls.GetValueOrDefault(tool);
        public Task<string> CallAsync(string tool, IReadOnlyDictionary<string, object?> args, CancellationToken ct)
        {
            lock (_calls) _calls[tool] = Count(tool) + 1;
            return fail(tool, Count(tool)) is { } ex ? Task.FromException<string>(ex) : inner.CallAsync(tool, args, ct);
        }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private LoopOptions Options => new() { StateFile = Path.Combine(_dir, "state.json"), LeaseSeconds = 30, ClaimRenewInterval = TimeSpan.FromMilliseconds(20), ShowTyping = false, AckReaction = null };

    [Theory]
    [InlineData("network")]
    [InlineData("timeout")]
    [InlineData("board")]
    public async Task A_renewal_that_fails_is_tried_again_and_the_work_is_settled_once(string kind)
    {
        var fake = new FakeBoard();
        var q = fake.Add("question", "slow one");
        var flaky = new Flaky(fake, (tool, n) => tool != "renew_claim" || n > 2 ? null : kind switch
        {
            "network" => new HttpRequestException("connection reset"),
            "timeout" => new TaskCanceledException("timed out"),
            _ => new BoardToolException("renew_claim", "internal error", 500),
        });
        await using var board = BoardConnection.Over(flaky);
        var state = new AgentState { Cursor = "0" };
        var handled = 0;
        AgentHandler onQuestion = async (_, ct) => { handled++; while (flaky.Count("renew_claim") < 4) await Task.Delay(10, ct); };
        await BoardAgent.PollOnceAsync(board, Options, state, "agent", null, onQuestion, null, Ct);
        await BoardAgent.RescanOpenAsync(board, Options, state, "agent", onQuestion, null, Ct);
        Assert.Equal(1, handled);
        Assert.True(state.IsDone(q.Id));
        Assert.Equal(q.Seq, state.Cursor);
        Assert.Equal("done", fake.Calls.Single(c => c.Tool == "complete_claim").Args["outcome"]!.ToString());
    }

    [Fact]
    public async Task Work_stops_when_the_lease_runs_out_unrenewed()
    {
        var fake = new FakeBoard();
        fake.Add("question", "never renewed");
        await using var board = BoardConnection.Over(new Flaky(fake, (tool, _) => tool == "renew_claim" ? new HttpRequestException("down") : null));
        var stopped = false;
        await BoardAgent.PollOnceAsync(board, Options with { LeaseSeconds = 1, OnError = (_, _) => { } }, new AgentState { Cursor = "0" }, "agent", null, async (_, ct) =>
        {
            try { await Task.Delay(TimeSpan.FromSeconds(20), ct); }
            catch (OperationCanceledException) { stopped = true; throw; }
        }, null, Ct);
        Assert.True(stopped);
    }

    [Fact]
    public async Task A_failed_settle_does_not_repeat_the_work()
    {
        var fake = new FakeBoard();
        var q = fake.Add("question", "quick one");
        await using var board = BoardConnection.Over(new Flaky(fake, (tool, _) => tool == "complete_claim" ? new HttpRequestException("down") : null));
        var state = new AgentState { Cursor = "0" };
        await BoardAgent.PollOnceAsync(board, Options, state, "agent", null, (_, _) => Task.CompletedTask, null, Ct);
        Assert.True(state.IsDone(q.Id));
        Assert.Equal(q.Seq, state.Cursor);
    }
}

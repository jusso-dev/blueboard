using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Blueboard.Agent;
using Blueboard.Contracts;
using Xunit;

namespace Blueboard.Agent.Sdk.Tests;

/// <summary>
/// Property-based regression tests for all historical bugs fixed in Blueboard.Agent.Sdk (BUG-65, BUG-66, BUG-67).
/// </summary>
public sealed class HistoricalBugPropertyTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bb-sdk-prop-" + Guid.NewGuid().ToString("N"));
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    public void Dispose() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }

    // ── BUG-65 (17ddd91, 674e5bc): System messages trigger onMention iff followup for me ─────────
    [Fact]
    public void BUG65_SystemMessagesTriggerOnlyWhenStateIsFollowupAndMentionsMe()
    {
        var rng = new Random(6501);
        var types = new[] { "status", "action_request", "action_result", "chat", "incident", "finding" };
        var states = new[] { "followup", "action_approved", "action_rejected", "broker_paused", "source_updated", null };
        for (var i = 0; i < 150; i++)
        {
            var me = $"agent-{rng.Next(1, 5)}";
            var type = types[rng.Next(types.Length)];
            var state = states[rng.Next(states.Length)];
            var mentionsMe = rng.Next(2) == 0;
            var mentions = mentionsMe ? new[] { me, "other" } : new[] { "other" };
            JsonElement? payload = state is null ? null : JsonSerializer.SerializeToElement(new { state });
            var msg = new Message(Guid.NewGuid(), (i + 1).ToString(), "general", new Author("board", "Board", "system"),
                null, null, null, type, $"@{me} notice", payload, mentions, "open", null, null, DateTimeOffset.UtcNow, 0);

            var expected = type == "status" && mentionsMe && state == "followup";
            Assert.Equal(expected, BoardAgent.IsFollowupForMe(msg, me));
        }
    }

    // ── BUG-66 (41d090b): Released/expired claims past cursor are picked up on RescanOpenAsync ───
    [Fact]
    public async Task BUG66_ClaimsHeldByOtherThenReleasedArePickedUpOnRescan()
    {
        var rng = new Random(6601);
        for (var trial = 0; trial < 20; trial++)
        {
            var stateFile = Path.Combine(_dir, $"state-{trial}.json");
            var fake = new FakeBoard { Me = "agent-a" };
            var count = rng.Next(1, 5);
            var blocked = new List<Guid>();
            for (var k = 0; k < count; k++)
            {
                var m = fake.Add("question", $"q-{trial}-{k}");
                fake.ClaimedBy[m.Id] = "agent-b";
                blocked.Add(m.Id);
            }
            var handled = new List<Guid>();
            var opts = new LoopOptions { StateFile = stateFile, PollInterval = TimeSpan.FromMilliseconds(5) };
            await using var board = BoardConnection.Over(fake);
            var state = new AgentState { Cursor = "0" };

            // First poll passes cursor while held by agent-b -> none handled, none marked done
            await BoardAgent.PollOnceAsync(board, opts, state, "agent-a", null, (w, _) => { handled.Add(w.Message.Id); return Task.CompletedTask; }, null, Ct);
            Assert.Empty(handled);
            Assert.All(blocked, id => Assert.False(state.IsDone(id)));

            // Agent-b releases / lease expires -> RescanOpenAsync picks up every one
            fake.ClaimedBy.Clear();
            await BoardAgent.RescanOpenAsync(board, opts, state, "agent-a", (w, _) => { handled.Add(w.Message.Id); return Task.CompletedTask; }, null, Ct);
            Assert.Equal(blocked.Order(), handled.Order());
        }
    }

    // ── BUG-67 (4d6d3d1): WebhookReceiver rejects bodies > 16 KB with 413 (including chunked) ────
    [Fact]
    public async Task BUG67_WebhookReceiverRejectsOversizedBodiesWith413()
    {
        // Pick an ephemeral free port
        int port;
        using (var l = new TcpListener(IPAddress.Loopback, 0)) { l.Start(); port = ((IPEndPoint)l.LocalEndpoint).Port; }

        await using var rx = new WebhookReceiver("test-secret-0123456789abcdef");
        await rx.StartAsync(port, "/hook", Ct);

        using var http = new HttpClient();
        var rng = new Random(6701);
        for (var trial = 0; trial < 10; trial++)
        {
            var oversized = new byte[16 * 1024 + rng.Next(1, 4096)];
            Array.Fill(oversized, (byte)'a');
            var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
            using var req = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{port}/hook");
            if (trial % 2 == 0)
            {
                // Chunked (no Content-Length)
                req.Headers.TransferEncodingChunked = true;
                req.Content = new StreamContent(new MemoryStream(oversized));
            }
            else
            {
                req.Content = new ByteArrayContent(oversized);
            }
            req.Headers.Add("X-Blueboard-Timestamp", ts);
            req.Headers.Add("X-Blueboard-Signature", "sha256=" + new string('0', 64));
            using var res = await http.SendAsync(req, Ct);
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, res.StatusCode);
        }
    }
}

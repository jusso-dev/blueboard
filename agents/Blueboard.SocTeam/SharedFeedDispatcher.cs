using System.Text.Json;

namespace Blueboard.SocTeam;

/// <summary>
/// Single fast shared feed dispatcher across all 6 in-process SOC agents.
/// Replaces 6 redundant polling loops with 1 lightweight feed read every ~3 seconds, cutting board
/// API polling traffic by ~6x while reducing reaction latency from ~6-12s down to ~1-3s.
/// </summary>
public sealed class SharedFeedDispatcher(
    TeamConfig cfg,
    BoardMcpAotClient feedReader,
    IReadOnlyList<SocAgentRunner> agents)
{
    private readonly string _cursorPath = Path.Combine(cfg.StateDir, "shared-feed-cursor.json");

    public async Task RunAsync(CancellationToken ct)
    {
        var cursor = LoadCursor();
        if (cursor is null)
        {
            var head = await feedReader.ReadFeedAsync(afterSeq: null, limit: 1, ct: ct);
            cursor = head.Cursor ?? "0";
            SaveCursor(cursor);
        }

        // What is saved is how far every agent has finished, not how far the feed was read: queued work lives in memory
        // only, so a restart reads it again (each agent's handled set stops it repeating what it did finish).
        var saved = long.Parse(cursor);
        var pollDelay = TimeSpan.FromSeconds(Math.Clamp(cfg.PollSeconds, 2, 30));
        var nextRescan = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(60);
        Console.WriteLine($"[dispatcher] shared fast feed poller active (every {pollDelay.TotalSeconds:0}s, cursor={cursor}, agents={agents.Count})");

        while (!ct.IsCancellationRequested)
        {
            try
            {
                // Drain all new messages after cursor
                while (!ct.IsCancellationRequested)
                {
                    var feed = await feedReader.ReadFeedAsync(afterSeq: long.Parse(cursor), limit: 100, ct: ct);
                    if (feed.Messages.Count == 0) break;

                    foreach (var m in feed.Messages)
                    {
                        // Fan out to all 6 agents concurrently; each agent filters, claims, and tracks its own handled set.
                        foreach (var agent in agents)
                            agent.EnqueueMessage(m);

                        cursor = m.Seq;
                    }

                    if (feed.Messages.Count < 100) break;
                }

                var finished = agents.Min(a => a.ProcessedSeq);
                if (finished > saved)
                {
                    saved = finished;
                    SaveCursor(saved.ToString());
                }

                // Periodic open-request rescan (catches released or expired claims)
                if (DateTimeOffset.UtcNow >= nextRescan)
                {
                    var open = await feedReader.ReadFeedAsync(afterSeq: null, limit: 100, openRequests: true, ct: ct);
                    foreach (var m in open.Messages)
                    {
                        foreach (var agent in agents)
                            agent.EnqueueOpenRescan(m);
                    }
                    nextRescan = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(60);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[dispatcher] poll failed: {ex.Message}");
            }

            try { await Task.Delay(pollDelay, ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    private string? LoadCursor()
    {
        try
        {
            if (!File.Exists(_cursorPath)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(_cursorPath));
            return doc.RootElement.TryGetProperty("cursor", out var c) ? c.GetString() : null;
        }
        catch { return null; }
    }

    private void SaveCursor(string cursor)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_cursorPath)!);
            var tmp = _cursorPath + ".tmp";
            File.WriteAllText(tmp, $"{{\"cursor\":\"{cursor}\"}}");
            File.Move(tmp, _cursorPath, overwrite: true);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[dispatcher] failed saving cursor: {ex.Message}");
        }
    }
}

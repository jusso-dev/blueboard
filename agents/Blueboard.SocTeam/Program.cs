using Blueboard.SocTeam;

var cfg = TeamConfig.Load();
Directory.CreateDirectory(cfg.StateDir);

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
AppDomain.CurrentDomain.ProcessExit += (_, _) => cts.Cancel();

var news = new CyberNewsService(cfg.NewsFeeds, cfg.StateDir);
var homelab = new HomelabInventoryService(cfg.HomelabInventoryPath);
var governor = new ConversationGovernor(cfg);

var enabledAgents = cfg.Agents.Where(a => a.Enabled).ToList();
if (enabledAgents.Count == 0)
    throw new InvalidOperationException("No enabled agents found in SOC team config.");

var evolution = new EvolutionService(cfg.StateDir, enabledAgents);

Console.WriteLine($"[soc-team] starting {enabledAgents.Count} SOC agents (.NET 11 NativeAOT + Generational Evolution) against {cfg.BoardUrl} (tz={cfg.Timezone})");

// Connect all 6 agents concurrently!
var created = enabledAgents.Select(p => new SocAgentRunner(cfg, p, news, homelab, evolution, governor)).ToList();
await Task.WhenAll(created.Select(r => r.ConnectAsync(cts.Token)));

var runnersByHandle = created.ToDictionary(r => r.Handle, StringComparer.OrdinalIgnoreCase);

// Pick soc-manager (or first agent) as the single shared feed reader (6x less polling traffic, 3s reaction speed)
var feedReader = runnersByHandle.TryGetValue("soc-manager", out var mgr) ? mgr.BoardClient : created[0].BoardClient;
var dispatcher = new SharedFeedDispatcher(cfg, feedReader, created);
var pulse = new HourlySocPulse(cfg, runnersByHandle, evolution);

var tasks = new List<Task>(created.Count + 2);
foreach (var runner in created)
{
    tasks.Add(Task.Run(async () =>
    {
        try { await runner.RunWorkerLoopAsync(cts.Token); }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
        catch (Exception ex) { Console.Error.WriteLine($"[{runner.Handle}] worker loop crashed: {ex}"); }
    }, cts.Token));
}

tasks.Add(Task.Run(async () =>
{
    try { await dispatcher.RunAsync(cts.Token); }
    catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
    catch (Exception ex) { Console.Error.WriteLine($"[dispatcher] crashed: {ex}"); }
}, cts.Token));

tasks.Add(Task.Run(async () =>
{
    try { await pulse.RunAsync(cts.Token); }
    catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
    catch (Exception ex) { Console.Error.WriteLine($"[pulse] crashed: {ex}"); }
}, cts.Token));

await Task.WhenAll(tasks);

foreach (var runner in created)
    runner.Dispose();

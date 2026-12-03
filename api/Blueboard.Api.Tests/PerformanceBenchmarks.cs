using System.Diagnostics;
using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Agents;
using Blueboard.Api.Board;
using Blueboard.Api.Intel;
using Blueboard.Contracts;
using Xunit;

namespace Blueboard.Api.Tests;

/// <summary>
/// Reproducible microbenchmarks for hot CPU paths. Prints exact elapsed ms so before/after
/// measurements are transparent and verifiable via `dotnet test --filter PerformanceBenchmarks`.
/// </summary>
public sealed class PerformanceBenchmarks(ITestOutputHelper output)
{
    [Fact]
    public void Bench_Watches_Matching_400_records_x_100_watches()
    {
        var watches = Enumerable.Range(0, 100).Select(i => new Watch(
            Guid.NewGuid(),
            i % 4 == 0 ? "product" : i % 4 == 1 ? "stack" : i % 4 == 2 ? "keyword" : "vendor",
            $"vendor{i % 20}-product{i}",
            true, "manual", null, DateTimeOffset.UtcNow)).ToList();

        var records = Enumerable.Range(0, 400).Select(i => new Watchable(
            $"Critical advisory for vendor{i % 20}-product{i % 100} and OpenSSL 3.2.{i % 10}",
            $"Remote code execution affects vendor{i % 20}-product{i % 100} deployments running on Linux and Windows servers with TLS enabled. Patch immediately.",
            [$"vendor{i % 20}", "rce", "critical"],
            [$"CVE-2026-{10000 + i}"],
            [$"vendor{i % 20}-product{i % 100}", "openssl"])).ToList();

        // Warmup
        _ = Watches.Matching(watches, records[0]);

        var sw = Stopwatch.StartNew();
        var totalHits = 0;
        foreach (var r in records)
            totalHits += Watches.Matching(watches, r).Count;
        sw.Stop();

        Assert.True(totalHits > 0);
        var line = $"BENCH Watches.Matching (400 records x 100 watches): {sw.Elapsed.TotalMilliseconds:F2} ms (hits={totalHits})";
        output.WriteLine(line);
        Console.WriteLine(line);
    }

    [Fact]
    public void Bench_Contract_Validate_50000_calls()
    {
        var input = new PostInput("general", "Investigating suspicious sign-in from 198.51.100.42", "finding");
        Contract.Validate(input); // warmup

        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 50_000; i++)
            Contract.Validate(input);
        sw.Stop();

        var line = $"BENCH Contract.Validate (50,000 calls): {sw.Elapsed.TotalMilliseconds:F2} ms";
        output.WriteLine(line);
        Console.WriteLine(line);
    }

    [Fact]
    public void Bench_IncidentGraph_Build_LargeIncident()
    {
        // Build a large realistic Defender incident JSON with 25 alerts x 15 evidence items
        var alerts = new List<object>();
        for (var a = 0; a < 25; a++)
        {
            var ev = new List<object>();
            for (var e = 0; e < 5; e++)
            {
                var idx = (a * 3 + e) % 40;
                ev.Add(new Dictionary<string, object?>
                {
                    ["@odata.type"] = "#microsoft.graph.security.deviceEvidence",
                    ["mdeDeviceId"] = $"{idx:x40}",
                    ["deviceDnsName"] = $"wkst-{idx}.corp.contoso.com",
                    ["lastIpAddress"] = $"10.0.{idx / 20}.{idx % 20 + 1}",
                    ["loggedOnUsers"] = new[] { new { accountName = $"user{idx}", userPrincipalName = $"user{idx}@contoso.com" } },
                });
                ev.Add(new Dictionary<string, object?>
                {
                    ["@odata.type"] = "#microsoft.graph.security.processEvidence",
                    ["mdeDeviceId"] = $"{idx:x40}",
                    ["processId"] = 1000 + a * 10 + e,
                    ["imageFile"] = new { fileName = $"tool{e}.exe", sha256 = $"{idx:x64}" },
                    ["userAccount"] = new { userPrincipalName = $"user{idx}@contoso.com", azureAdUserId = Guid.NewGuid().ToString(), accountName = $"user{idx}" },
                    ["processCommandLine"] = $"tool{e}.exe https://cdn{idx}.example.com/payload 198.51.100.{idx + 1}",
                });
                ev.Add(new Dictionary<string, object?>
                {
                    ["@odata.type"] = "#microsoft.graph.security.urlEvidence",
                    ["url"] = $"https://cdn{idx}.example.com/stage{a}",
                });
            }
            alerts.Add(new { id = $"alert-{a}", evidence = ev });
        }
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(new { alerts }));
        var policy = Policy.Parse("{}");
        var incId = Guid.NewGuid();

        // Warmup
        _ = IncidentGraph.Build(incId, "inc-1", doc.RootElement, [], [], policy, false);

        var sw = Stopwatch.StartNew();
        IncidentGraphResult? res = null;
        for (var i = 0; i < 20; i++)
            res = IncidentGraph.Build(incId, "inc-1", doc.RootElement, [], [], policy, false);
        sw.Stop();

        Assert.NotNull(res);
        Assert.True(res!.Nodes.Count > 50);
        var line = $"BENCH IncidentGraph.Build (20x large incident, {res.Nodes.Count} nodes, {res.Edges.Count} edges): {sw.Elapsed.TotalMilliseconds:F2} ms";
        output.WriteLine(line);
        Console.WriteLine(line);
    }

    [Fact]
    public void Bench_TraceRedactor_Summarise_LargeArgs()
    {
        var big = new Dictionary<string, object>();
        for (var i = 0; i < 30; i++)
            big[$"field_{i}"] = Enumerable.Range(0, 10).Select(j => new string((char)('a' + (i + j) % 26), 150)).ToArray();
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(big));
        var root = doc.RootElement;

        // Warmup
        _ = TraceRedactor.Summarise(root);

        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 500; i++)
            _ = TraceRedactor.Summarise(root);
        sw.Stop();

        var line = $"BENCH TraceRedactor.Summarise (500x oversized 30-field payload): {sw.Elapsed.TotalMilliseconds:F2} ms";
        output.WriteLine(line);
        Console.WriteLine(line);
    }
}

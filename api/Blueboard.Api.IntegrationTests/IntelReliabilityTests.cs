using System.Net;
using System.Text;
using System.Text.Json;
using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Graph;
using Blueboard.Api.Intel;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>Feed alerts survive a failed exposure check, and a finding is changed only by whoever posted it.</summary>
public sealed class IntelReliabilityTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Answers(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct) => Task.FromResult(answer(r));
    }

    private static HttpResponseMessage Ok(object o) => new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(o), Encoding.UTF8, "application/json") };

    private static object Kev(params string[] cves) => new { dateReleased = "2026-12-01", vulnerabilities = cves.Select(c => new { cveID = c, vendorProject = "Edge", product = "Gateway", vulnerabilityName = $"Edge Gateway {c}", dateAdded = "2026-12-01" }) };

    private IntelService Intel(TiSettings ti, Func<object> feed, Func<HttpResponseMessage> hunt)
    {
        var settings = t.Settings with { Ti = ti };
        var ms = new MsClient(new HttpClient(new Answers(_ => hunt())), origins: new MsOrigins("http://graph.test", "http://mde.test", Mocked: true));
        return new IntelService(t.Db, new IntelStore(t.Db), new TiFetcher(new PgFetchCache(t.Db), ti, new Answers(_ => Ok(feed()))),
            new MicrosoftIntel(new Enrichment(t.Db, t.Audit, t.Board, ms), ms, settings), t.Board, new Search(t.Db, t.Board), t.System, settings, NullLogger<IntelService>.Instance);
    }

    /// <summary>No feed read yet: the tests share a database and run in any order.</summary>
    private Task ResetAsync() => t.OwnerExecAsync("delete from ti_fetch_cache; delete from ti_records; delete from ti_posts; delete from kv_state where key like 'ti.%'");
    private Task Expire() => t.Db.Command("delete from ti_fetch_cache").ExecuteNonQueryAsync(Ct);
    private Task<long> Posts(string cve) => t.ScalarAsync("select count(*) from ti_posts where hash = @h and message_id is not null", ("h", $"exposed:cisa-kev:{cve}"));

    [DbFact]
    public async Task A_new_kev_cve_is_still_announced_after_the_exposure_check_failed()
    {
        await ResetAsync();
        const string cve = "CVE-2026-70001";
        var feed = Kev("CVE-2020-0001");
        var up = false;
        var intel = Intel(new TiSettings { Kev = true, Exposure = true }, () => feed,
            () => up ? Ok(new { results = new[] { new { CveId = cve, Devices = 3, DeviceNames = new[] { "ws-042" }, Severity = "Critical" } } })
                : new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("""{"error":{"message":"throttled"}}""") });
        await intel.RunKevAsync(Ct); // baseline
        feed = Kev("CVE-2020-0001", cve);
        await Expire();
        Assert.Contains("1 waiting", await intel.RunKevAsync(Ct));
        Assert.Equal(0, await Posts(cve));
        // The feed itself is fine; the exposure source shows the trouble.
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ti_sources where id = 'cisa-kev' and last_status = 'ok'"));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ti_sources where id = 'defender-tvm' and last_status = 'error'"));

        up = true;
        await intel.RunKevAsync(Ct); // same body, from the cache
        Assert.Equal(1, await Posts(cve));
        await intel.RunKevAsync(Ct);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from messages where body like @b", ("b", $"%present in this tenant%{cve}%")));
    }

    [DbFact]
    public async Task A_feed_body_that_could_not_be_stored_is_read_again()
    {
        await ResetAsync();
        var feed = Kev("CVE-2026-70010");
        var intel = Intel(new TiSettings { Kev = true }, () => feed, () => Ok(new { }));
        await t.OwnerExecAsync("alter table ti_records add constraint test_block check (key <> 'CVE-2026-70010')");
        try { await Assert.ThrowsAsync<Npgsql.PostgresException>(() => intel.RunKevAsync(Ct)); }
        finally { await t.OwnerExecAsync("alter table ti_records drop constraint test_block"); }
        await intel.RunKevAsync(Ct);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from ti_records where key = 'CVE-2026-70010'"));
    }

    [DbFact]
    public async Task A_dedupe_key_updates_only_your_own_finding()
    {
        var intel = Intel(new TiSettings(), () => new { }, () => Ok(new { }));
        TiFindingInput F(string title, string severity) => new(title, "Exploited in the wild against edge appliances.", severity, "Vendor advisory", DedupeKey: "edge-rce-2026", PostToChannel: false);
        var agent = await t.As("agent");
        var original = await intel.PostFindingAsync(agent, F("Edge appliance RCE", "critical"), Ct);
        foreach (var other in new[] { "agent2", "analyst" })
        {
            var ex = await Assert.ThrowsAsync<BoardException>(async () => await intel.PostFindingAsync(await t.As(other), F("Nothing to see", "informational"), Ct));
            Assert.Equal(409, ex.Status);
        }
        var kept = await new IntelStore(t.Db).GetFindingAsync(original.Id, Ct);
        Assert.Equal(("Edge appliance RCE", "critical", "agent"), (kept!.Title, kept.Severity, kept.Author.Handle));
        // The author's own rerun still updates in place.
        var again = await intel.PostFindingAsync(agent, F("Edge appliance RCE, patched", "high"), Ct);
        Assert.Equal((original.Id, "high"), (again.Id, again.Severity));
    }
}

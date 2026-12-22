using System.Text.Json;
using Blueboard.Api.Core;
using Blueboard.Api.Graph;
using Blueboard.Api.Intel;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>Watchlist imports never lose columns, rows or the search key without saying so; Sentinel discovery with a list imported twice.</summary>
public sealed class WatchlistImportTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Sentinel : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            var path = r.RequestUri!.AbsolutePath;
            object body = path.EndsWith("/watchlists", StringComparison.Ordinal) ? new { value = new[] { new { properties = new { watchlistAlias = "VIPUsers", displayName = "VIPs" } } } }
                : path.EndsWith("/watchlistItems", StringComparison.Ordinal) ? new { value = new[] { new { properties = new { itemsKeyValue = new { upn = "ceo@contoso.com" } } } } }
                : new { properties = new { displayName = "VIPs", itemsSearchKey = "upn" } };
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = System.Net.Http.Json.JsonContent.Create(body) });
        }
    }

    private WatchlistService New() => new(t.Db, t.Audit, new MsClient(new HttpClient(new Sentinel()), origins: MsOrigins.Real with { Mocked = true }), t.Settings, NullLogger<WatchlistService>.Instance);

    private async Task<(WatchlistService Svc, Principal Me)> WithRowsAsync(string alias)
    {
        var (svc, me) = (New(), await t.As("analyst"));
        await svc.CreateAsync(me, new WatchlistCreateInput(alias, "VIPs", null, "user", "upn", ["upn", "role", "notes"], null, false), Ct);
        await svc.ImportAsync(me, alias, new WatchlistImportInput("csv", "upn,role,notes\nana@contoso.com,VP,wire approver\nbob@contoso.com,IT,"), Ct);
        return (svc, me);
    }

    [DbFact]
    public async Task Merge_keeps_columns_and_values_the_import_does_not_have()
    {
        var (svc, me) = await WithRowsAsync("merge-cols");
        var r = await svc.ImportAsync(me, "merge-cols", new WatchlistImportInput("csv", "UPN,role,site\nana@contoso.com,CFO,Sydney\nnew@contoso.com,CIO,Perth", "merge"), Ct);
        Assert.Equal((1, 1, 0), (r.Added, r.Updated, r.Removed));
        Assert.Equal(["upn", "role", "notes", "site"], (await svc.GetByAliasAsync("merge-cols", Ct))!.Columns);
        var csv = (await svc.ExportCsvAsync(me, "merge-cols", Ct)).Csv;
        Assert.Contains("ana@contoso.com,CFO,wire approver,Sydney", csv);
        Assert.Contains("bob@contoso.com,IT,,", csv);
    }

    [DbTheory]
    [InlineData("replace", null)]
    [InlineData("merge", null)]
    [InlineData("replace", "email")]
    public async Task An_import_without_the_search_key_is_refused(string mode, string? key)
    {
        var alias = $"no-key-{mode}-{key ?? "own"}";
        var (svc, me) = await WithRowsAsync(alias);
        var ex = await Assert.ThrowsAsync<BoardException>(() => svc.ImportAsync(me, alias, new WatchlistImportInput("csv", "name,role\nAna,VP", mode, key), Ct));
        Assert.Contains($"'{key ?? "upn"}'", ex.Message);
        var wl = (await svc.GetByAliasAsync(alias, Ct))!;
        Assert.Equal(("upn", 2), (wl.SearchKey, wl.RowCount));
    }

    [DbFact]
    public async Task A_new_empty_list_still_takes_its_key_from_the_first_column()
    {
        var (svc, me) = (New(), await t.As("analyst"));
        await svc.CreateAsync(me, new WatchlistCreateInput("fresh", "Fresh", null, "generic", "value", null, null, false), Ct);
        await svc.ImportAsync(me, "fresh", new WatchlistImportInput("csv", "host,owner\ndc01,ops"), Ct);
        var wl = (await svc.GetByAliasAsync("fresh", Ct))!;
        Assert.Equal(("host", 1), (wl.SearchKey, wl.RowCount));
    }

    [DbFact]
    public async Task A_quote_that_is_never_closed_is_refused_and_nothing_is_removed()
    {
        var (svc, me) = await WithRowsAsync("open-quote");
        await Assert.ThrowsAsync<BoardException>(() => svc.ImportAsync(me, "open-quote", new WatchlistImportInput("csv", "upn,role\nana@contoso.com,\"VP\nbob@contoso.com,IT"), Ct));
        Assert.Equal(2, (await svc.GetByAliasAsync("open-quote", Ct))!.RowCount);
    }

    [DbFact]
    public async Task Discovery_works_when_one_sentinel_list_was_imported_twice()
    {
        var (svc, me) = (New(), await t.As("analyst"));
        await svc.ImportFromSentinelAsync(me, new WatchlistSentinelImportInput("VIPUsers", Alias: "vip-a"), Ct);
        await svc.ImportFromSentinelAsync(me, new WatchlistSentinelImportInput("VIPUsers", Alias: "vip-b"), Ct);
        var found = JsonSerializer.SerializeToElement(await svc.DiscoverSentinelAsync(me, Ct), Json.Options).GetProperty("watchlists").EnumerateArray().Single();
        Assert.True(found.GetProperty("already_imported").GetBoolean());
    }
}

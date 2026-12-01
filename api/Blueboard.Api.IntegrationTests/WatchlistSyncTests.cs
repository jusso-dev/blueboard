using System.Net;
using System.Net.Http.Json;
using Blueboard.Api.Core;
using Blueboard.Api.Graph;
using Blueboard.Api.Intel;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

public sealed class WatchlistSyncTests(TestBoard board) : IClassFixture<TestBoard>
{
    [DbTheory]
    [InlineData("arm", false)]
    [InlineData("kql", false)]
    [InlineData("arm", true)]
    [InlineData("kql", true)]
    public async Task Incomplete_snapshot_preserves_previous_items(string method, bool missingKey)
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new WatchlistSource();
        var ms = new MsClient(new HttpClient(source), origins: MsOrigins.Real with { Mocked = true });
        var service = new WatchlistService(board.Db, board.Audit, ms, board.Settings, NullLogger<WatchlistService>.Instance);
        var me = await board.As("analyst");
        var alias = $"sample-{method}-{(missingKey ? "missing" : "oversized")}";
        var original = await service.ImportFromSentinelAsync(me, new WatchlistSentinelImportInput(alias, SourceMode: method), ct);
        source.Count = missingKey ? 2 : WatchlistCsv.MaxRows + 1;
        source.MissingKey = missingKey;
        await Assert.ThrowsAsync<BoardException>(() => service.SyncAsync(me, alias, ct));
        var after = await service.GetByAliasAsync(alias, ct);
        Assert.Equal("error", after!.LastSyncStatus);
        Assert.Equal(1, after.RowCount);
        Assert.Equal(1, await board.ScalarAsync("select count(*) from watchlist_items where watchlist_id = @w and search_key_raw = 'original'", ("w", original.Id)));
    }

    private sealed class WatchlistSource : HttpMessageHandler
    {
        public int Count { get; set; } = 1;
        public bool MissingKey { get; set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var keys = Enumerable.Range(0, Count).Select(i => MissingKey && i == 0 ? "" : Count == 1 ? "original" : $"item-{i}");
            object data;
            if (request.Method == HttpMethod.Post)
                data = new { tables = new[] { new { columns = new[] { new { name = "Key" } }, rows = keys.Select(k => new[] { k }) } } };
            else if (request.RequestUri!.AbsolutePath.EndsWith("/watchlistItems", StringComparison.Ordinal))
                data = new { value = keys.Select(k => new { properties = new { itemsKeyValue = new { Key = k } } }) };
            else
                data = new { properties = new { displayName = "Sample", itemsSearchKey = "Key" } };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(data) });
        }
    }
}

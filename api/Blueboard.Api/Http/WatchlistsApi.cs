using Blueboard.Api.Core;
using Blueboard.Api.Intel;
using Blueboard.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace Blueboard.Api.Http;

/// <summary>
/// Sentinel-style named tabular watchlists (/watchlists): manual CRUD, starter templates, CSV/JSON bulk import with
/// dry-run diff preview, formula-safe CSV export, and Microsoft Sentinel workspace discovery + ARM/KQL sync.
/// </summary>
public sealed class WatchlistsApi(Endpoint ep, WatchlistService watchlists)
{
    private static Guid Id(string s) => Guid.TryParse(s, out var g) ? g : throw new BoardException("invalid id");
    private static CancellationToken Ct(HttpRequest r) => r.HttpContext.RequestAborted;

    [Function("watchlists-list")]
    [RouteDoc("List all Sentinel-style named watchlists")]
    public Task<IActionResult> List([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "watchlists")] HttpRequest req) =>
        ep.RunAsync(req, async _ => await watchlists.ListAsync(enabledOnly: req.Query["enabled"] == "true", Ct(req)));

    [Function("watchlists-create")]
    [RouteDoc("Create a named watchlist (blank or from a Sentinel-style starter template)", Body = typeof(WatchlistCreateInput), Role = Roles.Hunter)]
    public Task<IActionResult> Create([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "watchlists")] HttpRequest req) =>
        ep.RunAsync(req, async me => await watchlists.CreateAsync(me, await Endpoint.BodyAsync<WatchlistCreateInput>(req), Ct(req)), Roles.Hunter);

    [Function("watchlists-templates")]
    [RouteDoc("Built-in Sentinel-style watchlist starter templates with schemas and sample rows")]
    public Task<IActionResult> Templates([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "watchlists/templates")] HttpRequest req) =>
        ep.RunAsync(req, _ => Task.FromResult<object?>(WatchlistTemplates.All));

    [Function("watchlists-lookup")]
    [RouteDoc("Search or match an entity across enabled watchlists", Query = typeof(WatchlistLookupInput))]
    public Task<IActionResult> Lookup([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "watchlists/lookup")] HttpRequest req) =>
        ep.RunAsync(req, async _ => await watchlists.LookupAsync(Endpoint.Query<WatchlistLookupInput>(req), Ct(req)));

    [Function("watchlists-match")]
    [RouteDoc("Deterministically match one or more entity values against all enabled watchlists")]
    public Task<IActionResult> Match([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "watchlists/match")] HttpRequest req) =>
        ep.RunAsync(req, async _ =>
        {
            var vals = req.Query["entity"].OfType<string>().Where(v => v.Length > 0).ToArray();
            return await watchlists.MatchEntitiesAsync(vals, Ct(req));
        });

    [Function("watchlists-sentinel-discover")]
    [RouteDoc("Discover watchlists in the configured Microsoft Sentinel workspace (ARM API with Log Analytics KQL fallback)", Role = Roles.Hunter)]
    public Task<IActionResult> SentinelDiscover([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "watchlists/sentinel/discover")] HttpRequest req) =>
        ep.RunAsync(req, async me => await watchlists.DiscoverSentinelAsync(me, Ct(req)), Roles.Hunter);

    [Function("watchlists-sentinel-import")]
    [RouteDoc("Pull a Microsoft Sentinel watchlist into blueboard (ARM API or Log Analytics _GetWatchlist)", Body = typeof(WatchlistSentinelImportInput), Role = Roles.Hunter)]
    public Task<IActionResult> SentinelImport([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "watchlists/sentinel/import")] HttpRequest req) =>
        ep.RunAsync(req, async me => await watchlists.ImportFromSentinelAsync(me, await Endpoint.BodyAsync<WatchlistSentinelImportInput>(req), Ct(req)), Roles.Hunter);

    [Function("watchlists-get")]
    [RouteDoc("Get one watchlist and its tabular items (optional search q, limit, offset)")]
    public Task<IActionResult> Get([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "watchlists/{alias}")] HttpRequest req, string alias)
    {
        // Azure Functions Core Tools registers routes alphabetically, so 'watchlists-get' can shadow literal
        // siblings ('watchlists-templates', 'watchlists-lookup', 'watchlists-match'). Dispatch reserved segments here.
        if (alias.Equals("templates", StringComparison.OrdinalIgnoreCase)) return Templates(req);
        if (alias.Equals("lookup", StringComparison.OrdinalIgnoreCase)) return Lookup(req);
        if (alias.Equals("match", StringComparison.OrdinalIgnoreCase)) return Match(req);
        return ep.RunAsync(req, async _ =>
        {
            var q = req.Query["q"].FirstOrDefault();
            var limit = int.TryParse(req.Query["limit"].FirstOrDefault(), out var l) ? l : 200;
            var offset = int.TryParse(req.Query["offset"].FirstOrDefault(), out var o) ? o : 0;
            return await watchlists.GetDetailAsync(alias, q, limit, offset, Ct(req));
        });
    }

    [Function("watchlists-update")]
    [RouteDoc("Update a watchlist's name, description, entity_kind or enabled state", Body = typeof(WatchlistUpdateInput), Role = Roles.Hunter)]
    public Task<IActionResult> Update([HttpTrigger(AuthorizationLevel.Anonymous, "put", Route = "watchlists/{alias}")] HttpRequest req, string alias) =>
        ep.RunAsync(req, async me => await watchlists.UpdateAsync(me, alias, await Endpoint.BodyAsync<WatchlistUpdateInput>(req), Ct(req)), Roles.Hunter);

    [Function("watchlists-delete")]
    [RouteDoc("Delete a watchlist and all of its items", Role = Roles.Hunter)]
    public Task<IActionResult> Delete([HttpTrigger(AuthorizationLevel.Anonymous, "delete", Route = "watchlists/{alias}")] HttpRequest req, string alias) =>
        ep.RunAsync(req, async me => await watchlists.DeleteAsync(me, alias, Ct(req)), Roles.Hunter);

    [Function("watchlists-import")]
    [RouteDoc("Import CSV or JSON rows into a watchlist (set dry_run=true for diff preview)", Body = typeof(WatchlistImportInput), Role = Roles.Hunter)]
    public Task<IActionResult> Import([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "watchlists/{alias}/import")] HttpRequest req, string alias)
    {
        if (alias.Equals("sentinel", StringComparison.OrdinalIgnoreCase)) return SentinelImport(req);
        return ep.RunAsync(req, async me => await watchlists.ImportAsync(me, alias, await Endpoint.BodyAsync<WatchlistImportInput>(req), Ct(req)), Roles.Hunter);
    }

    [Function("watchlists-sync")]
    [RouteDoc("Re-sync a Sentinel-backed watchlist immediately", Role = Roles.Hunter)]
    public Task<IActionResult> Sync([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "watchlists/{alias}/sync")] HttpRequest req, string alias) =>
        ep.RunAsync(req, async me => await watchlists.SyncAsync(me, alias, Ct(req)), Roles.Hunter);

    [Function("watchlists-export")]
    [RouteDoc("Export a watchlist as formula-safe CSV")]
    public Task<IActionResult> Export([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "watchlists/{alias}/export")] HttpRequest req, string alias) =>
        ep.RunAsync(req, async me =>
        {
            var (filename, csv) = await watchlists.ExportCsvAsync(me, alias, Ct(req));
            req.HttpContext.Response.Headers.ContentDisposition = $"attachment; filename=\"{filename}\"";
            return new ContentResult { Content = csv, ContentType = "text/csv; charset=utf-8", StatusCode = 200 };
        });

    [Function("watchlists-item-upsert")]
    [RouteDoc("Add or update one row in a watchlist", Body = typeof(WatchlistItemUpsertInput), Role = Roles.Hunter)]
    public Task<IActionResult> UpsertItem([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "watchlists/{alias}/items")] HttpRequest req, string alias) =>
        ep.RunAsync(req, async me => await watchlists.UpsertItemAsync(me, alias, await Endpoint.BodyAsync<WatchlistItemUpsertInput>(req), Ct(req)), Roles.Hunter);

    [Function("watchlists-item-delete")]
    [RouteDoc("Delete one row from a watchlist", Role = Roles.Hunter)]
    public Task<IActionResult> DeleteItem([HttpTrigger(AuthorizationLevel.Anonymous, "delete", Route = "watchlists/{alias}/items/{id:guid}")] HttpRequest req, string alias, string id) =>
        ep.RunAsync(req, async me => await watchlists.DeleteItemAsync(me, alias, Id(id), Ct(req)), Roles.Hunter);
}

using Blueboard.Api.Core;
using Blueboard.Api.Ops;
using Blueboard.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace Blueboard.Api.Http;

/// <summary>
/// Schedules hub (/schedules): user-configured recurring SOC schedules, run history, pending one-shot follow-ups,
/// active scheduled auto-reverts and built-in system timer health.
/// </summary>
public sealed class SchedulesApi(Endpoint ep, ScheduleService schedules)
{
    private static Guid Id(string s) => Guid.TryParse(s, out var g) ? g : throw new BoardException("invalid id");
    private static CancellationToken Ct(HttpRequest r) => r.HttpContext.RequestAborted;

    [Function("schedules-overview")]
    [RouteDoc("Full schedules overview: recurring schedules, pending follow-ups, scheduled action auto-reverts and built-in system jobs")]
    public Task<IActionResult> Overview([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "schedules")] HttpRequest req) =>
        ep.RunAsync(req, async me => await schedules.OverviewAsync(me, Ct(req)));

    [Function("schedules-create")]
    [RouteDoc("Create a recurring SOC schedule (playbook, KQL hunt, Sentinel watchlist sync or agent task prompt)", Body = typeof(ScheduleInput), Role = Roles.Hunter)]
    public Task<IActionResult> Create([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "schedules")] HttpRequest req) =>
        ep.RunAsync(req, async me => await schedules.CreateAsync(me, await Endpoint.BodyAsync<ScheduleInput>(req), Ct(req)));

    [Function("schedules-update")]
    [RouteDoc("Update a recurring schedule", Body = typeof(ScheduleInput), Role = Roles.Hunter)]
    public Task<IActionResult> Update([HttpTrigger(AuthorizationLevel.Anonymous, "put", Route = "schedules/{id:guid}")] HttpRequest req, string id) =>
        ep.RunAsync(req, async me => await schedules.UpdateAsync(me, Id(id), await Endpoint.BodyAsync<ScheduleInput>(req), Ct(req)));

    [Function("schedules-toggle")]
    [RouteDoc("Enable or pause a recurring schedule", Body = typeof(ScheduleToggleInput), Role = Roles.Hunter)]
    public Task<IActionResult> Toggle([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "schedules/{id:guid}/toggle")] HttpRequest req, string id) =>
        ep.RunAsync(req, async me => await schedules.SetEnabledAsync(me, Id(id), (await Endpoint.BodyAsync<ScheduleToggleInput>(req)).Enabled, Ct(req)));

    [Function("schedules-delete")]
    [RouteDoc("Delete a recurring schedule and its run history", Role = Roles.Hunter)]
    public Task<IActionResult> Delete([HttpTrigger(AuthorizationLevel.Anonymous, "delete", Route = "schedules/{id:guid}")] HttpRequest req, string id) =>
        ep.RunAsync(req, async me => await schedules.DeleteAsync(me, Id(id), Ct(req)));

    [Function("schedules-run")]
    [RouteDoc("Run a recurring schedule immediately", Role = Roles.Hunter)]
    public Task<IActionResult> RunNow([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "schedules/{id:guid}/run")] HttpRequest req, string id) =>
        ep.RunAsync(req, async me => await schedules.RunNowAsync(me, Id(id), Ct(req)));

    [Function("schedules-runs")]
    [RouteDoc("Recent execution history for one schedule")]
    public Task<IActionResult> Runs([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "schedules/{id:guid}/runs")] HttpRequest req, string id) =>
        ep.RunAsync(req, async _ =>
        {
            var limit = int.TryParse(req.Query["limit"].FirstOrDefault(), out var l) ? l : 25;
            return await schedules.ListRunsAsync(Id(id), limit, Ct(req));
        });

    [Function("schedules-followup-cancel")]
    [RouteDoc("Cancel a pending one-shot follow-up reminder (owner or admin)")]
    public Task<IActionResult> CancelFollowup([HttpTrigger(AuthorizationLevel.Anonymous, "delete", Route = "schedules/followups/{id:guid}")] HttpRequest req, string id) =>
        ep.RunAsync(req, async me => await schedules.CancelFollowupAsync(me, Id(id), Ct(req)));
}

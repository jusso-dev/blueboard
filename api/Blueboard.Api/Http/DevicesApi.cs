using Blueboard.Api.Ops;
using Blueboard.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace Blueboard.Api.Http;

/// <summary>iOS push devices: the APNs device tokens of the phones a person is signed in on (people only).</summary>
public sealed class DevicesApi(Endpoint ep, PushDevices devices)
{
    [Function("devices-register")]
    [RouteDoc("Register (or refresh) this phone's APNs device token for iOS push (people)", Body = typeof(PushDeviceInput), Response = typeof(PushDevice), Role = null)]
    public Task<IActionResult> Register([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "devices")] HttpRequest req) =>
        ep.RunAsync(req, async me => await devices.RegisterAsync(me, await Endpoint.BodyAsync<PushDeviceInput>(req), req.HttpContext.RequestAborted), role: null);

    [Function("devices-list")]
    [RouteDoc("Your registered push devices, most recently seen first; tokens are shown by their last 6 characters (people)", Response = typeof(PushDevice[]), Role = null)]
    public Task<IActionResult> List([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "devices")] HttpRequest req) =>
        ep.RunAsync(req, async me => await devices.ListAsync(me, req.HttpContext.RequestAborted), role: null);

    [Function("devices-unregister")]
    [RouteDoc("Remove one of your push devices by token in the JSON body so the token never appears in URLs (people; 204)", Body = typeof(PushDeviceRemoveInput), Role = null)]
    public Task<IActionResult> Unregister([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "devices/unregister")] HttpRequest req) =>
        ep.RunAsync(req, async me =>
        {
            var body = await Endpoint.BodyAsync<PushDeviceRemoveInput>(req);
            await devices.RemoveAsync(me, body.Token, req.HttpContext.RequestAborted);
            return null;
        }, role: null);

    [Function("devices-remove")]
    [RouteDoc("Remove one of your push devices by its full token (people; 204; prefer POST /api/devices/unregister)", Role = null)]
    public Task<IActionResult> Remove([HttpTrigger(AuthorizationLevel.Anonymous, "delete", Route = "devices/{token}")] HttpRequest req, string token) =>
        ep.RunAsync(req, async me =>
        {
            await devices.RemoveAsync(me, token, req.HttpContext.RequestAborted);
            return null;
        }, role: null);
}

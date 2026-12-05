using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Blueboard.Api.Actions;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Http;
using Blueboard.Api.Ops;
using Xunit;

namespace Blueboard.Api.IntegrationTests;

/// <summary>iOS push end to end: the device routes, delivery to each recipient's devices, dead tokens removed, the sink constraint.</summary>
/// <summary>
/// Stale push devices are aged out. Its own class (its own database) because sample pushes are limited to one every
/// 10 seconds per person, which the other APNs tests already use.
/// </summary>
public sealed class ApnsDeviceAgeTests(TestBoard t) : IClassFixture<TestBoard>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Bundle = "com.example.blueboard";
    private static readonly string Pem = ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem();

    private Settings S => t.Settings with { ApnsTeamId = "ABCDE12345", ApnsKeyId = "KEY0000001", ApnsBundleId = Bundle, ApnsAuthKey = Pem };

    /// <summary>Answers per token: a token in Dead gets 410, one in Broken gets 500, the rest 200.</summary>
    private sealed class Apple : HttpMessageHandler
    {
        public readonly ConcurrentQueue<(string Token, string Body)> Got = new();
        public readonly HashSet<string> Dead = [], Broken = [];
        /// <summary>Runs after each push is received, before answering: lets a test change things mid-loop.</summary>
        public Func<string, Task>? OnSend;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            var token = r.RequestUri!.AbsolutePath.Split('/')[^1];
            Got.Enqueue((token, await r.Content!.ReadAsStringAsync(ct)));
            if (OnSend is { } hook) await hook(token);
            return Dead.Contains(token) ? new(HttpStatusCode.Gone) { Content = new StringContent("""{"reason":"Unregistered"}""") }
                : Broken.Contains(token) ? new(HttpStatusCode.InternalServerError)
                : new(HttpStatusCode.OK);
        }
    }

    private static string Token(char c) => new(c, 64);

    private DevicesApi Api() => new(new Endpoint(A1.Build(t, new Policy()).Auth, Microsoft.Extensions.Logging.Abstractions.NullLogger<Endpoint>.Instance),
        new PushDevices(t.Db, t.Audit, S));

    /// <summary>Tests in this class share a database: each starts with no devices.</summary>
    private Task ClearAsync() => t.Db.Command("delete from push_devices").ExecuteNonQueryAsync(Ct);

    private Notifier Notifier(Apple apple) => new(new HttpClient(), t.Db, t.Audit, t.Ms, S, apns: new ApnsClient(new HttpClient(apple), S, new ApnsTokenCache()));

    [DbFact]
    public async Task A_device_not_seen_for_the_age_limit_gets_no_pushes_and_is_removed()
    {
        await ClearAsync();
        var api = Api();
        string fresh = Token('a'), stale = Token('b');
        foreach (var tok in new[] { fresh, stale })
            Assert.Equal(200, A1.Read(await api.Register(A1.Request("reader", "POST", new { token = tok, environment = "production" }))).Status);
        // The app re-registers on every launch; a phone signed out (or uninstalled offline) stops doing so.
        await t.OwnerExecAsync($"update push_devices set last_seen_at = now() - interval '{PushDevices.MaxAgeDays + 1} days' where token = '{stale}'");

        var apple = new Apple();
        var apns = (await Notifier(apple).SendSampleAsync(await t.As("reader"), "question", Ct)).Single(r => r.Sink == "apns");
        Assert.True(apns.Ok, apns.Detail);
        Assert.Equal([fresh], apple.Got.Select(g => g.Token));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", stale)));
    }

    [DbFact]
    public async Task A_dead_device_and_a_failing_one_mean_the_push_was_not_delivered()
    {
        await t.Db.Command("delete from push_devices").ExecuteNonQueryAsync(Ct);
        var api = Api();
        string gone = Token('c'), broken = Token('d');
        foreach (var tok in new[] { gone, broken })
            Assert.Equal(200, A1.Read(await api.Register(A1.Request("analyst2", "POST", new { token = tok, environment = "production" }))).Status);
        var apple = new Apple();
        apple.Dead.Add(gone);
        apple.Broken.Add(broken);
        var apns = (await Notifier(apple).SendSampleAsync(await t.As("analyst2"), "question", Ct)).Single(r => r.Sink == "apns");
        Assert.False(apns.Ok, apns.Detail);
        Assert.Equal("APNs: HTTP 500", apns.Detail);
    }

    [DbFact]
    public async Task A_device_that_changes_hands_mid_send_is_skipped()
    {
        await t.Db.Command("delete from push_devices").ExecuteNonQueryAsync(Ct);
        var api = Api();
        string first = Token('e'), second = Token('f');
        foreach (var tok in new[] { first, second })
            Assert.Equal(200, A1.Read(await api.Register(A1.Request("analyst", "POST", new { token = tok, environment = "production" }))).Status);
        var apple = new Apple();
        // While the first push is with Apple, someone else signs in on the other phone.
        apple.OnSend = async tok =>
        {
            var other = tok == first ? second : first;
            if (apple.Got.Count == 1)
                Assert.Equal(200, A1.Read(await api.Register(A1.Request("analyst2", "POST", new { token = other, environment = "production" }))).Status);
        };
        var apns = (await Notifier(apple).SendSampleAsync(await t.As("analyst"), "question", Ct)).Single(r => r.Sink == "apns");
        Assert.True(apns.Ok, apns.Detail);
        Assert.Single(apple.Got);
        Assert.Contains("skipped 1 that changed hands", apns.Detail);
    }
}


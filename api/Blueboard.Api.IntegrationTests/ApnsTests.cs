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
public sealed class ApnsTests(TestBoard t) : IClassFixture<TestBoard>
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
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            var token = r.RequestUri!.AbsolutePath.Split('/')[^1];
            Got.Enqueue((token, await r.Content!.ReadAsStringAsync(ct)));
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
    public async Task Device_routes_register_list_reassign_and_remove()
    {
        await ClearAsync();
        var api = Api();
        var tok = Token('a');
        var (s, d) = A1.Read(await api.Register(A1.Request("reader", "POST", new { token = tok.ToUpperInvariant(), environment = "development", bundle_id = Bundle, app_version = "1.0", device_name = "iPhone" })));
        Assert.Equal(200, s);
        Assert.Equal(["token_suffix", "environment", "app_version", "device_name", "created_at", "last_seen_at"], d.EnumerateObject().Select(p => p.Name));
        Assert.Equal("aaaaaa", d.GetProperty("token_suffix").GetString());
        Assert.DoesNotContain(tok, d.GetRawText());
        Assert.Equal(1, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", tok))); // stored lower-case

        // Refresh: no second row, no second audit entry.
        Assert.Equal(200, A1.Read(await api.Register(A1.Request("reader", "POST", new { token = tok, environment = "development", bundle_id = Bundle }))).Status);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'push.device_registered' and detail->>'token_suffix' = 'aaaaaa'"));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from audit_log where strpos(detail::text, @t) > 0", ("t", tok)));

        var (ls, list) = A1.Read(await api.List(A1.Request("reader")));
        Assert.Equal(200, ls);
        Assert.Equal("aaaaaa", list.EnumerateArray().Single().GetProperty("token_suffix").GetString());

        // Someone else signs in on that phone: the token moves to them.
        Assert.Equal(200, A1.Read(await api.Register(A1.Request("analyst2", "POST", new { token = tok, environment = "production", bundle_id = Bundle }))).Status);
        Assert.Equal(0, A1.Read(await api.List(A1.Request("reader"))).Body.GetArrayLength());
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'push.device_registered' and (detail->>'reassigned')::boolean"));

        // Delete only your own.
        Assert.Equal(204, A1.Read(await api.Remove(A1.Request("reader", "DELETE"), tok)).Status);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", tok)));
        Assert.Equal(204, A1.Read(await api.Remove(A1.Request("analyst2", "DELETE"), tok)).Status);
        Assert.Equal(0, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", tok)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from audit_log where event = 'push.device_removed' and detail->>'token_suffix' = 'aaaaaa'"));
    }

    [DbFact]
    public async Task Device_routes_validate_and_are_for_people_only()
    {
        await ClearAsync();
        var api = Api();
        Assert.Equal(403, A1.Read(await api.Register(A1.Request("agent", "POST", new { token = Token('b'), environment = "production" }))).Status);
        Assert.Equal(403, A1.Read(await api.List(A1.Request("agent"))).Status);
        Assert.Equal(400, A1.Read(await api.Register(A1.Request("reader", "POST", new { token = "abc", environment = "production" }))).Status);
        Assert.Equal(400, A1.Read(await api.Register(A1.Request("reader", "POST", new { token = new string('a', 65), environment = "production" }))).Status);
        Assert.Equal(400, A1.Read(await api.Register(A1.Request("reader", "POST", new { token = Token('b'), environment = "staging" }))).Status);
        var (s, e) = A1.Read(await api.Register(A1.Request("reader", "POST", new { token = Token('b'), environment = "production", bundle_id = "com.other.app" })));
        Assert.Equal(400, s);
        Assert.Contains("bundle_id", e.GetProperty("error").GetString());
        // bundle_id may be left out: the board's own is assumed.
        Assert.Equal(200, A1.Read(await api.Register(A1.Request("reader", "POST", new { token = Token('b'), environment = "production" }))).Status);
        Assert.Equal(400, A1.Read(await api.Remove(A1.Request("reader", "DELETE"), "not-a-token")).Status);
    }

    [DbFact]
    public async Task At_most_ten_devices_per_person_the_oldest_go()
    {
        await ClearAsync();
        var api = Api();
        for (var i = 0; i < PushDevices.MaxPerPerson + 2; i++)
            Assert.Equal(200, A1.Read(await api.Register(A1.Request("analyst", "POST", new { token = i.ToString("x2") + new string('c', 62), environment = "production" }))).Status);
        Assert.Equal(PushDevices.MaxPerPerson, await t.ScalarAsync("select count(*) from push_devices d join principals p on p.id = d.principal_id where p.handle = 'analyst'"));
        Assert.Equal(0, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", "00" + new string('c', 62))));
    }

    [DbFact]
    public async Task Pushes_reach_each_recipients_devices_and_dead_tokens_are_removed()
    {
        await ClearAsync();
        var api = Api();
        string live = Token('d'), dead = Token('e'), other = Token('f');
        foreach (var (who, tok) in new[] { ("reader", live), ("reader", dead), ("analyst2", other) })
            Assert.Equal(200, A1.Read(await api.Register(A1.Request(who, "POST", new { token = tok, environment = "production" }))).Status);

        var apple = new Apple();
        apple.Dead.Add(dead);
        var me = await t.As("reader");
        var results = await Notifier(apple).SendSampleAsync(me, "question", Ct);
        var apns = results.Single(r => r.Sink == "apns");
        Assert.True(apns.Ok, apns.Detail);
        Assert.Contains("removed 1", apns.Detail);
        Assert.Equal([live, dead], apple.Got.Select(g => g.Token).Order()); // the caller's devices only
        var payload = JsonDocument.Parse(apple.Got.First().Body).RootElement;
        Assert.Equal("BB_MESSAGE", payload.GetProperty("aps").GetProperty("category").GetString());
        // Each push names the person who owns that device now, so the phone can refuse it if someone else signed in.
        Assert.All(apple.Got, g => Assert.Equal("reader", JsonDocument.Parse(g.Body).RootElement.GetProperty("bb").GetProperty("to").GetString()));
        // And the board-specific principal id, so the same handle on another board can't read it.
        Assert.All(apple.Got, g => Assert.Equal(me.Id.ToString(), JsonDocument.Parse(g.Body).RootElement.GetProperty("bb").GetProperty("to_id").GetString()));
        Assert.True(payload.GetProperty("bb").GetProperty("test").GetBoolean());
        Assert.Equal(0, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", dead)));
        Assert.Equal(1, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", live)));

        // Every device failing for another reason fails the sink (one person's sample every 10 s, so analyst2's).
        var broken = new Apple();
        broken.Broken.Add(other);
        var failed = (await Notifier(broken).SendSampleAsync(await t.As("analyst2"), null, Ct)).Single(r => r.Sink == "apns");
        Assert.False(failed.Ok);
        Assert.Equal("APNs: HTTP 500", failed.Detail);
        Assert.DoesNotContain(other, failed.Detail);
        Assert.Equal(1, await t.ScalarAsync("select count(*) from push_devices where token = @t", ("t", other))); // not a dead token: kept

        var admin = await t.As("analyst");
        var none = (await Notifier(new Apple()).SendTestAsync(admin, Ct)).Single(r => r.Sink == "apns");
        Assert.True(none.Ok);
        Assert.Equal("no iOS devices registered", none.Detail);
    }

    [DbFact]
    public async Task Sink_constraint_accepts_apns_and_the_token_check_refuses_junk()
    {
        Assert.Equal(1, await t.ScalarAsync("select count(*) from pg_constraint where conname = 'notifications_sink_check' and pg_get_constraintdef(oid) like '%apns%'"));
        var me = await t.As("reader");
        await Assert.ThrowsAsync<Npgsql.PostgresException>(async () =>
            await t.Db.Command("insert into push_devices (principal_id, token, environment, bundle_id) values (@p, 'ABCD', 'production', 'x.y')").With("p", me.Id).ExecuteNonQueryAsync(Ct));
        await Assert.ThrowsAsync<Npgsql.PostgresException>(async () =>
            await t.Db.Command("insert into push_devices (principal_id, token, environment, bundle_id) values (@p, @t, 'staging', 'x.y')").With("p", me.Id).With("t", Token('9')).ExecuteNonQueryAsync(Ct));
    }
}

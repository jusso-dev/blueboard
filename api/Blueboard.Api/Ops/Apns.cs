using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Contracts;
using Microsoft.Extensions.Logging;

namespace Blueboard.Api.Ops;

/// <summary>
/// One iOS push before it's addressed: the alert, how iOS groups and ranks it, and the `bb` data the app routes on.
/// Recipients are board handles; the notifier looks up their registered devices. Every string is already one plain line.
/// </summary>
public sealed record ApnsNotice(
    string Title, string Body, string ThreadId, string Category, string InterruptionLevel, string? CollapseId,
    string Event, Guid? ActionId, Guid? MessageId, Guid? ThreadRootId, string? Channel, string? IncidentGraphId, bool Test,
    IReadOnlyList<string> Recipients)
{
    public bool TimeSensitive => InterruptionLevel == "time-sensitive";
    /// <summary>apns-priority: 10 sends now; 5 lets iOS batch it for power (nothing urgent, nobody asked).</summary>
    public int Priority => TimeSensitive || Category is "BB_APPROVAL" or "BB_MESSAGE" or "BB_TEST" ? 10 : 5;
}

/// <summary>What APNs did with one push to one device.</summary>
public enum ApnsOutcome { Sent, DeadToken, Failed }

public sealed record ApnsResult(ApnsOutcome Outcome, string? Error = null);

/// <summary>
/// APNs pure parts: settings checks (never echoing a value), device tokens, the ES256 provider token, the payload, and
/// which responses mean a device token is dead. No I/O, so each is unit-tested directly.
/// </summary>
public static partial class Apns
{
    public const string ProductionHost = "api.push.apple.com";
    public const string SandboxHost = "api.sandbox.push.apple.com";
    /// <summary>Apple's limit for an alert payload is 4096 bytes.</summary>
    public const int MaxPayloadBytes = 4096;
    internal const int TitleMax = 120;
    internal const int BodyMax = 400;

    [GeneratedRegex(@"^[A-Z0-9]{10}$")] private static partial Regex AppleId();
    [GeneratedRegex(@"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")] private static partial Regex BundleId();
    [GeneratedRegex(@"^[A-Za-z]{1,64}$")] private static partial Regex Reason();

    /// <summary>The sink is set up when any APNS_* setting is present (so a half-done setup shows its problem).</summary>
    public static bool Configured(Settings s) =>
        s.ApnsTeamId is not null || s.ApnsKeyId is not null || s.ApnsBundleId is not null || s.ApnsAuthKey is not null || s.ApnsAuthKeyFile is not null;

    /// <summary>What stops the apns sink from sending, or null. Names the setting, never its value.</summary>
    public static string? Problem(Settings s)
    {
        if (s.ApnsTeamId is not { } team || !AppleId().IsMatch(team)) return "APNS_TEAM_ID must be the 10-character Apple Developer Team ID (A-Z, 0-9)";
        if (s.ApnsKeyId is not { } kid || !AppleId().IsMatch(kid)) return "APNS_KEY_ID must be the 10-character key ID of the APNs auth key (A-Z, 0-9)";
        if (!IsBundleId(s.ApnsBundleId)) return "APNS_BUNDLE_ID must be the iOS app's bundle identifier, for example com.example.blueboard";
        if (s.ApnsAuthKey is not { } pem)
            return s.ApnsAuthKeyFile is not null ? "APNS_AUTH_KEY_FILE could not be read" : "APNS_AUTH_KEY must be set to the contents of the APNs auth key (.p8)";
        using var key = ParseKey(pem);
        return key is null ? "APNS_AUTH_KEY must be an APNs auth key: the .p8 file's EC P-256 private key in PEM" : null;
    }

    public static bool IsBundleId(string? s) => s is { Length: <= 155 } && BundleId().IsMatch(s);

    /// <summary>
    /// The .p8 key as an EC P-256 private key, or null. App settings often carry the PEM with literal "\n" for line
    /// breaks; those are read as line breaks.
    /// </summary>
    public static ECDsa? ParseKey(string pem)
    {
        if (pem.Contains("\\n", StringComparison.Ordinal) && !pem.Contains('\n')) pem = pem.Replace("\\n", "\n");
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(pem);
            var p = key.ExportParameters(includePrivateParameters: true);
            if (p.D is { Length: 32 } && key.KeySize == 256 && p.Curve.IsNamed
                && (p.Curve.Oid.Value == "1.2.840.10045.3.1.7" || p.Curve.Oid.FriendlyName is "nistP256" or "ECDSA_P256" or "secp256r1"))
                return key;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException) { }
        key.Dispose();
        return null;
    }

    /// <summary>A device token as stored: lower-case hex, an even number of digits, 32 to 200 bytes. Null when it isn't one.</summary>
    public static string? NormalizeToken(string? token) =>
        token is { Length: >= 64 and <= 400 } t && t.Length % 2 == 0 && t.All(char.IsAsciiHexDigit) ? t.ToLowerInvariant() : null;

    /// <summary>The last 6 characters: all a log line, audit row or API response ever shows of a token.</summary>
    public static string Suffix(string token) => token.Length <= 6 ? token : token[^6..];

    /// <summary>
    /// The provider token: an ES256 JWT, header {alg, kid}, claims {iss: team id, iat}, signed with the auth key
    /// (IEEE P1363 r‖s, as JWS requires), base64url without padding.
    /// </summary>
    public static string ProviderToken(string teamId, string keyId, ECDsa key, DateTimeOffset now)
    {
        var header = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new { alg = "ES256", kid = keyId }));
        var claims = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new { iss = teamId, iat = now.ToUnixTimeSeconds() }));
        var input = $"{header}.{claims}";
        var signature = key.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{input}.{Base64Url.EncodeToString(signature)}";
    }

    /// <summary>A dead token: delete the device. 410 (no longer active), or 400 for a token that isn't (or is no longer) this app's.</summary>
    public static bool IsDeadToken(int status, string? reason) =>
        status == 410 || (status == 400 && reason is "BadDeviceToken" or "DeviceTokenNotForTopic" or "Unregistered");

    /// <summary>The reason from an APNs error body ({"reason":"BadDeviceToken"}), or null. Only a short word is believed.</summary>
    public static string? ReasonOf(string? body)
    {
        if (string.IsNullOrEmpty(body)) return null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("reason", out var r)
                   && r.ValueKind == JsonValueKind.String && r.GetString() is { } s && Reason().IsMatch(s) ? s : null;
        }
        catch (JsonException) { return null; }
    }

    // ── payload ──────────────────────────────────────────────────────────────────────────────────
    /// <summary>Non-ASCII stays as UTF-8 rather than \uXXXX, so the 4 KB budget goes on text. Control characters are still escaped.</summary>
    private static readonly JsonSerializerOptions PayloadOptions = new(Json.Options) { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>
    /// The APNs body the iOS app reads: aps (alert, sound, thread-id, category, interruption-level, relevance-score,
    /// mutable-content) and bb (event, the ids it opens, and the recipient's handle and principal id). The body is cut, on a character boundary, until it fits 4 KB.
    /// </summary>
    public static string PayloadJson(ApnsNotice n, string? recipient = null, Guid? recipientId = null)
    {
        var body = n.Body;
        while (true)
        {
            var json = JsonSerializer.Serialize(Payload(n, body, recipient, recipientId), PayloadOptions);
            if (Encoding.UTF8.GetByteCount(json) <= MaxPayloadBytes || body.Length == 0) return json;
            body = Cut(body, body.Length * 3 / 4);
        }
    }

    private static Dictionary<string, object?> Payload(ApnsNotice n, string body, string? recipient, Guid? recipientId) => new()
    {
        ["aps"] = new Dictionary<string, object?>
        {
            ["alert"] = new Dictionary<string, object?> { ["title"] = n.Title, ["body"] = body },
            ["sound"] = "default",
            ["thread-id"] = n.ThreadId,
            ["category"] = n.Category,
            ["interruption-level"] = n.InterruptionLevel,
            ["relevance-score"] = n.TimeSensitive ? 1.0 : 0.5,
            ["mutable-content"] = 1,
        },
        ["bb"] = new Dictionary<string, object?>
        {
            ["event"] = n.Event,
            ["action_id"] = n.ActionId,
            ["message_id"] = n.MessageId,
            ["thread_root_id"] = n.ThreadRootId,
            ["channel"] = n.Channel,
            ["incident_graph_id"] = n.IncidentGraphId,
            ["test"] = n.Test,
            // Who this push was built for. The app's notification extension shows the content only if that person is
            // the one signed in on the phone now: a token can change owner after APNs has accepted a push.
            ["to"] = recipient,
            // The recipient's principal id. A handle is unique only within one board; the id is unique across boards,
            // so a push from board A can't show to the same handle signed in to board B on this phone.
            ["to_id"] = recipientId,
        },
    };

    /// <summary>At most <paramref name="max"/> characters, never splitting a surrogate pair, with an ellipsis when cut.</summary>
    internal static string Cut(string s, int max)
    {
        if (s.Length <= max) return s;
        if (max < 2) return "";
        var cut = s[..(max - 1)];
        if (char.IsHighSurrogate(cut[^1])) cut = cut[..^1];
        return cut.TrimEnd() + "…";
    }

    internal static string Category(string evt) => evt switch
    {
        "action.pending_approval" or "action.second_approval_needed" or "action.reminder" => "BB_APPROVAL",
        "question" or "mention" or "reply" => "BB_MESSAGE",
        "verdict" or "finding" or "incident" or "action_result" => "BB_INCIDENT",
        "test" => "BB_TEST",
        // Other action.* events, and agent alerts (agent.*, sent with approval notices).
        _ => "BB_ACTION",
    };
}

/// <summary>
/// The provider token, shared by every ApnsClient in the process and reused for 50 minutes: Apple rejects a token older
/// than an hour and refuses refreshes more often than every 20 minutes (TooManyProviderTokenUpdates).
/// </summary>
public sealed class ApnsTokenCache(TimeProvider? time = null)
{
    public static readonly ApnsTokenCache Shared = new();
    public static readonly TimeSpan Reuse = TimeSpan.FromMinutes(50);
    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly Lock _gate = new();
    private (string Id, string Jwt, DateTimeOffset At)? _current;

    public string Get(string teamId, string keyId, string pem)
    {
        var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{teamId}\n{keyId}\n{pem}")));
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            if (_current is { } c && c.Id == id && now >= c.At && now - c.At < Reuse) return c.Jwt;
            using var key = Apns.ParseKey(pem) ?? throw new BoardException("APNS_AUTH_KEY must be an APNs auth key");
            var jwt = Apns.ProviderToken(teamId, keyId, key, now);
            _current = (id, jwt, now);
            return jwt;
        }
    }

    /// <summary>Drops a token Apple said has expired, so the next push signs a new one.</summary>
    public void Invalidate(string jwt)
    {
        lock (_gate) if (_current?.Jwt == jwt) _current = null;
    }
}

/// <summary>
/// Sends one push to one device over HTTP/2 to Apple (api.push.apple.com, or the sandbox for development builds).
/// Fixed Apple hosts, no redirects, a 10 second timeout; the error body is read only for its reason (at most 1 KB).
/// Never logs a token: callers log its last 6 characters.
/// </summary>
public sealed class ApnsClient(HttpClient http, Settings settings, ApnsTokenCache? tokens = null)
{
    private readonly ApnsTokenCache _tokens = tokens ?? ApnsTokenCache.Shared;

    public async Task<ApnsResult> SendAsync(string token, string environment, string payload, ApnsNotice n, CancellationToken ct)
    {
        var jwt = _tokens.Get(settings.ApnsTeamId!, settings.ApnsKeyId!, settings.ApnsAuthKey!);
        var host = environment == "development" ? Apns.SandboxHost : Apns.ProductionHost;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri($"https://{host}/3/device/{token}"))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new StringContent(payload, Encoding.UTF8, "application/json"),
        };
        req.Headers.TryAddWithoutValidation("authorization", $"bearer {jwt}");
        req.Headers.TryAddWithoutValidation("apns-topic", settings.ApnsBundleId);
        req.Headers.TryAddWithoutValidation("apns-push-type", "alert");
        req.Headers.TryAddWithoutValidation("apns-priority", n.Priority.ToString(System.Globalization.CultureInfo.InvariantCulture));
        req.Headers.TryAddWithoutValidation("apns-expiration", DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (n.CollapseId is { } collapse) req.Headers.TryAddWithoutValidation("apns-collapse-id", collapse);
        try
        {
            using var res = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (res.IsSuccessStatusCode) return new(ApnsOutcome.Sent);
            var status = (int)res.StatusCode;
            var reason = Apns.ReasonOf(await ReadCappedAsync(res, 1024, timeout.Token));
            if (Apns.IsDeadToken(status, reason)) return new(ApnsOutcome.DeadToken, reason ?? $"HTTP {status}");
            if (status == 403 && reason == "ExpiredProviderToken") _tokens.Invalidate(jwt);
            return new(ApnsOutcome.Failed, reason is null ? $"HTTP {status}" : $"HTTP {status} {reason}");
        }
        catch (HttpRequestException) { return new(ApnsOutcome.Failed, "connection failed"); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return new(ApnsOutcome.Failed, "timed out"); }
    }

    private static async Task<string> ReadCappedAsync(HttpResponseMessage res, int max, CancellationToken ct)
    {
        await using var stream = await res.Content.ReadAsStreamAsync(ct);
        var buf = new byte[max];
        var total = 0;
        int n;
        while (total < max && (n = await stream.ReadAsync(buf.AsMemory(total, max - total), ct)) > 0) total += n;
        return Encoding.UTF8.GetString(buf, 0, total);
    }
}

/// <summary>
/// Device tokens people register from the iOS app (POST/GET/DELETE /api/devices). People only. One row per token,
/// owned by whoever signed in on that phone last; at most <see cref="MaxPerPerson"/> per person (the oldest go).
/// Responses and audit rows carry only the token's last 6 characters.
/// </summary>
public sealed class PushDevices(Db db, Audit audit, Settings settings)
{
    public const int MaxPerPerson = 10;
    /// <summary>
    /// A device not seen for this long gets no pushes and is deleted on the next push to its owner. The app re-registers
    /// on every launch, so a phone that is signed out, whose session expired, or that was wiped stops being refreshed.
    /// </summary>
    public const int MaxAgeDays = 30;

    private static void RequireHuman(Principal p)
    {
        if (!p.IsHuman) throw BoardException.Forbidden("push devices are for people");
    }

    private static string? Text(string? s, int max) => Notifier.OneLine(s, max) is { Length: > 0 } t ? t : null;

    /// <summary>Registers (or refreshes) the caller's device. A token another person registered moves to the caller.</summary>
    public async Task<PushDevice> RegisterAsync(Principal p, PushDeviceInput input, CancellationToken ct = default)
    {
        RequireHuman(p);
        var token = Apns.NormalizeToken(input.Token) ?? throw new BoardException("token must be the APNs device token in hex (32 to 200 bytes)");
        var bundle = input.BundleId is { Length: > 0 } b ? b : settings.ApnsBundleId ?? throw new BoardException("bundle_id is required");
        if (!Apns.IsBundleId(bundle)) throw new BoardException("invalid bundle_id");
        if (settings.ApnsBundleId is { } configured && !string.Equals(bundle, configured, StringComparison.Ordinal))
            throw new BoardException("bundle_id is not this board's iOS app");

        PushDevice device;
        Guid? previous;
        string? previousHandle;
        await using (var conn = await db.OpenAsync(ct))
        await using (var tx = await conn.BeginTransactionAsync(ct))
        {
            // Serialize registrations per device token so concurrent first-time registrations by two people
            // always observe the committed owner displaced by ON CONFLICT under Read Committed isolation.
            await using (var lk = new Npgsql.NpgsqlCommand("select pg_advisory_xact_lock(7340031, hashtext(@t))", conn, tx).With("t", token))
                await lk.ExecuteNonQueryAsync(ct);
            await using (var cmd = new Npgsql.NpgsqlCommand("""
                with prev as (
                  select d.principal_id, p.handle from push_devices d join principals p on p.id = d.principal_id where d.token = @t
                )
                insert into push_devices (principal_id, token, environment, bundle_id, app_version, device_name) values (@p, @t, @e, @b, @v, @n)
                on conflict (token) do update set principal_id = excluded.principal_id, environment = excluded.environment, bundle_id = excluded.bundle_id,
                  app_version = excluded.app_version, device_name = excluded.device_name, last_seen_at = now(),
                  created_at = case when push_devices.principal_id = excluded.principal_id then push_devices.created_at else now() end
                returning environment, app_version, device_name, created_at, last_seen_at,
                          (select principal_id from prev) as previous,
                          (select handle from prev) as previous_handle
                """, conn, tx).With("p", p.Id).With("t", token).With("e", input.Environment).With("b", bundle)
                    .With("v", Text(input.AppVersion, 64)).With("n", Text(input.DeviceName, 100)))
            await using (var r = await cmd.ExecuteReaderAsync(ct))
            {
                await r.ReadAsync(ct);
                device = new PushDevice(Apns.Suffix(token), r.GetString(0), r.Get<string>("app_version"), r.Get<string>("device_name"),
                    r.GetFieldValue<DateTimeOffset>(3), r.GetFieldValue<DateTimeOffset>(4));
                previous = r.Get<Guid?>("previous");
                previousHandle = r.Get<string>("previous_handle");
            }

            await using (var trim = new Npgsql.NpgsqlCommand("""
                delete from push_devices where principal_id = @p
                  and id not in (select id from push_devices where principal_id = @p order by last_seen_at desc, id desc limit @max)
                """, conn, tx).With("p", p.Id).With("max", MaxPerPerson))
                await trim.ExecuteNonQueryAsync(ct);
            await tx.CommitAsync(ct);
        }

        // The app re-registers on every launch: only a new device (or one moving between people) is audited.
        if (previous != p.Id)
        {
            await audit.WriteAsync(p.Id, "push.device_registered", p.Handle,
                new { token_suffix = device.TokenSuffix, environment = device.Environment, reassigned = previous is not null }, ct);
            if (previous is not null && previousHandle is not null)
                await audit.WriteAsync(p.Id, "push.device_reassigned", previousHandle,
                    new { token_suffix = device.TokenSuffix, previous_owner = previousHandle, new_owner = p.Handle }, ct);
        }
        return device;
    }

    /// <summary>The caller's devices, most recently seen first. Never the full token.</summary>
    public async Task<IReadOnlyList<PushDevice>> ListAsync(Principal p, CancellationToken ct = default)
    {
        RequireHuman(p);
        var list = new List<PushDevice>();
        await using var cmd = db.Command("""
            select token, environment, app_version, device_name, created_at, last_seen_at from push_devices
            where principal_id = @p order by last_seen_at desc, id desc
            """).With("p", p.Id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new PushDevice(Apns.Suffix(r.GetString(0)), r.GetString(1), r.Get<string>("app_version"), r.Get<string>("device_name"),
                r.GetFieldValue<DateTimeOffset>(4), r.GetFieldValue<DateTimeOffset>(5)));
        return list;
    }

    /// <summary>Removes one of the caller's own devices (sign-out on the phone). Someone else's token is left alone.</summary>
    public async Task RemoveAsync(Principal p, string token, CancellationToken ct = default)
    {
        RequireHuman(p);
        var t = Apns.NormalizeToken(token) ?? throw new BoardException("invalid device token");
        await using var cmd = db.Command("delete from push_devices where token = @t and principal_id = @p").With("t", t).With("p", p.Id);
        if (await cmd.ExecuteNonQueryAsync(ct) > 0)
            await audit.WriteAsync(p.Id, "push.device_removed", p.Handle, new { token_suffix = Apns.Suffix(t) }, ct);
    }
}

/// <summary>The apns sink: per person, unlike the broadcast sinks. Each recipient's registered devices get the push.</summary>
public sealed partial class Notifier
{
    internal static ApnsNotice ApnsFor(Notice n)
    {
        var approval = n.Event is "action.pending_approval" or "action.second_approval_needed" or "action.reminder";
        var urgent = approval || n.Event is "action.failed" or "action.interrupted" or "action.revert_failed";
        var graph = n.IncidentGraphId is null ? null : OneLine(n.IncidentGraphId, 100);
        var thread = graph is not null ? $"incident-{graph}"
            : n.Event.StartsWith("action.", StringComparison.Ordinal) ? "approvals"
            : n.Event.StartsWith("agent.", StringComparison.Ordinal) ? "agents"
            : "test";
        return new ApnsNotice(PushTitle(Headline(n)), PushBody(Rows(n)), thread, Apns.Category(n.Event), urgent ? "time-sensitive" : "active",
            // Every request, reminder and second-approval notice for one action replaces the last on the phone.
            approval && !n.Test && n.ActionId is { } id ? id.ToString() : null,
            n.Event, n.ActionId, null, null, null, graph, n.Test, Handles(n.Recipients));
    }

    internal static ApnsNotice ApnsFor(MessageNotice n)
    {
        var high = NotificationRules.IsHighSeverity(n.IncidentSeverity);
        var urgent = n.Event switch
        {
            "verdict" => n.Classification == "truePositive",
            "finding" or "incident" => high,
            _ => false,
        };
        var graph = n.IncidentGraphId is null ? null : OneLine(n.IncidentGraphId, 100);
        var channel = OneLine(n.Channel, 64);
        return new ApnsNotice(PushTitle(Headline(n)), PushBody(Rows(n)), graph is not null ? $"incident-{graph}" : $"channel-{channel}",
            Apns.Category(n.Event), urgent ? "time-sensitive" : "active", null,
            n.Event, n.Action?.Id, n.MessageId, n.ThreadRootId, channel, graph, n.Test, Handles(n.Recipients));
    }

    /// <summary>The headline on one line, at most 120 characters, never ending on half a surrogate pair.</summary>
    private static string PushTitle(string headline)
    {
        var t = OneLine(headline, Apns.TitleMax);
        return t.Length > 0 && char.IsHighSurrogate(t[^1]) ? t[..^1] : t;
    }

    private static string[] Handles(IReadOnlyList<NotificationRecipient>? to) => (to ?? []).Select(r => r.Handle).Distinct().ToArray();

    /// <summary>The ntfy rows (never the justification) without "For": a push goes only to the person it's for.</summary>
    private static string PushBody(IEnumerable<(string Key, string Value)> rows) =>
        NtfyMessage(rows.Where(r => r.Key != "For"), Apns.BodyMax);

    private ApnsClient ApnsSender => apns ?? new ApnsClient(http, settings);

    /// <summary>
    /// Pushes to every registered device of the notice's recipients (enabled people only, this app's bundle id). No
    /// recipients or no devices: nothing to do. A dead token is deleted. Throws only when every device failed for
    /// another reason, so one stale phone doesn't mark the notice failed.
    /// </summary>
    private async Task<string> PushAsync(ApnsNotice n, CancellationToken ct)
    {
        if (Apns.Problem(settings) is { } problem) throw new BoardException(problem);
        if (n.Recipients.Count == 0) return "nobody to push to";
        var devices = new List<(string Token, string Environment, string Owner, Guid OwnerId)>();
        await using (var age = db.Command("""
            delete from push_devices d using principals p
            where p.id = d.principal_id and p.handle = any(@h) and d.last_seen_at < now() - make_interval(days => @days)
            """).With("h", n.Recipients.ToArray()).With("days", PushDevices.MaxAgeDays))
        {
            var aged = await age.ExecuteNonQueryAsync(ct);
            if (aged > 0) _log.LogInformation("apns: removed {Count} device(s) not seen for {Days} days", aged, PushDevices.MaxAgeDays);
        }
        await using (var cmd = db.Command("""
            select d.token, d.environment, p.handle, p.id from push_devices d join principals p on p.id = d.principal_id
            where p.handle = any(@h) and p.kind = 'human' and p.enabled and d.bundle_id = @b
            order by d.last_seen_at desc
            """).With("h", n.Recipients.ToArray()).With("b", settings.ApnsBundleId))
        await using (var r = await cmd.ExecuteReaderAsync(ct))
            while (await r.ReadAsync(ct)) devices.Add((r.GetString(0), r.GetString(1), r.GetString(2), r.GetGuid(3)));
        if (devices.Count == 0) return "no iOS devices registered";

        int failed = 0, dead = 0, skipped = 0;
        string? error = null;
        foreach (var (token, environment, owner, ownerId) in devices)
        {
            // Earlier sends await APNs, and a phone can change hands in the meantime: skip a device that no longer
            // belongs to the person this notice was looked up for. The phone also checks bb.to before showing it.
            if (!await StillOwnedAsync(token, ownerId, ct))
            {
                skipped++;
                continue;
            }
            // Built per device for the person who owns it now, so the phone can check it against who is signed in.
            var result = await ApnsSender.SendAsync(token, environment, Apns.PayloadJson(n, owner, ownerId), n, ct);
            if (result.Outcome == ApnsOutcome.DeadToken)
            {
                dead++;
                _log.LogInformation("apns: removing dead device token …{Suffix} ({Reason})", Apns.Suffix(token), result.Error);
                // Scope deletion to the owner and environment we actually sent to: if the phone changed hands or
                // re-registered in a different environment while APNs was in flight, never delete the new registration.
                await using var del = db.Command("delete from push_devices where token = @t and principal_id = @p and environment = @e")
                    .With("t", token).With("p", ownerId).With("e", environment);
                await del.ExecuteNonQueryAsync(CancellationToken.None);
            }
            else if (result.Outcome == ApnsOutcome.Failed)
            {
                failed++;
                error = result.Error;
                _log.LogWarning("apns: push to device …{Suffix} failed: {Error}", Apns.Suffix(token), result.Error);
            }
        }
        // Every device that could still take a push failed: the notice wasn't delivered. Only dead tokens: nothing to do.
        if (failed > 0 && failed + dead + skipped == devices.Count) throw new BoardException($"APNs: {error}");
        return $"sent to {devices.Count - failed - dead - skipped} of {devices.Count} device(s)"
            + (dead > 0 ? $", removed {dead} expired" : "") + (skipped > 0 ? $", skipped {skipped} that changed hands" : "");
    }

    /// Whether this token still belongs to this enabled person.
    private async Task<bool> StillOwnedAsync(string token, Guid ownerId, CancellationToken ct)
    {
        await using var cmd = db.Command("""
            select 1 from push_devices d join principals p on p.id = d.principal_id
            where d.token = @t and p.id = @id and p.kind = 'human' and p.enabled
            """).With("t", token).With("id", ownerId);
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }
}

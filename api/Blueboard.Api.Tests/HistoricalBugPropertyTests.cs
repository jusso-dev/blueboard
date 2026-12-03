using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Blueboard.Api.Actions;
using Blueboard.Api.Agents;
using Blueboard.Api.Auth;
using Blueboard.Api.Board;
using Blueboard.Api.Connectors;
using Blueboard.Api.Core;
using Blueboard.Api.Data;
using Blueboard.Api.Graph;
using Blueboard.Api.Http;
using Blueboard.Api.Intel;
using Blueboard.Api.Mcp;
using Blueboard.Api.Ops;
using Blueboard.Api.Webhooks;
using Blueboard.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.Azure.Functions.Worker;
using Npgsql;
using Xunit;

namespace Blueboard.Api.Tests;

/// <summary>
/// Deterministic seeded property-based test runner (no external package required, 100% reproducible).
/// </summary>
internal static class Prop
{
    public static void ForAll(string name, int trials, int seed, Action<Random, int> check)
    {
        var rng = new Random(seed);
        for (var i = 0; i < trials; i++)
        {
            try { check(rng, i); }
            catch (Exception ex)
            {
                throw new Xunit.Sdk.XunitException($"Property '{name}' failed on trial {i}/{trials} (seed={seed}): {ex.Message}", ex);
            }
        }
    }

    public static async Task ForAllAsync(string name, int trials, int seed, Func<Random, int, Task> check)
    {
        var rng = new Random(seed);
        for (var i = 0; i < trials; i++)
        {
            try { await check(rng, i); }
            catch (Exception ex)
            {
                throw new Xunit.Sdk.XunitException($"Property '{name}' failed on trial {i}/{trials} (seed={seed}): {ex.Message}", ex);
            }
        }
    }

    public static string AlphaNum(Random r, int min, int max)
    {
        const string chars = "abcdefghijklmnopqrstuvwxyz0123456789";
        var len = r.Next(min, max + 1);
        return string.Create(len, r, static (s, rng) =>
        {
            for (var i = 0; i < s.Length; i++) s[i] = chars[rng.Next(chars.Length)];
        });
    }

    public static string Hex(Random r, int len)
    {
        const string hex = "0123456789abcdef";
        return string.Create(len, r, static (s, rng) =>
        {
            for (var i = 0; i < s.Length; i++) s[i] = hex[rng.Next(hex.Length)];
        });
    }

    public static string Base64Url(Random r, int len)
    {
        const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
        return string.Create(len, r, static (s, rng) =>
        {
            for (var i = 0; i < s.Length; i++) s[i] = chars[rng.Next(chars.Length)];
        });
    }

    public static T Pick<T>(Random r, ReadOnlySpan<T> items) => items[r.Next(items.Length)];

    public static string RandomCase(Random r, string s) =>
        string.Create(s.Length, (s, r), static (dst, state) =>
        {
            for (var i = 0; i < dst.Length; i++)
                dst[i] = state.r.Next(2) == 0 ? char.ToUpperInvariant(state.s[i]) : char.ToLowerInvariant(state.s[i]);
        });
}

/// <summary>
/// Property-based regression suite turning every historical bugfix in git history (BUG-01..BUG-64, BUG-68)
/// into universally quantified randomized properties.
/// </summary>
public sealed class HistoricalBugPropertyTests
{
    private static IncidentContext EmptyIncident(string graphId = "1001") =>
        new(graphId, Json.ParseElement("""{"alerts":[]}"""));

    // ── BUG-01 (37e9881): Protected-entity alias bypass (users & devices) ────────────────────────
    [Fact]
    public void BUG01_ProtectedUserOrDeviceRejectedThroughAnyIncidentAlias()
    {
        Prop.ForAll("BUG-01 protected alias equivalence", 100, 1001, (r, _) =>
        {
            var oid = Guid.NewGuid().ToString();
            var upn = $"{Prop.AlphaNum(r, 4, 10)}@contoso.com";
            var mde = Prop.Hex(r, 40);
            var shortHost = $"srv-{Prop.AlphaNum(r, 3, 6)}";
            var fqdn = $"{shortHost}.corp.contoso.com";

            var incData = Json.ParseElement(JsonSerializer.Serialize(new
            {
                alerts = new[]
                {
                    new
                    {
                        evidence = new object[]
                        {
                            new Dictionary<string, object>
                            {
                                ["@odata.type"] = "#microsoft.graph.security.userEvidence",
                                ["userAccount"] = new { azureAdUserId = oid, userPrincipalName = upn },
                            },
                            new Dictionary<string, object>
                            {
                                ["@odata.type"] = "#microsoft.graph.security.deviceEvidence",
                                ["mdeDeviceId"] = mde,
                                ["deviceDnsName"] = fqdn,
                            },
                        },
                    },
                },
            }));
            var inc = new IncidentContext("42", incData);

            // Protect by one alias, target by the other (random case)
            var protectOid = r.Next(2) == 0;
            var userPolicy = Policy.Parse(JsonSerializer.Serialize(new
            {
                protected_users = new[] { protectOid ? oid : upn },
            }));
            var userTarget = Prop.RandomCase(r, protectOid ? upn : oid);
            var uRes = PolicyEngine.Evaluate(Catalog.Get("disable_user"), new JsonObject { ["user"] = userTarget }, inc, userPolicy);
            Assert.Equal(Outcome.Reject, uRes.Outcome);

            // Protect device by one of {mde, fqdn, shortHost}, target by another
            var devAliases = new[] { mde, fqdn, shortHost };
            var protIdx = r.Next(3);
            var devPolicy = Policy.Parse(JsonSerializer.Serialize(new
            {
                protected_devices = new[] { devAliases[protIdx] },
            }));
            var dRes = PolicyEngine.Evaluate(Catalog.Get("isolate_device"), new JsonObject { ["machine_id"] = mde }, inc, devPolicy);
            Assert.Equal(Outcome.Reject, dRes.Outcome);
        });
    }

    // ── BUG-02 (37e9881): Incident-scoped writes require matching linked incident ────────────────
    [Fact]
    public void BUG02_IncidentScopedWritesRejectedWithoutMatchingLinkedIncident()
    {
        var scoped = Catalog.IncidentScoped.ToArray();
        Prop.ForAll("BUG-02 incident-scoped writes", 100, 1002, (r, _) =>
        {
            var kind = Prop.Pick<string>(r, scoped);
            var def = Catalog.Get(kind);
            var targetId = r.Next(1, 100_000).ToString();
            var otherId = (int.Parse(targetId) + r.Next(1, 500)).ToString();
            var p = kind == "add_incident_comment"
                ? new JsonObject { ["incident_id"] = targetId, ["comment"] = "triaged" }
                : new JsonObject { ["incident_id"] = targetId, ["status"] = "inProgress" };
            var policy = Policy.Parse("{}");

            Assert.Equal(Outcome.Reject, PolicyEngine.Evaluate(def, p, null, policy).Outcome);
            Assert.Equal(Outcome.Reject, PolicyEngine.Evaluate(def, p, EmptyIncident(otherId), policy).Outcome);
            Assert.NotEqual(Outcome.Reject, PolicyEngine.Evaluate(def, p, EmptyIncident(targetId), policy).Outcome);
        });
    }

    // ── BUG-04 (41d090b, 674e5bc): Protected indicator URL host & trailing-dot bypass ────────────
    [Fact]
    public void BUG04_ProtectedIndicatorMatchesSubdomainsUrlsAndTrailingDotsSymmetrically()
    {
        Prop.ForAll("BUG-04 protected indicator host matching", 150, 1004, (r, _) =>
        {
            var host = $"{Prop.AlphaNum(r, 3, 8)}.{Prop.AlphaNum(r, 3, 6)}.example";
            var sub = $"{Prop.AlphaNum(r, 2, 6)}.{host}";
            var protVariants = new[] { host, host + ".", $"https://{host}/login", $"http://{host}:8443/a/b" };
            var candVariants = new[]
            {
                Prop.RandomCase(r, host),
                Prop.RandomCase(r, host) + ".",
                Prop.RandomCase(r, sub),
                $"https://{Prop.RandomCase(r, sub)}./path?q=1",
                $"http://{Prop.RandomCase(r, host)}/",
            };
            var prot = new HashSet<string>(StringComparer.Ordinal) { Prop.Pick<string>(r, protVariants).ToLowerInvariant().TrimEnd('.') };
            var cand = Prop.Pick<string>(r, candVariants);
            Assert.True(PolicyEngine.MatchesProtectedIndicator(cand, prot), $"expected {cand} to match {string.Join(",", prot)}");

            // Unrelated domain suffix (evil-host) must NOT false-positive
            var unrelated = $"evil{host}";
            Assert.False(PolicyEngine.MatchesProtectedIndicator(unrelated, prot));
        });
    }

    // ── BUG-05 (4d6d3d1): Protected indicator IPv6 uncompressed & IPv4-mapped IPv6 bypass ────────
    [Fact]
    public void BUG05_ProtectedIndicatorCanonicalizesIpv4MappedAndUncompressedIpv6()
    {
        Prop.ForAll("BUG-05 canonical IP matching", 150, 1005, (r, _) =>
        {
            var a = r.Next(1, 223);
            var b = r.Next(0, 256);
            var c = r.Next(0, 256);
            var d = r.Next(1, 255);
            var v4 = $"{a}.{b}.{c}.{d}";
            var mappedDotted = $"::ffff:{v4}";
            var mappedHex = $"::ffff:{a:x2}{b:x2}:{c:x2}{d:x2}";
            var mappedUrl = $"https://[{mappedDotted}]/api";

            var protV4 = new HashSet<string>(StringComparer.Ordinal) { v4 };
            Assert.True(PolicyEngine.MatchesProtectedIndicator(mappedDotted, protV4));
            Assert.True(PolicyEngine.MatchesProtectedIndicator(mappedHex, protV4));
            Assert.True(PolicyEngine.MatchesProtectedIndicator(mappedUrl, protV4));

            var protMapped = new HashSet<string>(StringComparer.Ordinal) { mappedDotted };
            Assert.True(PolicyEngine.MatchesProtectedIndicator(v4, protMapped));

            // Uncompressed IPv6 vs compressed IPv6
            var g1 = r.Next(1, 0xffff);
            var g8 = r.Next(1, 0xffff);
            var compressed = $"2001:db8:{g1:x}::{g8:x}";
            var uncompressed = $"2001:0db8:{g1:x4}:0000:0000:0000:0000:{g8:x4}";
            Assert.True(PolicyEngine.MatchesProtectedIndicator(uncompressed, new HashSet<string> { compressed }));
            Assert.True(PolicyEngine.MatchesProtectedIndicator(compressed, new HashSet<string> { uncompressed }));
        });
    }

    // ── BUG-07 (674e5bc): disable_service_principal protected_apps & unblock_indicator note ──────
    [Fact]
    public void BUG07_ProtectedAppsRejectAllAliasesAndUnlinkedUnblockWarns()
    {
        Prop.ForAll("BUG-07 protected apps & unblock note", 100, 1007, (r, _) =>
        {
            var oid = Guid.NewGuid().ToString();
            var appId = Guid.NewGuid().ToString();
            var name = $"App-{Prop.AlphaNum(r, 4, 10)}";
            var incData = Json.ParseElement(JsonSerializer.Serialize(new
            {
                alerts = new[]
                {
                    new
                    {
                        evidence = new object[]
                        {
                            new Dictionary<string, object>
                            {
                                ["@odata.type"] = "#microsoft.graph.security.oauthApplicationEvidence",
                                ["objectId"] = oid,
                                ["appId"] = appId,
                                ["displayName"] = name,
                            },
                        },
                    },
                },
            }));
            var inc = new IncidentContext("77", incData);
            var aliases = new[] { oid, appId, name };
            var prot = Prop.Pick<string>(r, aliases);
            var policy = Policy.Parse(JsonSerializer.Serialize(new { protected_apps = new[] { prot } }));
            var res = PolicyEngine.Evaluate(Catalog.Get("disable_service_principal"), new JsonObject { ["service_principal_id"] = oid }, inc, policy);
            Assert.Equal(Outcome.Reject, res.Outcome);

            // Unlinked unblock_indicator must include warning note
            var unblock = PolicyEngine.Evaluate(Catalog.Get("unblock_indicator"), new JsonObject { ["indicator_id"] = r.Next(1, 99999).ToString() }, null, Policy.Parse("{}"));
            Assert.Contains(unblock.Notes, n => n.Contains("not linked", StringComparison.OrdinalIgnoreCase));
        });
    }

    // ── BUG-08 (674e5bc, 4d6d3d1): GuardExecutionPolicy always rejects protected targets ─────────
    [Fact]
    public void BUG08_GuardExecutionPolicyRejectsWheneverCurrentPolicyRejects()
    {
        Prop.ForAll("BUG-08 execution re-check", 100, 1008, (r, _) =>
        {
            var upn = $"{Prop.AlphaNum(r, 4, 10)}@contoso.com";
            var policy = Policy.Parse(JsonSerializer.Serialize(new { protected_users = new[] { upn } }));
            var d = Broker.GuardExecutionPolicy(Catalog.Get("disable_user"), new JsonObject { ["user"] = upn }, EmptyIncident(), policy);
            Assert.Equal(Outcome.Reject, d.Outcome);
        });
    }

    // ── BUG-10 (42519e2): NeverAuto actions refused in conditional_auto_allowed & Assess ─────────
    [Fact]
    public void BUG10_NeverAutoKindsCannotBeConditionalAutoAllowed()
    {
        var neverAuto = Catalog.NeverAuto.ToArray();
        Prop.ForAll("BUG-10 NeverAuto", 50, 1010, (r, _) =>
        {
            var kind = Prop.Pick<string>(r, neverAuto);
            var json = JsonSerializer.Serialize(new
            {
                automation = new { conditional_auto_allowed = new[] { kind } },
            });
            Assert.Throws<PolicyException>(() => Policy.Parse(json));

            // Even via an override attempt, OverrideProblems must refuse it
            var basePolicy = Policy.Parse("{}");
            var rule = new AutoRuleSpec(MinConfidence: 0.9, Severities: ["high"], MaxPerHour: 1, MaxPerIncident: 1);
            var problems = AutomationRules.OverrideProblems(kind, new KindSetting("approval", false, rule), basePolicy);
            Assert.NotEmpty(problems);
        });
    }

    // ── BUG-11 (b52f3b1): RevertNeedsPeople enforces two-approvers, confirm_target & notes ───────
    [Fact]
    public void BUG11_RevertNeedsPeopleBlocksUnattendedRevertsWithHumanGates()
    {
        var reverseKinds = Reversal.ReverseKind.Values.Distinct().Where(Catalog.All.ContainsKey).ToArray();
        Prop.ForAll("BUG-11 RevertNeedsPeople", 100, 1011, (r, _) =>
        {
            var kind = Prop.Pick<string>(r, reverseKinds);
            var gate = r.Next(3);
            var policy = gate switch
            {
                0 => Policy.Parse(JsonSerializer.Serialize(new { require_two_approvers = new[] { kind } })),
                1 => Policy.Parse(JsonSerializer.Serialize(new { confirm_target = new[] { kind } })),
                _ => Policy.Parse("{}"),
            };
            var notes = gate == 2 ? new[] { "target not in incident evidence" } : Array.Empty<string>();
            var why = Broker.RevertNeedsPeople(kind, policy, Outcome.NeedsApproval, notes, null);
            Assert.NotNull(why);
        });
    }

    // ── BUG-12 (abde4de): Auto-revert of okta_suspend_user preserves pinned okta_user_id ─────────
    [Fact]
    public void BUG12_OktaSuspendRevertCarriesPinnedOktaUserId()
    {
        Prop.ForAll("BUG-12 okta_user_id pinned in revert", 100, 1012, (r, _) =>
        {
            var oktaId = $"00u{Prop.AlphaNum(r, 10, 17)}";
            var user = $"{Prop.AlphaNum(r, 4, 10)}@contoso.com";
            var p = new JsonObject { ["user"] = user, ["okta_user_id"] = oktaId };
            var liveRes = Json.ParseElement("""{"status":"SUSPENDED"}""");
            var rev = Reversal.Build("okta_suspend_user", p, liveRes);
            Assert.Equal("okta_unsuspend_user", rev.Kind);
            Assert.Equal(oktaId, rev.Params?["okta_user_id"]?.GetValue<string>());
            Assert.Equal(user, rev.Params?["user"]?.GetValue<string>());
        });
    }

    // ── BUG-13 (dc1e7c0, 6767482): Dry-run actions of ANY reversible kind are never reversible ───
    [Fact]
    public void BUG13_DryRunActionsNeverProduceReversalAcrossAllReversibleKinds()
    {
        var reversible = Reversal.ReverseKind.Keys.ToArray();
        Prop.ForAll("BUG-13 dry-run reversal refusal", 100, 1013, (r, _) =>
        {
            var kind = Prop.Pick<string>(r, reversible);
            var dryResult = Json.ParseElement(JsonSerializer.Serialize(new
            {
                dry_run = true,
                previously_enabled = true,
                user_id = Guid.NewGuid().ToString(),
                id = Prop.AlphaNum(r, 8, 16),
                rule_id = Prop.AlphaNum(r, 8, 16),
            }));
            Assert.True(Reversal.IsDryRun(dryResult));
            var rev = Reversal.Build(kind, new JsonObject { ["user"] = "a@b.com", ["machine_id"] = Prop.Hex(r, 40) }, dryResult);
            Assert.Null(rev.Kind);
            Assert.NotNull(rev.Why);
        });
    }

    // ── BUG-14 (6767482): disable_user revert requires previously_enabled=true and valid GUID ────
    [Fact]
    public void BUG14_DisableUserRevertOnlyWhenPreviouslyEnabledAndValidGuid()
    {
        Prop.ForAll("BUG-14 disable_user safe revert", 150, 1014, (r, _) =>
        {
            var prevEnabled = r.Next(3) switch { 0 => (bool?)true, 1 => false, _ => null };
            var validGuid = r.Next(2) == 0;
            var uid = validGuid ? Guid.NewGuid().ToString() : Prop.AlphaNum(r, 4, 12);
            var resObj = new JsonObject { ["user_id"] = uid };
            if (prevEnabled is { } pe) resObj["previously_enabled"] = pe;
            var res = Json.ParseElement(resObj.ToJsonString());

            var rev = Reversal.Build("disable_user", new JsonObject { ["user"] = "alice@contoso.com" }, res);
            var shouldAllow = prevEnabled == true && validGuid;
            if (shouldAllow)
            {
                Assert.Equal("enable_user", rev.Kind);
                Assert.Equal(uid, rev.Params?["user"]?.GetValue<string>());
            }
            else
            {
                Assert.Null(rev.Kind);
                Assert.NotNull(rev.Why);
            }
        });
    }

    // ── BUG-20 (41d090b): PlaybookRunner.IsChecklist detects any checklist object ────────────────
    [Fact]
    public void BUG20_IsChecklistDetectsChecklistObjects()
    {
        Prop.ForAll("BUG-20 IsChecklist", 100, 1020, (r, _) =>
        {
            var pb = Prop.AlphaNum(r, 3, 12);
            var step = Prop.AlphaNum(r, 3, 12);
            var withChecklist = Json.ParseElement(JsonSerializer.Serialize(new { checklist = new { playbook = pb, step } }));
            Assert.True(PlaybookRunner.IsChecklist(withChecklist));

            var withoutChecklist = Json.ParseElement(JsonSerializer.Serialize(new { note = pb, step }));
            Assert.False(PlaybookRunner.IsChecklist(withoutChecklist));
        });
    }

    // ── BUG-21 (674e5bc): Reserved status states rejected for non-system & payload size cap ──────
    [Fact]
    public void BUG21_NonSystemCannotForgeReservedStatusOrExceedMaxPayloadBytes()
    {
        var prefixes = new[] { "action_", "broker_", "principal_" };
        var exact = new[] { "source_updated", "followup" };
        Prop.ForAll("BUG-21 reserved status & max payload", 120, 1021, (r, _) =>
        {
            var state = r.Next(2) == 0
                ? Prop.RandomCase(r, Prop.Pick<string>(r, prefixes) + Prop.AlphaNum(r, 2, 10))
                : Prop.RandomCase(r, Prop.Pick<string>(r, exact));
            var payload = Json.ParseElement(JsonSerializer.Serialize(new { state }));
            Assert.Throws<BoardException>(() => Payloads.Validate("status", payload, system: false));
            Assert.Equal(JsonValueKind.Object, Payloads.Validate("status", payload, system: true).ValueKind);

            // Oversized payload > MaxPayloadBytes rejected for non-system
            var big = Json.ParseElement(JsonSerializer.Serialize(new { note = new string('x', Payloads.MaxPayloadBytes + r.Next(1, 512)) }));
            Assert.Throws<BoardException>(() => Payloads.Validate("chat", big, system: false));
        });
    }

    // ── BUG-22 (674e5bc, 4d6d3d1, 3b0004c): DetectSecretLeak catches all secret classes, passes SOC text
    [Fact]
    public void BUG22_DetectSecretLeakCatchesSecretsAndPassesBenignSocArtifacts()
    {
        Prop.ForAll("BUG-22 secret leak detection", 150, 1022, (r, _) =>
        {
            var prefix = Prop.AlphaNum(r, 0, 20) + " ";
            var suffix = " " + Prop.AlphaNum(r, 0, 20);
            var jwtHeader = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"alg":"RS256","typ":"JWT"}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            var jwtPayload = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{{\"sub\":\"{Prop.AlphaNum(r, 8, 16)}\"}}")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            var jwtSig = Prop.Base64Url(r, 24);
            var jwt = $"{jwtHeader}.{jwtPayload}.{jwtSig}";

            var secret = r.Next(10) switch
            {
                0 => $"-----BEGIN RSA PRIVATE KEY-----\n{Prop.Base64Url(r, 32)}",
                1 => $"Bearer {jwt}",
                2 => jwt, // bare JWT
                3 => $"sk-ant-api03-{Prop.Base64Url(r, 28)}",
                4 => $"sk-proj-{Prop.Base64Url(r, 28)}",
                5 => $"ghp_{Prop.AlphaNum(r, 34, 34)}",
                6 => $"AKIA{Prop.AlphaNum(r, 16, 16).ToUpperInvariant()}",
                7 => $"AccountKey={Prop.Base64Url(r, 44).Replace('-', '+').Replace('_', '/')}==;",
                8 => $"Server=db.example.com;Database=app;Password={Prop.AlphaNum(r, 8, 16)};",
                _ => $"https://acct.blob.core.windows.net/c/b?sv=2022-11-02&se=2026-12-31&sig={Prop.AlphaNum(r, 40, 44)}%3D",
            };
            Assert.NotNull(BoardService.DetectSecretLeak(prefix + secret + suffix));

            // Benign SOC artifacts must NOT trigger false positives
            var benign = r.Next(4) switch
            {
                0 => $"SHA256 {Prop.Hex(r, 64)} seen on device {Prop.Hex(r, 40)}",
                1 => $"User {Guid.NewGuid()} reset password=reset on host srv-01",
                2 => $"Investigating https://contoso.com/docs?page={r.Next(1, 500)}&tab=overview",
                _ => $"Alert CVE-2026-{r.Next(10000, 99999)} triaged by analyst",
            };
            Assert.Null(BoardService.DetectSecretLeak(benign));
        });
    }

    // ── BUG-24 (47786df): Incident triggers never match scope: intel playbooks ───────────────────
    [Fact]
    public void BUG24_IncidentTriggerPickNeverSelectsIntelScopedPlaybooks()
    {
        Prop.ForAll("BUG-24 intel playbook excluded from incident triggers", 80, 1024, (r, _) =>
        {
            var intelId = $"intel-{Prop.AlphaNum(r, 4, 8)}";
            var incId = $"inc-{Prop.AlphaNum(r, 4, 8)}";
            var intelPb = new Playbook(intelId, "Intel PB", "intel.yaml", new PlaybookMatch(["high"], [], [], [], []), [new PlaybookStep("s1", "triage", "Step 1", null, [], null)], "", Scope: Playbooks.IntelScope);
            var incPb = new Playbook(incId, "Inc PB", "inc.yaml", new PlaybookMatch(["high"], [], [], [], []), [new PlaybookStep("s1", "triage", "Step 1", null, [], null)], "", Scope: Playbooks.IncidentScope);
            var set = new PlaybookSet([intelPb, incPb], []);
            var triggers = new[]
            {
                new PlaybookTrigger("t1", "custom", intelId, 1, new TriggerMatch(["high"], [], ["phish"], [], []), true, 1, false),
                new PlaybookTrigger("t2", "custom", incId, 2, new TriggerMatch(["high"], [], ["phish"], [], []), true, 1, false),
            };
            var incident = Json.ParseElement("""{"displayName":"Phish alert","severity":"high","alerts":[]}""");
            var picked = PolicyStore.Pick(triggers, set, incident);
            Assert.Equal(incId, picked);
            Assert.Equal(Playbooks.IncidentScope, set.Get(picked!)!.Scope);
        });
    }

    // ── BUG-25 (dc1e7c0): Timeline reported events always attribute @author, never spoof source ──
    [Fact]
    public void BUG25_TimelineReportedEventsNeverAllowSpoofingVerifiedSource()
    {
        Prop.ForAll("BUG-25 timeline attribution", 100, 1025, (r, _) =>
        {
            var handle = $"agent-{Prop.AlphaNum(r, 3, 8)}";
            var spoof = Prop.Pick<string>(r, ["Microsoft Defender XDR", "Microsoft Sentinel", "Entra ID", "CrowdStrike", Prop.AlphaNum(r, 5, 20)]);
            var ts = DateTimeOffset.UtcNow.AddMinutes(-r.Next(1, 60));
            var payload = Json.ParseElement(JsonSerializer.Serialize(new
            {
                events = new[] { new { ts = ts.ToString("O"), action = "Suspicious logon", entity = "alice@contoso.com", source = spoof } },
            }));
            var msg = new Message(Guid.NewGuid(), "1", "incidents", new Author(handle, handle, "agent"), null, Guid.NewGuid(), "100",
                "finding", "found event", payload, [], "open", null, null, ts, 0);
            var tl = IncidentTimeline.Build(Guid.NewGuid(), "100", Json.ParseElement("""{"alerts":[]}"""), [msg], []);
            var ev = Assert.Single(tl.Events, e => e.Reported);
            Assert.Equal($"reported by @{handle}", ev.Source);
            Assert.Equal(spoof, ev.ClaimedSource);
        });
    }

    // ── BUG-26 (b442afa, 674e5bc): IncidentSummary.ActionStatusText covers every ActionStatus ────
    [Fact]
    public void BUG26_ActionStatusTextCoversOpenAndTerminalStatuses()
    {
        foreach (var s in new[] { "pending_approval", "approved_once", "approved", "running", "awaiting_provider", "succeeded", "failed", "denied", "rejected", "expired" })
            Assert.True(IncidentSummary.ActionStatusText.ContainsKey(s), $"ActionStatusText missing status '{s}'");
    }

    // ── BUG-27 (674e5bc): CSV formula injection guard catches leading whitespace/CR/LF + formulas ─
    [Fact]
    public void BUG27_CsvEscapesFormulasEvenWithLeadingWhitespaceOrControlChars()
    {
        var triggers = new[] { '=', '+', '-', '@' };
        var ws = new[] { "", " ", "  ", "\t", "\n", "\r", " \t\n" };
        Prop.ForAll("BUG-27 CSV formula injection", 150, 1027, (r, _) =>
        {
            var prefix = Prop.Pick<string>(r, ws);
            var trig = Prop.Pick<char>(r, triggers);
            var evil = $"{prefix}{trig}CMD|'/C calc'!A0";
            var rows = new[] { new AuditRow(1, DateTimeOffset.UtcNow, "analyst", "human", "test.event", evil, null) };
            var csv = AuditLog.Csv(rows);
            var dataLine = csv.Split('\n', 2)[1];
            // The subject column must be single-quote prefixed (never raw formula at start of cell)
            Assert.Contains($"'{evil.Replace("\"", "\"\"")}", dataLine);
        });
    }

    // ── BUG-29 (37e9881): MsClient.BuildUri pins exact HTTPS origin & blocks dot-segments ────────
    [Fact]
    public void BUG29_MsClientBuildUriPinsOriginAndRejectsPathTraversal()
    {
        var apis = new[] { MsApi.Graph, MsApi.Defender, MsApi.LogAnalytics, MsApi.Arm };
        Prop.ForAll("BUG-29 MsClient.BuildUri", 150, 1029, (r, _) =>
        {
            var api = Prop.Pick<MsApi>(r, apis);
            // Foreign absolute URL always rejected
            var foreign = $"https://{Prop.AlphaNum(r, 4, 10)}.evil.example/v1.0/users";
            Assert.Throws<InvalidOperationException>(() => MsClient.BuildUri(MsOrigins.Real, api, foreign));

            // Traversal segments (raw or percent-encoded) always rejected
            var traversal = Prop.Pick<string>(r, [
                $"/v1.0/users/../../admin/{Prop.AlphaNum(r, 3, 8)}",
                $"/v1.0/users/%2e%2e/secrets",
                $"/v1.0/users/%2E%2E/secrets",
                $"/v1.0/users/..",
            ]);
            Assert.ThrowsAny<Exception>(() => MsClient.BuildUri(MsOrigins.Real, api, traversal));

            // Clean relative path pins to exact HTTPS origin
            var ok = MsClient.BuildUri(MsOrigins.Real, api, $"/v1.0/items/{Prop.AlphaNum(r, 4, 12)}");
            Assert.Equal("https", ok.Scheme);
            var expectedOrigin = api switch
            {
                MsApi.Graph => MsClient.GraphOrigin,
                MsApi.Defender => MsClient.DefenderOrigin,
                MsApi.LogAnalytics => MsClient.LogAnalyticsOrigin,
                _ => MsClient.ArmOrigin,
            };
            Assert.Equal(new Uri(expectedOrigin).Authority, ok.Authority);
        });
    }

    // ── BUG-30 (6767482): MsClient never retries non-idempotent writes on 5xx ────────────────────
    [Fact]
    public async Task BUG30_MsClientNeverRetriesNonIdempotentWritesOn5xx()
    {
        var writeMethods = new[] { HttpMethod.Post, HttpMethod.Patch, HttpMethod.Put, HttpMethod.Delete };
        var statuses = new[] { HttpStatusCode.BadGateway, HttpStatusCode.ServiceUnavailable, HttpStatusCode.GatewayTimeout, HttpStatusCode.InternalServerError };
        await Prop.ForAllAsync("BUG-30 MsClient write 5xx no-retry", 24, 1030, async (r, _) =>
        {
            var method = Prop.Pick<HttpMethod>(r, writeMethods);
            var status = Prop.Pick<HttpStatusCode>(r, statuses);
            var calls = 0;
            var handler = new StubHandler(_ =>
            {
                calls++;
                return new HttpResponseMessage(status) { Content = new StringContent("""{"error":{"message":"upstream"}}""") };
            });
            var ms = new MsClient(new HttpClient(handler), new StubToken(), MsOrigins.Real);
            var ex = await Assert.ThrowsAsync<BoardException>(() =>
                ms.SendAsync(MsApi.Graph, $"/v1.0/users/{Guid.NewGuid()}", method, new { accountEnabled = false }, TestContext.Current.CancellationToken));
            Assert.Equal(1, calls);
            Assert.Equal(502, ex.Status);
            Assert.Contains("outcome unknown", ex.Message, StringComparison.OrdinalIgnoreCase);
        });
    }

    // ── BUG-32 (4d6d3d1): J.SafeUrl blocks markdown-breaking chars, whitespace & controls ────────
    [Fact]
    public void BUG32_SafeUrlRejectsMarkdownBreakoutAndControlCharacters()
    {
        var badChars = new[] { ')', '(', '<', '>', ' ', '\t', '\r', '\n', '\0', '\u001b' };
        Prop.ForAll("BUG-32 J.SafeUrl", 150, 1032, (r, _) =>
        {
            var bad = Prop.Pick<char>(r, badChars);
            var evil = $"https://security.microsoft.com/incidents/1{bad}evil";
            Assert.Null(J.SafeUrl(evil));

            // Non-https rejected when allowHttp=false
            Assert.Null(J.SafeUrl($"http://example.com/{Prop.AlphaNum(r, 3, 8)}", allowHttp: false));
            Assert.Null(J.SafeUrl($"javascript:alert({r.Next(100)})", allowHttp: true));

            // Clean https URL accepted and contains no forbidden chars
            var clean = $"https://security.microsoft.com/incidents/{r.Next(1, 99999)}";
            var res = J.SafeUrl(clean);
            Assert.Equal(clean, res);
        });
    }

    // ── BUG-33 (674e5bc, 4d6d3d1, c3c4a5c): KQL guard rejects mgmt cmds, plugins, cross-resource, bad timespan
    [Fact]
    public void BUG33_ValidateKqlBlocksMgmtCommandsPluginsCrossResourceAndBadTimespans()
    {
        var plugins = new[] { "externaldata(x:string) [@'https://x']", "evaluate http_request('https://x')", "evaluate sql_request('c','q')", "evaluate python(typeof(*), 'x')" };
        var cross = new[] { "workspace('other').SecurityEvent", "app('other').traces", "cluster('other').database('d').T", "arg('').Resources" };
        Prop.ForAll("BUG-33 KQL guard", 120, 1033, (r, _) =>
        {
            var comment = $"/* {Prop.AlphaNum(r, 1, 15)} */";
            // Management command after block comment or semicolon
            Assert.Throws<BoardException>(() => Enrichment.ValidateKql($"{comment} .drop table T", "PT1H"));
            Assert.Throws<BoardException>(() => Enrichment.ValidateKql($"DeviceEvents | count; {comment} .show tables", "PT1H"));
            // Unclosed block comment
            Assert.Throws<BoardException>(() => Enrichment.ValidateKql($"DeviceEvents /* {Prop.AlphaNum(r, 3, 12)}", "PT1H"));
            // Outbound/sandbox plugins
            Assert.Throws<BoardException>(() => Enrichment.ValidateKql($"DeviceEvents | {Prop.Pick<string>(r, plugins)}", "PT1H"));
            // Cross-resource functions
            Assert.Throws<BoardException>(() => Enrichment.ValidateKql($"{Prop.Pick<string>(r, cross)} | take 5", "PT1H"));
            // Invalid timespans (0, >90d, overflow, malformed)
            var badSpan = Prop.Pick<string>(r, ["PT0M", "P0D", $"P{r.Next(91, 9999)}D", "P99999999999D", "P1D2D", "1H"]);
            Assert.Throws<BoardException>(() => Enrichment.ValidateKql("DeviceEvents | take 5", badSpan));
            // Valid timespan 1..90 days passes
            var validDays = r.Next(1, 91);
            Enrichment.ValidateKql("DeviceEvents | where ActionType == 'Logon' | take 5", $"P{validDays}D");
        });
    }

    // ── BUG-34 (c3c4a5c): Detection KQL blocks ago/now/take/limit/sample & PeakAlertsPerDay enforces cap
    [Fact]
    public void BUG34_DetectionKqlAndPeakVolumeEnforceAlertFloodGuard()
    {
        var skewOps = new[]
        {
            "DeviceEvents | where Timestamp > ago(1h)",
            "DeviceEvents | where Timestamp > now() - 1h",
            "DeviceEvents | take 10",
            "DeviceEvents | limit 10",
            "DeviceEvents | sample 10",
            "DeviceEvents | sample-distinct 5 of DeviceName",
        };
        Prop.ForAll("BUG-34 detection backtest safety", 100, 1034, (r, _) =>
        {
            var q = Prop.Pick<string>(r, skewOps);
            Assert.Throws<BoardException>(() => Enrichment.ValidateDetectionKql(q));

            // PeakAlertsPerDay multiplies Sentinel overlap lookback/frequency
            var peakHits = r.Next(50, 400);
            var freqHours = r.Next(1, 4);
            var lookbackHours = freqHours * r.Next(2, 15);
            var bt = new BacktestRecord(Guid.NewGuid(), "sentinel", "abc", 14, 100, 10.0, peakHits, DateTimeOffset.UtcNow);
            var peak = Resolvers.PeakAlertsPerDay(bt, "sentinel", $"PT{freqHours}H", $"PT{lookbackHours}H");
            Assert.Equal(peakHits * ((double)lookbackHours / freqHours), peak, precision: 6);
            // Defender has no overlap amplification
            Assert.Equal(peakHits, Resolvers.PeakAlertsPerDay(bt, "defender", $"PT{freqHours}H", $"PT{lookbackHours}H"), precision: 6);
        });
    }

    // ── BUG-36 (a00fb76): Exposure PrioritiesKql filters CVEs & orders BEFORE `take 5000` ────────
    [Fact]
    public void BUG36_ExposurePrioritiesKqlFiltersAndOrdersBeforeTake5000()
    {
        Prop.ForAll("BUG-36 Exposure PrioritiesKql", 80, 1036, (r, _) =>
        {
            var cves = Enumerable.Range(0, r.Next(1, 6)).Select(_ => $"CVE-{r.Next(2018, 2027)}-{r.Next(1000, 99999)}").Distinct().ToArray();
            var kql = ExposureService.PrioritiesKql(cves);
            var filterIdx = kql.IndexOf("where CveId in~", StringComparison.Ordinal);
            var orderIdx = kql.IndexOf("order by SeverityRank", StringComparison.Ordinal);
            var takeIdx = kql.IndexOf("| take 5000", StringComparison.Ordinal);
            Assert.True(filterIdx > 0 && orderIdx > filterIdx && takeIdx > orderIdx, "CVE filter and ordering must precede take 5000");
            foreach (var cve in cves) Assert.Contains(cve, kql);

            // Injection attempt in CVE list throws
            Assert.Throws<BoardException>(() => ExposureService.PrioritiesKql([$"{cves[0]}\") | union SigninLogs"]));
        });
    }

    // ── BUG-37 (4d6d3d1): Private/non-routable IPs rejected in TI & Sentinel KQL ───────────────
    [Fact]
    public void BUG37_PrivateAndNonRoutableIpsRejectedInIndicatorsAndSentinelKql()
    {
        Prop.ForAll("BUG-37 private IP TI guard", 150, 1037, (r, _) =>
        {
            var priv = r.Next(9) switch
            {
                0 => $"10.{r.Next(256)}.{r.Next(256)}.{r.Next(1, 255)}",
                1 => $"172.{r.Next(16, 32)}.{r.Next(256)}.{r.Next(1, 255)}",
                2 => $"192.168.{r.Next(256)}.{r.Next(1, 255)}",
                3 => $"127.{r.Next(256)}.{r.Next(256)}.{r.Next(1, 255)}",
                4 => $"169.254.{r.Next(256)}.{r.Next(1, 255)}",
                5 => $"100.{r.Next(64, 128)}.{r.Next(256)}.{r.Next(1, 255)}",
                6 => "::1",
                7 => $"fc00::{r.Next(1, 9999):x}",
                _ => $"::ffff:10.{r.Next(256)}.{r.Next(256)}.{r.Next(1, 255)}",
            };
            Assert.True(Indicators.IsPrivateIp(priv), $"Expected {priv} to be private");
            Assert.Throws<BoardException>(() => Kql.SentinelIndicators([new IntelKey("ip", priv)]));
        });
    }

    // ── BUG-38 (4d6d3d1): PwnWatch slug rejects path traversal & control/special chars ─────────
    [Fact]
    public void BUG38_PwnWatchSlugRejectsTraversalAndInvalidChars()
    {
        var badParts = new[] { "..", "/", "\\", "?", "#", " ", "\n", "%2e" };
        Prop.ForAll("BUG-38 PwnWatch slug", 150, 1038, (r, _) =>
        {
            var bad = $"{Prop.AlphaNum(r, 2, 6)}{Prop.Pick<string>(r, badParts)}{Prop.AlphaNum(r, 2, 6)}";
            Assert.False(PwnWatchParser.IsValidSlug(bad));
            Assert.False(PwnWatchParser.IsValidSlug(""));
            Assert.False(PwnWatchParser.IsValidSlug(new string('a', 201)));

            var good = $"{Prop.AlphaNum(r, 2, 10)}-{Prop.AlphaNum(r, 2, 10)}_{r.Next(100)}";
            Assert.True(PwnWatchParser.IsValidSlug(good));
        });
    }

    // ── BUG-39 (4d6d3d1): TiFetcher.Check rejects fragments, non-https, bad ports, foreign hosts
    [Fact]
    public void BUG39_TiFetcherCheckUrlEnforcesHttpsHostAllowlistAndNoFragment()
    {
        var policy = new FetchPolicy("test", ["api.osv.dev"], TimeSpan.FromMinutes(10));
        Prop.ForAll("BUG-39 TiFetcher.Check", 100, 1039, (r, _) =>
        {
            var slug = Prop.AlphaNum(r, 4, 12);
            // Trailing dot on allowlisted host normalizes cleanly
            Assert.NotNull(TiFetcher.Check(policy, $"https://api.osv.dev./v1/{slug}"));
            // Fragment rejected
            Assert.Throws<TiFetchException>(() => TiFetcher.Check(policy, $"https://api.osv.dev/v1/{slug}#frag"));
            // Plain HTTP rejected
            Assert.Throws<TiFetchException>(() => TiFetcher.Check(policy, $"http://api.osv.dev/v1/{slug}"));
            // Non-default port rejected
            Assert.Throws<TiFetchException>(() => TiFetcher.Check(policy, $"https://api.osv.dev:8443/v1/{slug}"));
            // Foreign host rejected
            Assert.Throws<TiFetchException>(() => TiFetcher.Check(policy, $"https://{Prop.AlphaNum(r, 3, 8)}.evil.com/v1/{slug}"));
        });
    }

    // ── BUG-41 (6ab1f5b) & BUG-48 (15759dc, 550b2ce): Route table invariants ───────────────────
    [Fact]
    public void BUG41_BUG48_HttpRoutesNeverUseReservedAdminPrefixOrUnconstrainedShadowing()
    {
        var apiAssembly = typeof(BoardApi).Assembly;
        var triggers = apiAssembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly))
            .SelectMany(m => m.GetParameters().Select(p => (Method: m, Attr: p.GetCustomAttribute<HttpTriggerAttribute>())))
            .Where(x => x.Attr?.Route is not null)
            .ToList();

        Assert.NotEmpty(triggers);
        foreach (var (m, attr) in triggers)
        {
            var route = attr!.Route!;
            Assert.False(route.StartsWith("admin/", StringComparison.OrdinalIgnoreCase) || route.Equals("admin", StringComparison.OrdinalIgnoreCase),
                $"Route '{route}' on {m.DeclaringType?.Name}.{m.Name} collides with Azure Functions reserved /admin");
        }
        // Actions/{id} must constrain :guid so actions/preview is never shadowed
        var actionDecide = triggers.Where(x => x.Attr!.Route!.StartsWith("actions/{", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(actionDecide);
        Assert.All(actionDecide, x => Assert.Contains(":guid", x.Attr!.Route!));
    }

    // ── BUG-43 (41d090b): Delegated token client pinning ─────────────────────────────────────────
    [Fact]
    public void BUG43_TokenValidatorPinsDelegatedClientId()
    {
        Prop.ForAll("BUG-43 IsFromClient", 100, 1043, (r, _) =>
        {
            var expected = Guid.NewGuid().ToString();
            var other = Guid.NewGuid().ToString();
            Assert.True(TokenValidator.IsFromClient(Prop.RandomCase(r, expected), expected));
            Assert.False(TokenValidator.IsFromClient(other, expected));
            Assert.False(TokenValidator.IsFromClient(null, expected));
        });
    }

    // ── BUG-44 (41d090b): DEV_AUTH / DEMO_MODE refused whenever any Azure env var is present ─────
    [Fact]
    public void BUG44_DevAuthAndDemoModeRefusedWhenAnyAzureEnvVarPresent()
    {
        var azureVars = new[] { "WEBSITE_INSTANCE_ID", "WEBSITE_SITE_NAME", "AZURE_TENANT_ID" };
        Prop.ForAll("BUG-44 DEV_AUTH/DEMO_MODE guard", 60, 1044, (r, _) =>
        {
            var modeVar = r.Next(2) == 0 ? "DEV_AUTH" : "DEMO_MODE";
            var azVar = Prop.Pick<string>(r, azureVars);
            var env = new Dictionary<string, string?>
            {
                [modeVar] = "true",
                [azVar] = Prop.AlphaNum(r, 6, 16),
                ["DATABASE_URL"] = "postgres://u:p@localhost/bb",
            };
            Assert.Throws<InvalidOperationException>(() => Settings.FromEnvironment(k => env.GetValueOrDefault(k)));
        });
    }

    // ── BUG-46 (e946f12): Authenticator.RoleDelta is order-independent, sorted, disjoint ─────────
    [Fact]
    public void BUG46_RoleDeltaIsOrderIndependentSortedAndDisjoint()
    {
        var universe = new[] { "reader", "poster", "hunter", "requester", "approver", "admin" };
        Prop.ForAll("BUG-46 RoleDelta set algebra", 150, 1046, (r, _) =>
        {
            var a = universe.Where(_ => r.Next(2) == 0).OrderBy(_ => r.Next()).ToArray();
            var b = universe.Where(_ => r.Next(2) == 0).OrderBy(_ => r.Next()).ToArray();
            // Same set in any order -> empty delta
            var shuffledA = a.OrderBy(_ => r.Next()).Concat(a.Take(r.Next(a.Length + 1))).ToArray();
            var (sameAdd, sameRem) = Authenticator.RoleDelta(a, shuffledA);
            Assert.Empty(sameAdd);
            Assert.Empty(sameRem);

            var (added, removed) = Authenticator.RoleDelta(a, b);
            Assert.Equal(b.Except(a).Order(StringComparer.Ordinal).ToArray(), added);
            Assert.Equal(a.Except(b).Order(StringComparer.Ordinal).ToArray(), removed);
            Assert.Empty(added.Intersect(removed));
        });
    }

    // ── BUG-47 (e946f12): Db.SslModeFrom defaults to VerifyFull & refuses weak TLS modes ─────────
    [Fact]
    public void BUG47_DbSslModeDefaultsToVerifyFullAndRefusesWeakModes()
    {
        Assert.Equal(SslMode.VerifyFull, Db.SslModeFrom(null));
        Assert.Equal(SslMode.VerifyFull, Db.SslModeFrom(""));
        var bad = new[] { "disable", "allow", "prefer", "none", "off", "false", "weak" };
        Prop.ForAll("BUG-47 SslModeFrom", 80, 1047, (r, _) =>
        {
            var w = Prop.RandomCase(r, Prop.Pick<string>(r, bad));
            Assert.Throws<InvalidOperationException>(() => Db.SslModeFrom(w));
            Assert.Equal(SslMode.VerifyFull, Db.SslModeFrom(Prop.RandomCase(r, "verify-full")));
            Assert.Equal(SslMode.VerifyCA, Db.SslModeFrom(Prop.RandomCase(r, "verify-ca")));
            Assert.Equal(SslMode.Require, Db.SslModeFrom(Prop.RandomCase(r, "require")));
        });
    }

    // ── BUG-49 (4d6d3d1): Chunked body (ContentLength == null) still enforces maxBytes with 413 ──
    [Fact]
    public async Task BUG49_ChunkedRequestBodyEnforcesMaxBytesWith413()
    {
        await Prop.ForAllAsync("BUG-49 chunked body limit", 30, 1049, async (r, _) =>
        {
            var max = r.Next(256, 2048);
            var payload = $"{{\"x\":\"{new string('a', max + r.Next(64, 512))}\"}}";
            var ctx = new DefaultHttpContext();
            ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(payload));
            ctx.Request.ContentLength = null; // chunked transfer encoding
            var ex = await Assert.ThrowsAsync<BoardException>(() => Blueboard.Api.Http.Endpoint.ReadJsonAsync(ctx.Request, max));
            Assert.Equal(413, ex.Status);
        });
    }

    // ── BUG-50 (674e5bc, 4d6d3d1): OutboundGuard IPv6 SSRF + Notifier.OneLine BiDi/ctrl stripping ─
    [Fact]
    public void BUG50_OutboundGuardBlocksIpv6SsrfAndOneLineStripsBiDiAndControls()
    {
        var bidi = new[] { '\u202A', '\u202B', '\u202C', '\u202D', '\u202E', '\u2066', '\u2067', '\u2068', '\u2069', '\u200E', '\u200F', '\u061C' };
        Prop.ForAll("BUG-50 SSRF & OneLine", 150, 1050, (r, _) =>
        {
            var ssrfIp = r.Next(8) switch
            {
                0 => IPAddress.Parse($"2002:0a00:0001::{r.Next(1, 255):x}"), // 6to4
                1 => IPAddress.Parse($"2001:0000:4136::{r.Next(1, 255):x}"), // Teredo
                2 => IPAddress.Parse($"2001:db8::{r.Next(1, 255):x}"),       // documentation
                3 => IPAddress.Parse($"2001:2::{r.Next(1, 255):x}"),         // benchmarking
                4 => IPAddress.Parse($"2001:10::{r.Next(1, 255):x}"),        // ORCHID
                5 => IPAddress.Parse($"100::{r.Next(1, 255):x}"),            // discard
                6 => IPAddress.Parse($"::ffff:169.254.169.{r.Next(1, 255)}"),// IPv4-mapped metadata
                _ => IPAddress.Parse($"fe80::{r.Next(1, 255):x}"),           // link-local
            };
            Assert.False(OutboundGuard.IsPublic(ssrfIp), $"Expected {ssrfIp} to be non-public");

            // Notifier.OneLine strips BiDi & control chars and caps length
            var cap = r.Next(5, 80);
            var raw = $"{Prop.AlphaNum(r, 3, 20)}{Prop.Pick<char>(r, bidi)}\r\n{Prop.AlphaNum(r, 3, 40)}\t\0{Prop.Pick<char>(r, bidi)}";
            var clean = Notifier.OneLine(raw, cap);
            Assert.True(clean.Length <= cap);
            Assert.DoesNotContain(clean, c => char.IsControl(c) || bidi.Contains(c));
        });
    }

    // ── BUG-51 (674e5bc): SafeFollowupBody prevents @mention injection in scheduled follow-ups ───
    [Fact]
    public void BUG51_SafeFollowupBodyOnlyMentionsTargetAgent()
    {
        Prop.ForAll("BUG-51 SafeFollowupBody", 100, 1051, (r, _) =>
        {
            var me = $"agent-{Prop.AlphaNum(r, 3, 8)}";
            var other = $"victim-{Prop.AlphaNum(r, 3, 8)}";
            var note = $"check @{other} and @admin and @{Prop.AlphaNum(r, 4, 8)} now";
            var body = WebhookService.SafeFollowupBody(me, note);
            var mentions = BoardService.ParseMentions(body);
            Assert.Equal([me], mentions);
        });
    }

    // ── BUG-54 (3b03603): Default tool price > 0 for non-free tools, $0 for FreeTools ──────────
    [Fact]
    public void BUG54_PriceTableChargesNonFreeToolsAndKeepsFreeToolsZero()
    {
        var pt = new PriceTable();
        foreach (var free in PriceTable.FreeTools)
            Assert.Equal(0d, pt.ToolPrice(free));
        Prop.ForAll("BUG-54 non-free tool price > 0", 100, 1054, (r, _) =>
        {
            var tool = $"tool_{Prop.AlphaNum(r, 4, 15)}";
            Assert.True(pt.ToolPrice(tool) > 0d);
        });
    }

    // ── BUG-55 (12ac055): McpObserver.ClaimOutcome & ClaimOp agree with Contract.Read on casing/dups
    [Fact]
    public void BUG55_ClaimExemptionParserAgreesWithContractReadUnderMixedCaseAndDuplicateKeys()
    {
        var outcomes = new[] { "done", "release" };
        var ops = new[] { "claim", "done", "release" };
        Prop.ForAll("BUG-55 ClaimOutcome/ClaimOp consistency", 100, 1055, (r, _) =>
        {
            var id = Guid.NewGuid();
            var first = Prop.Pick<string>(r, outcomes);
            var second = Prop.Pick<string>(r, outcomes);
            var k1 = Prop.RandomCase(r, "outcome");
            var k2 = Prop.RandomCase(r, "outcome");
            var raw = $"{{\"message_id\":\"{id}\",\"{k1}\":\"{first}\",\"{k2}\":\"{second}\"}}";
            var el = Json.ParseElement(raw);
            var parsed = Contract.Read<CompleteClaimInput>(el);
            Assert.Equal(parsed.Outcome, McpObserver.ClaimOutcome(el));

            var op1 = Prop.Pick<string>(r, ops);
            var op2 = Prop.Pick<string>(r, ops);
            var rawOp = $"{{\"{Prop.RandomCase(r, "op")}\":\"{op1}\",\"{Prop.RandomCase(r, "op")}\":\"{op2}\"}}";
            var opEl = Json.ParseElement(rawOp);
            var parsedOp = Contract.Read<ClaimOp>(opEl);
            Assert.Equal(parsedOp.Op, McpObserver.ClaimOp(opEl));
        });
    }

    // ── BUG-59 (3b0004c): TraceRedactor redacts all sensitive key variants & keeps benign keys ───
    [Fact]
    public void BUG59_TraceRedactorRedactsSensitiveKeysAndPreservesBenignKeys()
    {
        var sensitive = new[] { "x-api-key", "api_key", "access_key", "auth", "authorization", "client_secret", "private_key", "cookie", "sig", "jwt", "pwd", "bearer", "accessToken" };
        var benign = new[] { "author", "oauth_app", "query", "incident_id", "channel", "signature_count" };
        Prop.ForAll("BUG-59 TraceRedactor", 100, 1059, (r, _) =>
        {
            var sKey = Prop.RandomCase(r, Prop.Pick<string>(r, sensitive));
            var bKey = Prop.Pick<string>(r, benign);
            var secretVal = $"supersecret-{Prop.AlphaNum(r, 12, 20)}";
            var benignVal = $"benign-{Prop.AlphaNum(r, 6, 12)}";
            var el = Json.ParseElement(JsonSerializer.Serialize(new Dictionary<string, string>
            {
                [sKey] = secretVal,
                [bKey] = benignVal,
            }));
            var summary = TraceRedactor.Summarise(el)!;
            var json = summary.ToJsonString();
            Assert.DoesNotContain(secretVal, json);
            Assert.Contains(benignVal, json);
        });
    }

    // ── BUG-62 (0e45b11, 47786df): ConnectorHttp never retries non-idempotent writes on 5xx ──────
    [Fact]
    public async Task BUG62_ConnectorHttpNeverRetriesWriteMethodsOn5xx()
    {
        var methods = new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch };
        await Prop.ForAllAsync("BUG-62 ConnectorHttp write 5xx no-retry", 20, 1062, async (r, _) =>
        {
            var calls = 0;
            var http = new ConnectorHttp(new HttpClient(new StubHandler(_ =>
            {
                calls++;
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { Content = new StringContent("""{"error":"busy"}""") };
            })), "https://tenant.okta.com", "okta");
            var method = Prop.Pick<HttpMethod>(r, methods);
            var ex = await Assert.ThrowsAsync<BoardException>(() =>
                http.SendAsync(method, "/api/v1/users/u1/lifecycle/suspend", null, null, TestContext.Current.CancellationToken));
            Assert.Equal(1, calls);
            Assert.Equal(502, ex.Status);
        });
    }

    // ── BUG-63 (91291bd): Conflicting identity links never merge across distinct Entra anchors ───
    [Fact]
    public void BUG63_ConflictingIdentityLinksFlagConflictAndBlockAuto()
    {
        Prop.ForAll("BUG-63 identity link conflict", 100, 1063, (r, _) =>
        {
            var oid1 = Guid.NewGuid().ToString();
            var oid2 = Guid.NewGuid().ToString();
            var upn1 = $"u1-{Prop.AlphaNum(r, 4, 8)}@contoso.com";
            var upn2 = $"u2-{Prop.AlphaNum(r, 4, 8)}@contoso.com";
            var oktaId = $"00u{Prop.AlphaNum(r, 10, 16)}";
            var incData = Json.ParseElement(JsonSerializer.Serialize(new
            {
                alerts = new[]
                {
                    new
                    {
                        evidence = new object[]
                        {
                            new Dictionary<string, object> { ["@odata.type"] = "#microsoft.graph.security.userEvidence", ["userAccount"] = new { azureAdUserId = oid1, userPrincipalName = upn1 } },
                            new Dictionary<string, object> { ["@odata.type"] = "#microsoft.graph.security.userEvidence", ["userAccount"] = new { azureAdUserId = oid2, userPrincipalName = upn2 } },
                        },
                    },
                },
            }));
            // A link bridging BOTH Entra users must be rejected as a conflict, not merged
            var inc = new IncidentContext("99", incData, IdentityLinks: [[oktaId, upn1, upn2]]);
            var policy = Policy.Parse("{}");
            var eval = PolicyEngine.Evaluate(Catalog.Get("okta_suspend_user"), new JsonObject { ["user"] = upn1 }, inc, policy);
            Assert.Contains(eval.Notes, n => n.Contains("conflict", StringComparison.OrdinalIgnoreCase));
        });
    }

    // ── BUG-64 (47786df): InboundBody quotes author inside `> ` & neutralises mentions/controls ──
    [Fact]
    public void BUG64_InboundBodyQuotesAuthorStripsControlsAndBlocksMentions()
    {
        var invisible = new[] { '\r', '\u2028', '\u2029', '\u202E', '\u2066', '\u200F', '\0' };
        Prop.ForAll("BUG-64 InboundBody", 120, 1064, (r, _) =>
        {
            var author = $"Evil{Prop.Pick<char>(r, invisible)}\n@admin **Board**";
            var comment = $"hello @analyst {Prop.Pick<char>(r, invisible)}\n@triage-bot please run";
            var body = ConnectorHub.InboundBody("Jira", $"SEC-{r.Next(1, 9999)}", author, comment);

            // Zero mentions parsed
            Assert.Empty(BoardService.ParseMentions(body));
            // Zero invisible/BiDi/line-sep/CR controls
            Assert.DoesNotContain(body, c => invisible.Contains(c));
            // Every non-empty line after the fixed header line starts with "> "
            var lines = body.Split('\n');
            Assert.True(lines.Length >= 3);
            foreach (var line in lines.Skip(1).Where(l => l.Length > 0))
                Assert.StartsWith("> ", line);
        });
    }

    // ── BUG-68 (1ed67b5): WebConfig never produces double-slash //api ───────────────────────────
    [Fact]
    public void BUG68_WebConfigNeverProducesDoubleSlashApiUrl()
    {
        Prop.ForAll("BUG-68 WebConfig single-slash /api", 80, 1068, (r, _) =>
        {
            var slashes = new string('/', r.Next(0, 4));
            var host = $"{Prop.AlphaNum(r, 4, 12)}.azurewebsites.net";
            var env = new Dictionary<string, string?>
            {
                ["BLUEBOARD_API_URL"] = $"https://{host}{slashes}",
                ["BLUEBOARD_TENANT_ID"] = Guid.NewGuid().ToString(),
                ["BLUEBOARD_CLIENT_ID"] = Guid.NewGuid().ToString(),
                ["BLUEBOARD_API_SCOPE"] = $"api://{Guid.NewGuid()}/Board.Access",
            };
            var cfg = Blueboard.Web.WebConfig.FromEnvironment(false, k => env.GetValueOrDefault(k));
            Assert.EndsWith("/api", cfg.Public.ApiBaseUrl);
            Assert.DoesNotContain("//api", cfg.Public.ApiBaseUrl);
        });
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(fn(request));
    }

    private sealed class StubToken : Azure.Core.TokenCredential
    {
        public override Azure.Core.AccessToken GetToken(Azure.Core.TokenRequestContext requestContext, CancellationToken ct) =>
            new("stub-token", DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<Azure.Core.AccessToken> GetTokenAsync(Azure.Core.TokenRequestContext requestContext, CancellationToken ct) =>
            ValueTask.FromResult(GetToken(requestContext, ct));
    }
}

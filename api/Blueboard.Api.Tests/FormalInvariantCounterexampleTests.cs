using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Blueboard.Api.Actions;
using Blueboard.Api.Agents;
using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Graph;
using Blueboard.Api.Http;
using Blueboard.Api.Intel;
using Blueboard.Contracts;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Blueboard.Api.Tests;

/// <summary>
/// Permanent security regression suite flipped from the 12 live counterexamples originally discovered
/// during formal invariant analysis (CEX-01..CEX-12). Every assertion now proves the counterexample
/// is blocked by the patched implementation.
/// </summary>
public sealed class FormalInvariantCounterexampleTests
{
    // CEX-01 (FIXED): KQL single-line comment `//` now stops at both `\n` and CR-only `\r`, and strips `\uFEFF`.
    [Fact]
    public void CEX01_KqlCrOnlyCommentNoLongerBypassesMgmtCrossResourceOrDetectionGuards()
    {
        Assert.Throws<BoardException>(() => Enrichment.ValidateKql("// ok\r.show tables", "PT1H"));
        Assert.Throws<BoardException>(() => Enrichment.ValidateKql("\uFEFF.show tables", "PT1H"));
        Assert.Throws<BoardException>(() => Enrichment.ValidateKql("// ok\rworkspace('other-tenant').SecurityEvent | take 5", "PT1H"));
        Assert.Throws<BoardException>(() => Enrichment.ValidateDetectionKql("// ok\rSecurityEvent | where TimeGenerated > ago(1m) | take 1"));
    }

    // CEX-02 (FIXED): Undated backtest queries (PeakHitsPerDay == 0 with TotalHits > 0) now conservatively
    // use TotalHits in PeakAlertsPerDay, closing the 336x Sentinel alert-flood bypass.
    [Fact]
    public void CEX02_UndatedBacktestQueryIsBlockedByPeakAlertFloodGuard()
    {
        var val = Json.ParseElement("\"u\"");
        var rows = Enumerable.Range(0, 14_000)
            .Select(_ => (IReadOnlyDictionary<string, JsonElement>)new Dictionary<string, JsonElement> { ["Account"] = val })
            .ToList();
        var stats = DetectionMath.Compute(rows, days: 30, entityColumns: [], now: DateTimeOffset.UtcNow);
        Assert.Equal(14_000, stats.UndatedHits);

        var bt = new BacktestRecord(Guid.NewGuid(), "sentinel", "sha", 30, stats.TotalHits, stats.EstAlertsPerDay, stats.PeakHitsPerDay, DateTimeOffset.UtcNow);
        var reportedPeak = Resolvers.PeakAlertsPerDay(bt, "sentinel", "PT1H", "P14D");
        Assert.Equal(14_000 * 336, reportedPeak);
        var facts = Resolvers.BacktestFacts(bt, "sentinel", "sha", DateTimeOffset.UtcNow, "PT1H", "P14D");
        Assert.NotNull(facts.Reject);
    }

    // CEX-03 (FIXED): Detection KQL now rejects `top`, `top-nested`, `top-hitters`, `row_number()`, `datetime()`, `rand()`.
    [Fact]
    public void CEX03_DetectionKqlRejectsTopRowNumberHardcodedDatetimeAndRand()
    {
        Assert.Throws<BoardException>(() => Enrichment.ValidateDetectionKql("SecurityEvent | top 500 by TimeGenerated"));
        Assert.Throws<BoardException>(() => Enrichment.ValidateDetectionKql("SecurityEvent | serialize | where row_number() <= 500"));
        Assert.Throws<BoardException>(() => Enrichment.ValidateDetectionKql("SecurityEvent | where TimeGenerated > datetime(2026-12-03T08:00:00Z)"));
        Assert.Throws<BoardException>(() => Enrichment.ValidateDetectionKql("SecurityEvent | where rand() < 0.001"));
    }

    // CEX-04 (FIXED): DetectSecretLeakJson walks decoded JSON strings and property names so `\uXXXX` escapes cannot hide secrets.
    [Fact]
    public void CEX04_JsonUnicodeEscapeNoLongerBypassesDetectSecretLeakJson()
    {
        const string escapedJson = """{"note":"\u0041KIAIOSFODNN7EXAMPLE"}""";
        var el = Json.ParseElement(escapedJson);
        Assert.NotNull(BoardService.DetectSecretLeakJson(el));

        const string escapedKey = """{"\u0041KIAIOSFODNN7EXAMPLE":"ok"}""";
        Assert.NotNull(BoardService.DetectSecretLeakJson(Json.ParseElement(escapedKey)));
    }

    // CEX-05 (FIXED): Trailing-dot and whitespace normalization is now symmetric in PolicyEngine.
    [Fact]
    public void CEX05_TrailingDotInUserUpnIsRejectedByProtectedUsersCheck()
    {
        var policy = Policy.Parse("""{"protected_users":["alice@contoso.com"]}""");
        var def = Catalog.Get("disable_user");
        var p = def.Validate(Json.ParseElement("""{"user":"alice@contoso.com."}"""));
        var decision = PolicyEngine.Evaluate(def, p, null, policy);
        Assert.Equal(Outcome.Reject, decision.Outcome);
    }

    // CEX-06 (FIXED): PolicyEngine.Link now computes transitive equivalence classes across shared Entra OIDs.
    [Fact]
    public void CEX06_TransitiveUserAliasingRejectsProtectedUpnAcrossSharedOid()
    {
        var oid = Guid.NewGuid().ToString();
        var incData = Json.ParseElement(JsonSerializer.Serialize(new
        {
            alerts = new[]
            {
                new
                {
                    evidence = new object[]
                    {
                        new Dictionary<string, object> { ["@odata.type"] = "#microsoft.graph.security.userEvidence", ["userAccount"] = new { azureAdUserId = oid, userPrincipalName = "ceo-old@contoso.com" } },
                        new Dictionary<string, object> { ["@odata.type"] = "#microsoft.graph.security.userEvidence", ["userAccount"] = new { azureAdUserId = oid, userPrincipalName = "ceo-new@contoso.com" } },
                    },
                },
            },
        }));
        var policy = Policy.Parse("""{"protected_users":["ceo-old@contoso.com"]}""");
        var decision = PolicyEngine.Evaluate(Catalog.Get("disable_user"), new JsonObject { ["user"] = "ceo-new@contoso.com" }, new IncidentContext("1", incData), policy);
        Assert.Equal(Outcome.Reject, decision.Outcome);
    }

    // CEX-07 (FIXED): WebhookSignature.Verify returns false cleanly on extreme or signed Unix timestamps (no 500 DoS).
    [Fact]
    public void CEX07_WebhookSignatureVerifyReturnsFalseOnExtremeUnixTimestamps()
    {
        Assert.False(WebhookSignature.Verify("secret", "999999999999999", "{}", "sha256=" + new string('0', 64)));
        Assert.False(WebhookSignature.Verify("secret", "-999999999999999", "{}", "sha256=" + new string('0', 64)));
        Assert.False(WebhookSignature.Verify("secret", " +1700000000 ", "{}", "sha256=" + new string('0', 64)));
    }

    // CEX-08 (FIXED): REST route labels lowercase non-ID segments and PriceTable compares tool keys case-insensitively.
    [Fact]
    public void CEX08_UppercaseRestPathMatchesCustomRoutePricingInPriceTable()
    {
        var pt = new PriceTable("""{"tools":{"rest:POST /api/hunt":5.00}}""");
        var normalLabel = Blueboard.Api.Http.Endpoint.RouteLabel("POST", new PathString("/api/hunt"));
        var upperLabel = Blueboard.Api.Http.Endpoint.RouteLabel("POST", new PathString("/API/HUNT"));
        Assert.Equal(normalLabel, upperLabel);
        Assert.Equal(5.00, pt.ToolPrice(normalLabel));
        Assert.Equal(5.00, pt.ToolPrice(upperLabel));
    }

    // CEX-09 (FIXED): IEEE-754 NaN is now rejected by AutomationPolicy.Validate, AutomationRules.Problems, and RuleLooser.
    [Fact]
    public void CEX09_DoubleNaNIsRejectedByAutomationMinConfidenceValidation()
    {
        var pol = new Policy { Automation = new AutomationPolicy { MinConfidenceFloor = double.NaN } };
        Assert.NotEmpty(pol.Automation.Validate(pol));

        var file = Policy.Parse("""{"automation":{"conditional_auto_allowed":["isolate_device"]}}""");
        var nanRule = new AutoRuleSpec(MinConfidence: double.NaN, Severities: ["high"], MaxPerHour: 1, MaxPerIncident: 1, RevertAfterMinutes: 60);
        Assert.NotEmpty(AutomationRules.Problems("isolate_device", nanRule, file));

        var validRule = new AutoRuleSpec(MinConfidence: 0.9, Severities: ["high"], MaxPerHour: 1, MaxPerIncident: 1, RevertAfterMinutes: 60);
        Assert.True(AutomationRules.RuleLooser(validRule, nanRule));
    }

    // CEX-10 (FIXED): Payloads.IsReservedStatusState now blocks all board-emitted status state prefixes.
    [Fact]
    public void CEX10_NonSystemParticipantCannotPostSpoofedBoardStatusStates()
    {
        foreach (var spoofed in new[] { "automation_paused", "agent_budget_exceeded", "policy_change_approved", "revert_kept", "revert_failed", "agent_risk_alert", "playbook_started", "ti_playbook_started" })
        {
            var payload = Json.ParseElement(JsonSerializer.Serialize(new { state = spoofed }));
            Assert.Throws<BoardException>(() => Payloads.Validate("status", payload, system: false));
            Assert.Equal(JsonValueKind.Object, Payloads.Validate("status", payload, system: true).ValueKind);
        }
    }

    // CEX-11 (FIXED): IncidentSummary.ActionStatusText now includes `awaiting_provider`.
    [Fact]
    public void CEX11_ActionStatusTextIncludesAwaitingProviderStatus()
    {
        Assert.True(IncidentSummary.ActionStatusText.ContainsKey("awaiting_provider"));
    }

    // CEX-12 (FIXED): MsClient.SendAsync handles string `"error"` payloads cleanly with BoardException(502).
    [Fact]
    public async Task CEX12_MsClientHandlesStringUpstreamErrorWithBoardException502()
    {
        var handler = new StringErrorHandler();
        var ms = new MsClient(new HttpClient(handler), new DummyToken(), MsOrigins.Real);
        var ex = await Assert.ThrowsAsync<BoardException>(() =>
            ms.SendAsync(MsApi.Graph, "/v1.0/users/00000000-0000-0000-0000-000000000000", HttpMethod.Patch, new { accountEnabled = false }, TestContext.Current.CancellationToken));
        Assert.Equal(502, ex.Status);
        Assert.Contains("upstream gateway timeout", ex.Message);
        Assert.Contains("outcome unknown", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class StringErrorHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadGateway) { Content = new StringContent("""{"error":"upstream gateway timeout"}""") });
    }

    private sealed class DummyToken : Azure.Core.TokenCredential
    {
        public override Azure.Core.AccessToken GetToken(Azure.Core.TokenRequestContext requestContext, CancellationToken ct) =>
            new("tok", DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<Azure.Core.AccessToken> GetTokenAsync(Azure.Core.TokenRequestContext requestContext, CancellationToken ct) =>
            ValueTask.FromResult(GetToken(requestContext, ct));
    }
}

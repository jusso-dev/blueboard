using Blueboard.Contracts;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Blueboard.Api.Core;
using Blueboard.Api.Graph;

namespace Blueboard.Api.Actions;

/// <summary>
/// policy.json. Conservative defaults: every destructive action needs a person, protected assets are untouchable.
/// Parsing is strict: an unknown key (a typo such as <c>auto_aprove</c>) or an unknown action kind fails start-up
/// instead of being silently dropped. See docs/POLICY.md.
/// </summary>
public sealed record Policy
{
    public const int CurrentVersion = 1;

    public int Version { get; init; } = CurrentVersion;
    public string[] AutoApprove { get; init; } = ["run_av_scan", "collect_investigation_package", "add_incident_comment"];
    public string[] Disabled { get; init; } = [];
    public string[] ProtectedUsers { get; init; } = [];
    public string[] ProtectedDevices { get; init; } = [];
    public string[] ProtectedIndicators { get; init; } = [];
    public string[] ProtectedApps { get; init; } = [];
    public bool RequireTargetInIncident { get; init; } = true;
    /// <summary>Kinds that need two different human approvers. The first approval moves the action to approved_once.</summary>
    public string[] RequireTwoApprovers { get; init; } = [];
    /// <summary>Kinds whose approver must type the target back (a device name, UPN or indicator) to stop click-through approvals.</summary>
    public string[] ConfirmTarget { get; init; } = [];
    /// <summary>
    /// Kinds an agent may file on a human approver's instruction (request_action on_behalf_of = their board message):
    /// the instruction counts as that person's approval. Never kinds in require_two_approvers; kinds also in
    /// confirm_target are refused at request time (a person has to type the target).
    /// </summary>
    public string[] ActOnInstruction { get; init; } = [];
    /// <summary>A pending request older than this can't be approved; the recovery timer marks it expired.</summary>
    public double ExpiryHours { get; init; } = 4;
    public Dictionary<string, double> ExpiryHoursByKind { get; init; } = [];
    public Limits Limits { get; init; } = new();
    /// <summary>Ceiling for conditional automation of destructive kinds (docs/POLICY.md). Empty by default: nothing destructive runs on its own.</summary>
    public AutomationPolicy Automation { get; init; } = new();

    private readonly IReadOnlyDictionary<string, ActiveRule>? _rules;
    /// <summary>
    /// Conditional rules in force, by kind. For a policy read from a file: the file's rules that fit its ceiling
    /// (computed on each read, so a <c>with</c> copy never carries a stale set). For the effective policy
    /// (<see cref="AutomationRules.Merge"/>): file ∩ admin overrides, set explicitly. Not a policy key.
    /// </summary>
    [JsonIgnore]
    public IReadOnlyDictionary<string, ActiveRule> ActiveRules
    {
        get => _rules ?? (Automation.Rules.Count == 0 ? NoRules : Catalog.All.Keys
            .Select(k => (k, r: AutomationRules.Effective(k, this, null).Rule))
            .Where(x => x.r is not null).ToDictionary(x => x.k, x => new ActiveRule($"{x.k}@file", x.r!)));
        init => _rules = value;
    }
    private static readonly IReadOnlyDictionary<string, ActiveRule> NoRules = new Dictionary<string, ActiveRule>();
    /// <summary>Set while an admin has paused automation: every automatic decision becomes a request for approval. Not a policy key.</summary>
    [JsonIgnore] public AutomationPause? Pause { get; init; }
    /// <summary>The policy.json this effective policy was built from (the ceiling for overrides). Not a policy key.</summary>
    [JsonIgnore] public Policy? FileCeiling { get; init; }
    /// <summary>
    /// protected_users entries that are Entra object ids, resolved to their UPN through Graph (ProtectedUserResolver), so a
    /// protected person listed by object id is matched on Okta kinds and outside the evidence too. Not a policy key.
    /// </summary>
    [JsonIgnore] public IReadOnlyDictionary<string, string> ResolvedProtectedUsers { get; init; } = new Dictionary<string, string>();
    /// <summary>protected_users object ids the board could not resolve to a UPN just now. Not a policy key.</summary>
    [JsonIgnore] public IReadOnlyList<string> UnresolvedProtectedUsers { get; init; } = [];

    public TimeSpan ExpiryFor(string kind) => TimeSpan.FromHours(ExpiryHoursByKind.TryGetValue(kind, out var h) ? h : ExpiryHours);
    public int ApprovalsFor(string kind) => RequireTwoApprovers.Contains(kind) ? 2 : 1;
    public bool ConfirmsTarget(string kind) => ConfirmTarget.Contains(kind);

    private static readonly JsonSerializerOptions Strict = new(Json.Options) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };

    /// <summary>Loads BLUEBOARD_POLICY_FILE. No file configured means the built-in defaults; a configured file that is missing or invalid throws.</summary>
    /// <summary>Where this policy was loaded from (setup page), or null for the built-in default. Not a policy key.</summary>
    [JsonIgnore] public string? Source { get; init; }
    /// <summary>Always false: a configured policy that is missing stops start-up (kept for the setup page's wording).</summary>
    [JsonIgnore] public bool Missing => false;

    public static Policy Load(Settings settings) =>
        settings.PolicyFile is { } path ? LoadFile(path) with { Source = settings.PolicySource ?? path }
        : settings.PolicyJson is { } json ? Parse(json, settings.PolicySource ?? "BLUEBOARD_POLICY_JSON") with { Source = settings.PolicySource ?? "app setting BLUEBOARD_POLICY_JSON" }
        : new Policy();

    public static Policy LoadFile(string path)
    {
        if (!File.Exists(path)) throw new PolicyException($"policy file {path} not found");
        return Parse(File.ReadAllText(path), path);
    }

    public static Policy Parse(string json, string source = "policy")
    {
        Policy policy;
        try
        {
            policy = JsonSerializer.Deserialize<Policy>(json, Strict) ?? throw new PolicyException($"{source}: empty policy");
        }
        catch (JsonException ex)
        {
            var at = ex.Path is { Length: > 2 } path ? path[2..] : "the top level";
            throw new PolicyException(ex.Message.Contains("could not be mapped")
                ? $"{source}: unknown key {at} (check the spelling; see docs/POLICY.md for every key)"
                : $"{source}: invalid value at {at}: {ex.Message.Split(" Path:")[0]}");
        }
        var errors = policy.Validate();
        if (errors.Count > 0) throw new PolicyException($"{source}: " + string.Join("; ", errors));
        return policy;
    }

    /// <summary>Errors that make a policy unusable (as opposed to warnings, see PolicyReport).</summary>
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (Version != CurrentVersion) errors.Add($"version must be {CurrentVersion} (got {Version})");
        foreach (var (key, kinds) in new[] { ("auto_approve", AutoApprove), ("disabled", Disabled), ("require_two_approvers", RequireTwoApprovers), ("confirm_target", ConfirmTarget), ("act_on_instruction", ActOnInstruction) })
            foreach (var k in kinds.Where(k => !Catalog.All.ContainsKey(k)))
                errors.Add($"{key}: unknown action kind {k}");
        // One person's chat message can't stand in for two people's approvals.
        foreach (var k in ActOnInstruction.Where(RequireTwoApprovers.Contains))
            errors.Add($"act_on_instruction: {k} is in require_two_approvers, which needs two approvers, so a single person's instruction can't approve it");
        foreach (var k in ExpiryHoursByKind.Keys.Where(k => !Catalog.All.ContainsKey(k)))
            errors.Add($"expiry_hours_by_kind: unknown action kind {k}");
        foreach (var (k, h) in ExpiryHoursByKind.Append(new("default", ExpiryHours)))
            if (h is not (> 0 and <= 720)) errors.Add($"expiry hours for {k} must be more than 0 and at most 720");
        // A mistyped entry would otherwise protect little or nothing without anyone noticing.
        foreach (var e in ProtectedIndicators.Where(e => !string.IsNullOrWhiteSpace(e)))
            if (PolicyEngine.IsMalformedRange(e))
                errors.Add($"protected_indicators: {e} is not a valid address range (write it like 203.0.113.0/24 or 2001:db8::/32; for a host with a port and path, write the whole URL)");
            else if (PolicyEngine.ProtectsNothing(e))
                errors.Add($"protected_indicators: {e} is not a domain, address, range or URL, so it would protect nothing (for a domain and its subdomains write contoso.com)");
        errors.AddRange(Limits.Validate());
        errors.AddRange(Automation.Validate(this));
        return errors;
    }
}

public sealed class PolicyException(string message) : Exception(message);

/// <summary>One token bucket: up to <c>Capacity</c> calls, refilled evenly over <c>PerSeconds</c>.</summary>
public sealed record RateLimit
{
    public int Capacity { get; init; }
    public int PerSeconds { get; init; }
    public RateLimit() { }
    public RateLimit(int capacity, int perSeconds) => (Capacity, PerSeconds) = (capacity, perSeconds);
    public double RefillPerSecond => (double)Capacity / PerSeconds;
    public override string ToString() => $"{Capacity} per {(PerSeconds % 60 == 0 ? $"{PerSeconds / 60} min" : $"{PerSeconds} s")}";
}

/// <summary>Per-principal limits for one kind of principal. Unset buckets fall back to that kind's defaults.</summary>
public sealed record LimitSet
{
    public RateLimit? Post { get; init; }
    public RateLimit? Hunt { get; init; }
    public RateLimit? Lookup { get; init; }
    public RateLimit? ActionRequest { get; init; }
    public RateLimit? Claim { get; init; }
}

/// <summary>Rate limits (issue #5). Agents get tighter defaults than people; the board's system principal is never limited.</summary>
public sealed record Limits
{
    public static readonly string[] Buckets = ["post", "hunt", "lookup", "action_request", "claim"];

    private static readonly LimitSet AgentDefaults = new()
    {
        Post = new(60, 60), Hunt = new(10, 60), Lookup = new(30, 60), ActionRequest = new(5, 600), Claim = new(60, 60),
    };
    private static readonly LimitSet HumanDefaults = new()
    {
        Post = new(120, 60), Hunt = new(30, 60), Lookup = new(120, 60), ActionRequest = new(30, 600), Claim = new(120, 60),
    };

    public LimitSet Agent { get; init; } = new();
    public LimitSet Human { get; init; } = new();
    /// <summary>Most actions waiting for approval (pending or 1 of 2) on one incident.</summary>
    public int PendingActionsPerIncident { get; init; } = 10;

    public RateLimit For(string principalKind, string bucket)
    {
        var (set, defaults) = principalKind == "human" ? (Human, HumanDefaults) : (Agent, AgentDefaults);
        return Pick(set, bucket) ?? Pick(defaults, bucket)!;
    }

    private static RateLimit? Pick(LimitSet s, string bucket) => bucket switch
    {
        "post" => s.Post, "hunt" => s.Hunt, "lookup" => s.Lookup, "action_request" => s.ActionRequest, "claim" => s.Claim,
        _ => throw new ArgumentOutOfRangeException(nameof(bucket), bucket, "unknown rate limit bucket"),
    };

    public IEnumerable<string> Validate()
    {
        if (PendingActionsPerIncident is < 1 or > 1000) yield return "limits.pending_actions_per_incident must be 1–1000";
        foreach (var (kind, set) in new[] { ("agent", Agent), ("human", Human) })
            foreach (var b in Buckets)
                if (Pick(set, b) is { } l && (l.Capacity is < 1 or > 100_000 || l.PerSeconds is < 1 or > 86_400))
                    yield return $"limits.{kind}.{b}: capacity must be 1–100000 and per_seconds 1–86400";
    }
}

public enum Outcome { Reject, NeedsApproval, Auto }
/// <param name="AutoRule">Set when a destructive kind runs on its own under a conditional automation rule (its id).</param>
public sealed record PolicyDecision(Outcome Outcome, IReadOnlyList<string> Notes, string? AutoRule = null);
/// <param name="MaliciousIocs">"kind:value" (normalised) of every indicator marked malicious in an ioc message on the incident.</param>
/// <param name="IdentityLinks">
/// Outside-IdP identities (Okta) that share a name with someone in the evidence or the request: each is every name one
/// outside user is known by (id, login, emails). PolicyEngine links them to the Entra aliases (UPN ↔ object id).
/// </param>
public sealed record IncidentContext(string GraphId, JsonElement Data, IReadOnlySet<string>? MaliciousIocs = null,
    IReadOnlyList<IReadOnlyList<string>>? IdentityLinks = null);

/// <summary>
/// What the board would do with a request, before anything is written. The broker's request path, the preview
/// endpoint and the policy simulator all build this the same way (<see cref="PolicyEngine.Assess"/>).
/// </summary>
public sealed record Assessment(string Kind, string Title, bool Destructive, Outcome Outcome, string Status, int ApprovalsRequired,
    bool ConfirmTarget, double ExpiresInHours, IReadOnlyList<string> Notes, string Summary, string Describe,
    string? AutoRule = null, int? RevertAfterMinutes = null);

public static class PolicyEngine
{
    /// <summary>Policy decision plus everything that follows from it (status, approvals, expiry). One code path for request, preview and simulate.</summary>
    /// <param name="automationFacts">Verdicts and auto-run counts for conditional rules (WS1); null when the kind has no rule in force.</param>
    /// <param name="revertAfterMinutes">The request's own revert_after_minutes, if any.</param>
    /// <param name="actionFacts">What the kind's resolver looked up (Resolvers.cs): device aliases, back-test binding, rule to disable.</param>
    public static Assessment Assess(ActionDef def, JsonObject p, IncidentContext? incident, Policy policy, AutomationFacts? automationFacts = null, int? revertAfterMinutes = null,
        ActionFacts? actionFacts = null)
    {
        var d = Evaluate(def, p, incident, policy, automationFacts, actionFacts);
        var status = d.Outcome switch { Outcome.Reject => "rejected", Outcome.Auto => "approved", _ => "pending_approval" };
        var approvals = d.Outcome == Outcome.NeedsApproval ? policy.ApprovalsFor(def.Kind) : 0;
        var summary = d.Outcome switch
        {
            Outcome.Reject => $"Will be rejected: {d.Notes[0]}",
            Outcome.Auto when d.AutoRule is not null => $"Runs automatically under rule {d.AutoRule}",
            Outcome.Auto => "Runs automatically",
            _ when approvals == 2 => "Needs two approvals",
            _ => "Needs approval",
        };
        return new Assessment(def.Kind, def.Title, def.Destructive, d.Outcome, status, approvals,
            d.Outcome == Outcome.NeedsApproval && policy.ConfirmsTarget(def.Kind), policy.ExpiryFor(def.Kind).TotalHours, d.Notes, summary, def.Describe(p),
            d.AutoRule, d.Outcome == Outcome.Reject ? null : RevertAfter(def.Kind, policy, d.AutoRule, revertAfterMinutes));
    }

    /// <summary>
    /// Minutes after success at which the board undoes the action: the request's own value, capped by the rule's when it
    /// ran under one (an automatic run always reverts). Null when nothing is scheduled.
    /// </summary>
    public static int? RevertAfter(string kind, Policy policy, string? autoRule, int? requested)
    {
        if (!Reversal.IsReversible(kind)) return null;
        var rule = autoRule is not null && policy.ActiveRules.TryGetValue(kind, out var r) ? r.Spec.RevertAfterMinutes : null;
        return (rule, requested) switch
        {
            ({ } a, { } b) => Math.Min(a, b),
            ({ } a, null) => a,
            (null, var b) => b,
        };
    }

    /// <summary>
    /// Names an approver may type to confirm the target: every target and every alias the incident evidence gives it
    /// (for a device: MDE id, DNS name and host name). The first is the friendliest to show as the prompt.
    /// </summary>
    public static IReadOnlyList<string> ConfirmNames(ActionDef def, JsonObject p, IncidentContext? incident, ActionFacts? actionFacts = null)
    {
        var targets = def.TargetsOf(p);
        var (users, devices, apps, _) = Aliases(incident is null ? null : Entities.Extract(incident.Data), incident?.IdentityLinks, actionFacts);
        var names = new List<string>();
        foreach (var d in targets.Devices)
        {
            var aliases = NamesFor(devices, d).ToList();
            names.AddRange(aliases.Where(a => a.Contains('.')).Concat(aliases.Where(a => !a.Contains('.') && a != d.ToLowerInvariant())).Append(d));
        }
        foreach (var u in targets.Users) names.AddRange(NamesFor(users, u).OrderByDescending(n => n.Contains('@')).Append(u));
        foreach (var a in targets.AppList) names.AddRange(NamesFor(apps, a).OrderByDescending(n => !Guid.TryParse(n, out _)).Append(a));
        names.AddRange(targets.Other);
        if (names.Count == 0 && p["incident_id"] is { } inc) names.Add(inc.GetValue<string>());
        // Kinds with no evidence target (unblock_indicator, detection rules) are confirmed by what they name themselves:
        // an empty list would make every approval fail.
        foreach (var key in (string[])["indicator_id", "rule_action_id", "name"])
            if (names.Count == 0 && p[key] is JsonValue own && own.TryGetValue<string>(out var text)) names.Add(text);
        return names.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// The one policy decision for request, preview, simulate, approval, run-now and execution. Two kinds of looked-up
    /// facts feed it: <paramref name="automationFacts"/> (verdicts and auto-run counts, only for conditional rules) and
    /// <paramref name="actionFacts"/> (the kind's own resolver: device aliases, back-test binding, the rule a disable
    /// refers to).
    /// </summary>
    public static PolicyDecision Evaluate(ActionDef def, JsonObject p, IncidentContext? incident, Policy policy,
        AutomationFacts? automationFacts = null, ActionFacts? actionFacts = null)
    {
        var notes = new List<string>();
        if (policy.Disabled.Contains(def.Kind)) return new(Outcome.Reject, [$"{def.Kind} is disabled by policy"]);
        // A kind's own precondition (Resolvers.cs), e.g. create_detection_rule's back-test binding.
        if (actionFacts?.Reject is { } refused) return new(Outcome.Reject, [refused]);

        var targets = def.TargetsOf(p);
        // A protected person listed by Entra object id also matches by the UPN the board resolved for it.
        var pu = Lower(policy.ProtectedUsers.Concat(policy.ResolvedProtectedUsers.Values));
        var pd = Lower(policy.ProtectedDevices);
        var pa = Lower(policy.ProtectedApps);
        var pi = Lower(policy.ProtectedIndicators);
        var entities = incident is null ? null : Entities.Extract(incident.Data);
        var (userAliases, deviceAliases, appAliases, conflicts) = Aliases(entities, incident?.IdentityLinks, actionFacts, policy);

        foreach (var u in targets.Users)
        {
            var names = NamesFor(userAliases, u).ToHashSet();
            if (names.Any(pu.Contains)) return new(Outcome.Reject, [$"{u} is a protected user"]);
            if (pu.Count > 0 && !userAliases.ContainsKey(u.ToLowerInvariant()) && !u.Contains('@'))
                notes.Add($"{u} could not be matched to a UPN, so the protected-user list was checked by object id only");
            // An outside identity that would join two different Entra people is never merged silently (it could make
            // anyone "protected", or lend someone else's evidence): the approver sees it and decides.
            foreach (var c in conflicts.Where(c => c.Names.Overlaps(names)))
                notes.Add($"identity link conflict: Okta user {c.OktaId} is linked to {string.Join(" and ", c.Entra)}, which are different Entra users, so the link was not used; check who this is before approving");
            foreach (var oid in policy.UnresolvedProtectedUsers.Where(o => !names.Contains(o.ToLowerInvariant())))
                notes.Add($"protected user {oid} (an Entra object id) could not be resolved to a UPN just now, so {u} was not checked against it by name");
        }
        // Okta kinds (cross-IdP): the Okta identity links that resolve an Okta id to its login and emails (and so to a
        // protected UPN) are loaded with the incident, so these kinds must be linked to one (fail closed).
        if (Catalog.OktaKinds.Contains(def.Kind) && incident is null)
            return new(Outcome.Reject, [$"{def.Kind} must be linked to an incident so the Okta user can be checked against protected users"]);
        foreach (var d in targets.Devices)
        {
            if (NamesFor(deviceAliases, d).Any(pd.Contains)) return new(Outcome.Reject, [$"{d} is a protected device"]);
            // Intune reports short device names (dc01) while protected lists usually hold FQDNs: for names the board
            // resolved itself, a protected FQDN also matches by its host label. This only ever adds rejections.
            if (actionFacts?.DeviceAliases?.ContainsKey(d.ToLowerInvariant()) == true && NamesFor(deviceAliases, d).Any(n => !n.Contains('.') && pd.Any(x => x.Split('.')[0] == n)))
                return new(Outcome.Reject, [$"{d} is a protected device (matched by host name)"]);
            if (actionFacts?.UnresolvedDevices?.Contains(d, StringComparer.OrdinalIgnoreCase) == true)
            {
                notes.Add($"{d} could not be resolved to its other device names, so the protected-device list was checked by id only");
                continue;
            }
            if (pd.Count > 0 && !deviceAliases.ContainsKey(d.ToLowerInvariant()))
                notes.Add($"{d} is not in the incident evidence, so its host name is unknown and the protected-device list was checked by id only");
        }
        foreach (var a in targets.AppList)
        {
            if (NamesFor(appAliases, a).Any(pa.Contains)) return new(Outcome.Reject, [$"{a} is a protected application / service principal"]);
            if (pa.Count > 0 && !appAliases.ContainsKey(a.ToLowerInvariant()))
                notes.Add($"{a} is not in the incident evidence, so its app id and display name are unknown and the protected-app list was checked by object id only");
        }
        foreach (var o in targets.Other)
            if (MatchesProtectedIndicator(o, pi)) return new(Outcome.Reject, [$"{o} matches a protected indicator"]);

        var all = targets.All.ToList();
        if (all.Count > 0 || def.Kind == "unblock_indicator")
        {
            if (incident is null) notes.Add("not linked to an incident: targets cannot be checked against evidence");
            else if (policy.RequireTargetInIncident && all.Count > 0)
            {
                var keys = entities!.Keys();
                // A target counts as in the evidence under any of its names: an Okta id whose login or email is a UPN
                // in evidence, or an Intune device id whose MDE id is in the alert.
                var missing = all.Where(t => !keys.Contains(t)
                    && !(Catalog.OktaKinds.Contains(def.Kind) && NamesFor(userAliases, t).Any(keys.Contains))
                    && !(targets.Devices.Contains(t) && NamesFor(deviceAliases, t).Any(keys.Contains))).ToList();
                if (missing.Count > 0) notes.Add($"not in incident {incident.GraphId} evidence: {string.Join(", ", missing)}");
            }
        }

        if (Catalog.IncidentScoped.Contains(def.Kind))
        {
            var id = p["incident_id"]!.GetValue<string>();
            if (incident is null) return new(Outcome.Reject, [$"{def.Kind} must be linked to the incident it changes"]);
            if (incident.GraphId != id) return new(Outcome.Reject, [$"incident_id {id} does not match linked incident {incident.GraphId}"]);
        }

        if (Catalog.NeedsMaliciousIoc.Contains(def.Kind))
        {
            if (incident is null) return new(Outcome.Reject, [$"{def.Kind} must be linked to the incident where the indicator was confirmed"]);
            var key = $"{p["kind"]!.GetValue<string>()}:{p["value"]!.GetValue<string>()}";
            if (incident.MaliciousIocs?.Contains(key) != true)
                return new(Outcome.Reject, [$"{p["value"]} is not marked malicious in an ioc message on incident {incident.GraphId}"]);
        }

        // Destructive kinds always wait for a person, whatever auto_approve says; two-approver kinds never run on their own.
        // The resolver's notes (back-test volumes, resolved update) are for the approver; they don't block automation.
        var resolverNotes = actionFacts?.Notes ?? [];
        // NeverAuto kinds (create_detection_rule) always wait for a person: not via auto_approve, not via a rule.
        if (Catalog.NeverAuto.Contains(def.Kind)) return new(Outcome.NeedsApproval, [.. notes, .. resolverNotes]);
        var auto = !def.Destructive && policy.AutoApprove.Contains(def.Kind) && !policy.RequireTwoApprovers.Contains(def.Kind) && notes.Count == 0;
        if (auto && policy.Pause is { Paused: true } pause)
            return new(Outcome.NeedsApproval, [PausedNote(pause), .. resolverNotes]);
        if (auto) return new(Outcome.Auto, [.. notes, .. resolverNotes]);

        // Conditional automation: a destructive kind may run on its own only under a rule in force (within the
        // policy.json ceiling) and only when every condition holds. Anything short of that is the normal approval path.
        if (def.Destructive && policy.ActiveRules.TryGetValue(def.Kind, out var rule) && !policy.RequireTwoApprovers.Contains(def.Kind) && !policy.Disabled.Contains(def.Kind))
        {
            if (policy.Pause is { Paused: true } paused) return new(Outcome.NeedsApproval, [.. notes, PausedNote(paused), .. resolverNotes]);
            var unmet = AutomationRules.Unmet(def, p, incident, rule.Spec, automationFacts);
            if (notes.Count > 0) unmet.Insert(0, "the policy notes above need a person to look");
            if (unmet.Count == 0) return new(Outcome.Auto, [.. notes, .. resolverNotes], rule.Id);
            return new(Outcome.NeedsApproval, [.. notes, .. unmet.Select(u => $"automation rule {rule.Id} not applied: {u}"), .. resolverNotes]);
        }
        return new(Outcome.NeedsApproval, [.. notes, .. resolverNotes]);
    }

    private static string PausedNote(AutomationPause p) =>
        $"automation is paused{(p.By is null ? "" : $" by @{p.By}")}, so this waits for a person{(p.Reason is { Length: > 0 } r ? $" ({r})" : "")}";

    private static string Norm(string s) => s.Trim().ToLowerInvariant().TrimEnd('.');
    private static HashSet<string> Lower(IEnumerable<string> xs) => xs.Select(Norm).ToHashSet();

    /// <summary>
    /// A value matches when it, or the host it names, equals a protected entry or is a subdomain of one. URLs are
    /// reduced to their host (so https://login.microsoftonline.com/x matches microsoftonline.com), IP addresses are
    /// canonicalised (so uncompressed IPv6 and IPv4-mapped IPv6 cannot bypass a protected IP), and a trailing dot
    /// is ignored. An entry that is a CIDR range protects every address in it, and *.contoso.com means contoso.com.
    /// </summary>
    internal static bool MatchesProtectedIndicator(string value, IReadOnlySet<string> protectedLower)
    {
        if (protectedLower.Count == 0) return false;
        var v = value.Trim().ToLowerInvariant().TrimEnd('.');
        if (protectedLower.Contains(v)) return true;
        var canonicalValueIp = CanonicalIp(v);
        var host = HostOf(v);
        var canonicalHostIp = host is null ? null : CanonicalIp(host);
        var address = (canonicalValueIp ?? canonicalHostIp) is { } text ? IPAddress.Parse(text) : null;
        foreach (var raw in protectedLower)
        {
            if (RangeOf(raw) is { } range)
            {
                if (address is not null && range.Contains(address)) return true;
                continue;
            }
            if (EntryHost(raw) is not { } eh) continue;
            if (v == eh) return true;
            var ehIp = CanonicalIp(eh);
            if (ehIp is not null && (ehIp == canonicalValueIp || ehIp == canonicalHostIp)) return true;
            if (host is not null && (host == eh || host.EndsWith('.' + eh))) return true;
        }
        return false;
    }

    /// <summary>
    /// The address range an entry names (203.0.113.0/24, 2001:db8::/32), or null when it isn't one. Host bits are masked
    /// off, so 203.0.113.7/24 is the whole /24, and an IPv4-mapped range is read as its IPv4 form. IPv4 must be written
    /// in full: .NET reads "10" as 0.0.0.10, so 10/8 would silently mean 0.0.0.0/8.
    /// </summary>
    internal static IPNetwork? RangeOf(string entry)
    {
        var slash = entry.IndexOf('/');
        if (slash <= 0) return null;
        var left = entry[..slash].Trim().Trim('[', ']');
        if (!IPAddress.TryParse(left, out var ip) || (ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() != left)) return null;
        if (!int.TryParse(entry[(slash + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var bits)) return null;
        if (ip.IsIPv4MappedToIPv6) (ip, bits) = (ip.MapToIPv4(), bits - 96);
        var bytes = ip.GetAddressBytes();
        if (bits < 0 || bits > bytes.Length * 8) return null;
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] &= (byte)(0xFF << (8 - Math.Clamp(bits - i * 8, 0, 8)));
        return new IPNetwork(new IPAddress(bytes), bits);
    }

    /// <summary>
    /// The host a protected entry names, in the same form <see cref="HostOf"/> gives a value's: from a domain, a URL,
    /// host:port or [IPv6]:port. A leading *., dot or @ is dropped, because subdomains are always covered. A mailbox or
    /// a file hash is compared as written. Null when it names none.
    /// </summary>
    private static string? EntryHost(string raw)
    {
        var e = raw.StartsWith("*.", StringComparison.Ordinal) ? raw[2..] : raw.Replace("://*.", "://").TrimStart('.', '@');
        var bare = !e.AsSpan().ContainsAny(':', '/');
        return bare && e.Contains('@') ? e : HostOf(e) ?? (bare ? e : null);
    }

    /// <summary>
    /// Written like a range but not one: an address, or only digits and dots, or only hex digits and colons, then /number.
    /// Catches 10/8, 10.0.0.0/33 and 2001:db8/32 (which needs ::).
    /// </summary>
    internal static bool IsMalformedRange(string entry)
    {
        var e = Norm(entry);
        var slash = e.IndexOf('/');
        if (slash <= 0 || slash == e.Length - 1 || !e[(slash + 1)..].All(char.IsAsciiDigit)) return false;
        var left = e[..slash].Trim('[', ']');
        var addressLike = left.All(c => char.IsAsciiDigit(c) || c == '.')
            || (left.Contains(':') && left.All(c => char.IsAsciiHexDigit(c) || c == ':'))
            || IPAddress.TryParse(left, out _);
        return addressLike && RangeOf(e) is null;
    }

    /// <summary>
    /// True when <see cref="MatchesProtectedIndicator"/> could never match this entry. It reads entries the same way the
    /// matcher does, so the two can't disagree. A * anywhere but the front, or any other character a host, mailbox or
    /// hash can't have, is a typo.
    /// </summary>
    internal static bool ProtectsNothing(string entry)
    {
        var e = Norm(entry);
        if (RangeOf(e) is not null) return false;
        if (EntryHost(e) is not { Length: > 0 } host || host.StartsWith('.') || host.Contains("..")) return true;
        return CanonicalIp(host) is null && !host.All(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' or '@');
    }

    private static string? CanonicalIp(string raw)
    {
        var stripped = raw.Trim().Trim('[', ']');
        if (!IPAddress.TryParse(stripped, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.ToString();
    }

    private static string? HostOf(string v)
    {
        var withScheme = v.Contains("://") ? v : (v.Contains(':') && IPAddress.TryParse(v.Trim('[', ']'), out _) ? $"http://[{v.Trim('[', ']')}]" : "http://" + v);
        if (!Uri.TryCreate(withScheme, UriKind.Absolute, out var u) || u.Host.Length == 0) return null;
        return u.AsciiHost().Trim('[', ']').ToLowerInvariant().TrimEnd('.');
    }

    /// <summary>
    /// Every name a target is known by: names the board resolved itself for this action (Intune managed device id ↔
    /// Entra device id ↔ MDE id ↔ name), then the evidence's: device MDE id ↔ DNS name ↔ host name; user oid ↔ UPN; app
    /// object id ↔ app id ↔ display name. Outside-IdP identities (Okta id ↔ login ↔ emails) are merged into the user
    /// groups transitively, so an Okta user whose login or email equals an Entra UPN shares that UPN's object id too.
    /// </summary>
    /// <summary>An outside identity that would have joined two different Entra users: not merged, shown to the approver.</summary>
    private sealed record LinkConflict(string OktaId, IReadOnlyList<string> Entra, HashSet<string> Names);

    private static (Dictionary<string, HashSet<string>> Users, Dictionary<string, HashSet<string>> Devices, Dictionary<string, HashSet<string>> Apps, List<LinkConflict> Conflicts) Aliases(
        IncidentEntities? e, IReadOnlyList<IReadOnlyList<string>>? identityLinks = null, ActionFacts? facts = null, Policy? policy = null)
    {
        var users = new Dictionary<string, HashSet<string>>();
        var devices = new Dictionary<string, HashSet<string>>();
        var apps = new Dictionary<string, HashSet<string>>();
        // Names the board looked up itself (Intune managed device id ↔ Entra device id ↔ MDE id ↔ name), then the evidence's.
        foreach (var (target, names) in facts?.DeviceAliases ?? new Dictionary<string, string[]>()) Link(devices, [target, .. names]);
        static void Link(Dictionary<string, HashSet<string>> map, IEnumerable<string?> names)
        {
            var merged = names.OfType<string>().Select(Norm).Where(n => n.Length > 0).ToHashSet();
            if (merged.Count == 0) return;
            // Transitive union: if any name already belongs to an alias class (e.g., two evidence records
            // sharing one Entra OID with different UPNs), merge the entire equivalence class.
            foreach (var n in merged.ToList())
                if (map.TryGetValue(n, out var existing)) merged.UnionWith(existing);
            foreach (var n in merged) map[n] = merged;
        }
        // Outside identities merge with every group a name already belongs to, so links chain
        // (Okta id ↔ email = UPN ↔ Entra oid) and every member sees the whole group.
        static HashSet<string> Merged(Dictionary<string, HashSet<string>> map, IEnumerable<string?> names)
        {
            var merged = names.OfType<string>().Select(Norm).Where(n => n.Length > 0).ToHashSet();
            foreach (var n in merged.ToList()) if (map.TryGetValue(n, out var existing)) merged.UnionWith(existing);
            return merged;
        }
        if (e is not null)
        {
            foreach (var d in e.Devices)
                Link(devices, [d.MdeDeviceId, d.Name, d.Name?.Split('.')[0]]);
            foreach (var u in e.Users) Link(users, [u.AadUserId, u.Upn, .. u.Aliases ?? []]);
            foreach (var a in e.CloudApps) Link(apps, [a.ObjectId, a.AppId, a.DisplayName]);
        }
        // Distinct Entra people the board knows of: each evidence user (object id ↔ UPN), and "protected" as one class
        // (every protected_users name, the UPNs resolved for protected object ids, and any evidence user carrying one).
        // An outside link may tie an Okta user to one of them, never two: that would make an ordinary user "protected"
        // through someone else's name (a containment DoS), or lend them another person's evidence. Such a link is
        // recorded as a conflict and not merged. Joining protected names to each other is harmless (protected either way).
        const int Protected = 0;
        var protectedNames = (policy?.ProtectedUsers ?? []).Concat(policy?.ResolvedProtectedUsers.Keys ?? []).Concat(policy?.ResolvedProtectedUsers.Values ?? [])
            .Select(Norm).ToHashSet();
        var anchors = new Dictionary<string, int>();
        foreach (var n in protectedNames) anchors[n] = Protected;
        foreach (var u in e?.Users ?? [])
        {
            var names = new[] { u.AadUserId, u.Upn }.Concat(u.Aliases ?? []).OfType<string>().Select(Norm).Where(n => n.Length > 0).ToList();
            var id = names.Any(protectedNames.Contains) ? Protected
                : names.Select(n => anchors.TryGetValue(n, out var a) ? a : -1).FirstOrDefault(a => a >= 0, anchors.Values.DefaultIfEmpty(0).Max() + 1);
            foreach (var n in names) anchors[n] = id;
        }

        var conflicts = new List<LinkConflict>();
        foreach (var link in identityLinks ?? [])
        {
            var merged = Merged(users, link);
            var touched = merged.Where(anchors.ContainsKey).GroupBy(n => anchors[n]).ToList();
            if (touched.Count > 1)
            {
                conflicts.Add(new LinkConflict(link[0],
                    touched.Select(g => g.Key == Protected ? "a protected user" : g.OrderByDescending(n => n.Contains('@')).ThenBy(n => n, StringComparer.Ordinal).First())
                        .Order(StringComparer.Ordinal).ToList(),
                    link.Select(Norm).Where(n => n.Length > 0).ToHashSet()));
                continue;
            }
            foreach (var n in merged) users[n] = merged;
        }
        return (users, devices, apps, conflicts);
    }

    /// <summary>The user aliases (lower case) the policy check would use for <paramref name="target"/>. For tests and the preview.</summary>
    internal static IReadOnlyCollection<string> UserAliases(string target, IncidentContext? incident, Policy? policy = null) =>
        NamesFor(Aliases(incident is null ? null : Entities.Extract(incident.Data), incident?.IdentityLinks, null, policy).Users, target).ToHashSet();

    private static IEnumerable<string> NamesFor(Dictionary<string, HashSet<string>> map, string t)
    {
        var key = Norm(t);
        return map.TryGetValue(key, out var names) ? names : [key];
    }
}

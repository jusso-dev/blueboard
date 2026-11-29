namespace Blueboard.Api.Intel;

/// <summary>
/// Sentinel-style built-in watchlist starter templates so SOC teams can stand up structured lookup tables in one click
/// (VIP users, high-value assets, terminated staff, approved scanners/egress IPs, service accounts &amp; AI agents, tech stack).
/// </summary>
public static class WatchlistTemplates
{
    public sealed record Template(
        string Id,
        string Alias,
        string Name,
        string Description,
        string EntityKind,
        string SearchKey,
        string[] Columns,
        IReadOnlyList<Dictionary<string, string>> SampleRows);

    public static readonly IReadOnlyList<Template> All =
    [
        new(
            "vip-users",
            "vip-users",
            "VIP & Executive Users",
            "Executives, board members, finance approvers and privileged administrators requiring heightened alert context and human-verified escalation.",
            "user",
            "upn",
            ["upn", "display_name", "role", "department", "escalation_contact", "notes"],
            [
                new() { ["upn"] = "ceo@contoso.com", ["display_name"] = "Alex Morgan", ["role"] = "Chief Executive Officer", ["department"] = "Executive", ["escalation_contact"] = "soc-duty@contoso.com", ["notes"] = "Protected break-glass escalation; never isolate without CISO sign-off" },
                new() { ["upn"] = "ana.lopez@contoso.com", ["display_name"] = "Ana Lopez", ["role"] = "VP Finance", ["department"] = "Finance", ["escalation_contact"] = "finance-sec@contoso.com", ["notes"] = "Wire-transfer approver; high BEC target" },
            ]),
        new(
            "high-value-assets",
            "high-value-assets",
            "High-Value Assets (Crown Jewels)",
            "Critical servers, domain controllers, payment hosts and production workloads with explicit business owners and maintenance windows.",
            "device",
            "hostname",
            ["hostname", "asset_tier", "business_service", "owner", "maintenance_window", "notes"],
            [
                new() { ["hostname"] = "dc01.contoso.local", ["asset_tier"] = "Tier-0", ["business_service"] = "Active Directory Identity", ["owner"] = "identity-ops@contoso.com", ["maintenance_window"] = "Sun 02:00-04:00 AEST", ["notes"] = "Primary DC; coordinate before isolation" },
                new() { ["hostname"] = "wkst-fin-014.contoso.local", ["asset_tier"] = "Tier-1", ["business_service"] = "Finance & Payroll", ["owner"] = "finance-it@contoso.com", ["maintenance_window"] = "Sat 22:00-02:00 AEST", ["notes"] = "Finance workstation with ERP access" },
            ]),
        new(
            "terminated-employees",
            "terminated-employees",
            "Terminated & Departing Staff",
            "Recently offboarded or notice-period staff monitored for Purview DLP, mass downloads and residual token/session use.",
            "user",
            "upn",
            ["upn", "display_name", "departure_date", "manager", "risk_note"],
            [
                new() { ["upn"] = "m.chen@contoso.com", ["display_name"] = "Mei Chen", ["departure_date"] = "2026-12-04", ["manager"] = "eng-lead@contoso.com", ["risk_note"] = "Notice period; monitor SharePoint & personal cloud uploads" },
            ]),
        new(
            "approved-scanners-egress",
            "approved-scanners-egress",
            "Approved Scanners & Corporate Egress IPs",
            "Authorised vulnerability scanners, corporate VPN/NAT egress gateways and pen-test jump boxes to reduce false-positive noise.",
            "ip",
            "ip",
            ["ip", "service", "owner", "environment", "expires_at", "notes"],
            [
                new() { ["ip"] = "203.0.113.10", ["service"] = "Sydney Corporate NAT Egress", ["owner"] = "netops@contoso.com", ["environment"] = "production", ["expires_at"] = "", ["notes"] = "Expected egress IP for Sydney office" },
                new() { ["ip"] = "198.51.100.42", ["service"] = "Authorised External Vuln Scanner", ["owner"] = "seceng@contoso.com", ["environment"] = "production", ["expires_at"] = "2027-06-30", ["notes"] = "Scheduled Sunday scan window" },
            ]),
        new(
            "service-accounts-agents",
            "service-accounts-agents",
            "Service Principals & Enterprise AI Agents",
            "Inventory of approved non-human identities, Entra Agent IDs and automation service principals with business sponsors so containment never breaks critical workflows blindly.",
            "app",
            "principal",
            ["principal", "display_name", "sponsor", "business_process", "expected_scopes", "notes"],
            [
                new() { ["principal"] = "hr-onboarding-agent", ["display_name"] = "HR Onboarding Assistant", ["sponsor"] = "hr-ops@contoso.com", ["business_process"] = "Employee Onboarding", ["expected_scopes"] = "User.Read.All", ["notes"] = "Business-critical Mon-Fri; notify HR Ops before disabling" },
            ]),
        new(
            "tech-stack-vendors",
            "tech-stack-vendors",
            "Organisation Tech Stack & Critical Vendors",
            "Structured inventory of internet-facing appliances, runtimes and cloud platforms owned by your organisation for rapid CVE and threat-intel triage.",
            "stack",
            "product",
            ["product", "vendor", "category", "criticality", "owner", "internet_facing"],
            [
                new() { ["product"] = "FortiOS", ["vendor"] = "Fortinet", ["category"] = "Edge / VPN", ["criticality"] = "high", ["owner"] = "netops@contoso.com", ["internet_facing"] = "yes" },
                new() { ["product"] = "Microsoft Entra ID", ["vendor"] = "Microsoft", ["category"] = "Identity", ["criticality"] = "critical", ["owner"] = "identity-ops@contoso.com", ["internet_facing"] = "yes" },
                new() { ["product"] = "PostgreSQL", ["vendor"] = "PostgreSQL", ["category"] = "Database", ["criticality"] = "high", ["owner"] = "platform@contoso.com", ["internet_facing"] = "no" },
            ]),
    ];

    public static Template? Get(string id) => All.FirstOrDefault(t => string.Equals(t.Id, id, StringComparison.OrdinalIgnoreCase));
}

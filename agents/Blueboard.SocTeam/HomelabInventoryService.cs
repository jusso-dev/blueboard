using System.Text.Json;

namespace Blueboard.SocTeam;

/// <summary>
/// Reads the sanitized, host-generated homelab inventory JSON mounted read-only into the SOC container.
/// 100% NativeAOT source-gen JSON, never accesses docker.sock or host secrets.
/// </summary>
public sealed class HomelabInventoryService(string snapshotPath)
{
    public Task<string> GetOverviewAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var doc = TryReadDoc(out var err);
        if (doc is null) return Task.FromResult(err!);

        using (doc)
        {
            var root = doc.RootElement;
            var containers = root.TryGetProperty("containers", out var c) && c.ValueKind == JsonValueKind.Array
                ? c.EnumerateArray().ToList()
                : [];

            var unhealthy = containers.Where(IsUnhealthy).Select(CompactContainer).ToList();
            var lanOrTailnet = containers.Where(HasNonLoopbackPort).Select(CompactContainer).ToList();
            var imageSummary = containers
                .Select(x => Str(x, "image"))
                .Where(s => s.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var result = new HomelabOverviewOutput(
                Str(root, "generated_at"),
                root.TryGetProperty("host", out var h) ? h.Clone() : null,
                containers.Count,
                unhealthy,
                lanOrTailnet,
                imageSummary,
                "Read-only homelab snapshot (LAN/tailnet only, no public ingress). Containers named vuln-targets-* (DVWA, Juice Shop, WebGoat) are intentional isolated security test targets on homelab.");

            return Task.FromResult(JsonSerializer.Serialize(result, SocSnakeJsonContext.Default.HomelabOverviewOutput));
        }
    }

    public Task<string> SearchAsync(string query, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(query)) return GetOverviewAsync(ct);

        var doc = TryReadDoc(out var err);
        if (doc is null) return Task.FromResult(err!);

        using (doc)
        {
            var root = doc.RootElement;
            var q = query.Trim();
            var matches = new List<CompactContainerDto>();
            if (root.TryGetProperty("containers", out var c) && c.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in c.EnumerateArray())
                {
                    var name = Str(item, "name");
                    var image = Str(item, "image");
                    var status = Str(item, "status");
                    var ports = Str(item, "ports");
                    var project = Str(item, "project");
                    var hit = name.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || image.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || status.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || ports.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || project.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || (q.Equals("exposed", StringComparison.OrdinalIgnoreCase) && HasNonLoopbackPort(item))
                        || (q.Equals("unhealthy", StringComparison.OrdinalIgnoreCase) && IsUnhealthy(item));
                    if (hit) matches.Add(CompactContainer(item));
                }
            }

            var result = new HomelabSearchOutput(
                q,
                Str(root, "generated_at"),
                matches.Count,
                matches.Take(50).ToList());

            return Task.FromResult(JsonSerializer.Serialize(result, SocSnakeJsonContext.Default.HomelabSearchOutput));
        }
    }

    private JsonDocument? TryReadDoc(out string? error)
    {
        error = null;
        if (!File.Exists(snapshotPath))
        {
            error = JsonSerializer.Serialize(new ErrorOutput($"homelab inventory snapshot not found at {snapshotPath}"), SocSnakeJsonContext.Default.ErrorOutput);
            return null;
        }
        try
        {
            return JsonDocument.Parse(File.ReadAllText(snapshotPath));
        }
        catch (Exception ex)
        {
            error = JsonSerializer.Serialize(new ErrorOutput($"could not read homelab inventory snapshot: {ex.Message}"), SocSnakeJsonContext.Default.ErrorOutput);
            return null;
        }
    }

    private static string Str(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static bool IsUnhealthy(JsonElement c)
    {
        var s = Str(c, "status");
        return s.Contains("unhealthy", StringComparison.OrdinalIgnoreCase)
            || s.Contains("restarting", StringComparison.OrdinalIgnoreCase)
            || s.Contains("exited", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasNonLoopbackPort(JsonElement c)
    {
        var p = Str(c, "ports");
        return p.Contains("0.0.0.0:", StringComparison.Ordinal)
            || p.Contains("192.168.", StringComparison.Ordinal)
            || p.Contains("100.", StringComparison.Ordinal);
    }

    private static CompactContainerDto CompactContainer(JsonElement c) => new(
        Str(c, "name"),
        Str(c, "image"),
        Str(c, "status"),
        Str(c, "ports"),
        Str(c, "project"));
}

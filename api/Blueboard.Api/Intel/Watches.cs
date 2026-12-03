using System.Globalization;
using System.Text.RegularExpressions;
using Blueboard.Api.Core;

namespace Blueboard.Api.Intel;

/// <summary>What a watch is matched against: the searchable parts of one record.</summary>
public sealed partial record Watchable(string Title, string Text, IReadOnlyCollection<string> Tags, IReadOnlyCollection<string> Cves, IReadOnlyCollection<string> Products);

/// <summary>
/// Watch rules, ported from Crosswire's matcher (MIT): cve and tag match exactly; product and keyword match a whole
/// word, case-insensitively (product against the record's product names, then its title).
/// </summary>
public static partial class Watches
{
    public static readonly string[] Kinds = ["stack", "vendor", "product", "tag", "cve", "keyword"];

    [GeneratedRegex(@"\s+")]
    private static partial Regex MultiSpace();

    public static string Normalise(string kind, string value)
    {
        if (!Kinds.Contains(kind)) throw new BoardException("kind must be stack, vendor, product, tag, cve or keyword");
        var v = MultiSpace().Replace(value.Trim(), " ");
        if (kind == "cve") return Indicators.NormaliseCve(v) ?? throw new BoardException("invalid CVE id");
        v = v.ToLowerInvariant();
        if (v.Length is < 2 or > 200 || v.Any(char.IsControl)) throw new BoardException("watch value must be 2–200 characters");
        if (kind == "keyword" && v.Length < 3) throw new BoardException("keywords must be at least 3 characters");
        return v;
    }

    public static bool Matches(Watch w, Watchable r) => w.Kind switch
    {
        "cve" => r.Cves.Contains(w.Value),
        "tag" => r.Tags.Contains(w.Value),
        "product" => AnyWord(r.Products, w.Value) || ContainsWord(r.Title, w.Value),
        "stack" or "vendor" => AnyWord(r.Products, w.Value)
            || AnyTagOrWord(r.Tags, w.Value)
            || ContainsWord(r.Title, w.Value)
            || ContainsWord(r.Text, w.Value),
        "keyword" => ContainsWord(r.Title, w.Value) || ContainsWord(r.Text, w.Value),
        _ => false,
    };

    public static IReadOnlyList<string> Matching(IEnumerable<Watch> watches, Watchable r)
    {
        List<string>? hits = null;
        foreach (var w in watches)
        {
            if (w.Enabled && Matches(w, r))
                (hits ??= []).Add($"{w.Kind}:{w.Value}");
        }
        return hits ?? (IReadOnlyList<string>)[];
    }

    private static bool AnyWord(IReadOnlyCollection<string> items, string needle)
    {
        foreach (var item in items)
            if (ContainsWord(item, needle)) return true;
        return false;
    }

    private static bool AnyTagOrWord(IReadOnlyCollection<string> tags, string needle)
    {
        foreach (var t in tags)
            if (string.Equals(t, needle, StringComparison.OrdinalIgnoreCase) || ContainsWord(t, needle)) return true;
        return false;
    }

    /// <summary>
    /// Zero-allocation whole-word match equivalent to <c>(^|[^a-z0-9])Regex.Escape(needle)($|[^a-z0-9])</c>
    /// with IgnoreCase + CultureInvariant, using SIMD span search.
    /// </summary>
    private static bool ContainsWord(string haystack, string needle)
    {
        if (needle.Length == 0 || haystack.Length < needle.Length) return false;
        var span = haystack.AsSpan();
        var n = needle.AsSpan();
        var ascii = IsAscii(n);
        var pos = 0;
        while (pos <= span.Length - n.Length)
        {
            var idx = ascii
                ? span[pos..].IndexOf(n, StringComparison.OrdinalIgnoreCase)
                : CultureInfo.InvariantCulture.CompareInfo.IndexOf(span[pos..], n, CompareOptions.IgnoreCase);
            if (idx < 0) return false;
            var start = pos + idx;
            var end = start + n.Length;
            var leftOk = start == 0 || !char.IsAsciiLetterOrDigit(span[start - 1]);
            var rightOk = end == span.Length || !char.IsAsciiLetterOrDigit(span[end]);
            if (leftOk && rightOk) return true;
            pos = start + 1;
        }
        return false;
    }

    private static bool IsAscii(ReadOnlySpan<char> s)
    {
        foreach (var c in s)
            if (c > 127) return false;
        return true;
    }
}

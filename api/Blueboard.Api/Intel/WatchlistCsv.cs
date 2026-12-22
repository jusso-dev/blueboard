using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Blueboard.Api.Core;

namespace Blueboard.Api.Intel;

/// <summary>
/// Pure, unit-tested CSV / JSON parsing, normalisation and formula-safe CSV export for Sentinel-style watchlists.
/// Strips control characters and enforces strict row, column and size limits so untrusted imports can't bloat the DB.
/// </summary>
public static partial class WatchlistCsv
{
    public const int MaxBytes = 5 * 1024 * 1024;
    public const int MaxRows = 5_000;
    public const int MaxColumns = 40;
    public const int MaxCellChars = 500;
    public const int MaxKeyChars = 320;

    [GeneratedRegex(@"^[a-z0-9][a-z0-9_-]{1,62}$")] public static partial Regex AliasPattern();
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")] public static partial Regex SentinelAliasPattern();
    [GeneratedRegex(@"^[A-Za-z0-9_ .-]{1,80}$")] private static partial Regex ColPattern();

    public static readonly string[] EntityKinds = ["user", "device", "ip", "domain", "app", "cve", "stack", "generic"];

    public sealed record ParsedTable(string[] Columns, IReadOnlyList<Dictionary<string, string>> Rows, int SkippedRows);

    public static string NormaliseAlias(string raw)
    {
        var a = Regex.Replace(raw.Trim().ToLowerInvariant(), @"[^a-z0-9_-]+", "-").Trim('-', '_');
        if (!AliasPattern().IsMatch(a))
            throw new BoardException("alias must be 2–63 lowercase letters, digits, hyphens or underscores");
        return a;
    }

    public static string NormaliseSentinelAlias(string raw)
    {
        var a = raw.Trim();
        if (!SentinelAliasPattern().IsMatch(a))
            throw new BoardException("invalid Sentinel watchlist alias (letters, digits, hyphens and underscores only, 1–64 chars)");
        return a;
    }

    public static string NormaliseKey(string raw, string entityKind)
    {
        var v = CleanCell(raw, MaxKeyChars);
        if (entityKind == "cve") return v.ToUpperInvariant();
        return v.ToLowerInvariant();
    }

    public static string CleanCell(string? raw, int max = MaxCellChars)
    {
        if (string.IsNullOrEmpty(raw)) return "";
        var sb = new StringBuilder(Math.Min(raw.Length, max));
        foreach (var ch in raw)
        {
            if (sb.Length >= max) break;
            if (ch is '\r' or '\n' or '\t') sb.Append(' ');
            else if (!char.IsControl(ch)) sb.Append(ch);
        }
        return sb.ToString().Trim();
    }

    public static string CleanColumn(string raw)
    {
        var c = CleanCell(raw, 80);
        if (c.Length == 0 || !ColPattern().IsMatch(c))
            throw new BoardException($"invalid column name '{(c.Length > 30 ? c[..30] : c)}': use letters, digits, spaces, '.', '_' or '-'");
        return c;
    }

    /// <summary>Parse RFC-4180 CSV with quoted fields and escaped quotes ("").</summary>
    public static ParsedTable ParseCsv(string content)
    {
        if (Encoding.UTF8.GetByteCount(content) > MaxBytes)
            throw new BoardException($"CSV exceeds maximum size of {MaxBytes / (1024 * 1024)} MB");
        var records = ReadCsvRecords(content.TrimStart('\uFEFF'));
        if (records.Count == 0) throw new BoardException("CSV is empty (header row required)");
        var rawHeaders = records[0];
        var cols = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < rawHeaders.Count; i++)
        {
            var h = CleanCell(rawHeaders[i], 80);
            if (h.Length == 0) continue;
            h = CleanColumn(h);
            if (!seen.Add(h)) throw new BoardException($"duplicate CSV column '{h}'");
            cols.Add(h);
            if (cols.Count > MaxColumns) throw new BoardException($"at most {MaxColumns} columns allowed");
        }
        if (cols.Count == 0) throw new BoardException("CSV header has no valid column names");

        // Map original column index → cleaned header name
        var indexMap = new List<(int Idx, string Name)>();
        for (var i = 0; i < rawHeaders.Count; i++)
        {
            var h = CleanCell(rawHeaders[i], 80);
            if (h.Length > 0) indexMap.Add((i, h));
        }

        var rows = new List<Dictionary<string, string>>();
        var skipped = 0;
        for (var r = 1; r < records.Count; r++)
        {
            var fields = records[r];
            if (fields.All(string.IsNullOrWhiteSpace)) continue;
            if (rows.Count >= MaxRows) { skipped++; continue; }
            var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (idx, name) in indexMap)
                row[name] = idx < fields.Count ? CleanCell(fields[idx]) : "";
            rows.Add(row);
        }
        return new ParsedTable([.. cols], rows, skipped);
    }

    /// <summary>Parse a JSON array of flat objects (scalar values coerced to strings).</summary>
    public static ParsedTable ParseJson(string content)
    {
        if (Encoding.UTF8.GetByteCount(content) > MaxBytes)
            throw new BoardException($"JSON exceeds maximum size of {MaxBytes / (1024 * 1024)} MB");
        JsonDocument doc;
        try { doc = JsonDocument.Parse(content); }
        catch (JsonException ex) { throw new BoardException($"invalid JSON: {ex.Message}"); }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                throw new BoardException("JSON import must be an array of objects, e.g. [{\"upn\":\"...\",\"role\":\"...\"}]");
            var cols = new List<string>();
            var colSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rows = new List<Dictionary<string, string>>();
            var skipped = 0;
            foreach (var el in doc.RootElement.EnumerateArray())
            {
                if (el.ValueKind != JsonValueKind.Object) { skipped++; continue; }
                if (rows.Count >= MaxRows) { skipped++; continue; }
                var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var prop in el.EnumerateObject())
                {
                    var name = CleanColumn(prop.Name);
                    if (colSet.Add(name))
                    {
                        if (cols.Count >= MaxColumns) throw new BoardException($"at most {MaxColumns} columns allowed");
                        cols.Add(name);
                    }
                    row[name] = prop.Value.ValueKind switch
                    {
                        JsonValueKind.Null or JsonValueKind.Undefined => "",
                        JsonValueKind.String => CleanCell(prop.Value.GetString()),
                        JsonValueKind.True => "true",
                        JsonValueKind.False => "false",
                        JsonValueKind.Number => CleanCell(prop.Value.GetRawText()),
                        _ => CleanCell(prop.Value.GetRawText()),
                    };
                }
                if (row.Count > 0) rows.Add(row);
            }
            if (cols.Count == 0) throw new BoardException("JSON array contains no object properties");
            // Ensure every row has every column key
            foreach (var row in rows)
                foreach (var c in cols)
                    row.TryAdd(c, "");
            return new ParsedTable([.. cols], rows, skipped);
        }
    }

    /// <summary>Formula-safe CSV export (prefixes leading =,+,-,@,\t,\r with ' to block spreadsheet formula execution).</summary>
    public static string ExportCsv(string[] columns, IEnumerable<IReadOnlyDictionary<string, string?>> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(",", columns.Select(EscapeCell)));
        foreach (var r in rows)
            sb.AppendLine(string.Join(",", columns.Select(c => EscapeCell(r.TryGetValue(c, out var v) ? v ?? "" : ""))));
        return sb.ToString();
    }

    internal static string EscapeCell(string raw)
    {
        var trimmedStart = raw.TrimStart(' ', '\t', '\r', '\n');
        var safe = trimmedStart.Length > 0 && trimmedStart[0] is '=' or '+' or '-' or '@' ? "'" + raw : raw;
        if (safe.Contains('"') || safe.Contains(',') || safe.Contains('\n') || safe.Contains('\r'))
            return "\"" + safe.Replace("\"", "\"\"") + "\"";
        return safe;
    }

    private static List<List<string>> ReadCsvRecords(string input)
    {
        var records = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        var inQuotes = false;
        var i = 0;
        while (i < input.Length)
        {
            var ch = input[i];
            if (inQuotes)
            {
                if (ch == '"')
                {
                    if (i + 1 < input.Length && input[i + 1] == '"') { field.Append('"'); i += 2; continue; }
                    inQuotes = false;
                    i++;
                    continue;
                }
                field.Append(ch);
                i++;
                continue;
            }
            if (ch == '"' && field.Length == 0) { inQuotes = true; i++; continue; }
            if (ch == ',') { row.Add(field.ToString()); field.Clear(); i++; continue; }
            if (ch == '\r' || ch == '\n')
            {
                row.Add(field.ToString());
                field.Clear();
                records.Add(row);
                row = [];
                if (ch == '\r' && i + 1 < input.Length && input[i + 1] == '\n') i += 2;
                else i++;
                continue;
            }
            field.Append(ch);
            i++;
        }
        // The rest of the file was read as one cell: importing it would silently drop every row after the quote.
        if (inQuotes) throw new BoardException($"CSV has an opening quote that is never closed (in or after row {records.Count + 1})");
        if (field.Length > 0 || row.Count > 0)
        {
            row.Add(field.ToString());
            records.Add(row);
        }
        return records;
    }
}

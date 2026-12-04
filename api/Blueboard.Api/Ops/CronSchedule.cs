using System.Globalization;
using Blueboard.Api.Core;

namespace Blueboard.Api.Ops;

/// <summary>
/// Pure 5-field cron parser (minute hour day-of-month month day-of-week), evaluated in UTC or in an IANA time zone.
/// Supports *, */n, a, a-b, a-b/n and comma lists; dow accepts 0-7 (0 and 7 both Sunday).
/// In a zone with daylight saving, a wall-clock time that doesn't exist (the hour skipped when clocks go forward) has
/// no occurrence, and a time that happens twice (when clocks go back) fires once, at the first of the two.
/// UTC needs no OS time zone data; other zones use the host's tzdata (resolved with <see cref="TryZone"/>).
/// </summary>
public sealed class CronSchedule
{
    public string Expression { get; }
    private readonly bool[] _min;   // 0..59
    private readonly bool[] _hour;  // 0..23
    private readonly bool[] _dom;   // 1..31
    private readonly bool[] _month; // 1..12
    private readonly bool[] _dow;   // 0..6 (0 = Sun)
    private readonly bool _domWildcard;
    private readonly bool _dowWildcard;

    private CronSchedule(string expr, bool[] min, bool[] hour, bool[] dom, bool[] month, bool[] dow, bool domWild, bool dowWild)
        => (Expression, _min, _hour, _dom, _month, _dow, _domWildcard, _dowWildcard) = (expr, min, hour, dom, month, dow, domWild, dowWild);

    public static CronSchedule Parse(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) throw new BoardException("cron_expr is required");
        var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5)
            throw new BoardException("cron_expr must have 5 fields: 'minute hour day-of-month month day-of-week' (UTC)");

        var min = ParseField(parts[0], 0, 59, "minute");
        var hour = ParseField(parts[1], 0, 23, "hour");
        var dom = ParseField(parts[2], 1, 31, "day-of-month");
        var month = ParseField(parts[3], 1, 12, "month");
        var dowRaw = ParseField(parts[4], 0, 7, "day-of-week");
        var dow = new bool[7];
        for (var i = 0; i < 7; i++) dow[i] = dowRaw[i];
        if (dowRaw[7]) dow[0] = true; // 7 is also Sunday

        return new CronSchedule(string.Join(' ', parts), min, hour, dom, month, dow, parts[2] == "*", parts[4] == "*");
    }

    public bool Matches(DateTimeOffset utc)
    {
        var t = utc.UtcDateTime;
        if (!_month[t.Month] || !_hour[t.Hour] || !_min[t.Minute]) return false;
        var domMatch = _dom[t.Day];
        var dowMatch = _dow[(int)t.DayOfWeek];
        if (!_domWildcard && !_dowWildcard) return domMatch || dowMatch;
        return domMatch && dowMatch;
    }

    public const int HorizonYears = 8;

    /// <summary>Next matching UTC minute strictly after <paramref name="afterUtc"/>, scanning up to <see cref="HorizonYears"/> ahead.</summary>
    public DateTimeOffset? NextUtc(DateTimeOffset afterUtc) => NextUtc(afterUtc, TimeZoneInfo.Utc);

    /// <summary>
    /// Next occurrence strictly after <paramref name="afterUtc"/> with the fields read as wall-clock time in
    /// <paramref name="zone"/>, as a UTC instant. Scans up to <see cref="HorizonYears"/> ahead.
    /// </summary>
    public DateTimeOffset? NextUtc(DateTimeOffset afterUtc, TimeZoneInfo zone)
    {
        var after = afterUtc.ToUniversalTime();
        var local = TimeZoneInfo.ConvertTime(after, zone).DateTime;
        // Start an hour back in wall-clock terms: when clocks went back, the next instant can have an earlier local time.
        var cur = new DateTime(local.Year, local.Month, local.Day, local.Hour, local.Minute, 0, DateTimeKind.Unspecified).AddHours(-1);
        // Eight years covers every real calendar: 29 February (up to eight years apart across a skipped century leap
        // year is beyond any board's life, four otherwise) and an annual time that falls in a daylight-saving gap in
        // some years. Whole months and days that can't match are skipped, so the search stays cheap.
        var limit = cur.AddYears(HorizonYears).AddHours(2);
        while (cur <= limit)
        {
            if (!_month[cur.Month])
            {
                cur = new DateTime(cur.Year, cur.Month, 1, 0, 0, 0, DateTimeKind.Unspecified).AddMonths(1);
                continue;
            }
            var domMatch = _dom[cur.Day];
            var dowMatch = _dow[(int)cur.DayOfWeek];
            var dayOk = (!_domWildcard && !_dowWildcard) ? (domMatch || dowMatch) : (domMatch && dowMatch);
            if (!dayOk)
            {
                cur = cur.Date.AddDays(1);
                continue;
            }
            if (!_hour[cur.Hour])
            {
                cur = new DateTime(cur.Year, cur.Month, cur.Day, cur.Hour, 0, 0, DateTimeKind.Unspecified).AddHours(1);
                continue;
            }
            if (!_min[cur.Minute])
            {
                cur = cur.AddMinutes(1);
                continue;
            }
            if (ToUtc(cur, zone) is { } at && at > after) return at;
            cur = cur.AddMinutes(1);
        }
        return null;
    }

    /// <summary>The UTC instant of a wall-clock time: null in a daylight-saving gap, the earlier instant when it repeats.</summary>
    private static DateTimeOffset? ToUtc(DateTime wall, TimeZoneInfo zone)
    {
        if (zone.IsInvalidTime(wall)) return null;
        var offset = zone.IsAmbiguousTime(wall) ? zone.GetAmbiguousTimeOffsets(wall).Max() : zone.GetUtcOffset(wall);
        return new DateTimeOffset(wall, offset).ToUniversalTime();
    }

    /// <summary>
    /// The time zone for an IANA id ("Australia/Sydney") or "UTC". Null when the id is unknown on this host; Windows
    /// ids and fixed offsets are refused so a schedule means the same thing on every host.
    /// </summary>
    public static TimeZoneInfo? TryZone(string? id)
    {
        if (string.IsNullOrWhiteSpace(id) || id.Trim() is "UTC" or "Etc/UTC") return TimeZoneInfo.Utc;
        id = id.Trim();
        if (id.Length > 64 || !id.Contains('/') || id.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '/' or '_' or '-' or '+')))
            return null;
        return TimeZoneInfo.TryFindSystemTimeZoneById(id, out var zone) && zone.HasIanaId ? zone : null;
    }

    public IReadOnlyList<DateTimeOffset> NextOccurrences(DateTimeOffset afterUtc, int count, TimeZoneInfo? zone = null)
    {
        var list = new List<DateTimeOffset>(count);
        var cur = afterUtc;
        for (var i = 0; i < count; i++)
        {
            var next = NextUtc(cur, zone ?? TimeZoneInfo.Utc);
            if (next is null) break;
            list.Add(next.Value);
            cur = next.Value;
        }
        return list;
    }

    /// <summary>Minimum minutes between two consecutive occurrences across the next 5 firings (for abuse/quota guards).</summary>
    public double MinIntervalMinutes(DateTimeOffset fromUtc, TimeZoneInfo? zone = null)
    {
        var next = NextOccurrences(fromUtc, 6, zone);
        if (next.Count < 2) return 1440;
        var min = double.MaxValue;
        for (var i = 1; i < next.Count; i++)
            min = Math.Min(min, (next[i] - next[i - 1]).TotalMinutes);
        return min;
    }

    /// <summary>Plain-English description of common SOC schedules, falling back to the expression.</summary>
    public static string Describe(string expr, string zone = "UTC")
    {
        var tz = string.IsNullOrWhiteSpace(zone) ? "UTC" : zone.Trim();
        var p = expr.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (p.Length != 5) return expr;
        var (m, h, dom, mon, dow) = (p[0], p[1], p[2], p[3], p[4]);
        if (m.StartsWith("*/") && h == "*" && dom == "*" && mon == "*" && dow == "*")
            return $"Every {m[2..]} minutes";
        if (int.TryParse(m, out var mi) && h == "*" && dom == "*" && mon == "*" && dow == "*")
            return $"Every hour at :{mi:00} {tz}";
        if (int.TryParse(m, out mi) && h.StartsWith("*/") && dom == "*" && mon == "*" && dow == "*")
            return $"Every {h[2..]} hours at :{mi:00} {tz}";
        if (int.TryParse(m, out mi) && int.TryParse(h, out var hi) && dom == "*" && mon == "*")
        {
            var time = $"{hi:00}:{mi:00} {tz}";
            return dow switch
            {
                "*" => $"Daily at {time}",
                "1-5" => $"Weekdays at {time}",
                "0" or "7" => $"Sundays at {time}",
                "1" => $"Mondays at {time}",
                "2" => $"Tuesdays at {time}",
                "3" => $"Wednesdays at {time}",
                "4" => $"Thursdays at {time}",
                "5" => $"Fridays at {time}",
                "6" => $"Saturdays at {time}",
                _ => $"At {time} (days {dow})",
            };
        }
        return $"{expr} ({tz})";
    }

    private static bool[] ParseField(string field, int min, int max, string name)
    {
        var set = new bool[max + 1];
        foreach (var segment in field.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            var slash = segment.Split('/');
            if (slash.Length > 2) throw new BoardException($"invalid {name} segment '{segment}'");
            var step = 1;
            if (slash.Length == 2)
            {
                if (!int.TryParse(slash[1], NumberStyles.None, CultureInfo.InvariantCulture, out step) || step <= 0 || step > max - min + 1)
                    throw new BoardException($"invalid {name} step '{segment}'");
            }
            int start, end;
            if (slash[0] == "*")
            {
                (start, end) = (min, max);
            }
            else if (slash[0].Contains('-'))
            {
                var range = slash[0].Split('-');
                if (range.Length != 2
                    || !int.TryParse(range[0], NumberStyles.None, CultureInfo.InvariantCulture, out start)
                    || !int.TryParse(range[1], NumberStyles.None, CultureInfo.InvariantCulture, out end)
                    || start < min || end > max || start > end)
                    throw new BoardException($"invalid {name} range '{segment}' (allowed {min}–{max})");
            }
            else
            {
                if (!int.TryParse(slash[0], NumberStyles.None, CultureInfo.InvariantCulture, out start) || start < min || start > max)
                    throw new BoardException($"invalid {name} value '{segment}' (allowed {min}–{max})");
                end = slash.Length == 2 ? max : start;
            }
            for (var v = start; v <= end; v += step) set[v] = true;
        }
        if (!set.Any(x => x)) throw new BoardException($"{name} field '{field}' matches nothing");
        return set;
    }
}

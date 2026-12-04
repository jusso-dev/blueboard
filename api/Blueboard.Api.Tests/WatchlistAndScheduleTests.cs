using Blueboard.Api.Board;
using Blueboard.Api.Core;
using Blueboard.Api.Intel;
using Blueboard.Api.Ops;
using Xunit;

namespace Blueboard.Api.Tests;

/// <summary>
/// Unit tests for Sentinel-style Watchlist CSV/JSON parsing &amp; formula-safe export, starter templates,
/// 5-field UTC cron schedule parsing/evaluation/descriptions, and playbook integrity hashing.
/// </summary>
public class WatchlistAndScheduleTests
{
    [Fact]
    public void Csv_parser_handles_quotes_commas_and_bom()
    {
        var csv = "\uFEFFupn,display_name,notes\r\n" +
                  "ceo@contoso.com,\"Morgan, Alex\",\"Says \"\"hi\"\"\"\r\n" +
                  "ana@contoso.com,Ana Lopez,Finance\r\n";
        var parsed = WatchlistCsv.ParseCsv(csv);
        Assert.Equal(["upn", "display_name", "notes"], parsed.Columns);
        Assert.Equal(2, parsed.Rows.Count);
        Assert.Equal("Morgan, Alex", parsed.Rows[0]["display_name"]);
        Assert.Equal("Says \"hi\"", parsed.Rows[0]["notes"]);
        Assert.Equal("Finance", parsed.Rows[1]["notes"]);
    }

    [Fact]
    public void Json_parser_flattens_scalars_and_fills_missing_columns()
    {
        var json = """[{"ip":"203.0.113.10","port":443,"active":true},{"ip":"198.51.100.2","owner":"netops"}]""";
        var parsed = WatchlistCsv.ParseJson(json);
        Assert.Equal(["ip", "port", "active", "owner"], parsed.Columns);
        Assert.Equal(2, parsed.Rows.Count);
        Assert.Equal("443", parsed.Rows[0]["port"]);
        Assert.Equal("true", parsed.Rows[0]["active"]);
        Assert.Equal("", parsed.Rows[0]["owner"]);
        Assert.Equal("netops", parsed.Rows[1]["owner"]);
    }

    [Fact]
    public void Csv_export_neutralises_formula_injection()
    {
        var csv = WatchlistCsv.ExportCsv(["key", "note"], [
            new Dictionary<string, string?> { ["key"] = "=CMD|' /C calc'!A0", ["note"] = "  +1+1" },
            new Dictionary<string, string?> { ["key"] = "@SUM(A1)", ["note"] = "-2+3" },
        ]);
        Assert.Contains("'=CMD|' /C calc'!A0", csv);
        Assert.Contains("'  +1+1", csv);
        Assert.Contains("'@SUM(A1)", csv);
        Assert.Contains("'-2+3", csv);
    }

    [Fact]
    public void Sentinel_alias_rejects_kql_injection()
    {
        Assert.Equal("VIPUsers", WatchlistCsv.NormaliseSentinelAlias("VIPUsers"));
        Assert.Equal("High_Value-Assets1", WatchlistCsv.NormaliseSentinelAlias("High_Value-Assets1"));
        Assert.Throws<BoardException>(() => WatchlistCsv.NormaliseSentinelAlias("VIPUsers') | union SecurityEvent //"));
        Assert.Throws<BoardException>(() => WatchlistCsv.NormaliseSentinelAlias("../etc/passwd"));
    }

    [Fact]
    public void Starter_templates_all_have_valid_aliases_columns_and_sample_keys()
    {
        Assert.True(WatchlistTemplates.All.Count >= 6);
        foreach (var t in WatchlistTemplates.All)
        {
            Assert.Matches(WatchlistCsv.AliasPattern(), t.Alias);
            Assert.Contains(t.EntityKind, WatchlistCsv.EntityKinds);
            Assert.Contains(t.SearchKey, t.Columns, StringComparer.OrdinalIgnoreCase);
            Assert.NotEmpty(t.SampleRows);
            foreach (var row in t.SampleRows)
                Assert.False(string.IsNullOrWhiteSpace(row[t.SearchKey]));
        }
    }

    [Fact]
    public void Cron_schedule_computes_next_utc_and_min_interval()
    {
        var daily = CronSchedule.Parse("30 21 * * *");
        var now = new DateTimeOffset(2026, 11, 29, 21, 0, 0, TimeSpan.Zero);
        var next = daily.NextUtc(now);
        Assert.Equal(new DateTimeOffset(2026, 11, 29, 21, 30, 0, TimeSpan.Zero), next);
        Assert.Equal(1440, daily.MinIntervalMinutes(now));
        Assert.Equal("Daily at 21:30 UTC", CronSchedule.Describe("30 21 * * *"));

        var every15 = CronSchedule.Parse("*/15 * * * *");
        Assert.Equal(15, every15.MinIntervalMinutes(now));
        Assert.Equal("Every 15 minutes", CronSchedule.Describe("*/15 * * * *"));

        var weekdays = CronSchedule.Parse("0 8 * * 1-5");
        var sat = new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero); // Saturday
        var mon = weekdays.NextUtc(sat);
        Assert.Equal(DayOfWeek.Monday, mon!.Value.DayOfWeek);
        Assert.Equal(8, mon.Value.Hour);
        Assert.Equal("Weekdays at 08:00 UTC", CronSchedule.Describe("0 8 * * 1-5"));
    }

    [Fact]
    public void Cron_schedule_rejects_malformed_expressions()
    {
        Assert.Throws<BoardException>(() => CronSchedule.Parse("0 * *"));
        Assert.Throws<BoardException>(() => CronSchedule.Parse("60 * * * *"));
        Assert.Throws<BoardException>(() => CronSchedule.Parse("0 25 * * *"));
        Assert.Throws<BoardException>(() => CronSchedule.Parse("*/0 * * * *"));
    }

    [Fact]
    public void Cron_schedule_for_an_impossible_date_has_no_next_run()
    {
        // 30 February parses but never fires: the schedule service refuses it instead of saving next_run_at = null.
        Assert.Null(CronSchedule.Parse("0 0 30 2 *").NextUtc(DateTimeOffset.UtcNow));
        Assert.Equal(new DateTimeOffset(2027, 2, 28, 0, 0, 0, TimeSpan.Zero),
            CronSchedule.Parse("0 0 28 2 *").NextUtc(new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero)));
    }

    [Fact]
    public void A_sparse_cron_whose_next_date_is_skipped_still_finds_a_later_year()
    {
        var sydney = CronSchedule.TryZone("Australia/Sydney")!;
        // 02:30 on 4 October falls in the 2026 daylight-saving gap; the schedule must not stop, it runs in 2027.
        var next = CronSchedule.Parse("30 2 4 10 *").NextUtc(new DateTimeOffset(2026, 10, 1, 0, 0, 0, TimeSpan.Zero), sydney);
        Assert.NotNull(next);
        Assert.Equal(2027, TimeZoneInfo.ConvertTime(next!.Value, sydney).Year);
        // 29 February: up to four years away.
        Assert.Equal(new DateTimeOffset(2028, 2, 29, 9, 0, 0, TimeSpan.Zero),
            CronSchedule.Parse("0 9 29 2 *").NextUtc(new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero)));
    }

    [Fact]
    public void Cron_runs_at_wall_clock_time_in_the_schedule_time_zone_across_daylight_saving()
    {
        var sydney = CronSchedule.TryZone("Australia/Sydney")!;
        var seven = CronSchedule.Parse("0 7 * * *");
        // Winter (AEST, +10): 07:00 Sydney is 21:00 UTC the day before.
        Assert.Equal(new DateTimeOffset(2026, 6, 30, 21, 0, 0, TimeSpan.Zero), seven.NextUtc(new DateTimeOffset(2026, 6, 30, 12, 0, 0, TimeSpan.Zero), sydney));
        // Summer (AEDT, +11): the same schedule moves to 20:00 UTC instead of drifting to 08:00 local.
        Assert.Equal(new DateTimeOffset(2026, 12, 31, 20, 0, 0, TimeSpan.Zero), seven.NextUtc(new DateTimeOffset(2026, 12, 31, 12, 0, 0, TimeSpan.Zero), sydney));

        // Clocks go forward at 02:00 on 4 October 2026: 02:30 doesn't exist that day, so the next run is the 5th.
        var twoThirty = CronSchedule.Parse("30 2 * * *");
        Assert.Equal(new DateTimeOffset(2026, 10, 4, 15, 30, 0, TimeSpan.Zero),
            twoThirty.NextUtc(new DateTimeOffset(2026, 10, 3, 12, 0, 0, TimeSpan.Zero), sydney));
        // Clocks go back at 03:00 on 5 April 2026: 02:30 happens twice and runs once, at the first (AEDT).
        var april = new DateTimeOffset(2026, 4, 4, 12, 0, 0, TimeSpan.Zero);
        var first = twoThirty.NextUtc(april, sydney)!.Value;
        Assert.Equal(new DateTimeOffset(2026, 4, 4, 15, 30, 0, TimeSpan.Zero), first);
        Assert.Equal(new DateTimeOffset(2026, 4, 5, 16, 30, 0, TimeSpan.Zero), twoThirty.NextUtc(first, sydney));

        // The plain overload is still UTC.
        Assert.Equal(new DateTimeOffset(2026, 6, 30, 7, 0, 0, TimeSpan.Zero), seven.NextUtc(new DateTimeOffset(2026, 6, 30, 0, 0, 0, TimeSpan.Zero)));
        Assert.Equal("Weekdays at 07:00 Australia/Sydney", CronSchedule.Describe("0 7 * * 1-5", "Australia/Sydney"));
    }

    [Fact]
    public void Schedule_time_zones_are_IANA_ids_or_UTC()
    {
        Assert.Same(TimeZoneInfo.Utc, CronSchedule.TryZone("UTC"));
        Assert.Same(TimeZoneInfo.Utc, CronSchedule.TryZone(null));
        Assert.Equal("Australia/Perth", CronSchedule.TryZone("Australia/Perth")!.Id);
        foreach (var bad in new[] { "UTC (AEST +10)", "AEST", "+10:00", "Mars/Olympus_Mons", "AUS Eastern Standard Time", "../../etc/passwd" })
            Assert.Null(CronSchedule.TryZone(bad));
    }

    [Fact]
    public void Background_job_errors_show_board_messages_but_only_the_type_of_anything_else()
    {
        Assert.Equal("watchlist 'x' not found", ErrorText.Safe(BoardException.NotFound("watchlist 'x'")));
        var driver = new InvalidOperationException("Host=db.internal;Username=blueboard_app failed: select * from secrets");
        Assert.Equal("InvalidOperationException", ErrorText.Safe(driver));
        Assert.Equal(10, ErrorText.Safe(new BoardException(new string('x', 50)), 10).Length);
    }

    [Fact]
    public void Playbooks_carry_deterministic_sha256_content_hash()
    {
        var set = Playbooks.Load(Path.Combine(AppContext.BaseDirectory, "playbooks"));
        Assert.All(set.All, pb =>
        {
            Assert.Equal(64, pb.ContentHash.Length);
            Assert.Matches("^[0-9a-f]{64}$", pb.ContentHash);
        });
    }
}

using Blueboard.Api.Core;
using Xunit;

namespace Blueboard.Api.Tests;

/// <summary>
/// Settings are records, and a record's generated ToString prints every property. A settings object that reaches a
/// log line, an exception message or a debugger watch must not carry connection strings, keys or tokens with it.
/// </summary>
public class SettingsRedactionTests
{
    private const string Marker = "sekret-7f3a9c";

    [Fact]
    public void Printing_settings_never_shows_a_secret()
    {
        var s = new Settings
        {
            DatabaseUrl = $"postgres://u:{Marker}@db/x",
            MigrateDatabaseUrl = $"postgres://o:{Marker}@db/x",
            NotifyWebhookSecret = Marker,
            NotifyNtfyToken = Marker,
            NotifyNtfyUrl = $"https://ntfy.example.com/{Marker}",
            NotifyTeamsWebhookUrl = $"https://example.webhook.office.com/{Marker}",
            NotifyWebhookUrl = $"https://hooks.example.com/{Marker}",
            WebhookSigningKey = Marker,
            GiphyApiKey = Marker,
            TenorApiKey = Marker,
            Ti = new TiSettings { NvdApiKey = Marker },
            Connectors = new ConnectorSettings
            {
                Okta = new OktaSettings { ApiToken = Marker },
                ServiceNow = new ServiceNowSettings { ClientSecret = Marker, WebhookSecret = Marker },
                Jira = new JiraSettings { ApiToken = Marker, WebhookSecret = Marker },
            },
        };

        Assert.DoesNotContain(Marker, s.ToString());
        Assert.DoesNotContain(Marker, $"{s}");
        Assert.DoesNotContain(Marker, s.Ti.ToString());
        Assert.DoesNotContain(Marker, s.Connectors.ToString());
        Assert.DoesNotContain(Marker, s.Connectors.Okta.ToString());
        Assert.DoesNotContain(Marker, s.Connectors.ServiceNow.ToString());
        Assert.DoesNotContain(Marker, s.Connectors.Jira.ToString());
    }

    [Fact]
    public void Redaction_leaves_record_equality_and_with_copies_alone()
    {
        var a = new Settings { DatabaseUrl = "postgres://a", SessionIdleMinutes = 10 };
        Assert.Equal(a, a with { });
        Assert.NotEqual(a, a with { DatabaseUrl = "postgres://b" });
    }
}

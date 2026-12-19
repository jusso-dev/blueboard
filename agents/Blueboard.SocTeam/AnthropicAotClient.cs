using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;

namespace Blueboard.SocTeam;

/// <summary>
/// Pure .NET 11 NativeAOT Anthropic Messages API client (zero reflection, source-gen JSON).
/// Supports Anthropic first-party API and Microsoft Foundry, prompt caching, adaptive thinking,
/// automatic refusal fallback, and exponential backoff on transient 429/5xx/529 responses.
/// </summary>
public sealed class AnthropicAotClient : IDisposable
{
    private const string AnthropicVersion = "2023-06-01";
    private readonly HttpClient _http;
    private readonly Uri _endpoint;
    private readonly string? _apiKey;
    private readonly TokenCredential? _foundryCredential;
    private readonly string? _fallbackModel;

    public AnthropicAotClient(TeamConfig team, PersonaConfig persona)
    {
        _fallbackModel = persona.FallbackModel ?? team.FallbackModel;
        _http = new HttpClient(new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        })
        {
            Timeout = TimeSpan.FromMinutes(3),
        };

        if (team.Provider.Equals("anthropic", StringComparison.OrdinalIgnoreCase))
        {
            _apiKey = Environment.GetEnvironmentVariable("ANTHROPIC_API_KEY")
                ?? throw new InvalidOperationException("ANTHROPIC_API_KEY is required for provider=anthropic");
            var baseUrl = Environment.GetEnvironmentVariable("ANTHROPIC_BASE_URL") ?? "https://api.anthropic.com";
            _endpoint = new Uri(new Uri(baseUrl.TrimEnd('/') + "/"), "v1/messages");
        }
        else
        {
            var resource = team.FoundryResource
                ?? throw new InvalidOperationException("ANTHROPIC_FOUNDRY_RESOURCE is required for provider=foundry");
            _endpoint = new Uri($"https://{resource}.services.ai.azure.com/anthropic/v1/messages");
            _foundryCredential = new DefaultAzureCredential();
        }
    }

    public async Task<AnthropicResponse> CreateMessageAsync(AnthropicRequest request, CancellationToken ct)
    {
        var resp = await SendWithRetryAsync(request, ct);
        if (resp.StopReason == "refusal"
            && !string.IsNullOrWhiteSpace(_fallbackModel)
            && !_fallbackModel.Equals(request.Model, StringComparison.OrdinalIgnoreCase))
        {
            var fallbackReq = request with { Model = _fallbackModel };
            resp = await SendWithRetryAsync(fallbackReq, ct);
        }
        return resp;
    }

    private async Task<AnthropicResponse> SendWithRetryAsync(AnthropicRequest request, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(request, SocSnakeJsonContext.Default.AnthropicRequest);
        Exception? lastErr = null;

        for (var attempt = 0; attempt < 4; attempt++)
        {
            if (attempt > 0)
            {
                var delayMs = (int)(1500 * Math.Pow(2, attempt - 1)) + Random.Shared.Next(100, 600);
                await Task.Delay(delayMs, ct);
            }

            using var msg = new HttpRequestMessage(HttpMethod.Post, _endpoint)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
            msg.Headers.Add("anthropic-version", AnthropicVersion);

            if (_apiKey is not null)
            {
                msg.Headers.Add("x-api-key", _apiKey);
            }
            else if (_foundryCredential is not null)
            {
                var tok = await _foundryCredential.GetTokenAsync(new TokenRequestContext(["https://cognitiveservices.azure.com/.default"]), ct);
                msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tok.Token);
            }

            try
            {
                using var resp = await _http.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct);
                var body = await resp.Content.ReadAsStringAsync(ct);

                if (resp.IsSuccessStatusCode)
                {
                    return JsonSerializer.Deserialize(body, SocSnakeJsonContext.Default.AnthropicResponse)
                        ?? throw new InvalidOperationException("Anthropic returned empty response body");
                }

                var code = (int)resp.StatusCode;
                if (code is 429 or 500 or 502 or 503 or 529 && attempt < 3)
                {
                    lastErr = new HttpRequestException($"Anthropic HTTP {code}: {Truncate(body, 240)}");
                    continue;
                }

                throw new HttpRequestException($"Anthropic HTTP {code}: {Truncate(body, 500)}");
            }
            catch (HttpRequestException ex) when (attempt < 3)
            {
                lastErr = ex;
            }
            catch (TaskCanceledException ex) when (!ct.IsCancellationRequested && attempt < 3)
            {
                lastErr = ex;
            }
        }

        throw lastErr ?? new InvalidOperationException("Anthropic request failed after retries");
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";

    public void Dispose() => _http.Dispose();
}

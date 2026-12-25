using Grpc.Core;
using Microsoft.Extensions.Logging;
using System.Net.Http.Json;
using ZitadelSDK.Internal;

namespace ZitadelSDK.Authentication;

/// <summary>
/// Provides JWT Profile authentication for ZITADEL service accounts.
/// </summary>
public class JwtProfileCredentialProvider : IZitadelCredentialProvider
{
    private readonly JwtProfileConfig _config;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<JwtProfileCredentialProvider> _logger;
    private readonly string _authenticationScheme;
    private readonly bool _allowInsecureTransport;

    private static readonly TimeSpan MaxRefreshMargin = TimeSpan.FromMinutes(5);

    // Token cache – access is guarded by _tokenLock for correctness
    private string? _cachedAccessToken;
    private DateTime _refreshTokenAt = DateTime.MinValue;
    private readonly SemaphoreSlim _tokenLock = new(1, 1);

    /// <summary>
    /// Initializes a new instance of the <see cref="JwtProfileCredentialProvider"/> class.
    /// </summary>
    /// <param name="config">The JWT profile configuration.</param>
    /// <param name="httpClientFactory">Factory for creating HTTP clients.</param>
    /// <param name="logger">Logger used for diagnostic messages.</param>
    /// <param name="authenticationScheme">The authentication scheme to apply to outbound requests.</param>
    public JwtProfileCredentialProvider(
        JwtProfileConfig config,
        IHttpClientFactory httpClientFactory,
        ILogger<JwtProfileCredentialProvider> logger,
        string authenticationScheme = "Bearer")
        : this(config, httpClientFactory, logger, authenticationScheme, allowInsecureTransport: false)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JwtProfileCredentialProvider"/> class.
    /// </summary>
    /// <param name="config">The JWT profile configuration.</param>
    /// <param name="httpClientFactory">Factory for creating HTTP clients.</param>
    /// <param name="logger">Logger used for diagnostic messages.</param>
    /// <param name="allowInsecureTransport">Whether plaintext HTTP transport is allowed for token exchange.</param>
    public JwtProfileCredentialProvider(
        JwtProfileConfig config,
        IHttpClientFactory httpClientFactory,
        ILogger<JwtProfileCredentialProvider> logger,
        bool allowInsecureTransport)
        : this(config, httpClientFactory, logger, "Bearer", allowInsecureTransport)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JwtProfileCredentialProvider"/> class.
    /// </summary>
    /// <param name="config">The JWT profile configuration.</param>
    /// <param name="httpClientFactory">Factory for creating HTTP clients.</param>
    /// <param name="logger">Logger used for diagnostic messages.</param>
    /// <param name="authenticationScheme">The authentication scheme to apply to outbound requests.</param>
    /// <param name="allowInsecureTransport">Whether plaintext HTTP transport is allowed for token exchange.</param>
    public JwtProfileCredentialProvider(
        JwtProfileConfig config,
        IHttpClientFactory httpClientFactory,
        ILogger<JwtProfileCredentialProvider> logger,
        string authenticationScheme,
        bool allowInsecureTransport)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(httpClientFactory);
        ArgumentNullException.ThrowIfNull(logger);

        if (!config.IsValid())
        {
            throw new ArgumentException("JWT Profile configuration is invalid. KeyId, Key, and UserId (or AppId/ClientId) are required.", nameof(config));
        }

        _config = config;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
        _authenticationScheme = authenticationScheme;
        _allowInsecureTransport = allowInsecureTransport;
    }

    /// <summary>
    /// Creates call credentials that obtain and cache JWT profile access tokens.
    /// </summary>
    /// <param name="authority">The ZITADEL authority URL.</param>
    /// <returns>Call credentials that attach the appropriate Authorization header.</returns>
    public CallCredentials CreateCallCredentials(string authority)
    {
        return CallCredentials.FromInterceptor(async (context, metadata) =>
        {
            var accessToken = await GetAccessTokenAsync(authority, context.CancellationToken);
            metadata.Add("Authorization", $"{_authenticationScheme} {accessToken}");
        });
    }

    /// <summary>
    /// Gets an OAuth access token using JWT Profile authentication.
    /// Implements token caching and automatic refresh.
    /// </summary>
    private async Task<string> GetAccessTokenAsync(string authority, CancellationToken cancellationToken)
    {
        // Always acquire the lock to guarantee thread-safe access to cache fields
        await _tokenLock.WaitAsync(cancellationToken);
        try
        {
            if (_cachedAccessToken != null && DateTime.UtcNow < _refreshTokenAt)
            {
                _logger.LogDebug("Using cached access token, refreshing at {RefreshTokenAt}", _refreshTokenAt);
                return _cachedAccessToken;
            }

            _logger.LogInformation("Requesting new access token from ZITADEL");

            // Step 1: Generate JWT assertion
            var normalizedAuthority = NormalizeAuthority(authority);
            var tokenEndpoint = BuildTokenEndpoint(normalizedAuthority);

            var jwtAssertion = JwtAssertionFactory.Create(
                _config.GetServiceAccountSubject(),
                normalizedAuthority,
                _config.Key,
                _config.KeyId);

            // Step 2: Exchange JWT for OAuth access token
            var httpClient = _httpClientFactory.CreateClient();

            var requestData = new Dictionary<string, string>
            {
                { "grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer" },
                { "scope", "openid profile email urn:zitadel:iam:org:project:id:zitadel:aud" },
                { "assertion", jwtAssertion }
            };

            using var response = await httpClient.PostAsync(
                tokenEndpoint,
                new FormUrlEncodedContent(requestData),
                cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
                _logger.LogWarning(
                    "Failed to obtain access token. Status: {StatusCode}, Error: {ErrorBody}",
                    response.StatusCode, errorBody);
                throw new InvalidOperationException(
                    $"Failed to obtain access token from ZITADEL. Status: {response.StatusCode}.");
            }

            var tokenResponse = await response.Content.ReadFromJsonAsync<TokenResponse>(cancellationToken);

            if (tokenResponse?.AccessToken == null)
            {
                throw new InvalidOperationException("Token response did not contain an access token");
            }

            if (!string.Equals(tokenResponse.TokenType, "Bearer", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Unsupported token type '{tokenResponse.TokenType}'. Expected 'Bearer'.");
            }

            // Refresh 5 minutes before expiration, or sooner for tokens that are only valid for a short time
            var lifetime = TimeSpan.FromSeconds(tokenResponse.ExpiresIn);
            var refreshMargin = TimeSpan.FromTicks(Math.Min(MaxRefreshMargin.Ticks, lifetime.Ticks / 5));

            _cachedAccessToken = tokenResponse.AccessToken;
            _refreshTokenAt = DateTime.UtcNow + lifetime - refreshMargin;

            _logger.LogInformation("Successfully obtained access token, expires in {ExpiresIn} seconds", tokenResponse.ExpiresIn);

            return _cachedAccessToken;
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogError(ex, "Error obtaining access token");
            throw;
        }
        finally
        {
            _tokenLock.Release();
        }
    }

    private string NormalizeAuthority(string authority)
    {
        if (string.IsNullOrWhiteSpace(authority))
        {
            throw new InvalidOperationException("ZITADEL authority must be provided for JWT authentication.");
        }

        return TransportSecurity.NormalizeAuthority(authority, "ZITADEL authority", _allowInsecureTransport);
    }

    private static string BuildTokenEndpoint(string normalizedAuthority)
    {
        var baseUri = new Uri(normalizedAuthority, UriKind.Absolute);
        var endpointUri = new Uri(baseUri, "oauth/v2/token");
        return endpointUri.ToString();
    }
}

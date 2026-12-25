using ZitadelSDK.Internal;

namespace ZitadelSDK.Authentication;

/// <summary>
/// JWT Profile configuration for service account authentication.
/// </summary>
public class JwtProfileConfig
{
    /// <summary>
    /// Gets or sets the key ID.
    /// </summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the RSA private key in PEM format.
    /// </summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the user ID (service account user ID).
    /// </summary>
    public string UserId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the application/client ID.
    /// </summary>
    public string? AppId { get; set; }

    /// <summary>
    /// Gets or sets the client ID (alternative to AppId).
    /// </summary>
    public string? ClientId { get; set; }

    /// <summary>
    /// Validates that all required fields are configured.
    /// </summary>
    public bool IsValid() =>
        !string.IsNullOrWhiteSpace(KeyId) &&
        !string.IsNullOrWhiteSpace(Key) &&
        (!string.IsNullOrWhiteSpace(UserId) || !string.IsNullOrWhiteSpace(AppId) || !string.IsNullOrWhiteSpace(ClientId));

    /// <summary>
    /// Gets the iss/sub value for authenticating as an application, e.g. for introspection.
    /// Prefers ClientId, then falls back to AppId and UserId.
    /// </summary>
    private string GetApplicationSubject()
    {
        if (!string.IsNullOrWhiteSpace(ClientId))
            return ClientId;
        if (!string.IsNullOrWhiteSpace(AppId))
            return AppId;
        if (!string.IsNullOrWhiteSpace(UserId))
            return UserId;
        throw new InvalidOperationException("UserId, AppId, or ClientId must be set.");
    }

    /// <summary>
    /// Gets the iss/sub value for authenticating as a service account.
    /// ZITADEL requires the service account's user ID, so UserId wins over ClientId and AppId.
    /// </summary>
    internal string GetServiceAccountSubject() =>
        !string.IsNullOrWhiteSpace(UserId) ? UserId : GetApplicationSubject();

    /// <summary>
    /// Generates a signed JWT assertion for authentication with ZITADEL.
    /// </summary>
    /// <param name="authority">The ZITADEL authority URL.</param>
    /// <returns>A signed JWT token string.</returns>
    public Task<string> GetSignedJwtAsync(string authority)
    {
        return GetSignedJwtAsync(authority, allowInsecureTransport: false);
    }

    /// <summary>
    /// Generates a signed JWT assertion for authentication with ZITADEL.
    /// </summary>
    /// <param name="authority">The ZITADEL authority URL.</param>
    /// <param name="allowInsecureTransport">Whether plaintext HTTP transport is allowed for the assertion audience.</param>
    /// <returns>A signed JWT token string.</returns>
    public Task<string> GetSignedJwtAsync(string authority, bool allowInsecureTransport = false)
    {
        if (string.IsNullOrWhiteSpace(authority))
        {
            throw new ArgumentException("Authority must be provided to generate a JWT assertion.", nameof(authority));
        }

        var normalizedAuthority = TransportSecurity.NormalizeAuthority(
            authority,
            "Authority",
            allowInsecureTransport);

        return Task.FromResult(JwtAssertionFactory.Create(GetApplicationSubject(), normalizedAuthority, Key, KeyId));
    }
}

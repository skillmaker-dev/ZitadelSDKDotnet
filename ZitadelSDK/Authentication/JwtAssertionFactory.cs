using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;

namespace ZitadelSDK.Authentication;

/// <summary>
/// Creates the signed JWTs that service accounts and applications use to authenticate with ZITADEL.
/// </summary>
internal static class JwtAssertionFactory
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private static readonly CryptoProviderFactory NonCachingCryptoProviderFactory = new()
    {
        CacheSignatureProviders = false
    };

    public static string Create(
        string subject,
        string audience,
        string pemKey,
        string keyId,
        params IEnumerable<Claim> additionalClaims)
    {
        var now = DateTime.UtcNow;
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(
            [
                new Claim(JwtRegisteredClaimNames.Sub, subject),
                new Claim(JwtRegisteredClaimNames.Iss, subject),
                new Claim(JwtRegisteredClaimNames.Aud, audience),
                .. additionalClaims
            ]),
            IssuedAt = now,
            Expires = now.Add(Lifetime),
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(ReadPrivateKey(pemKey))
                {
                    KeyId = keyId,
                    CryptoProviderFactory = NonCachingCryptoProviderFactory
                },
                SecurityAlgorithms.RsaSha256)
        };

        var tokenHandler = new JwtSecurityTokenHandler();
        return tokenHandler.WriteToken(tokenHandler.CreateToken(tokenDescriptor));
    }

    public static bool IsValidKey(string pemKey)
    {
        try
        {
            ReadPrivateKey(pemKey);
            return true;
        }
        catch (Exception exception) when (exception is ArgumentException or CryptographicException)
        {
            return false;
        }
    }

    private static RSAParameters ReadPrivateKey(string pemKey)
    {
        using var rsaKey = RSA.Create();

        // Environment variables and copied JSON values often contain "\n" instead of real line breaks
        rsaKey.ImportFromPem(pemKey.Replace("\\r", string.Empty).Replace("\\n", "\n"));
        return rsaKey.ExportParameters(includePrivateParameters: true);
    }
}

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using System.Security.Claims;
using System.Security.Cryptography;
using ZitadelSDK.Authentication;
using ZitadelSDK.Extensions;

namespace ZitadelSDK.UnitTests.Extensions;

public class ZitadelJwtBearerClaimsTests
{
    private const string Issuer = "https://example.com";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AddZitadelJwtBearer_ExposesUserAndOrganizationIdClaims(bool mapInboundClaims)
    {
        using var rsa = RSA.Create(2048);
        var signingKey = new RsaSecurityKey(rsa.ExportParameters(true)) { KeyId = "key-id" };

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication()
            .AddZitadelJwtBearer(options =>
            {
                options.Authority = Issuer;
                options.Audience = "client-id";
            });
        services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
        {
            options.MapInboundClaims = mapInboundClaims;
            options.Configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
            options.Configuration.SigningKeys.Add(signingKey);
        });

        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = "client-id",
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.RsaSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = "user-1",
                ["urn:zitadel:iam:user:resourceowner:id"] = "org-1"
            }
        });

        await using var provider = services.BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Headers.Authorization = $"Bearer {token}";

        var result = await context.AuthenticateAsync(JwtBearerDefaults.AuthenticationScheme);

        Assert.True(result.Succeeded, result.Failure?.ToString());
        Assert.Equal("user-1", Assert.Single(result.Principal!.FindAll(ZitadelClaimTypes.UserId)).Value);
        Assert.Equal("org-1", result.Principal!.FindFirst(ZitadelClaimTypes.OrganizationId)?.Value);

        if (mapInboundClaims)
        {
            Assert.Equal("user-1", result.Principal!.FindFirst(ClaimTypes.NameIdentifier)?.Value);
        }
    }
}

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ZitadelSDK.Authentication;
using ZitadelSDK.Extensions;

namespace ZitadelSDK.UnitTests.Extensions;

/// <summary>
/// Checks how both authentication handlers turn ZITADEL's role claims into roles.
/// </summary>
public class ZitadelAuthenticationExtensionsTests
{
    private const string Scheme = "test";
    private const string Authority = "https://example.com";
    private const string DefaultRoles = "urn:zitadel:iam:org:project:roles";

    public enum Handler
    {
        Introspection,
        JwtBearer
    }

    [Theory]
    [InlineData(Handler.Introspection)]
    [InlineData(Handler.JwtBearer)]
    public async Task Roles_AreMappedForEveryRoleAndOrganization(Handler handler)
    {
        var principal = await AuthenticateAsync(handler, new()
        {
            [DefaultRoles] = Roles(("admin", ["org1"]), ("viewer", ["org1", "org2"]))
        });

        Assert.Equal(["admin", "viewer"], principal.FindAll(ClaimTypes.Role).Select(claim => claim.Value).Order());
        Assert.True(principal.IsInRole("admin"));
        Assert.True(principal.IsInRole("viewer"));
        Assert.True(principal.HasClaim(ZitadelClaimTypes.OrganizationRole("org1"), "admin"));
        Assert.True(principal.HasClaim(ZitadelClaimTypes.OrganizationRole("org1"), "viewer"));
        Assert.True(principal.HasClaim(ZitadelClaimTypes.OrganizationRole("org2"), "viewer"));
        Assert.False(principal.HasClaim(ZitadelClaimTypes.OrganizationRole("org2"), "admin"));
    }

    [Theory]
    [InlineData(Handler.Introspection)]
    [InlineData(Handler.JwtBearer)]
    public async Task Roles_WithUnexpectedFormat_AreIgnored(Handler handler)
    {
        var principal = await AuthenticateAsync(handler, new() { [DefaultRoles] = "not valid json" });

        Assert.Empty(principal.FindAll(ClaimTypes.Role));
    }

    [Theory]
    [InlineData(Handler.Introspection)]
    [InlineData(Handler.JwtBearer)]
    public async Task Roles_WithoutRoleClaims_AreEmpty(Handler handler)
    {
        Assert.Empty((await AuthenticateAsync(handler, new())).FindAll(ClaimTypes.Role));
        Assert.Empty((await AuthenticateAsync(handler, new() { [DefaultRoles] = Roles() })).FindAll(ClaimTypes.Role));
    }

    [Theory]
    [InlineData(Handler.Introspection)]
    [InlineData(Handler.JwtBearer)]
    public async Task ProjectId_ReadsOnlyRolesOfThatProject(Handler handler)
    {
        var principal = await AuthenticateAsync(
            handler,
            new()
            {
                [DefaultRoles] = Roles(("other-role", ["org1"])),
                [ProjectRoles("project-1")] = Roles(("admin", ["org1"])),
                [ProjectRoles("project-2")] = Roles(("other-role", ["org1"]))
            },
            projectId: "project-1");

        Assert.Equal("admin", Assert.Single(principal.FindAll(ClaimTypes.Role)).Value);
        Assert.True(principal.HasClaim(ZitadelClaimTypes.OrganizationRole("org1"), "admin"));
        Assert.False(principal.HasClaim(ZitadelClaimTypes.OrganizationRole("org1"), "other-role"));
    }

    [Theory]
    [InlineData(Handler.Introspection)]
    [InlineData(Handler.JwtBearer)]
    public async Task ProjectId_DoesNotOverrideCustomRoleClaimType(Handler handler)
    {
        var principal = await AuthenticateAsync(
            handler,
            new()
            {
                ["custom-roles"] = Roles(("custom", ["org1"])),
                [ProjectRoles("project-1")] = Roles(("admin", ["org1"]))
            },
            projectId: "project-1",
            roleClaimType: "custom-roles");

        Assert.Equal("custom", Assert.Single(principal.FindAll(ClaimTypes.Role)).Value);
    }

    [Theory]
    [InlineData(Handler.Introspection)]
    [InlineData(Handler.JwtBearer)]
    public async Task ProjectId_WhenEmpty_UsesDefaultRoles(Handler handler)
    {
        var principal = await AuthenticateAsync(
            handler,
            new() { [DefaultRoles] = Roles(("admin", ["org1"])) },
            projectId: "");

        Assert.True(principal.IsInRole("admin"));
    }

    private static string ProjectRoles(string projectId) => $"urn:zitadel:iam:org:project:{projectId}:roles";

    private static JsonElement Roles(params (string Role, string[] Organizations)[] roles)
    {
        // ZITADEL format: {"role-key": {"org-id": "org-domain"}}
        return JsonSerializer.SerializeToElement(roles.ToDictionary(
            role => role.Role,
            role => role.Organizations.ToDictionary(organization => organization, organization => $"{organization}.example.com")));
    }

    private static async Task<ClaimsPrincipal> AuthenticateAsync(
        Handler handler,
        Dictionary<string, object> claims,
        string? projectId = null,
        string? roleClaimType = null)
    {
        claims["sub"] = "user-1";

        var services = new ServiceCollection();
        services.AddLogging();
        var token = handler == Handler.Introspection
            ? AddIntrospection(services, claims, projectId, roleClaimType)
            : AddJwtBearer(services, claims, projectId, roleClaimType);

        await using var provider = services.BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Headers.Authorization = $"Bearer {token}";

        var result = await context.AuthenticateAsync(Scheme);

        Assert.True(result.Succeeded, result.Failure?.ToString());
        return result.Principal!;
    }

    private static string AddIntrospection(
        IServiceCollection services,
        Dictionary<string, object> claims,
        string? projectId,
        string? roleClaimType)
    {
        services.AddAuthentication().AddZitadelIntrospection(Scheme, options =>
        {
            options.Authority = Authority;
            options.ClientId = "client-id";
            options.ClientSecret = "client-secret";
            options.ProjectId = projectId;
            options.RoleClaimType = roleClaimType ?? options.RoleClaimType;
        });

        var json = JsonSerializer.Serialize(new Dictionary<string, object>(claims) { ["active"] = true });
        services.AddHttpClient("ZitadelSDK.Introspection")
            .ConfigurePrimaryHttpMessageHandler(() => new JsonMessageHandler(json));

        return "opaque-token";
    }

    private static string AddJwtBearer(
        IServiceCollection services,
        Dictionary<string, object> claims,
        string? projectId,
        string? roleClaimType)
    {
        using var rsa = RSA.Create(2048);
        var signingKey = new RsaSecurityKey(rsa.ExportParameters(true)) { KeyId = "key-id" };

        services.AddAuthentication().AddZitadelJwtBearer(Scheme, options =>
        {
            options.Authority = Authority;
            options.Audience = "client-id";
            options.ProjectId = projectId;
            options.RoleClaimType = roleClaimType ?? options.RoleClaimType;
        });
        services.Configure<JwtBearerOptions>(Scheme, options =>
        {
            options.Configuration = new OpenIdConnectConfiguration { Issuer = Authority };
            options.Configuration.SigningKeys.Add(signingKey);
        });

        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Authority,
            Audience = "client-id",
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.RsaSha256),
            Claims = claims
        });
    }

    private sealed class JsonMessageHandler(string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            });
        }
    }
}

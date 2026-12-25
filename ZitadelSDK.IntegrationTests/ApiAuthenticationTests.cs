using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Claims;
using ZitadelSDK.Authentication;
using ZitadelSDK.Extensions;

namespace ZitadelSDK.IntegrationTests;

[Collection(ZitadelCollection.Name)]
public class ApiAuthenticationTests(ZitadelFixture zitadel)
{
    private const string Scheme = "test";

    [Fact]
    public async Task Introspection_WithClientSecret_AuthenticatesOpaqueToken()
    {
        var result = await IntrospectAsync(zitadel.OpaqueTokenUser.AccessToken, options =>
        {
            options.ClientId = zitadel.ApiClientId;
            options.ClientSecret = zitadel.ApiClientSecret;
        });

        AssertAuthenticatedAs(zitadel.OpaqueTokenUser, result);
    }

    [Fact]
    public async Task Introspection_WithJwtProfile_AuthenticatesOpaqueToken()
    {
        var result = await IntrospectAsync(
            zitadel.OpaqueTokenUser.AccessToken,
            options => options.JwtProfile = zitadel.ApiKey);

        AssertAuthenticatedAs(zitadel.OpaqueTokenUser, result);
    }

    [Fact]
    public async Task Introspection_WithProjectId_ReadsRolesOfThatProject()
    {
        AssertAuthenticatedAs(zitadel.OpaqueTokenUser, await IntrospectForProjectAsync(zitadel.OpaqueTokenUser.ProjectId));

        var otherProject = await IntrospectForProjectAsync("another-project");
        Assert.True(otherProject.Succeeded);
        Assert.False(otherProject.Principal!.IsInRole(ZitadelFixture.RoleKey));

        Task<AuthenticateResult> IntrospectForProjectAsync(string projectId) =>
            IntrospectAsync(zitadel.OpaqueTokenUser.AccessToken, options =>
            {
                options.JwtProfile = zitadel.ApiKey;
                options.ProjectId = projectId;
            });
    }

    [Fact]
    public async Task Introspection_RejectsUnknownToken()
    {
        var result = await IntrospectAsync("unknown-token", options =>
        {
            options.ClientId = zitadel.ApiClientId;
            options.ClientSecret = zitadel.ApiClientSecret;
        });

        Assert.False(result.Succeeded);
        Assert.Equal("Token is inactive.", result.Failure?.Message);
    }

    [Fact]
    public async Task JwtBearer_AuthenticatesJwtToken()
    {
        var result = await JwtBearerAsync(zitadel.JwtTokenUser.ProjectId);

        AssertAuthenticatedAs(zitadel.JwtTokenUser, result);
    }

    [Fact]
    public async Task JwtBearer_RejectsTokenForAnotherAudience()
    {
        var result = await JwtBearerAsync("another-audience");

        Assert.False(result.Succeeded);
    }

    private Task<AuthenticateResult> IntrospectAsync(string token, Action<ZitadelIntrospectionOptions> configure)
    {
        return AuthenticateAsync(token, builder => builder.AddZitadelIntrospection(Scheme, options =>
        {
            options.Authority = zitadel.Authority;
            options.AllowInsecureTransport = true;
            configure(options);
        }));
    }

    private Task<AuthenticateResult> JwtBearerAsync(string audience)
    {
        return AuthenticateAsync(zitadel.JwtTokenUser.AccessToken, builder => builder.AddZitadelJwtBearer(Scheme, options =>
        {
            options.Authority = zitadel.Authority;
            options.RequireHttpsMetadata = false;
            options.Audience = audience;
            options.ProjectId = zitadel.JwtTokenUser.ProjectId;
        }));
    }

    private static async Task<AuthenticateResult> AuthenticateAsync(string token, Action<AuthenticationBuilder> addScheme)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        addScheme(services.AddAuthentication());

        await using var provider = services.BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = provider };
        context.Request.Headers.Authorization = $"Bearer {token}";

        return await context.AuthenticateAsync(Scheme);
    }

    private void AssertAuthenticatedAs(TestUser user, AuthenticateResult result)
    {
        Assert.True(result.Succeeded, result.Failure?.ToString());

        var principal = result.Principal!;
        Assert.Equal(user.Id, principal.FindFirst(ZitadelClaimTypes.UserId)?.Value);
        Assert.Equal(zitadel.OrganizationId, principal.FindFirst(ZitadelClaimTypes.OrganizationId)?.Value);
        Assert.True(principal.IsInRole(ZitadelFixture.RoleKey));
        Assert.True(principal.HasClaim(ZitadelClaimTypes.OrganizationRole(zitadel.OrganizationId), ZitadelFixture.RoleKey));
    }
}

using Grpc.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Zitadel.Auth.V1;
using ZitadelSDK.Extensions;
using ZitadelSDK.Services;

namespace ZitadelSDK.IntegrationTests;

[Collection(ZitadelCollection.Name)]
public class SdkClientTests(ZitadelFixture zitadel)
{
    [Fact]
    public async Task JwtAuth_CallsApiAsServiceAccount()
    {
        var userId = await GetMyUserIdAsync(builder => builder.WithJwtAuth(config =>
        {
            config.KeyId = zitadel.AdminKey.KeyId;
            config.Key = zitadel.AdminKey.Key;
            config.UserId = zitadel.AdminKey.UserId;
            config.AppId = "ignored-for-service-accounts";
        }));

        Assert.Equal(zitadel.AdminKey.UserId, userId);
    }

    [Fact]
    public async Task PatAuth_CallsApiAsServiceAccount()
    {
        var userId = await GetMyUserIdAsync(builder => builder.WithPatAuth(zitadel.AdminPat));

        Assert.Equal(zitadel.AdminKey.UserId, userId);
    }

    [Fact]
    public async Task PatAuth_WithInvalidToken_IsUnauthenticated()
    {
        var exception = await Assert.ThrowsAsync<RpcException>(
            () => GetMyUserIdAsync(builder => builder.WithPatAuth("invalid-token")));

        Assert.Equal(StatusCode.Unauthenticated, exception.StatusCode);
    }

    [Fact]
    public async Task HealthCheck_ReportsHealthy()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddHealthChecks().AddZitadel(zitadel.Authority, allowInsecureTransport: true);

        await using var provider = services.BuildServiceProvider();
        var report = await provider.GetRequiredService<HealthCheckService>().CheckHealthAsync();

        Assert.Equal(HealthStatus.Healthy, report.Status);
    }

    private async Task<string> GetMyUserIdAsync(Action<ZitadelSdkBuilder> configureAuth)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        var builder = services.AddZitadelSdk(options =>
        {
            options.Authority = zitadel.Authority;
            options.AllowInsecureTransport = true;
        });
        configureAuth(builder);
        builder.AddZitadelClient<AuthService.AuthServiceClient>();

        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();
        var client = scope.ServiceProvider.GetRequiredService<AuthService.AuthServiceClient>();

        return (await client.GetMyUserAsync(new GetMyUserRequest())).User.Id;
    }
}

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using System.Net;
using System.Security.Claims;
using System.Text;
using ZitadelSDK.Authentication;
using ZitadelSDK.Extensions;

namespace ZitadelSDK.UnitTests.Authentication;

/// <summary>
/// Runs the introspection handler as an application would, through the registered authentication schemes.
/// </summary>
public class ZitadelIntrospectionSchemeTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Cache_IsNotSharedBetweenSchemes(bool useCustomCacheKey)
    {
        // The token is only valid for the first API
        await using var provider = CreateProvider(
            services => services.AddAuthentication()
                .AddZitadelIntrospection("first", options => Configure(options, "first-client"))
                .AddZitadelIntrospection("second", options => Configure(options, "second-client")),
            clientId => clientId == "first-client");

        Assert.True((await AuthenticateAsync(provider, "first")).Succeeded);
        Assert.False((await AuthenticateAsync(provider, "second")).Succeeded);

        void Configure(ZitadelIntrospectionOptions options, string clientId)
        {
            ConfigureOptions(options, clientId);
            if (useCustomCacheKey)
            {
                options.CacheKeyGenerator = token => $"custom:{token}";
            }
        }
    }

    [Fact]
    public async Task Cache_GivesEachRequestItsOwnPrincipal()
    {
        await using var provider = CreateProvider(services => services.AddAuthentication()
            .AddZitadelIntrospection("test", options => ConfigureOptions(options, "client")));

        for (var request = 0; request < 3; request++)
        {
            var principal = (await AuthenticateAsync(provider, "test")).Principal!;
            var identity = Assert.IsType<ClaimsIdentity>(principal.Identity);

            Assert.DoesNotContain(principal.Claims, claim => claim.Type == "added-by-request");
            identity.AddClaim(new Claim("added-by-request", "value"));
        }
    }

    [Fact]
    public async Task Cache_WorksWhenMemoryCacheHasSizeLimit()
    {
        await using var provider = CreateProvider(services =>
        {
            services.AddMemoryCache(options => options.SizeLimit = 10);
            services.AddAuthentication()
                .AddZitadelIntrospection("test", options => ConfigureOptions(options, "client"));
        });

        var result = await AuthenticateAsync(provider, "test");

        Assert.True(result.Succeeded, result.Failure?.Message);
    }

    [Fact]
    public async Task Identity_UsesNameClaimByDefault()
    {
        await using var provider = CreateProvider(services => services.AddAuthentication()
            .AddZitadelIntrospection("test", options => ConfigureOptions(options, "client")));

        var result = await AuthenticateAsync(provider, "test");

        Assert.Equal("Test User", result.Principal?.Identity?.Name);
    }

    [Fact]
    public void Options_KeepInheritedSettings()
    {
        var timeProvider = new CustomTimeProvider();
        using var provider = CreateProvider(services => services.AddAuthentication()
            .AddZitadelIntrospection("test", options =>
            {
                ConfigureOptions(options, "client");
                options.TimeProvider = timeProvider;
            }));

        var options = provider.GetRequiredService<IOptionsMonitor<ZitadelIntrospectionOptions>>().Get("test");

        Assert.Same(timeProvider, options.TimeProvider);
        Assert.Equal(ZitadelClaimTypes.Role, options.RoleClaimType);
    }

    [Fact]
    public void Options_MissingAuthority_Throws()
    {
        using var provider = CreateProvider(services => services.AddAuthentication()
            .AddZitadelIntrospection("test", options => options.ClientId = "client"));
        var monitor = provider.GetRequiredService<IOptionsMonitor<ZitadelIntrospectionOptions>>();

        var exception = Assert.Throws<InvalidOperationException>(() => monitor.Get("test"));

        Assert.Contains("Authority must be configured", exception.Message);
    }

    private static void ConfigureOptions(ZitadelIntrospectionOptions options, string clientId)
    {
        options.Authority = "https://example.com";
        options.ClientId = clientId;
        options.ClientSecret = "secret";
        options.InactiveTokenRetryCount = 0;
    }

    private static ServiceProvider CreateProvider(
        Action<IServiceCollection> configure,
        Func<string, bool>? isActiveForClient = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        configure(services);
        services.AddHttpClient("ZitadelSDK.Introspection")
            .ConfigurePrimaryHttpMessageHandler(() => new IntrospectionEndpoint(isActiveForClient ?? (_ => true)));

        return services.BuildServiceProvider();
    }

    private static async Task<AuthenticateResult> AuthenticateAsync(IServiceProvider provider, string scheme)
    {
        await using var scope = provider.CreateAsyncScope();
        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Request.Headers.Authorization = "Bearer opaque-token";

        return await context.AuthenticateAsync(scheme);
    }

    private sealed class IntrospectionEndpoint(Func<string, bool> isActiveForClient) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var credentials = Encoding.UTF8.GetString(Convert.FromBase64String(request.Headers.Authorization!.Parameter!));
            var json = isActiveForClient(credentials.Split(':')[0])
                ? "{\"active\":true,\"sub\":\"user-1\",\"name\":\"Test User\"}"
                : "{\"active\":false}";

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class CustomTimeProvider : TimeProvider;
}

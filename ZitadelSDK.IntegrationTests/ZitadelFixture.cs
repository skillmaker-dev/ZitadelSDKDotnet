using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using DotNet.Testcontainers.Networks;
using Google.Protobuf.WellKnownTypes;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Testcontainers.PostgreSql;
using Zitadel.Application.V2;
using Zitadel.Authorization.V2;
using Zitadel.Org.V2;
using Zitadel.Project.V2;
using Zitadel.User.V2;
using ZitadelSDK.Authentication;
using ZitadelSDK.Services;

namespace ZitadelSDK.IntegrationTests;

[CollectionDefinition(Name)]
public sealed class ZitadelCollection : ICollectionFixture<ZitadelFixture>
{
    public const string Name = "Zitadel";
}

/// <summary>
/// Starts a real ZITADEL instance and creates the resources the tests need.
/// Uses the release the SDK was generated from; set ZITADEL_TEST_VERSION to run against a different ZITADEL release.
/// </summary>
public sealed class ZitadelFixture : IAsyncLifetime
{
    public const string RoleKey = "sdk-tester";

    private const string PostgresAlias = "postgres";
    private const string PostgresCredential = "postgres";
    private const string KeyPath = "/sdk-tests-key.json";
    private const string PatPath = "/sdk-tests.pat";
    private const string CredentialExpiration = "2100-01-01T00:00:00Z";

    private static readonly HttpClient Http = new();

    private readonly INetwork _network = new NetworkBuilder().Build();
    private readonly PostgreSqlContainer _postgres;
    private readonly IContainer _zitadel;

    public ZitadelFixture()
    {
        // ZITADEL puts its external address in tokens, so the host port must be known before it starts
        var port = GetFreePort();
        Authority = $"http://localhost:{port}";

        _postgres = new PostgreSqlBuilder("postgres:17-alpine")
            .WithNetwork(_network)
            .WithNetworkAliases(PostgresAlias)
            .WithDatabase("zitadel")
            .WithUsername(PostgresCredential)
            .WithPassword(PostgresCredential)
            .Build();

        var version = Environment.GetEnvironmentVariable("ZITADEL_TEST_VERSION");
        if (string.IsNullOrWhiteSpace(version))
        {
            version = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "ZITADEL_VERSION")).Trim();
        }

        _zitadel = new ContainerBuilder($"ghcr.io/zitadel/zitadel:{version}")
            .WithNetwork(_network)
            .WithPortBinding(port, 8080)
            // The image's default user cannot write the generated credentials
            .WithCreateParameterModifier(parameters => parameters.User = "0")
            .WithCommand("start-from-init", "--masterkey", "sdk-integration-tests-masterkey!")
            .WithEnvironment(new Dictionary<string, string>
            {
                ["ZITADEL_EXTERNALDOMAIN"] = "localhost",
                ["ZITADEL_EXTERNALPORT"] = port.ToString(),
                ["ZITADEL_EXTERNALSECURE"] = "false",
                ["ZITADEL_TLS_ENABLED"] = "false",
                ["ZITADEL_DATABASE_POSTGRES_DSN"] =
                    $"postgresql://{PostgresCredential}:{PostgresCredential}@{PostgresAlias}:5432/zitadel?sslmode=disable",
                ["ZITADEL_FIRSTINSTANCE_MACHINEKEYPATH"] = KeyPath,
                ["ZITADEL_FIRSTINSTANCE_PATPATH"] = PatPath,
                ["ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_USERNAME"] = "sdk-tests",
                ["ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_NAME"] = "SDK tests",
                ["ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINEKEY_TYPE"] = "1",
                ["ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINEKEY_EXPIRATIONDATE"] = CredentialExpiration,
                ["ZITADEL_FIRSTINSTANCE_ORG_MACHINE_PAT_EXPIRATIONDATE"] = CredentialExpiration
            })
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(
                request => request.ForPort(8080).ForPath("/debug/ready"),
                strategy => strategy.WithTimeout(TimeSpan.FromMinutes(3))))
            .Build();
    }

    public string Authority { get; }

    /// <summary>Key of the instance's admin service account.</summary>
    public JwtProfileConfig AdminKey { get; private set; } = null!;

    /// <summary>Personal access token of the instance's admin service account.</summary>
    public string AdminPat { get; private set; } = null!;

    public string OrganizationId { get; private set; } = null!;

    public string ApiClientId { get; private set; } = null!;

    public string ApiClientSecret { get; private set; } = null!;

    /// <summary>Key of an API application, for introspection with a JWT profile.</summary>
    public JwtProfileConfig ApiKey { get; private set; } = null!;

    public TestUser OpaqueTokenUser { get; private set; } = null!;

    public TestUser JwtTokenUser { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        await _postgres.StartAsync();
        await _zitadel.StartAsync();

        AdminKey = ParseKey(await _zitadel.ReadFileAsync(KeyPath));
        AdminPat = Encoding.UTF8.GetString(await _zitadel.ReadFileAsync(PatPath)).Trim();

        await CreateResourcesAsync();
    }

    public async Task DisposeAsync()
    {
        await _zitadel.DisposeAsync();
        await _postgres.DisposeAsync();
        await _network.DisposeAsync();
    }

    private async Task CreateResourcesAsync()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddZitadelSdk(options =>
        {
            options.Authority = Authority;
            options.AllowInsecureTransport = true;
        }).WithPatAuth(AdminPat);

        await using var provider = services.BuildServiceProvider();
        var sdk = provider.GetRequiredService<IZitadelSdk>();

        var organizations = await sdk.GetClient<OrganizationService.OrganizationServiceClient>()
            .ListOrganizationsAsync(new ListOrganizationsRequest());
        OrganizationId = Assert.Single(organizations.Result).Id;

        var projects = sdk.GetClient<ProjectService.ProjectServiceClient>();
        var project = await projects.CreateProjectAsync(new CreateProjectRequest
        {
            OrganizationId = OrganizationId,
            Name = "SDK tests"
        });
        await projects.AddProjectRoleAsync(new AddProjectRoleRequest
        {
            ProjectId = project.ProjectId,
            RoleKey = RoleKey,
            DisplayName = "SDK tester"
        });

        var applications = sdk.GetClient<ApplicationService.ApplicationServiceClient>();
        var basicApi = await CreateApiAsync(applications, project.ProjectId, "Basic API", APIAuthMethodType.Basic);
        ApiClientId = basicApi.ApiConfiguration.ClientId;
        ApiClientSecret = basicApi.ApiConfiguration.ClientSecret;

        var keyApi = await CreateApiAsync(applications, project.ProjectId, "Key API", APIAuthMethodType.PrivateKeyJwt);
        var apiKey = await applications.CreateApplicationKeyAsync(new CreateApplicationKeyRequest
        {
            ProjectId = project.ProjectId,
            ApplicationId = keyApi.ApplicationId,
            ExpirationDate = Timestamp.FromDateTime(DateTime.UtcNow.AddDays(1))
        });
        ApiKey = ParseKey(apiKey.KeyDetails.ToByteArray());

        OpaqueTokenUser = await CreateUserAsync(sdk, project.ProjectId, "opaque-user", AccessTokenType.Bearer);
        JwtTokenUser = await CreateUserAsync(sdk, project.ProjectId, "jwt-user", AccessTokenType.Jwt);
    }

    private static async Task<CreateApplicationResponse> CreateApiAsync(
        ApplicationService.ApplicationServiceClient applications,
        string projectId,
        string name,
        APIAuthMethodType authMethod)
    {
        return await applications.CreateApplicationAsync(new CreateApplicationRequest
        {
            ProjectId = projectId,
            Name = name,
            ApiConfiguration = new CreateAPIApplicationRequest { AuthMethodType = authMethod }
        });
    }

    private async Task<TestUser> CreateUserAsync(
        IZitadelSdk sdk,
        string projectId,
        string username,
        AccessTokenType tokenType)
    {
        var users = sdk.GetClient<UserService.UserServiceClient>();
        var user = await users.CreateUserAsync(new CreateUserRequest
        {
            OrganizationId = OrganizationId,
            Username = username,
            Machine = new CreateUserRequest.Types.Machine { Name = username, AccessTokenType = tokenType }
        });
        await sdk.GetClient<AuthorizationService.AuthorizationServiceClient>().CreateAuthorizationAsync(
            new CreateAuthorizationRequest
            {
                UserId = user.Id,
                ProjectId = projectId,
                OrganizationId = OrganizationId,
                RoleKeys = { RoleKey }
            });
        var key = await users.AddKeyAsync(new AddKeyRequest
        {
            UserId = user.Id,
            ExpirationDate = Timestamp.FromDateTime(DateTime.UtcNow.AddDays(1))
        });

        var accessToken = await GetAccessTokenAsync(ParseKey(key.KeyContent.ToByteArray()), projectId);
        return new TestUser(user.Id, projectId, accessToken);
    }

    private async Task<string> GetAccessTokenAsync(JwtProfileConfig key, string projectId)
    {
        using var response = await Http.PostAsync($"{Authority}/oauth/v2/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["scope"] = $"openid urn:zitadel:iam:user:resourceowner urn:zitadel:iam:org:projects:roles urn:zitadel:iam:org:project:id:{projectId}:aud",
            ["assertion"] = await key.GetSignedJwtAsync(Authority, allowInsecureTransport: true)
        }));

        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<TokenResponse>())!.AccessToken!;
    }

    private static JwtProfileConfig ParseKey(byte[] json) =>
        JsonSerializer.Deserialize<JwtProfileConfig>(json, JsonSerializerOptions.Web)!;

    private static int GetFreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}

/// <summary>A service account that has <see cref="ZitadelFixture.RoleKey"/> on the test project.</summary>
public sealed record TestUser(string Id, string ProjectId, string AccessToken);

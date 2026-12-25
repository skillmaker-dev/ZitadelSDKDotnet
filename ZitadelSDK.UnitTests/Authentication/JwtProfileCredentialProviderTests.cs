using Microsoft.Extensions.Logging;
using NSubstitute;
using System.Net;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text;
using ZitadelSDK.Authentication;
using ZitadelSDK.Credentials;
using ZitadelSDK.UnitTests.TestHelpers;

namespace ZitadelSDK.UnitTests.Authentication;

public class JwtProfileCredentialProviderTests
{
    [Fact]
    public async Task CreateCallCredentials_UsesCachedTokenAndAddsAuthorizationHeader()
    {
        // Arrange
        var config = CreateConfig();
        var handler = new QueueHttpMessageHandler();
        handler.EnqueueResponse(CreateTokenResponse("token-1", expiresIn: 3600));

        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient(handler));

        var logger = Substitute.For<ILogger<JwtProfileCredentialProvider>>();
        var provider = new JwtProfileCredentialProvider(config, httpClientFactory, logger);

        var credentials = provider.CreateCallCredentials("https://example.com");

        // Act
        var firstMetadata = await CallCredentialsTestHelper.InvokeAsync(credentials);
        var firstHeader = Assert.Single(firstMetadata);

        // Assert
        Assert.Equal("authorization", firstHeader.Key);
        Assert.Equal("Bearer token-1", firstHeader.Value);
        Assert.Equal(1, handler.CallCount);

        var secondMetadata = await CallCredentialsTestHelper.InvokeAsync(credentials);
        var secondHeader = Assert.Single(secondMetadata);
        Assert.Equal("Bearer token-1", secondHeader.Value);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task CreateCallCredentials_WithUserIdAndApplicationIds_SignsAssertionAsServiceAccount()
    {
        var config = CreateConfig();
        config.UserId = "user-id";
        config.AppId = "app-id";

        var handler = new QueueHttpMessageHandler();
        handler.EnqueueResponse(CreateTokenResponse("token-1", expiresIn: 3600));

        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient(handler));

        var logger = Substitute.For<ILogger<JwtProfileCredentialProvider>>();
        var provider = new JwtProfileCredentialProvider(config, httpClientFactory, logger);

        await CallCredentialsTestHelper.InvokeAsync(provider.CreateCallCredentials("https://example.com"));

        var form = await handler.LastRequest!.Content!.ReadAsStringAsync();
        var assertion = form.Split('&').Single(field => field.StartsWith("assertion=", StringComparison.Ordinal))["assertion=".Length..];
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(assertion);

        Assert.Equal("user-id", jwt.Subject);
        Assert.Equal("user-id", jwt.Issuer);
    }

    [Fact]
    public async Task JwtProfileConfig_GetSignedJwtAsync_PrefersClientIdForIntrospection()
    {
        var config = CreateConfig();
        config.UserId = "user-id";
        config.AppId = "app-id";

        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(await config.GetSignedJwtAsync("https://example.com"));

        Assert.Equal("client-id", jwt.Subject);
        Assert.Equal("client-id", jwt.Issuer);
    }

    [Fact]
    public async Task CreateCallCredentials_ReusesShortLivedToken()
    {
        var handler = new QueueHttpMessageHandler();
        handler.EnqueueResponse(CreateTokenResponse("token-1", expiresIn: 240));

        var credentials = CreateProvider(handler).CreateCallCredentials("https://example.com");

        await CallCredentialsTestHelper.InvokeAsync(credentials);
        await CallCredentialsTestHelper.InvokeAsync(credentials);

        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task CreateCallCredentials_WhenCallIsCancelled_StopsTokenRequestAndAllowsTheNextOne()
    {
        var handler = new HangOnceHttpMessageHandler(CreateTokenResponse("token-1", expiresIn: 3600));
        var credentials = CreateProvider(handler).CreateCallCredentials("https://example.com");
        using var cancellation = new CancellationTokenSource();

        var cancelledCall = CallCredentialsTestHelper.InvokeAsync(credentials, cancellation.Token);
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelledCall.WaitAsync(TimeSpan.FromSeconds(5)));

        var metadata = await CallCredentialsTestHelper.InvokeAsync(credentials).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("Bearer token-1", Assert.Single(metadata).Value);
    }

    [Fact]
    public async Task JwtProfileConfig_GetSignedJwtAsync_AcceptsKeyWithEscapedLineBreaks()
    {
        var config = CreateConfig();
        config.Key = config.Key.ReplaceLineEndings("\\n");

        Assert.NotEmpty(await config.GetSignedJwtAsync("https://example.com"));
    }

    [Fact]
    public async Task CreateCallCredentials_InvalidAuthority_Throws()
    {
        // Arrange
        var config = CreateConfig();
        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        var logger = Substitute.For<ILogger<JwtProfileCredentialProvider>>();
        var provider = new JwtProfileCredentialProvider(config, httpClientFactory, logger);

        var credentials = provider.CreateCallCredentials("invalid-authority");

        // Act & Assert
        await Assert.ThrowsAsync<InvalidOperationException>(() => CallCredentialsTestHelper.InvokeAsync(credentials));
    }

    [Fact]
    public async Task CreateCallCredentials_HttpAuthority_ThrowsWhenInsecureTransportIsDisabled()
    {
        var config = CreateConfig();
        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        var logger = Substitute.For<ILogger<JwtProfileCredentialProvider>>();
        var provider = new JwtProfileCredentialProvider(config, httpClientFactory, logger);

        var credentials = provider.CreateCallCredentials("http://example.com");

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => CallCredentialsTestHelper.InvokeAsync(credentials));

        Assert.Contains("HTTPS", exception.Message);
    }

    [Fact]
    public async Task CreateCallCredentials_HttpAuthority_AllowsTokenExchangeWhenInsecureTransportIsEnabled()
    {
        var config = CreateConfig();
        var handler = new QueueHttpMessageHandler();
        handler.EnqueueResponse(CreateTokenResponse("token-1", expiresIn: 3600));

        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient(handler));

        var logger = Substitute.For<ILogger<JwtProfileCredentialProvider>>();
        var provider = new JwtProfileCredentialProvider(
            config,
            httpClientFactory,
            logger,
            allowInsecureTransport: true);

        var credentials = provider.CreateCallCredentials("http://example.com");
        var metadata = await CallCredentialsTestHelper.InvokeAsync(credentials);

        var header = Assert.Single(metadata);
        Assert.Equal("authorization", header.Key);
        Assert.Equal("Bearer token-1", header.Value);
        Assert.Equal("http://example.com/oauth/v2/token", handler.LastRequest?.RequestUri?.ToString());
    }

    [Fact]
    public async Task CreateCallCredentials_NonSuccessResponseThrows()
    {
        // Arrange
        var config = CreateConfig();
        var handler = new QueueHttpMessageHandler();
        handler.EnqueueResponse(new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("error-details-with-sensitive-content")
        });

        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient(handler));

        var logger = Substitute.For<ILogger<JwtProfileCredentialProvider>>();
        var provider = new JwtProfileCredentialProvider(config, httpClientFactory, logger);

        var credentials = provider.CreateCallCredentials("https://example.com");

        // Act & Assert
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => CallCredentialsTestHelper.InvokeAsync(credentials));
        Assert.Contains("Failed to obtain access token", exception.Message);
        Assert.DoesNotContain("error-details-with-sensitive-content", exception.Message);
    }

    [Fact]
    public async Task JwtProfileConfig_GetSignedJwtAsync_CanGenerateMultipleAssertions()
    {
        var config = CreateConfig();

        var firstToken = await config.GetSignedJwtAsync("https://example.com");
        var secondToken = await config.GetSignedJwtAsync("https://example.com");

        Assert.False(string.IsNullOrWhiteSpace(firstToken));
        Assert.False(string.IsNullOrWhiteSpace(secondToken));

        var handler = new JwtSecurityTokenHandler();
        Assert.Equal("key-id", handler.ReadJwtToken(firstToken).Header.Kid);
        Assert.Equal("key-id", handler.ReadJwtToken(secondToken).Header.Kid);
    }

    [Fact]
    public async Task JwtProfileConfig_GetSignedJwtAsync_AllowsHttpWhenInsecureTransportIsEnabled()
    {
        var config = CreateConfig();

        var token = await config.GetSignedJwtAsync("http://example.com", allowInsecureTransport: true);

        var handler = new JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(token);

        Assert.Equal("http://example.com", jwt.Audiences.Single());
    }

    [Fact]
    public async Task Application_GetSignedJwtAsync_CanGenerateMultipleAssertions()
    {
        var application = new Application
        {
            AppId = "app-id",
            ClientId = "client-id",
            KeyId = "key-id",
            Key = CreatePrivateKey()
        };

        var firstToken = await application.GetSignedJwtAsync("https://example.com");
        var secondToken = await application.GetSignedJwtAsync("https://example.com");

        Assert.False(string.IsNullOrWhiteSpace(firstToken));
        Assert.False(string.IsNullOrWhiteSpace(secondToken));

        var handler = new JwtSecurityTokenHandler();
        Assert.Equal("key-id", handler.ReadJwtToken(firstToken).Header.Kid);
        Assert.Equal("key-id", handler.ReadJwtToken(secondToken).Header.Kid);
    }

    [Fact]
    public async Task Application_GetSignedJwtAsync_AllowsHttpWhenInsecureTransportIsEnabled()
    {
        var application = new Application
        {
            AppId = "app-id",
            ClientId = "client-id",
            KeyId = "key-id",
            Key = CreatePrivateKey()
        };

        var token = await application.GetSignedJwtAsync("http://example.com", allowInsecureTransport: true);

        var handler = new JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(token);

        Assert.Equal("http://example.com", jwt.Audiences.Single());
    }

    private static JwtProfileCredentialProvider CreateProvider(HttpMessageHandler handler)
    {
        var httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(handler, disposeHandler: false));

        return new JwtProfileCredentialProvider(
            CreateConfig(),
            httpClientFactory,
            Substitute.For<ILogger<JwtProfileCredentialProvider>>());
    }

    private static JwtProfileConfig CreateConfig()
    {
        return new JwtProfileConfig
        {
            KeyId = "key-id",
            ClientId = "client-id",
            Key = CreatePrivateKey()
        };
    }

    private static string CreatePrivateKey()
    {
        using var rsa = RSA.Create(2048);
        var privateKey = rsa.ExportPkcs8PrivateKey();
        return $"-----BEGIN PRIVATE KEY-----\n{Convert.ToBase64String(privateKey, Base64FormattingOptions.InsertLineBreaks)}\n-----END PRIVATE KEY-----";
    }

    private static HttpResponseMessage CreateTokenResponse(string token, int expiresIn)
    {
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                $"{{\"access_token\":\"{token}\",\"token_type\":\"Bearer\",\"expires_in\":{expiresIn}}}",
                Encoding.UTF8,
                "application/json")
        };
    }

    private sealed class HangOnceHttpMessageHandler(HttpResponseMessage response) : HttpMessageHandler
    {
        private bool _hasHung;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (!_hasHung)
            {
                _hasHung = true;
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return response;
        }
    }
}

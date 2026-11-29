using System.Net;
using System.Text.Json;

namespace Chord.Account.Issuer.Tests;

/// <summary>Discovery and the key set are served before the GitHub client secret has a value.</summary>
public sealed class DiscoveryTests : IAsyncLifetime
{
    private readonly IssuerFactory _factory = new() { ClientSecret = null };

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    public ValueTask InitializeAsync() => _factory.InitializeAsync();

    public ValueTask DisposeAsync() => _factory.DisposeAsync();

    [Fact]
    public async Task Discovery_describes_the_issuer()
    {
        using var client = _factory.Browser(handleCookies: false);

        using var json = JsonDocument.Parse(await client.GetStringAsync("/.well-known/openid-configuration", Cancel));
        var document = json.RootElement;

        Assert.Equal(IssuerFactory.Issuer, document.GetProperty("issuer").GetString());
        Assert.Equal(["S256"], document.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(value => value.GetString()));
        Assert.True(document.GetProperty("require_pushed_authorization_requests").GetBoolean());
        Assert.Equal(IssuerFactory.Issuer + "connect/par", document.GetProperty("pushed_authorization_request_endpoint").GetString());
        Assert.Equal(IssuerFactory.Issuer + ".well-known/jwks", document.GetProperty("jwks_uri").GetString());
        Assert.Contains("chord.sync", document.GetProperty("scopes_supported").EnumerateArray().Select(value => value.GetString()));
    }

    [Fact]
    public async Task The_key_set_holds_one_RSA_key()
    {
        using var client = _factory.Browser(handleCookies: false);

        using var json = JsonDocument.Parse(await client.GetStringAsync("/.well-known/jwks", Cancel));
        var key = Assert.Single(json.RootElement.GetProperty("keys").EnumerateArray());

        Assert.Equal("RSA", key.GetProperty("kty").GetString());
        Assert.Equal("RS256", key.GetProperty("alg").GetString());
        Assert.False(key.TryGetProperty("d", out _));
    }

    [Fact]
    public async Task Sign_in_waits_for_the_client_secret()
    {
        using var desktop = new Desktop(_factory);
        var requestUri = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));

        using var github = await desktop.ContinueAsync();

        Assert.Equal(HttpStatusCode.ServiceUnavailable, github.StatusCode);
    }
}

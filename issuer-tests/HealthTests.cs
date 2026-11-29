using System.Net;

namespace Chord.Account.Issuer.Tests;

/// <summary>The health route, and the origin-secret check in front of every route.</summary>
public sealed class HealthTests(IssuerFactory factory) : IClassFixture<IssuerFactory>
{
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_health_route_answers_ok()
    {
        using var client = factory.Browser();
        using var response = await client.GetAsync(IssuerApp.HealthPath, Cancel);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("{\"status\":\"ok\"}", await response.Content.ReadAsStringAsync(Cancel));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("wrong-secret")]
    public async Task A_request_without_the_origin_secret_is_refused(string? secret)
    {
        using var client = factory.Browser();
        _ = client.DefaultRequestHeaders.Remove(OriginSecret.HeaderName);
        if (secret is not null)
        {
            client.DefaultRequestHeaders.Add(OriginSecret.HeaderName, secret);
        }

        foreach (var path in new[] { IssuerApp.HealthPath, "/.well-known/openid-configuration", "/.well-known/jwks", "/connect/token" })
        {
            using var response = await client.GetAsync(path, Cancel);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }
    }
}

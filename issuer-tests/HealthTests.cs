using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Chord.Account.Issuer.Tests;

/// <summary>The health route answers without a table or a secret.</summary>
public sealed class HealthTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public async Task The_health_route_answers_ok()
    {
        using var client = factory.CreateClient();
        using var response = await client.GetAsync(IssuerApp.HealthPath, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("{\"status\":\"ok\"}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
}

using System.Globalization;
using Amazon.DynamoDBv2.Model;

namespace Chord.Account.Issuer.Tests;

/// <summary>The <c>device_token</c> hint keeps a device's id across a new sign-in, and only for the same account.</summary>
public sealed class DeviceHintTests(IssuerFactory factory) : IClassFixture<IssuerFactory>
{
    [Fact]
    public async Task A_hint_from_the_same_account_keeps_the_device_id()
    {
        using var desktop = new Desktop(factory);
        var githubId = TokenTests.NewGitHubId();
        var first = await desktop.TokensAsync(githubId);

        var again = await desktop.TokensAsync(githubId, ("device_token", first.AccessToken), ("max_age", "0"));

        Assert.Equal(first.Subject, again.Subject);
        Assert.Equal(first.DeviceId, again.DeviceId);
        Assert.True(again.AuthTime >= first.AuthTime);
    }

    [Fact]
    public async Task A_hint_from_another_account_is_ignored()
    {
        using var desktop = new Desktop(factory);
        var first = await desktop.TokensAsync(TokenTests.NewGitHubId());

        var other = await desktop.TokensAsync(TokenTests.NewGitHubId(), ("device_token", first.AccessToken));

        Assert.NotEqual(first.Subject, other.Subject);
        Assert.NotEqual(first.DeviceId, other.DeviceId);
    }

    [Fact]
    public async Task A_hint_that_is_not_an_access_token_of_the_issuer_is_ignored()
    {
        using var desktop = new Desktop(factory);
        var githubId = TokenTests.NewGitHubId();
        var first = await desktop.TokensAsync(githubId);

        // The ID token is signed by the issuer but is not an access token.
        var withIdToken = await desktop.TokensAsync(githubId, ("device_token", first.IdToken));
        var withGarbage = await desktop.TokensAsync(githubId, ("device_token", "not-a-token"));
        var tampered = first.AccessToken[..^4] + (first.AccessToken[^4..] == "AAAA" ? "BBBB" : "AAAA");
        var withTampered = await desktop.TokensAsync(githubId, ("device_token", tampered));

        Assert.NotEqual(first.DeviceId, withIdToken.DeviceId);
        Assert.NotEqual(first.DeviceId, withGarbage.DeviceId);
        Assert.NotEqual(first.DeviceId, withTampered.DeviceId);
        Assert.Equal(first.Subject, withGarbage.Subject);
    }

    [Fact]
    public async Task A_hint_for_a_removed_device_is_ignored()
    {
        using var desktop = new Desktop(factory);
        var githubId = TokenTests.NewGitHubId();
        var first = await desktop.TokensAsync(githubId);

        _ = await factory.DynamoDb.PutItemAsync(factory.AccountTable, new Dictionary<string, AttributeValue>(TokenTests.Key("ACCOUNT#" + first.Subject, "REVOKED#" + first.DeviceId))
        {
            ["ttl"] = new AttributeValue { N = DateTimeOffset.UtcNow.AddDays(30).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture) },
        }, TestContext.Current.CancellationToken);

        var again = await desktop.TokensAsync(githubId, ("device_token", first.AccessToken));

        Assert.Equal(first.Subject, again.Subject);
        Assert.NotEqual(first.DeviceId, again.DeviceId);
    }
}

using Amazon.DynamoDBv2.Model;
using Microsoft.Extensions.DependencyInjection;

namespace Chord.Account.Issuer.Tests;

/// <summary>A sign-in whose pushed request names the account it is for with <c>only_account</c> creates no account.</summary>
public sealed class NamedSignInTests(IssuerFactory factory) : IClassFixture<IssuerFactory>
{
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_named_sign_in_by_a_GitHub_user_with_no_account_creates_nothing_and_answers_no_account()
    {
        using var desktop = new Desktop(factory);
        var owner = await desktop.TokensAsync(TokenTests.NewGitHubId());
        var stranger = TokenTests.NewGitHubId();
        var itemsBefore = await CountItemsAsync();

        var requestUri = await desktop.RequestUriAsync(("only_account", owner.Subject), ("max_age", "0"), ("device_token", owner.AccessToken));
        var loopback = await desktop.SignInAsync(requestUri, stranger);

        Assert.StartsWith(desktop.RedirectUri + "?", loopback.AbsoluteUri, StringComparison.Ordinal);
        var query = Desktop.Query(loopback);
        Assert.Equal("no_account", query["error"]);
        Assert.Equal(desktop.State, query["state"]);
        Assert.False(query.ContainsKey("code"));
        Assert.Null(await LinkedAccountAsync(stranger));
        Assert.Equal(itemsBefore, await CountItemsAsync());
    }

    [Fact]
    public async Task A_named_sign_in_by_the_account_s_own_GitHub_user_signs_in_as_before()
    {
        using var desktop = new Desktop(factory);
        var githubId = TokenTests.NewGitHubId();
        var first = await desktop.TokensAsync(githubId);
        var itemsBefore = await CountItemsAsync();

        var again = await desktop.TokensAsync(githubId, ("only_account", first.Subject), ("max_age", "0"), ("device_token", first.AccessToken));

        Assert.Equal(first.Subject, again.Subject);
        Assert.Equal(first.DeviceId, again.DeviceId);
        Assert.Equal(FakeGitHub.Login(githubId), again.Id.GetProperty("preferred_username").GetString());
        Assert.Equal(itemsBefore, await CountItemsAsync());
    }

    [Fact]
    public async Task A_named_sign_in_by_another_GitHub_user_with_an_account_signs_in_to_that_account_with_a_new_device()
    {
        using var desktop = new Desktop(factory);
        var owner = await desktop.TokensAsync(TokenTests.NewGitHubId());
        var otherId = TokenTests.NewGitHubId();
        var other = await desktop.TokensAsync(otherId);
        var itemsBefore = await CountItemsAsync();

        var signed = await desktop.TokensAsync(otherId, ("only_account", owner.Subject), ("max_age", "0"), ("device_token", owner.AccessToken));

        Assert.Equal(other.Subject, signed.Subject);
        Assert.NotEqual(owner.DeviceId, signed.DeviceId);
        Assert.Equal(itemsBefore, await CountItemsAsync());
    }

    [Fact]
    public async Task An_unnamed_first_sign_in_creates_the_account()
    {
        using var desktop = new Desktop(factory);
        var githubId = TokenTests.NewGitHubId();
        Assert.Null(await LinkedAccountAsync(githubId));

        var tokens = await desktop.TokensAsync(githubId);

        Assert.Equal(tokens.Subject, await LinkedAccountAsync(githubId));
        var meta = await factory.DynamoDb.GetItemAsync(factory.AccountTable, TokenTests.Key("ACCOUNT#" + tokens.Subject, "META"), Cancel);
        Assert.True(meta.IsItemSet);
        Assert.Equal(Design.TermsVersion, meta.Item["terms_version"].S);
    }

    private async Task<string?> LinkedAccountAsync(long githubId)
    {
        var hash = await factory.Services.GetRequiredService<GitHub>().HashAsync(githubId, Cancel);
        var link = await factory.DynamoDb.GetItemAsync(factory.AccountTable, TokenTests.Key("GITHUB#" + hash, "LINK"), Cancel);
        return link.IsItemSet ? link.Item["account_id"].S : null;
    }

    private async Task<int?> CountItemsAsync() =>
        (await factory.DynamoDb.ScanAsync(new ScanRequest { TableName = factory.AccountTable, Select = Amazon.DynamoDBv2.Select.COUNT, ConsistentRead = true }, Cancel)).Count;
}

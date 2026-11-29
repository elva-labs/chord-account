using System.Net;

namespace Chord.Account.Issuer.Tests;

/// <summary>A GitHub that is slow, down or answers with something other than JSON, with an issuer of its own for each test.</summary>
public sealed class GitHubFailureTests : IAsyncLifetime
{
    private readonly IssuerFactory _factory = new();

    public ValueTask InitializeAsync() => _factory.InitializeAsync();

    public ValueTask DisposeAsync() => _factory.DisposeAsync();

    [Fact]
    public async Task A_revoke_that_hangs_still_signs_in()
    {
        _factory.GitHub.RevokeHangs = true;
        using var desktop = new Desktop(_factory);

        var tokens = await desktop.TokensAsync(TokenTests.NewGitHubId());

        Assert.NotEmpty(tokens.Subject);
        Assert.Empty(_factory.GitHub.Revoked);
    }

    [Fact]
    public async Task A_revoke_that_fails_still_signs_in()
    {
        _factory.GitHub.RevokeFails = true;
        using var desktop = new Desktop(_factory);

        var tokens = await desktop.TokensAsync(TokenTests.NewGitHubId());

        Assert.NotEmpty(tokens.Subject);
        Assert.Empty(_factory.GitHub.Revoked);
    }

    [Fact]
    public async Task A_user_read_that_hangs_answers_bad_gateway_and_revokes()
    {
        _factory.GitHub.UserHangs = true;

        using var callback = await CallbackAsync();

        Assert.Equal(HttpStatusCode.BadGateway, callback.StatusCode);
        _ = Assert.Single(_factory.GitHub.Revoked);
    }

    [Fact]
    public async Task A_user_read_that_is_not_JSON_answers_bad_gateway_and_revokes()
    {
        _factory.GitHub.UserBody = "<html>Unicorn!</html>";

        using var callback = await CallbackAsync();

        Assert.Equal(HttpStatusCode.BadGateway, callback.StatusCode);
        _ = Assert.Single(_factory.GitHub.Revoked);
    }

    private async Task<HttpResponseMessage> CallbackAsync()
    {
        using var desktop = new Desktop(_factory);
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(await desktop.RequestUriAsync()));
        using var atGitHub = await desktop.ContinueAsync();
        return await desktop.ApproveAtGitHubAsync(atGitHub, TokenTests.NewGitHubId());
    }
}

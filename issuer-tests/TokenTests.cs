using System.Net;
using System.Text;
using System.Text.Json;
using Amazon.DynamoDBv2.Model;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Chord.Account.Issuer.Tests;

/// <summary>The round trip: a pushed request, sign-in through GitHub, the code, the tokens, and a refresh.</summary>
public sealed class TokenTests(IssuerFactory factory) : IClassFixture<IssuerFactory>
{
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    internal static long NewGitHubId() => Random.Shared.NextInt64(1, 1L << 40);

    [Fact]
    public async Task A_sign_in_issues_the_tokens_the_design_describes()
    {
        using var desktop = new Desktop(factory);
        var githubId = NewGitHubId();
        var revokedBefore = factory.GitHub.Revoked.Count;

        var tokens = await desktop.TokensAsync(githubId);

        Assert.Equal("at+jwt", tokens.AccessHeader.GetProperty("typ").GetString());
        Assert.Equal("RS256", tokens.AccessHeader.GetProperty("alg").GetString());
        var access = tokens.Access;
        Assert.Equal(IssuerFactory.Issuer, access.GetProperty("iss").GetString());
        Assert.Equal("chord-account-api", access.GetProperty("aud").GetString());
        Assert.Equal("chord-desktop", access.GetProperty("client_id").GetString());
        Assert.Equal(Desktop.Scopes.Split(' ').Order(), access.GetProperty("scope").GetString()!.Split(' ').Order());
        Assert.Equal(900, access.GetProperty("exp").GetInt64() - access.GetProperty("iat").GetInt64());
        Assert.False(string.IsNullOrEmpty(access.GetProperty("jti").GetString()));
        Assert.InRange(tokens.AuthTime, DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 60, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Assert.Equal(22, tokens.DeviceId.Length);
        Assert.Equal(22, tokens.Subject.Length);
        Assert.Equal(
            ["aud", "auth_time", "client_id", "did", "exp", "iat", "iss", "jti", "scope", "sub"],
            access.EnumerateObject().Select(claim => claim.Name).Where(name => name != "nbf" && !name.StartsWith("oi_", StringComparison.Ordinal)).Order());

        var id = tokens.Id;
        Assert.Equal(tokens.Subject, id.GetProperty("sub").GetString());
        Assert.Equal(tokens.AuthTime, id.GetProperty("auth_time").GetInt64());
        Assert.Equal(FakeGitHub.Login(githubId), id.GetProperty("preferred_username").GetString());
        Assert.Equal(FakeGitHub.Avatar(githubId), id.GetProperty("picture").GetString());
        Assert.Equal("chord-desktop", id.GetProperty("aud").GetString());
        Assert.False(id.TryGetProperty("did", out _));

        Assert.DoesNotContain('.', tokens.RefreshToken);
        Assert.Equal(revokedBefore + 1, factory.GitHub.Revoked.Count);

        await AssertSignedByJwksAsync(desktop, tokens.AccessToken);

        var (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
        var refreshed = Tokens.From(body);
        Assert.Equal(tokens.Subject, refreshed.Subject);
        Assert.Equal(tokens.DeviceId, refreshed.DeviceId);
        Assert.Equal(tokens.AuthTime, refreshed.AuthTime);
        Assert.NotEqual(tokens.RefreshToken, refreshed.RefreshToken);
        await AssertSignedByJwksAsync(desktop, refreshed.AccessToken);
    }

    [Fact]
    public async Task The_same_GitHub_account_signs_in_to_the_same_account()
    {
        using var desktop = new Desktop(factory);
        var githubId = NewGitHubId();

        var first = await desktop.TokensAsync(githubId);
        var second = await desktop.TokensAsync(githubId);
        var other = await desktop.TokensAsync(NewGitHubId());

        Assert.Equal(first.Subject, second.Subject);
        Assert.NotEqual(first.DeviceId, second.DeviceId);
        Assert.NotEqual(first.Subject, other.Subject);
    }

    [Fact]
    public async Task No_table_holds_the_login_the_picture_or_anything_else_GitHub_said()
    {
        using var desktop = new Desktop(factory);
        var githubId = NewGitHubId();
        var tokens = await desktop.TokensAsync(githubId);
        _ = await desktop.RefreshAsync(tokens.RefreshToken);

        var everything = new StringBuilder();
        foreach (var table in new[] { factory.AccountTable, factory.OpenIddictTable, factory.KeyRingTable })
        {
            var response = await factory.DynamoDb.ScanAsync(new ScanRequest { TableName = table }, Cancel);
            foreach (var item in response.Items)
            {
                foreach (var (name, value) in item)
                {
                    _ = everything.Append(name).Append('=').Append(Flatten(value)).Append('\n');
                }
            }
        }

        var text = everything.ToString();
        Assert.Contains(tokens.Subject, text, StringComparison.Ordinal);
        foreach (var secret in new[] { FakeGitHub.Login(githubId), "avatars.githubusercontent.com", "someone@example.com", "A Name", githubId.ToString(System.Globalization.CultureInfo.InvariantCulture) })
        {
            Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_used_refresh_token_is_refused_and_ends_its_successor()
    {
        using var desktop = new Desktop(factory);
        var tokens = await desktop.TokensAsync(NewGitHubId());

        var (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, status);
        var successor = Tokens.From(body);

        (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());

        (status, body) = await desktop.RefreshAsync(successor.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_code_is_redeemed_once()
    {
        using var desktop = new Desktop(factory);
        var code = await desktop.CodeAsync(NewGitHubId());

        var (status, _) = await desktop.RedeemAsync(code);
        Assert.Equal(HttpStatusCode.OK, status);

        (status, var body) = await desktop.RedeemAsync(code);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_removed_device_cannot_refresh_until_its_mark_expires()
    {
        using var desktop = new Desktop(factory);
        var tokens = await desktop.TokensAsync(NewGitHubId());

        await PutRevokedAsync(tokens, DateTimeOffset.UtcNow.AddDays(30).ToUnixTimeSeconds());
        var (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());

        var other = await desktop.TokensAsync(NewGitHubId());
        await PutRevokedAsync(other, DateTimeOffset.UtcNow.AddSeconds(-1).ToUnixTimeSeconds());
        (status, _) = await desktop.RefreshAsync(other.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, status);
    }

    [Fact]
    public async Task Signing_out_everywhere_ends_the_tokens_issued_before()
    {
        using var desktop = new Desktop(factory);
        var tokens = await desktop.TokensAsync(NewGitHubId());

        _ = await factory.DynamoDb.UpdateItemAsync(new UpdateItemRequest
        {
            TableName = factory.AccountTable,
            Key = Key("ACCOUNT#" + tokens.Subject, "META"),
            UpdateExpression = "SET signed_out_at = :at",
            ExpressionAttributeValues = new() { [":at"] = new AttributeValue { N = (tokens.AuthTime + 1).ToString(System.Globalization.CultureInfo.InvariantCulture) } },
        }, Cancel);

        var (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_deleted_account_cannot_refresh()
    {
        using var desktop = new Desktop(factory);
        var tokens = await desktop.TokensAsync(NewGitHubId());

        _ = await factory.DynamoDb.DeleteItemAsync(factory.AccountTable, Key("ACCOUNT#" + tokens.Subject, "META"), Cancel);

        var (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task The_account_is_created_with_the_terms_it_accepted()
    {
        using var desktop = new Desktop(factory);
        var tokens = await desktop.TokensAsync(NewGitHubId());

        var meta = await factory.DynamoDb.GetItemAsync(factory.AccountTable, Key("ACCOUNT#" + tokens.Subject, "META"), Cancel);
        Assert.Equal(Design.TermsVersion, meta.Item["terms_version"].S);
        Assert.Equal("0", meta.Item["signed_out_at"].N);
        Assert.Equal("SWEEP", meta.Item["sweep_pk"].S);
        Assert.True(meta.Item.ContainsKey("github_hash"));
    }

    internal static Dictionary<string, AttributeValue> Key(string pk, string sk) => new()
    {
        ["pk"] = new AttributeValue { S = pk },
        ["sk"] = new AttributeValue { S = sk },
    };

    private async Task PutRevokedAsync(Tokens tokens, long ttl) =>
        _ = await factory.DynamoDb.PutItemAsync(factory.AccountTable, new Dictionary<string, AttributeValue>(Key("ACCOUNT#" + tokens.Subject, "REVOKED#" + tokens.DeviceId))
        {
            ["ttl"] = new AttributeValue { N = ttl.ToString(System.Globalization.CultureInfo.InvariantCulture) },
        }, Cancel);

    private static async Task AssertSignedByJwksAsync(Desktop desktop, string accessToken)
    {
        var jwks = new JsonWebKeySet(await desktop.App.GetStringAsync("/.well-known/jwks", Cancel));
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(accessToken, new TokenValidationParameters
        {
            ValidIssuer = IssuerFactory.Issuer,
            ValidAudience = "chord-account-api",
            ValidTypes = ["at+jwt"],
            IssuerSigningKeys = jwks.GetSigningKeys(),
        });
        Assert.True(result.IsValid, result.Exception?.Message);
    }

    private static string Flatten(AttributeValue value) =>
        value.S ?? value.N ?? (value.M is { Count: > 0 } map ? string.Join(',', map.Select(pair => pair.Key + ":" + Flatten(pair.Value)))
            : value.L is { Count: > 0 } list ? string.Join(',', list.Select(Flatten))
            : value.SS is { Count: > 0 } set ? string.Join(',', set)
            : value.B is { } bytes ? Convert.ToBase64String(bytes.ToArray())
            : string.Empty);
}

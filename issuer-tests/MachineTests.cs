using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Amazon.DynamoDBv2.Model;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace Chord.Account.Issuer.Tests;

/// <summary>A machine without a browser signs in with the device authorization grant.</summary>
public sealed partial class MachineTests : IAsyncLifetime
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    private readonly TestClock _clock = new(DateTimeOffset.UtcNow);
    private readonly IssuerFactory _factory;

    public MachineTests() => _factory = new IssuerFactory { Time = _clock };

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync() => await _factory.InitializeAsync();

    public async ValueTask DisposeAsync() => await _factory.DisposeAsync();

    [Fact]
    public async Task Asking_for_a_code_answers_what_the_design_describes()
    {
        using var machine = new Machine(_factory);

        var (status, body) = await machine.AskAsync();

        Assert.True(status == HttpStatusCode.OK, body.ToString());
        Assert.Equal(
            ["device_code", "expires_in", "interval", "user_code", "verification_uri"],
            body.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal));
        Assert.Equal(IssuerFactory.Issuer + "machine", body.GetProperty("verification_uri").GetString());
        Assert.Equal(600, body.GetProperty("expires_in").GetInt64());
        Assert.Equal(5, body.GetProperty("interval").GetInt64());
        Assert.Matches(UserCode(), body.GetProperty("user_code").GetString()!);
    }

    [Theory]
    [InlineData("platform", null)]
    [InlineData("platform", "beos")]
    [InlineData("platform", "Linux")]
    [InlineData("chord_version", null)]
    [InlineData("chord_version", "")]
    [InlineData("chord_version", "1.2.3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public async Task A_request_without_a_known_platform_and_a_version_is_refused(string name, string? value)
    {
        using var machine = new Machine(_factory);

        var (status, body) = await machine.AskAsync((name, value));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_request", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Each_client_is_held_to_its_own_flow()
    {
        using var machine = new Machine(_factory);
        var (status, body) = await machine.AskAsync(("client_id", "chord-desktop"));
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("unauthorized_client", body.GetProperty("error").GetString());

        // chord-remote has no redirect, so a pushed request is refused for its redirect before its permissions are read.
        using var desktop = new Desktop(_factory);
        using var pushed = await desktop.PushAsync(("client_id", "chord-remote"));
        Assert.Equal(HttpStatusCode.BadRequest, pushed.StatusCode);
        using var json = JsonDocument.Parse(await pushed.Content.ReadAsStringAsync(Cancel));
        Assert.Equal("invalid_request", json.RootElement.GetProperty("error").GetString());
        Assert.False(json.RootElement.TryGetProperty("request_uri", out _));

        // chord-remote has no authorize endpoint, so a request there gets no code.
        using var authorize = await machine.Browser.GetAsync("/connect/authorize?client_id=chord-remote&response_type=code&scope=openid", Cancel);
        Assert.Equal("/expired", authorize.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task At_the_token_endpoint_each_client_is_held_to_its_own_grants()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (deviceCode, _) = await machine.CodeAsync();

        // chord-desktop polling a device code is refused for its grant, not told the code's state.
        var (status, body) = await machine.PollAsync(deviceCode, clientId: "chord-desktop");
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("unauthorized_client", body.GetProperty("error").GetString());

        // chord-remote can redeem neither an authorization code nor a refresh token issued to chord-desktop.
        using var desktop = new Desktop(_factory);
        var code = await desktop.CodeAsync(githubId);
        (status, body) = await machine.TokenAsync(("grant_type", "authorization_code"), ("client_id", "chord-remote"), ("code", code), ("redirect_uri", desktop.RedirectUri), ("code_verifier", desktop.Verifier));
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("unauthorized_client", body.GetProperty("error").GetString());
        var (redeemed, tokens) = await desktop.RedeemAsync(code);
        Assert.True(redeemed == HttpStatusCode.OK, tokens.ToString());
        (status, body) = await machine.RefreshAsync(Tokens.From(tokens).RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());

        (status, body) = await machine.TokenAsync(("grant_type", "client_credentials"), ("client_id", "chord-remote"));
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("unsupported_grant_type", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_poll_from_chord_desktop_leaves_an_approved_code_to_its_machine()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();
        using var confirmation = await machine.ConfirmationAsync(userCode, githubId);
        using var answered = await machine.AnswerAsync(Compact(userCode), MachineSignIn.Approve);

        var (status, body) = await machine.PollAsync(deviceCode, clientId: "chord-desktop");
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("unauthorized_client", body.GetProperty("error").GetString());
        Assert.Single(await ApprovedAsync());

        (status, body) = await machine.PollAsync(deviceCode);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
    }

    [Fact]
    public async Task A_machine_signs_in_when_the_person_approves_its_code()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();

        var (status, body) = await machine.PollAsync(deviceCode);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("authorization_pending", body.GetProperty("error").GetString());

        // Typed in lowercase, with a space in place of the hyphen.
        var typed = userCode.ToLowerInvariant().Replace('-', ' ');
        using var confirmation = await machine.ConfirmationAsync(typed, githubId);
        Assert.Equal(HttpStatusCode.OK, confirmation.StatusCode);
        var page = await confirmation.Content.ReadAsStringAsync(Cancel);
        Assert.Contains(FakeGitHub.Login(githubId), page, StringComparison.Ordinal);
        Assert.Contains("chord-remote 1.2.3 on Linux", page, StringComparison.Ordinal);
        Assert.Contains(userCode, page, StringComparison.Ordinal);
        Assert.Contains("If someone sent you this code or this link, close this page.", page, StringComparison.Ordinal);
        Assert.DoesNotContain("avatars.githubusercontent.com", page, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", page, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("no-store", confirmation.Headers.CacheControl!.ToString());
        Assert.Equal("no-referrer", Header(confirmation, "Referrer-Policy"));
        var policy = Header(confirmation, "Content-Security-Policy");
        Assert.Contains("default-src 'none'", policy, StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", policy, StringComparison.Ordinal);
        Assert.Contains("form-action 'self'", policy, StringComparison.Ordinal);
        Assert.DoesNotContain("script-src", policy, StringComparison.Ordinal);

        // Showing the confirmation answers nothing.
        _clock.Advance(Interval);
        (status, body) = await machine.PollAsync(deviceCode);
        Assert.Equal("authorization_pending", body.GetProperty("error").GetString());

        using var answered = await machine.AnswerAsync(Compact(userCode), MachineSignIn.Approve);
        Assert.Equal(HttpStatusCode.Redirect, answered.StatusCode);
        Assert.Equal("/machine-signed-in", answered.Headers.Location!.OriginalString);
        var approved = Assert.Single(await ApprovedAsync());

        _clock.Advance(Interval);
        (status, body) = await machine.PollAsync(deviceCode);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
        var tokens = Tokens.From(body);
        Assert.Equal("chord-remote", tokens.Access.GetProperty("client_id").GetString());
        Assert.Equal(Machine.Scopes.Split(' ').Order(), tokens.Access.GetProperty("scope").GetString()!.Split(' ').Order());
        Assert.Equal(22, tokens.DeviceId.Length);
        Assert.Equal(FakeGitHub.Login(githubId), tokens.Id.GetProperty("preferred_username").GetString());
        Assert.Equal(FakeGitHub.Avatar(githubId), tokens.Id.GetProperty("picture").GetString());
        Assert.Equal(900, tokens.Access.GetProperty("exp").GetInt64() - tokens.Access.GetProperty("iat").GetInt64());

        // The entry that held the login is gone, and so is the record of it.
        Assert.Empty(await ApprovedAsync());
        Assert.Null(await FindTokenAsync(approved));

        _clock.Advance(Interval);
        (status, body) = await machine.PollAsync(deviceCode);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());

        (status, body) = await machine.RefreshAsync(tokens.RefreshToken);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
        Assert.Equal(tokens.DeviceId, Tokens.From(body).DeviceId);

        // The user code works once.
        using var again = await machine.EnterAsync(userCode);
        Assert.Equal("/machine-unknown", again.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Not_mine_declines_the_code()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();
        using var confirmation = await machine.ConfirmationAsync(userCode, githubId);
        Assert.Equal(HttpStatusCode.OK, confirmation.StatusCode);

        using var answered = await machine.AnswerAsync(Compact(userCode), MachineSignIn.Decline);

        Assert.Equal("/machine-declined", answered.Headers.Location!.OriginalString);
        var (status, body) = await machine.PollAsync(deviceCode);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("access_denied", body.GetProperty("error").GetString());
        Assert.Empty(await ApprovedAsync());

        // The user code works once.
        using var again = await machine.EnterAsync(userCode);
        Assert.Equal("/machine-unknown", again.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Not_now_declines_the_code()
    {
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();
        using var entered = await machine.EnterAsync(userCode);
        Assert.Equal("/sign-in", entered.Headers.Location!.OriginalString);

        using var cancelled = await machine.NotNowAsync();
        Assert.Equal("/connect/verify?user_code=" + Compact(userCode), cancelled.Headers.Location!.OriginalString);
        using var back = await machine.Browser.GetAsync(cancelled.Headers.Location.OriginalString, Cancel);

        Assert.Equal("/machine-declined", back.Headers.Location!.OriginalString);
        var (_, body) = await machine.PollAsync(deviceCode);
        Assert.Equal("access_denied", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_GitHub_user_without_an_account_is_not_given_one()
    {
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();
        var accounts = await CountAsync("META");

        using var back = await machine.ConfirmationAsync(userCode, TokenTests.NewGitHubId());

        Assert.Equal("/machine-no-account", back.Headers.Location!.OriginalString);
        Assert.Equal(accounts, await CountAsync("META"));
        var (_, body) = await machine.PollAsync(deviceCode);
        Assert.Equal("access_denied", body.GetProperty("error").GetString());
        using var again = await machine.EnterAsync(userCode);
        Assert.Equal("/machine-unknown", again.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task The_confirmation_encodes_what_the_machine_said()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (status, body) = await machine.AskAsync(("chord_version", "<b>1</b>\"'&"));
        Assert.True(status == HttpStatusCode.OK, body.ToString());

        using var confirmation = await machine.ConfirmationAsync(body.GetProperty("user_code").GetString()!, githubId);
        var page = await confirmation.Content.ReadAsStringAsync(Cancel);

        Assert.Contains("chord-remote &lt;b&gt;1&lt;/b&gt;&quot;&#39;&amp; on Linux", page, StringComparison.Ordinal);
        Assert.DoesNotContain("<b>", page, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("BCDF-GHJK")]
    [InlineData("BCDF-GHJ")]
    [InlineData("")]
    [InlineData("12345678")]
    public async Task A_code_the_issuer_does_not_know_is_sent_to_the_unknown_page(string typed)
    {
        using var machine = new Machine(_factory);

        using var entered = await machine.EnterAsync(typed);

        Assert.Equal(HttpStatusCode.Redirect, entered.StatusCode);
        Assert.Equal("/machine-unknown", entered.Headers.Location!.OriginalString);
        Assert.Null(Desktop.CookieHeader(entered, Cookies.Return));
    }

    [Fact]
    public async Task A_link_that_carries_a_code_starts_nothing()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (_, userCode) = await machine.CodeAsync();
        var (_, other) = await machine.CodeAsync();

        using var link = await machine.Browser.GetAsync("/connect/verify?user_code=" + userCode, Cancel);
        Assert.Equal(HttpStatusCode.Redirect, link.StatusCode);
        Assert.Equal("/machine", link.Headers.Location!.OriginalString);
        Assert.Null(Desktop.CookieHeader(link, Cookies.Return));

        // A browser signed in for one code is shown nothing for another.
        var back = await machine.SignInAsync(other, githubId);
        Assert.Equal("/connect/verify?user_code=" + Compact(other), back);
        using var elsewhere = await machine.Browser.GetAsync("/connect/verify?user_code=" + Compact(userCode), Cancel);
        Assert.Equal("/machine", elsewhere.Headers.Location!.OriginalString);

        // Nor can it answer another code with that sign-in.
        using var answered = await machine.AnswerAsync(Compact(userCode), MachineSignIn.Approve);
        Assert.Equal("/expired", answered.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_post_from_another_origin_is_refused()
    {
        using var machine = new Machine(_factory);
        var (_, userCode) = await machine.CodeAsync();

        using var entered = await machine.EnterAsync(userCode, origin: "https://elsewhere.example");
        Assert.Equal(HttpStatusCode.Forbidden, entered.StatusCode);

        using var answered = await machine.AnswerAsync(Compact(userCode), MachineSignIn.Approve, origin: "https://elsewhere.example");
        Assert.Equal(HttpStatusCode.Forbidden, answered.StatusCode);
    }

    [Fact]
    public async Task A_poll_too_soon_after_the_last_is_answered_slow_down()
    {
        using var machine = new Machine(_factory);
        var (deviceCode, _) = await machine.CodeAsync();

        var (_, body) = await machine.PollAsync(deviceCode);
        Assert.Equal("authorization_pending", body.GetProperty("error").GetString());
        _clock.Advance(TimeSpan.FromSeconds(3));
        (_, body) = await machine.PollAsync(deviceCode);
        Assert.Equal("slow_down", body.GetProperty("error").GetString());
        _clock.Advance(TimeSpan.FromSeconds(4));
        (_, body) = await machine.PollAsync(deviceCode);
        Assert.Equal("authorization_pending", body.GetProperty("error").GetString());

        // A device code the issuer does not know is counted too.
        (_, body) = await machine.PollAsync("not-a-device-code");
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
        (_, body) = await machine.PollAsync("not-a-device-code");
        Assert.Equal("slow_down", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task One_approved_code_polled_twice_at_once_gets_one_token_response()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();
        using var confirmation = await machine.ConfirmationAsync(userCode, githubId);
        using var answered = await machine.AnswerAsync(Compact(userCode), MachineSignIn.Approve);

        var polls = await Task.WhenAll(machine.PollAsync(deviceCode), machine.PollAsync(deviceCode));

        Assert.Single(polls, poll => poll.Status == HttpStatusCode.OK);
        var refused = Assert.Single(polls, poll => poll.Status != HttpStatusCode.OK);
        Assert.Equal(HttpStatusCode.BadRequest, refused.Status);
        Assert.Contains(refused.Body.GetProperty("error").GetString(), new[] { "slow_down", "invalid_grant" });
    }

    [Fact]
    public async Task An_approved_code_that_is_never_redeemed_is_deleted_once_it_expires()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();
        using var confirmation = await machine.ConfirmationAsync(userCode, githubId);
        using var answered = await machine.AnswerAsync(Compact(userCode), MachineSignIn.Approve);
        var approved = Assert.Single(await ApprovedAsync());
        Assert.NotNull(await FindTokenAsync(approved));

        Assert.Equal(0, await PruneAsync());
        Assert.NotNull(await FindTokenAsync(approved));

        _clock.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(1));
        Assert.Equal(1, await PruneAsync());

        Assert.Null(await FindTokenAsync(approved));
        Assert.Empty(await ApprovedAsync());
        var (status, body) = await machine.PollAsync(deviceCode);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_code_that_is_not_answered_in_ten_minutes_expires()
    {
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();

        _clock.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(1));

        var (_, body) = await machine.PollAsync(deviceCode);
        Assert.Equal("expired_token", body.GetProperty("error").GetString());
        using var entered = await machine.EnterAsync(userCode);
        Assert.Equal("/machine-unknown", entered.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_code_that_runs_out_while_the_person_is_at_GitHub_lands_on_the_expired_page()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (_, userCode) = await machine.CodeAsync();
        var back = await machine.SignInAsync(userCode, githubId);

        _clock.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(1));
        using var confirmation = await machine.Browser.GetAsync(back, Cancel);

        Assert.Equal("/expired", confirmation.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_refresh_an_hour_after_a_sign_in_needs_a_registered_device()
    {
        var tokens = await SignedInAsync();
        using var machine = new Machine(_factory);

        _clock.Advance(TimeSpan.FromMinutes(59));
        var (status, body) = await machine.RefreshAsync(tokens.RefreshToken);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
        var refreshed = Tokens.From(body);

        _clock.Advance(TimeSpan.FromMinutes(2));
        (status, body) = await machine.RefreshAsync(refreshed.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());

        // The same, once the device has registered.
        var registered = await SignedInAsync();
        _ = await _factory.DynamoDb.PutItemAsync(_factory.AccountTable, new Dictionary<string, AttributeValue>
        {
            ["pk"] = new() { S = "ACCOUNT#" + registered.Subject },
            ["sk"] = new() { S = "DEVICE#" + registered.DeviceId },
        }, Cancel);
        _clock.Advance(TimeSpan.FromMinutes(61));
        (status, body) = await machine.RefreshAsync(registered.RefreshToken);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
    }

    [Fact]
    public async Task A_desktop_refresh_needs_no_registered_device()
    {
        using var desktop = new Desktop(_factory);
        var tokens = await desktop.TokensAsync(TokenTests.NewGitHubId());

        _clock.Advance(TimeSpan.FromHours(2));
        var (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);

        Assert.True(status == HttpStatusCode.OK, body.ToString());
    }

    [Theory]
    [InlineData("BCDF-GHJK", "BCDFGHJK")]
    [InlineData("bcdf ghjk", "BCDFGHJK")]
    [InlineData(" b-c-d-f-g-h-j-k ", "BCDFGHJK")]
    [InlineData("BCDF-GHJ", null)]
    [InlineData("BCDF-GHJKL", null)]
    [InlineData("BCDE-GHJK", null)]
    [InlineData("", null)]
    public void A_typed_code_is_read_in_either_case_with_any_separators(string typed, string? read) =>
        Assert.Equal(read, MachineSignIn.Normalize(typed));

    /// <summary>A GitHub user with a Chord account, set up in Chord on a computer.</summary>
    private async Task<long> AccountAsync()
    {
        var githubId = TokenTests.NewGitHubId();
        using var desktop = new Desktop(_factory);
        _ = await desktop.TokensAsync(githubId);
        return githubId;
    }

    /// <summary>A machine signed in with an approved code.</summary>
    private async Task<Tokens> SignedInAsync()
    {
        var githubId = await AccountAsync();
        using var machine = new Machine(_factory);
        var (deviceCode, userCode) = await machine.CodeAsync();
        using var confirmation = await machine.ConfirmationAsync(userCode, githubId);
        using var answered = await machine.AnswerAsync(Compact(userCode), MachineSignIn.Approve);
        _clock.Advance(Interval);
        var (status, body) = await machine.PollAsync(deviceCode);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
        return Tokens.From(body);
    }

    private static string Compact(string userCode) => userCode.Replace("-", string.Empty, StringComparison.Ordinal);

    private static string Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) ? string.Join(", ", values)
        : response.Content.Headers.TryGetValues(name, out values) ? string.Join(", ", values) : string.Empty;

    /// <summary>The token entry ids of the approved codes not yet redeemed.</summary>
    private async Task<List<string>> ApprovedAsync()
    {
        var response = await _factory.DynamoDb.QueryAsync(new QueryRequest
        {
            TableName = _factory.AccountTable,
            KeyConditionExpression = "pk = :pk",
            ExpressionAttributeValues = new() { [":pk"] = new AttributeValue { S = DeviceCodes.ApprovedPartition } },
            ConsistentRead = true,
        }, Cancel);
        return [.. response.Items.Select(item => item["sk"].S)];
    }

    private async Task<object?> FindTokenAsync(string id)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().FindByIdAsync(id, Cancel);
    }

    private async Task<int> PruneAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<DeviceCodes>().PruneAsync(Cancel);
    }

    private async Task<int> CountAsync(string sk)
    {
        var response = await _factory.DynamoDb.ScanAsync(new ScanRequest
        {
            TableName = _factory.AccountTable,
            FilterExpression = "sk = :sk",
            ExpressionAttributeValues = new() { [":sk"] = new AttributeValue { S = sk } },
        }, Cancel);
        return response.Count ?? 0;
    }

    [GeneratedRegex("^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$")]
    private static partial Regex UserCode();
}

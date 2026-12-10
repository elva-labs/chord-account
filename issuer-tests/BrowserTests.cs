using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;

namespace Chord.Account.Issuer.Tests;

/// <summary>The browser's path: the authorize endpoint, the sign-in page's posts, the return cookie and GitHub's callback.</summary>
public sealed class BrowserTests(IssuerFactory factory) : IClassFixture<IssuerFactory>
{
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_authorize_endpoint_keeps_the_request_in_the_return_cookie()
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();

        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));

        Assert.Equal(HttpStatusCode.Redirect, authorize.StatusCode);
        Assert.Equal("/sign-in", authorize.Headers.Location!.OriginalString);
        var cookie = Desktop.CookieHeader(authorize, "__Host-chord-return");
        Assert.NotNull(cookie);
        var attributes = cookie.Split(';', StringSplitOptions.TrimEntries).Skip(1).Select(attribute => attribute.ToLowerInvariant()).Order();
        Assert.Equal(["httponly", "max-age=600", "path=/", "samesite=lax", "secure"], attributes);
        Assert.DoesNotContain(requestUri, cookie, StringComparison.Ordinal);

        using var atGitHub = await desktop.ContinueAsync();
        Assert.Equal(HttpStatusCode.Redirect, atGitHub.StatusCode);
        var cleared = Desktop.CookieHeader(atGitHub, "__Host-chord-return");
        Assert.NotNull(cleared);
        Assert.Contains("expires=Thu, 01 Jan 1970", cleared, StringComparison.OrdinalIgnoreCase);
        var query = Desktop.Query(Desktop.Absolute(atGitHub));
        Assert.Equal(IssuerFactory.GitHubClientId, query["client_id"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.Equal(IssuerFactory.Issuer + "auth/github/callback", query["redirect_uri"]);
    }

    [Fact]
    public async Task A_post_without_the_return_cookie_goes_to_the_expired_page()
    {
        using var desktop = new Desktop(factory);

        using var github = await desktop.ContinueAsync();
        Assert.Equal(HttpStatusCode.Redirect, github.StatusCode);
        Assert.Equal("/expired", github.Headers.Location!.OriginalString);

        using var cancel = await desktop.CancelAsync();
        Assert.Equal(HttpStatusCode.Redirect, cancel.StatusCode);
        Assert.Equal("/expired", cancel.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_return_path_that_is_not_the_authorize_endpoint_goes_to_the_expired_page()
    {
        var protector = factory.Services.GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("chord-issuer", "__Host-chord-return")
            .ToTimeLimitedDataProtector();
        var cookie = "__Host-chord-return=" + protector.Protect("""{"r":"https://elsewhere.example/connect/authorize"}""", DateTimeOffset.UtcNow.AddMinutes(5));

        using var browser = factory.Browser(handleCookies: false);
        foreach (var path in new[] { "/auth/github", "/auth/cancel" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = new FormUrlEncodedContent([new("terms_version", Design.TermsVersion)]),
            };
            request.Headers.Add("Origin", IssuerFactory.Origin);
            request.Headers.Add("Cookie", cookie);
            using var response = await browser.SendAsync(request, Cancel);
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Equal("/expired", response.Headers.Location!.OriginalString);
        }
    }

    [Fact]
    public async Task Not_now_answers_access_denied_at_the_loopback()
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));

        using var cancel = await desktop.CancelAsync();
        Assert.Equal(HttpStatusCode.Redirect, cancel.StatusCode);
        Assert.Equal(Desktop.AuthorizePath(requestUri), cancel.Headers.Location!.OriginalString);

        using var answer = await desktop.GetAsync(cancel.Headers.Location.OriginalString);
        AssertLoopbackError(desktop, answer, "access_denied");
    }

    [Fact]
    public async Task Access_denied_at_GitHub_answers_access_denied_at_the_loopback()
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));
        using var atGitHub = await desktop.ContinueAsync();
        var state = Desktop.Query(Desktop.Absolute(atGitHub))["state"];

        using var callback = await desktop.GetAsync("/auth/github/callback?error=access_denied&state=" + Uri.EscapeDataString(state));
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal(Desktop.AuthorizePath(requestUri), callback.Headers.Location!.OriginalString);

        using var answer = await desktop.GetAsync(callback.Headers.Location.OriginalString);
        AssertLoopbackError(desktop, answer, "access_denied");
    }

    [Fact]
    public async Task A_callback_in_another_browser_goes_to_the_expired_page()
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));
        using var atGitHub = await desktop.ContinueAsync();

        using var elsewhere = new Desktop(factory);
        using var callback = await elsewhere.ApproveAtGitHubAsync(atGitHub, TokenTests.NewGitHubId());

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal("/expired", callback.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_sign_in_cookie_answers_only_its_own_request()
    {
        using var desktop = new Desktop(factory);
        var first = await desktop.RequestUriAsync();
        var second = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(first));
        using var atGitHub = await desktop.ContinueAsync();
        using var callback = await desktop.ApproveAtGitHubAsync(atGitHub, TokenTests.NewGitHubId());

        using var other = await desktop.GetAsync(Desktop.AuthorizePath(second));

        Assert.Equal(HttpStatusCode.Redirect, other.StatusCode);
        Assert.Equal("/sign-in", other.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_sign_in_cookie_replayed_after_its_request_answers_nothing()
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));
        using var atGitHub = await desktop.ContinueAsync();
        using var callback = await desktop.ApproveAtGitHubAsync(atGitHub, TokenTests.NewGitHubId());
        var signIn = Desktop.CookieHeader(callback, Cookies.SignIn)!.Split(';')[0];
        using var answer = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));
        Assert.StartsWith(desktop.RedirectUri + "?code=", Desktop.Absolute(answer).AbsoluteUri, StringComparison.Ordinal);
        var other = await desktop.RequestUriAsync();
        using var replayer = factory.Browser(handleCookies: false);

        using var again = await Replay(replayer, requestUri, signIn);
        using var elsewhere = await Replay(replayer, other, signIn);

        Assert.Equal(HttpStatusCode.Redirect, again.StatusCode);
        Assert.Equal("/expired", again.Headers.Location!.OriginalString);
        Assert.Equal(HttpStatusCode.Redirect, elsewhere.StatusCode);
        Assert.Equal("/sign-in", elsewhere.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_tampered_state_goes_to_the_expired_page()
    {
        using var desktop = new Desktop(factory);
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(await desktop.RequestUriAsync()));
        using var atGitHub = await desktop.ContinueAsync();
        var query = Desktop.Query(Desktop.Absolute(atGitHub));
        var code = factory.GitHub.Approve(TokenTests.NewGitHubId(), query["code_challenge"]);
        var state = query["state"];
        var tampered = state[..^2] + (state[^2] == 'A' ? 'B' : 'A') + state[^1];

        using var callback = await desktop.GetAsync("/auth/github/callback?code=" + Uri.EscapeDataString(code) + "&state=" + Uri.EscapeDataString(tampered));

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal("/expired", callback.Headers.Location!.OriginalString);
        Assert.True(factory.GitHub.IsUnused(code));
    }

    [Theory]
    [InlineData("2020-01-01")]
    [InlineData(null)]
    public async Task Outdated_or_missing_terms_go_back_to_the_sign_in_page(string? termsVersion)
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));

        using var outdated = await desktop.ContinueAsync(termsVersion);
        Assert.Equal(HttpStatusCode.Redirect, outdated.StatusCode);
        Assert.Equal("/sign-in", outdated.Headers.Location!.OriginalString);
        Assert.Null(Desktop.CookieHeader(outdated, "__Host-chord-return"));

        using var current = await desktop.ContinueAsync();
        Assert.StartsWith("https://github.com/", Desktop.Absolute(current).AbsoluteUri, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://elsewhere.example", null)]
    [InlineData("http://localhost", null)]
    [InlineData("null", null)]
    [InlineData(null, "cross-site")]
    [InlineData(null, "same-site")]
    [InlineData(null, null)]
    public async Task A_post_from_another_origin_is_refused(string? origin, string? fetchSite)
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));

        using var github = await desktop.ContinueAsync(origin: origin, fetchSite: fetchSite);
        Assert.Equal(HttpStatusCode.Forbidden, github.StatusCode);

        using var cancel = await desktop.CancelAsync(origin: origin);
        Assert.Equal(HttpStatusCode.Forbidden, cancel.StatusCode);
    }

    [Fact]
    public async Task A_post_with_Sec_Fetch_Site_same_origin_and_no_Origin_is_accepted()
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();
        using var authorize = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));

        using var github = await desktop.ContinueAsync(origin: null, fetchSite: "same-origin");

        Assert.Equal(HttpStatusCode.Redirect, github.StatusCode);
        Assert.StartsWith("https://github.com/", Desktop.Absolute(github).AbsoluteUri, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_request_uri_used_once_goes_to_the_expired_page_the_second_time()
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync();
        _ = await desktop.SignInAsync(requestUri, TokenTests.NewGitHubId());

        using var again = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));

        Assert.Equal(HttpStatusCode.Redirect, again.StatusCode);
        Assert.Equal("/expired", again.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task An_unknown_request_uri_goes_to_the_expired_page()
    {
        using var desktop = new Desktop(factory);

        using var response = await desktop.GetAsync(Desktop.AuthorizePath("urn:ietf:params:oauth:request_uri:unknown"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/expired", response.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Prompt_none_answers_login_required()
    {
        using var desktop = new Desktop(factory);
        var requestUri = await desktop.RequestUriAsync(("prompt", "none"));

        using var response = await desktop.GetAsync(Desktop.AuthorizePath(requestUri));

        AssertLoopbackError(desktop, response, "login_required");
    }

    [Fact]
    public async Task Another_loopback_port_is_accepted()
    {
        using var desktop = new Desktop(factory, port: 61234);

        var tokens = await desktop.TokensAsync(TokenTests.NewGitHubId());

        Assert.False(string.IsNullOrEmpty(tokens.AccessToken));
    }

    [Theory]
    [InlineData("http://localhost:49152/callback")]
    [InlineData("http://127.0.0.1:49152/other")]
    [InlineData("https://127.0.0.1:49152/callback")]
    [InlineData("http://[::1]:49152/callback")]
    public async Task Another_redirect_uri_is_refused(string redirectUri)
    {
        using var desktop = new Desktop(factory);

        using var response = await desktop.PushAsync(("redirect_uri", redirectUri));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", await ErrorAsync(response));
    }

    [Theory]
    [InlineData("code_challenge_method", "plain")]
    [InlineData("code_challenge_method", null)]
    [InlineData("code_challenge", null)]
    public async Task A_request_without_an_S256_challenge_is_refused(string name, string? value)
    {
        using var desktop = new Desktop(factory);

        using var response = await desktop.PushAsync((name, value));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task An_authorization_request_that_was_not_pushed_is_refused()
    {
        using var desktop = new Desktop(factory);

        using var response = await desktop.GetAsync(
            "/connect/authorize?client_id=chord-desktop&response_type=code&scope=openid&redirect_uri="
            + Uri.EscapeDataString(desktop.RedirectUri) + "&code_challenge=abcdefghijabcdefghijabcdefghijabcdefghijabc&code_challenge_method=S256");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/expired", response.Headers.Location!.OriginalString);
    }

    private static Task<HttpResponseMessage> Replay(HttpClient browser, string requestUri, string cookie)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, Desktop.AuthorizePath(requestUri));
        request.Headers.Add("Cookie", cookie);
        return browser.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static void AssertLoopbackError(Desktop desktop, HttpResponseMessage response, string error)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = Desktop.Absolute(response);
        Assert.StartsWith(desktop.RedirectUri + "?", location.AbsoluteUri, StringComparison.Ordinal);
        var query = Desktop.Query(location);
        Assert.Equal(error, query["error"]);
        Assert.Equal(desktop.State, query["state"]);
        Assert.False(query.ContainsKey("code"));
    }

    private static async Task<string?> ErrorAsync(HttpResponseMessage response)
    {
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancel));
        return json.RootElement.GetProperty("error").GetString();
    }
}

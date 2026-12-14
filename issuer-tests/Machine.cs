using System.Net;
using System.Text.Json;

namespace Chord.Account.Issuer.Tests;

/// <summary>
/// <c>chord-remote</c> on a machine without a browser, and the browser on another machine where a person enters its
/// code and signs in with GitHub.
/// </summary>
internal sealed class Machine(IssuerFactory factory) : IDisposable
{
    public const string Scopes = "openid offline_access profile chord.sync";
    public const string Version = "1.2.3";

    public HttpClient Browser { get; } = factory.Browser();

    public HttpClient App { get; } = factory.Browser(handleCookies: false);

    /// <summary>The <c>Origin</c> a browser sends with the confirmation's form, which its referrer policy decides.</summary>
    private string _confirmationOrigin = IssuerFactory.Origin;

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    /// <summary>Asks for a code with the given parameters added to, or replacing, the usual ones.</summary>
    public async Task<(HttpStatusCode Status, JsonElement Body)> AskAsync(params (string Name, string? Value)[] parameters)
    {
        var form = new Dictionary<string, string?>
        {
            ["client_id"] = "chord-remote",
            ["scope"] = Scopes,
            ["platform"] = "linux",
            ["chord_version"] = Version,
        };
        foreach (var (name, value) in parameters)
        {
            form[name] = value;
        }

        return await PostAsync("/connect/device", form.Where(pair => pair.Value is not null).Select(pair => (pair.Key, pair.Value!)));
    }

    /// <summary>A code the issuer gave: the device code the machine polls with, and the user code it prints.</summary>
    public async Task<(string DeviceCode, string UserCode)> CodeAsync()
    {
        var (status, body) = await AskAsync();
        Assert.True(status == HttpStatusCode.OK, body.ToString());
        return (body.GetProperty("device_code").GetString()!, body.GetProperty("user_code").GetString()!);
    }

    public Task<(HttpStatusCode Status, JsonElement Body)> PollAsync(string deviceCode, string clientId = "chord-remote") =>
        PostAsync("/connect/token", [("grant_type", "urn:ietf:params:oauth:grant-type:device_code"), ("client_id", clientId), ("device_code", deviceCode)]);

    public Task<(HttpStatusCode Status, JsonElement Body)> RefreshAsync(string refreshToken) =>
        PostAsync("/connect/token", [("grant_type", "refresh_token"), ("client_id", "chord-remote"), ("refresh_token", refreshToken)]);

    public Task<(HttpStatusCode Status, JsonElement Body)> TokenAsync(params (string Name, string Value)[] form) =>
        PostAsync("/connect/token", form);

    /// <summary>The code typed on <c>/machine</c> and posted to the verification endpoint.</summary>
    public Task<HttpResponseMessage> EnterAsync(string typed, string? origin = IssuerFactory.Origin) =>
        PostFromPageAsync(Browser, [("user_code", typed)], origin);

    /// <summary>One of the confirmation's two buttons, pressed on the page last opened.</summary>
    public Task<HttpResponseMessage> AnswerAsync(string userCode, string answer) => AnswerAsync(userCode, answer, _confirmationOrigin);

    public Task<HttpResponseMessage> AnswerAsync(string userCode, string answer, string? origin) =>
        PostFromPageAsync(Browser, [("user_code", userCode), ("answer", answer)], origin);

    /// <summary>
    /// Enters the code and goes through the sign-in page and GitHub, and returns where GitHub's callback sends the
    /// browser: the verification endpoint with the code.
    /// </summary>
    public async Task<string> SignInAsync(string typed, long githubId)
    {
        using var entered = await EnterAsync(typed);
        Assert.Equal(HttpStatusCode.Redirect, entered.StatusCode);
        Assert.Equal("/sign-in", entered.Headers.Location!.OriginalString);

        using var atGitHub = await ContinueAsync();
        Assert.Equal(HttpStatusCode.Redirect, atGitHub.StatusCode);
        var query = Desktop.Query(Desktop.Absolute(atGitHub));
        var code = factory.GitHub.Approve(githubId, query["code_challenge"]);

        using var callback = await Browser.GetAsync("/auth/github/callback?code=" + Uri.EscapeDataString(code) + "&state=" + Uri.EscapeDataString(query["state"]), Cancel);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        return callback.Headers.Location!.OriginalString;
    }

    /// <summary>Signs in for the code and opens the confirmation.</summary>
    public async Task<HttpResponseMessage> ConfirmationAsync(string typed, long githubId)
    {
        var back = await SignInAsync(typed, githubId);
        var confirmation = await Browser.GetAsync(back, Cancel);
        // A browser sends a form on a page under no-referrer with the origin "null", the page's own origin included.
        var hidden = confirmation.Headers.TryGetValues("Referrer-Policy", out var policy) && policy.Contains("no-referrer");
        _confirmationOrigin = hidden ? "null" : IssuerFactory.Origin;
        return confirmation;
    }

    public Task<HttpResponseMessage> ContinueAsync() =>
        PostFromPageAsync(Browser, [("terms_version", Design.TermsVersion)], IssuerFactory.Origin, "/auth/github");

    public Task<HttpResponseMessage> NotNowAsync() =>
        PostFromPageAsync(Browser, [], IssuerFactory.Origin, "/auth/cancel");

    public void Dispose()
    {
        Browser.Dispose();
        App.Dispose();
    }

    private static Task<HttpResponseMessage> PostFromPageAsync(HttpClient client, (string Name, string Value)[] form, string? origin, string path = "/connect/verify")
    {
        var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new FormUrlEncodedContent(form.Select(pair => new KeyValuePair<string, string>(pair.Name, pair.Value))),
        };
        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }

        return client.SendAsync(request, Cancel);
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> PostAsync(string path, IEnumerable<(string Name, string Value)> form)
    {
        using var content = new FormUrlEncodedContent(form.Select(pair => new KeyValuePair<string, string>(pair.Name, pair.Value)));
        using var response = await App.PostAsync(path, content, Cancel);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancel));
        return (response.StatusCode, json.RootElement.Clone());
    }
}

/// <summary>
/// A clock that stands still until a test moves it. It starts on a whole second, as OpenIddict keeps a token's
/// expiry in whole seconds and an <c>expires_in</c> counted from a fraction of one would differ by a second.
/// </summary>
internal sealed class TestClock(DateTimeOffset start) : TimeProvider
{
    private readonly DateTimeOffset _start = DateTimeOffset.FromUnixTimeSeconds(start.ToUnixTimeSeconds());
    private long _offsetTicks;

    public void Advance(TimeSpan by) => Interlocked.Add(ref _offsetTicks, by.Ticks);

    public override DateTimeOffset GetUtcNow() => _start.AddTicks(Interlocked.Read(ref _offsetTicks));
}

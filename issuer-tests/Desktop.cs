using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace Chord.Account.Issuer.Tests;

/// <summary>Chord on the desktop and the browser it opens: it pushes a request, walks the browser through sign-in, and redeems the code.</summary>
internal sealed class Desktop(IssuerFactory factory, int port = 49152) : IDisposable
{
    public const string Scopes = "openid offline_access profile chord.sync";

    public HttpClient Browser { get; } = factory.Browser();

    public HttpClient App { get; } = factory.Browser(handleCookies: false);

    public string RedirectUri { get; } = $"http://127.0.0.1:{port}/callback";

    public string Verifier { get; } = System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    public string State { get; } = Guid.NewGuid().ToString("N");

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    public static Uri Absolute(HttpResponseMessage response) => new(new Uri(IssuerFactory.Issuer), response.Headers.Location!);

    public static Dictionary<string, string> Query(Uri uri) =>
        QueryHelpers.ParseQuery(uri.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());

    public static string? CookieHeader(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues("Set-Cookie", out var values) ? values.FirstOrDefault(value => value.StartsWith(name + "=", StringComparison.Ordinal)) : null;

    /// <summary>Pushes an authorization request with the given parameters added to, or replacing, the usual ones.</summary>
    public async Task<HttpResponseMessage> PushAsync(params (string Name, string? Value)[] parameters)
    {
        var form = new Dictionary<string, string?>
        {
            ["client_id"] = "chord-desktop",
            ["response_type"] = "code",
            ["redirect_uri"] = RedirectUri,
            ["scope"] = Scopes,
            ["code_challenge"] = System.Buffers.Text.Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier))),
            ["code_challenge_method"] = "S256",
            ["state"] = State,
        };
        foreach (var (name, value) in parameters)
        {
            form[name] = value;
        }

        return await App.PostAsync("/connect/par", Form(form.Where(pair => pair.Value is not null).Select(pair => (pair.Key, pair.Value!))), Cancel);
    }

    /// <summary>The request URI of a pushed request, which the issuer must accept.</summary>
    public async Task<string> RequestUriAsync(params (string Name, string? Value)[] parameters)
    {
        using var response = await PushAsync(parameters);
        var body = await response.Content.ReadAsStringAsync(Cancel);
        Assert.True(response.StatusCode == HttpStatusCode.Created, body);
        using var json = JsonDocument.Parse(body);
        return json.RootElement.GetProperty("request_uri").GetString()!;
    }

    public static string AuthorizePath(string requestUri) => "/connect/authorize?client_id=chord-desktop&request_uri=" + Uri.EscapeDataString(requestUri);

    public Task<HttpResponseMessage> GetAsync(string path) => Browser.GetAsync(path, Cancel);

    /// <summary>"Accept and continue with GitHub", posted from the issuer's sign-in page.</summary>
    public Task<HttpResponseMessage> ContinueAsync(string? termsVersion = Design.TermsVersion, string? origin = IssuerFactory.Origin, string? fetchSite = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/auth/github")
        {
            Content = Form(termsVersion is null ? [] : [("terms_version", termsVersion)]),
        };
        AddOrigin(request, origin, fetchSite);
        return Browser.SendAsync(request, Cancel);
    }

    /// <summary>"Not now", posted from the issuer's sign-in page.</summary>
    public Task<HttpResponseMessage> CancelAsync(string? origin = IssuerFactory.Origin)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/auth/cancel") { Content = Form([]) };
        AddOrigin(request, origin, fetchSite: null);
        return Browser.SendAsync(request, Cancel);
    }

    /// <summary>The browser at GitHub: the user approves, and GitHub sends the browser back to the issuer.</summary>
    public async Task<HttpResponseMessage> ApproveAtGitHubAsync(HttpResponseMessage atGitHub, long githubId)
    {
        var query = Query(Absolute(atGitHub));
        var code = factory.GitHub.Approve(githubId, query["code_challenge"]);
        return await GetAsync("/auth/github/callback?code=" + Uri.EscapeDataString(code) + "&state=" + Uri.EscapeDataString(query["state"]));
    }

    /// <summary>Signs in from the start for an already pushed request, and returns where the browser is sent at the end.</summary>
    public async Task<Uri> SignInAsync(string requestUri, long githubId)
    {
        using var authorize = await GetAsync(AuthorizePath(requestUri));
        Assert.Equal(HttpStatusCode.Redirect, authorize.StatusCode);
        Assert.Equal("/sign-in", authorize.Headers.Location!.OriginalString);

        using var atGitHub = await ContinueAsync();
        Assert.Equal(HttpStatusCode.Redirect, atGitHub.StatusCode);
        Assert.StartsWith("https://github.com/login/oauth/authorize?", Absolute(atGitHub).AbsoluteUri, StringComparison.Ordinal);

        using var callback = await ApproveAtGitHubAsync(atGitHub, githubId);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal(AuthorizePath(requestUri), callback.Headers.Location!.OriginalString);

        using var answer = await GetAsync(callback.Headers.Location.OriginalString);
        Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
        return Absolute(answer);
    }

    /// <summary>Pushes, signs in and returns the code Chord's loopback receives.</summary>
    public async Task<string> CodeAsync(long githubId, params (string Name, string? Value)[] parameters)
    {
        var requestUri = await RequestUriAsync(parameters);
        var loopback = await SignInAsync(requestUri, githubId);
        Assert.StartsWith(RedirectUri + "?", loopback.AbsoluteUri, StringComparison.Ordinal);
        var query = Query(loopback);
        Assert.Equal(State, query["state"]);
        Assert.Equal(IssuerFactory.Issuer, query["iss"]);
        return query["code"];
    }

    /// <summary>Asserts that Chord's loopback receives the error, with this request's state and the issuer, and no code.</summary>
    public void AssertLoopbackError(Uri loopback, string error)
    {
        Assert.StartsWith(RedirectUri + "?", loopback.AbsoluteUri, StringComparison.Ordinal);
        var query = Query(loopback);
        Assert.Equal(error, query["error"]);
        Assert.Equal(State, query["state"]);
        Assert.Equal(IssuerFactory.Issuer, query["iss"]);
        Assert.False(query.ContainsKey("code"));
    }

    public async Task<(HttpStatusCode Status, JsonElement Body)> RedeemAsync(string code) =>
        await TokenAsync(("grant_type", "authorization_code"), ("client_id", "chord-desktop"), ("code", code), ("redirect_uri", RedirectUri), ("code_verifier", Verifier));

    public async Task<(HttpStatusCode Status, JsonElement Body)> RefreshAsync(string refreshToken) =>
        await TokenAsync(("grant_type", "refresh_token"), ("client_id", "chord-desktop"), ("refresh_token", refreshToken));

    /// <summary>Signs in and redeems the code.</summary>
    public async Task<Tokens> TokensAsync(long githubId, params (string Name, string? Value)[] parameters)
    {
        var (status, body) = await RedeemAsync(await CodeAsync(githubId, parameters));
        Assert.True(status == HttpStatusCode.OK, body.ToString());
        return Tokens.From(body);
    }

    public void Dispose()
    {
        Browser.Dispose();
        App.Dispose();
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> TokenAsync(params (string Name, string Value)[] form)
    {
        using var response = await App.PostAsync("/connect/token", Form(form), Cancel);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancel));
        return (response.StatusCode, json.RootElement.Clone());
    }

    private static void AddOrigin(HttpRequestMessage request, string? origin, string? fetchSite)
    {
        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }

        if (fetchSite is not null)
        {
            request.Headers.Add("Sec-Fetch-Site", fetchSite);
        }
    }

    private static FormUrlEncodedContent Form(IEnumerable<(string Name, string Value)> form) =>
        new(form.Select(pair => new KeyValuePair<string, string>(pair.Name, pair.Value)));
}

/// <summary>A token response, with the access and ID tokens' payloads read.</summary>
internal sealed record Tokens(string AccessToken, string IdToken, string RefreshToken, JsonElement Access, JsonElement Id, JsonElement AccessHeader)
{
    public string Subject => Access.GetProperty("sub").GetString()!;

    public string DeviceId => Access.GetProperty("did").GetString()!;

    public long AuthTime => Access.GetProperty("auth_time").GetInt64();

    public static Tokens From(JsonElement body)
    {
        var access = body.GetProperty("access_token").GetString()!;
        var id = body.GetProperty("id_token").GetString()!;
        return new Tokens(access, id, body.GetProperty("refresh_token").GetString()!, Part(access, 1), Part(id, 1), Part(access, 0));
    }

    private static JsonElement Part(string jwt, int index)
    {
        using var json = JsonDocument.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(jwt.Split('.')[index]));
        return json.RootElement.Clone();
    }
}

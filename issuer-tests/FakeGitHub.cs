using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chord.Account.Issuer.Tests;

/// <summary>
/// GitHub's token, user and revoke endpoints as the issuer calls them. A code is issued for a user and the PKCE
/// challenge GitHub's authorize page was given; it is good for one exchange with the matching verifier.
/// </summary>
internal sealed class FakeGitHub : HttpMessageHandler
{
    private readonly ConcurrentDictionary<string, (long Id, string Challenge)> _codes = new();
    private readonly ConcurrentDictionary<string, long> _tokens = new();

    /// <summary>The tokens revoked, in the order the issuer revoked them.</summary>
    public ConcurrentQueue<string> Revoked { get; } = new();

    /// <summary>Whether the user read hangs until the issuer gives up on it.</summary>
    public bool UserHangs { get; set; }

    /// <summary>A body the user read answers with in place of the user, or null for the user.</summary>
    public string? UserBody { get; set; }

    /// <summary>Whether the revoke hangs until the issuer gives up on it.</summary>
    public bool RevokeHangs { get; set; }

    /// <summary>Whether the revoke fails as a connection that cannot be made.</summary>
    public bool RevokeFails { get; set; }

    public static string Login(long id) => "octo-user-" + id.ToString(CultureInfo.InvariantCulture);

    public static string Avatar(long id) => $"https://avatars.githubusercontent.com/u/{id.ToString(CultureInfo.InvariantCulture)}?v=4";

    /// <summary>What GitHub's authorize page returns once the user approves: a code for this user and challenge.</summary>
    public string Approve(long id, string codeChallenge)
    {
        var code = "code-" + Guid.NewGuid().ToString("N");
        _codes[code] = (id, codeChallenge);
        return code;
    }

    /// <summary>Whether a code from <see cref="Approve"/> has not been exchanged.</summary>
    public bool IsUnused(string code) => _codes.ContainsKey(code);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri!;
        if (request.Method == HttpMethod.Post && uri.AbsoluteUri == "https://github.com/login/oauth/access_token")
        {
            return Exchange(await ReadFormAsync(request, cancellationToken));
        }

        if (request.Method == HttpMethod.Get && uri.AbsoluteUri == "https://api.github.com/user")
        {
            if (UserHangs)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return User(request.Headers.Authorization);
        }

        if (request.Method == HttpMethod.Delete && uri.AbsoluteUri == $"https://api.github.com/applications/{IssuerFactory.GitHubClientId}/token")
        {
            if (RevokeHangs)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return RevokeFails ? throw new HttpRequestException("No connection to GitHub.") : await RevokeAsync(request, cancellationToken);
        }

        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    private HttpResponseMessage Exchange(Dictionary<string, string> form)
    {
        if (form.GetValueOrDefault("client_id") != IssuerFactory.GitHubClientId
            || form.GetValueOrDefault("client_secret") != IssuerFactory.GitHubClientSecret
            || form.GetValueOrDefault("redirect_uri") != IssuerFactory.Issuer + "auth/github/callback"
            || !_codes.TryRemove(form.GetValueOrDefault("code") ?? string.Empty, out var approved)
            || Challenge(form.GetValueOrDefault("code_verifier") ?? string.Empty) != approved.Challenge)
        {
            return Json(new JsonObject { ["error"] = "bad_verification_code" });
        }

        var token = "gho_" + Guid.NewGuid().ToString("N");
        _tokens[token] = approved.Id;
        return Json(new JsonObject { ["access_token"] = token, ["token_type"] = "bearer", ["scope"] = string.Empty });
    }

    private HttpResponseMessage User(AuthenticationHeaderValue? authorization)
    {
        if (authorization is not { Scheme: "Bearer", Parameter: { } token } || !_tokens.TryGetValue(token, out var id))
        {
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        }

        if (UserBody is not null)
        {
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(UserBody, Encoding.UTF8, "application/json") };
        }

        return Json(new JsonObject
        {
            ["id"] = id,
            ["login"] = Login(id),
            ["avatar_url"] = Avatar(id),
            ["name"] = "A Name",
            ["email"] = "someone@example.com",
        });
    }

    private async Task<HttpResponseMessage> RevokeAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var expected = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{IssuerFactory.GitHubClientId}:{IssuerFactory.GitHubClientSecret}"));
        if (request.Headers.Authorization is not { Scheme: "Basic" } basic || basic.Parameter != expected
            || request.Content?.Headers.ContentLength is null)
        {
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        }

        using var body = JsonDocument.Parse(await request.Content.ReadAsStringAsync(cancellationToken));
        var token = body.RootElement.GetProperty("access_token").GetString()!;
        if (!_tokens.TryRemove(token, out _))
        {
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        Revoked.Enqueue(token);
        return new HttpResponseMessage(HttpStatusCode.NoContent);
    }

    private static async Task<Dictionary<string, string>> ReadFormAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
        return body.Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(pair => pair.Split('=', 2))
            .ToDictionary(pair => WebUtility.UrlDecode(pair[0]), pair => pair.Length > 1 ? WebUtility.UrlDecode(pair[1]) : string.Empty);
    }

    private static string Challenge(string verifier) => System.Buffers.Text.Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    private static HttpResponseMessage Json(JsonObject body) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
    };
}

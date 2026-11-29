using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Chord.Account.Issuer;

/// <summary>The GitHub user as the issuer needs it for one sign-in. Only the id is kept, as a hash.</summary>
internal sealed record GitHubUser(long Id, string Login, string? AvatarUrl);

/// <summary>The GitHub App's user authorization flow, and the hash that links a GitHub account to an account.</summary>
internal sealed class GitHub(IssuerSettings settings, IIssuerSecrets secrets, IHttpClientFactory httpClients)
{
    public const string HttpClientName = "github";
    public const string CallbackPath = "/auth/github/callback";

    private static readonly Uri AuthorizeUri = new("https://github.com/login/oauth/authorize");
    private static readonly Uri TokenUri = new("https://github.com/login/oauth/access_token");
    private static readonly Uri UserUri = new("https://api.github.com/user");

    /// <summary>The time the code exchange and the user read each have. With the revoke's, the three fit in the function's 29 seconds with the writes that follow.</summary>
    private static readonly TimeSpan CallBudget = TimeSpan.FromSeconds(8);

    private static readonly TimeSpan RevokeBudget = TimeSpan.FromSeconds(3);

    public bool IsConfigured => settings.GitHubClientId.Length > 0;

    public string CallbackUri => new Uri(settings.Issuer, CallbackPath.TrimStart('/')).AbsoluteUri;

    /// <summary>The URL that starts GitHub's authorization, with the state and the PKCE challenge.</summary>
    public string AuthorizationUrl(string state, string codeVerifier)
    {
        var challenge = System.Buffers.Text.Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));
        return QueryString(AuthorizeUri.AbsoluteUri,
            ("client_id", settings.GitHubClientId),
            ("redirect_uri", CallbackUri),
            ("state", state),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("allow_signup", "true"));
    }

    /// <summary>
    /// Exchanges the code, reads the user, and revokes the GitHub token before returning. A call past its time
    /// throws <see cref="OperationCanceledException"/>; a body that is not JSON throws <see cref="JsonException"/>.
    /// </summary>
    public async Task<GitHubUser> ReadUserAsync(string code, string codeVerifier, CancellationToken cancellationToken)
    {
        var clientSecret = await secrets.GitHubClientSecretAsync(cancellationToken);
        var http = httpClients.CreateClient(HttpClientName);

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, TokenUri)
        {
            Content = new FormUrlEncodedContent(
            [
                new("client_id", settings.GitHubClientId),
                new("client_secret", clientSecret),
                new("code", code),
                new("redirect_uri", CallbackUri),
                new("code_verifier", codeVerifier),
            ]),
        };
        tokenRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        GitHubTokenResponse? token;
        using (var budget = Budget(CallBudget, cancellationToken))
        {
            using var tokenResponse = await http.SendAsync(tokenRequest, budget.Token);
            _ = tokenResponse.EnsureSuccessStatusCode();
            token = await tokenResponse.Content.ReadFromJsonAsync(GitHubJsonContext.Default.GitHubTokenResponse, budget.Token);
        }

        if (token?.AccessToken is not { Length: > 0 } accessToken)
        {
            throw new GitHubException("GitHub did not exchange the code.");
        }

        try
        {
            using var userRequest = new HttpRequestMessage(HttpMethod.Get, UserUri);
            userRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
            userRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            using var budget = Budget(CallBudget, cancellationToken);
            using var userResponse = await http.SendAsync(userRequest, budget.Token);
            _ = userResponse.EnsureSuccessStatusCode();
            var user = await userResponse.Content.ReadFromJsonAsync(GitHubJsonContext.Default.GitHubUserResponse, budget.Token);
            return user is { Id: > 0, Login.Length: > 0 }
                ? new GitHubUser(user.Id, user.Login, user.AvatarUrl)
                : throw new GitHubException("GitHub returned no user.");
        }
        finally
        {
            await RevokeAsync(http, accessToken, clientSecret);
        }
    }

    /// <summary>The keyed hash of a GitHub id: HMAC-SHA256 over <c>github:</c> and the id in decimal, in base64url.</summary>
    public async Task<string> HashAsync(long githubId, CancellationToken cancellationToken)
    {
        var key = await secrets.GitHubHashKeyAsync(cancellationToken);
        var message = Encoding.ASCII.GetBytes("github:" + githubId.ToString(CultureInfo.InvariantCulture));
        return System.Buffers.Text.Base64Url.EncodeToString(HMACSHA256.HashData(key, message));
    }

    private async Task RevokeAsync(HttpClient http, string accessToken, string clientSecret)
    {
        // Not cancelled with the request, so the token is revoked even when the browser has gone. A revoke that
        // fails or runs past its time is let go: the token expires on its own after eight hours.
        using var request = new HttpRequestMessage(HttpMethod.Delete, $"https://api.github.com/applications/{Uri.EscapeDataString(settings.GitHubClientId)}/token")
        {
            // The body goes with a Content-Length, not chunked.
            Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new GitHubRevokeRequest(accessToken), GitHubJsonContext.Default.GitHubRevokeRequest))
            {
                Headers = { ContentType = new MediaTypeHeaderValue("application/json") },
            },
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{settings.GitHubClientId}:{clientSecret}")));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        try
        {
            using var budget = new CancellationTokenSource(RevokeBudget);
            using var response = await http.SendAsync(request, budget.Token);
        }
        catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException)
        {
        }
    }

    private static CancellationTokenSource Budget(TimeSpan budget, CancellationToken cancellationToken)
    {
        var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(budget);
        return source;
    }

    private static string QueryString(string baseUri, params (string Name, string Value)[] parameters)
    {
        var builder = new StringBuilder(baseUri);
        for (var i = 0; i < parameters.Length; i++)
        {
            _ = builder.Append(i == 0 ? '?' : '&').Append(Uri.EscapeDataString(parameters[i].Name)).Append('=').Append(Uri.EscapeDataString(parameters[i].Value));
        }

        return builder.ToString();
    }
}

/// <summary>GitHub answered in a way the sign-in cannot go on from.</summary>
internal sealed class GitHubException(string message) : Exception(message);

internal sealed record GitHubTokenResponse(
    [property: JsonPropertyName("access_token")] string? AccessToken,
    [property: JsonPropertyName("error")] string? Error);

internal sealed record GitHubUserResponse(
    [property: JsonPropertyName("id")] long Id,
    [property: JsonPropertyName("login")] string? Login,
    [property: JsonPropertyName("avatar_url")] string? AvatarUrl);

internal sealed record GitHubRevokeRequest([property: JsonPropertyName("access_token")] string AccessToken);

[JsonSerializable(typeof(GitHubTokenResponse))]
[JsonSerializable(typeof(GitHubUserResponse))]
[JsonSerializable(typeof(GitHubRevokeRequest))]
internal sealed partial class GitHubJsonContext : JsonSerializerContext;

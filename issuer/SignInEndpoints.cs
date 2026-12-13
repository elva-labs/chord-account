using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Amazon.SecretsManager;

namespace Chord.Account.Issuer;

/// <summary>The sign-in page's two posts and GitHub's callback.</summary>
internal static class SignInEndpoints
{
    public const string GitHubPath = "/auth/github";
    public const string CancelPath = "/auth/cancel";

    public static void Map(IEndpointRouteBuilder app)
    {
        _ = app.MapPost(GitHubPath, ContinueWithGitHubAsync);
        _ = app.MapPost(CancelPath, Cancel);
        _ = app.MapGet(Issuer.GitHub.CallbackPath, GitHubCallbackAsync);
    }

    /// <summary>
    /// Whether a path is one the issuer returns to: its own authorize endpoint, with any query, or its verification
    /// endpoint with a code.
    /// </summary>
    public static bool IsReturnPath(string? path) =>
        path is not null && (path == Design.AuthorizePath || path.StartsWith(Design.AuthorizePath + "?", StringComparison.Ordinal)
            || MachineSignIn.IsReturnPath(path));

    /// <summary>
    /// "Accept and continue with GitHub". The post holds only the terms version; the return path comes from the
    /// return cookie, which is cleared here.
    /// </summary>
    private static async Task<IResult> ContinueWithGitHubAsync(HttpContext context, IssuerSettings settings, Cookies cookies, GitHub github, IIssuerSecrets secrets)
    {
        if (!IsSameOrigin(context.Request, settings))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var returned = cookies.ReadReturn(context);
        if (returned is null)
        {
            return Results.Redirect(Design.ExpiredPage);
        }

        var form = context.Request.HasFormContentType ? await context.Request.ReadFormAsync(context.RequestAborted) : null;
        if (form?["terms_version"].ToString() != Design.TermsVersion)
        {
            return Results.Redirect(Design.SignInPage);
        }

        if (!await IsGitHubReadyAsync(github, secrets, context.RequestAborted))
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        Cookies.Clear(context, Cookies.Return);
        if (!IsReturnPath(returned.ReturnPath))
        {
            return Results.Redirect(Design.ExpiredPage);
        }

        var nonce = Ids.New();
        var verifier = System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        cookies.SetGitHub(context, new GitHubPayload(nonce, verifier));
        var state = cookies.ProtectState(new GitHubState(returned.ReturnPath, nonce, returned.NamesAccount));
        return Results.Redirect(github.AuthorizationUrl(state, verifier));
    }

    /// <summary>"Not now". The authorization request is answered with <c>access_denied</c> without visiting GitHub.</summary>
    private static IResult Cancel(HttpContext context, IssuerSettings settings, Cookies cookies)
    {
        if (!IsSameOrigin(context.Request, settings))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var returnPath = cookies.ReadReturn(context)?.ReturnPath;
        if (returnPath is null)
        {
            return Results.Redirect(Design.ExpiredPage);
        }

        Cookies.Clear(context, Cookies.Return);
        if (!IsReturnPath(returnPath))
        {
            return Results.Redirect(Design.ExpiredPage);
        }

        cookies.SetSignIn(context, new SignInPayload(returnPath, Denied: true));
        return Results.Redirect(returnPath);
    }

    private static async Task<IResult> GitHubCallbackAsync(HttpContext context, Cookies cookies, GitHub github, AccountStore accounts, TimeProvider time)
    {
        var query = context.Request.Query;
        var browser = cookies.ReadGitHub(context);
        Cookies.Clear(context, Cookies.GitHub);
        var state = cookies.UnprotectState(query["state"]);
        if (browser is null || state is null || !IsReturnPath(state.ReturnPath)
            || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(browser.Nonce), Encoding.ASCII.GetBytes(state.Nonce)))
        {
            return Results.Redirect(Design.ExpiredPage);
        }

        if (query["error"] == "access_denied")
        {
            cookies.SetSignIn(context, new SignInPayload(state.ReturnPath, Denied: true));
            return Results.Redirect(state.ReturnPath);
        }

        if (query["code"].ToString() is not { Length: > 0 } code)
        {
            return Results.StatusCode(StatusCodes.Status502BadGateway);
        }

        GitHubUser user;
        try
        {
            user = await github.ReadUserAsync(code, browser.Verifier, context.RequestAborted);
        }
        catch (Exception exception) when (exception is GitHubException or HttpRequestException or OperationCanceledException or JsonException)
        {
            return Results.StatusCode(StatusCodes.Status502BadGateway);
        }

        var hash = await github.HashAsync(user.Id, context.RequestAborted);
        // A sign-in that names its account, or that answers a machine's code, never creates an account.
        var create = !state.NamesAccount && !MachineSignIn.IsReturnPath(state.ReturnPath);
        var accountId = await accounts.SignInAsync(hash, Design.TermsVersion, create, context.RequestAborted);
        if (accountId is null)
        {
            cookies.SetSignIn(context, new SignInPayload(state.ReturnPath, Denied: false, NoAccount: true));
            return Results.Redirect(state.ReturnPath);
        }

        cookies.SetSignIn(context, new SignInPayload(state.ReturnPath, Denied: false, accountId, Ids.Seconds(time.GetUtcNow()), user.Login, user.AvatarUrl));
        return Results.Redirect(state.ReturnPath);
    }

    /// <summary>
    /// The form came from one of the issuer's own pages: <c>Origin</c> is the issuer's origin, or, from a browser
    /// that sends no <c>Origin</c>, <c>Sec-Fetch-Site</c> is <c>same-origin</c>.
    /// </summary>
    public static bool IsSameOrigin(HttpRequest request, IssuerSettings settings)
    {
        var origin = request.Headers.Origin;
        if (origin.Count > 0)
        {
            return origin.Count == 1 && string.Equals(origin[0], settings.Origin, StringComparison.OrdinalIgnoreCase);
        }

        return request.Headers["Sec-Fetch-Site"] == "same-origin";
    }

    /// <summary>GitHub sign-in can start only once the App's client id and client secret both have a value.</summary>
    private static async Task<bool> IsGitHubReadyAsync(GitHub github, IIssuerSecrets secrets, CancellationToken cancellationToken)
    {
        if (!github.IsConfigured)
        {
            return false;
        }

        try
        {
            _ = await secrets.GitHubClientSecretAsync(cancellationToken);
            return true;
        }
        catch (Exception exception) when (exception is AmazonSecretsManagerException or InvalidOperationException)
        {
            return false;
        }
    }
}

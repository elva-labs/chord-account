using System.Globalization;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Chord.Account.Issuer;

/// <summary>
/// The sign-in of a machine without a browser: the device authorization endpoint's additions, the polls' pace, and
/// the verification endpoint, where a person enters the machine's code, signs in with GitHub and answers.
/// </summary>
internal static class MachineSignIn
{
    private const string Scheme = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;

    /// <summary>The form field of the confirmation's two buttons.</summary>
    public const string AnswerField = "answer";
    public const string Approve = "approve";
    public const string Decline = "decline";

    /// <summary>The line a code the issuer does not know is logged with, which the alarm counts.</summary>
    public const string UnknownCodeLog = "chord_unknown_user_code";

    public static void Map(IEndpointRouteBuilder app) =>
        _ = app.MapMethods(Design.VerifyPath, [HttpMethods.Get, HttpMethods.Post], VerifyAsync);

    /// <summary>The path a sign-in for the code returns to.</summary>
    public static string ReturnPath(string userCode) => Design.VerifyPath + "?user_code=" + Uri.EscapeDataString(userCode);

    public static bool IsReturnPath(string? path) =>
        path is not null && path.StartsWith(Design.VerifyPath + "?user_code=", StringComparison.Ordinal);

    /// <summary>
    /// A typed code read back: letters in either case, with every character outside the code's set dropped. What is
    /// left is a code only when it has the code's length.
    /// </summary>
    public static string? Normalize(string? typed)
    {
        if (typed is null)
        {
            return null;
        }

        var code = new StringBuilder(Design.UserCodeLength);
        foreach (var character in typed)
        {
            var upper = char.ToUpperInvariant(character);
            if (Design.UserCodeCharset.Contains(upper, StringComparison.Ordinal))
            {
                _ = code.Append(upper);
            }
        }

        return code.Length == Design.UserCodeLength ? code.ToString() : null;
    }

    /// <summary>The code as the machine and the page show it, in two groups of four.</summary>
    public static string Display(string code) => code.Length == Design.UserCodeLength ? code[..4] + "-" + code[4..] : code;

    public static void Configure(OpenIddictServerBuilder options)
    {
        // A device authorization request carries the machine's platform and Chord version.
        _ = options.AddEventHandler<ValidateDeviceAuthorizationRequestContext>(handler => handler
            .UseInlineHandler(context =>
            {
                var platform = context.Request.GetParameter(Design.PlatformParameter)?.ToString();
                var version = context.Request.GetParameter(Design.ChordVersionParameter)?.ToString();
                if (platform is null || !Design.Platforms.Contains(platform, StringComparer.Ordinal)
                    || string.IsNullOrEmpty(version) || Encoding.UTF8.GetByteCount(version) > Design.ChordVersionBytes)
                {
                    context.Reject(Errors.InvalidRequest, "The platform or the Chord version is missing or not valid.");
                }

                return ValueTask.CompletedTask;
            })
            .SetType(OpenIddictServerHandlerType.Custom));

        // The device code's and the user code's entries hold the platform and the version, and nothing else about
        // the machine.
        _ = options.AddEventHandler<HandleDeviceAuthorizationRequestContext>(handler => handler
            .UseInlineHandler(context =>
            {
                // No authentication type: the identity is not a signed-in user's.
                var identity = new ClaimsIdentity();
                identity.AddClaim(new Claim(Design.PlatformParameter, context.Request.GetParameter(Design.PlatformParameter)!.ToString()!));
                identity.AddClaim(new Claim(Design.ChordVersionParameter, context.Request.GetParameter(Design.ChordVersionParameter)!.ToString()!));
                var principal = new ClaimsPrincipal(identity);
                _ = principal.SetScopes(context.Request.GetScopes());
                context.Principal = principal;
                return ValueTask.CompletedTask;
            })
            .SetType(OpenIddictServerHandlerType.Custom));

        // The answer sends the machine to the page the person opens themselves, with the interval it polls at.
        _ = options.AddEventHandler<ApplyDeviceAuthorizationResponseContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (string.IsNullOrEmpty(context.Error))
                {
                    var issuer = context.Options.Issuer ?? throw new InvalidOperationException("The issuer is not set.");
                    context.Response.VerificationUri = new Uri(issuer, Design.MachinePage).AbsoluteUri;
                    context.Response.VerificationUriComplete = null;
                    context.Response[Parameters.Interval] = Design.PollInterval;
                }

                return ValueTask.CompletedTask;
            })
            .SetOrder(int.MinValue + 50_000)
            .SetType(OpenIddictServerHandlerType.Custom));

        // A typed code is read in either case, and with any separators.
        _ = options.AddEventHandler<ExtractEndUserVerificationRequestContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (context.Request is { } request && request.UserCode is { } typed)
                {
                    request.UserCode = Normalize(typed) ?? string.Empty;
                }

                return ValueTask.CompletedTask;
            })
            .SetOrder(int.MaxValue - 100_000)
            .SetType(OpenIddictServerHandlerType.Custom));

        // A poll from a client without the device code grant is refused, and one that comes too soon after the one
        // before it is answered slow_down, both before OpenIddict reads the code. OpenIddict reads the code before it
        // checks the client's grant types, so the client is checked here: a client without the grant learns nothing
        // of the code, writes no POLL item, and leaves an approved code's entry in place.
        _ = options.AddEventHandler<ValidateTokenRequestContext>(handler => handler
            .UseInlineHandler(async context =>
            {
                if (!context.Request.IsDeviceCodeGrantType() || string.IsNullOrEmpty(context.Request.DeviceCode))
                {
                    return;
                }

                var services = Services(context.Transaction);
                var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
                if (string.IsNullOrEmpty(context.ClientId)
                    || await applications.FindByClientIdAsync(context.ClientId, context.CancellationToken) is not { } application
                    || !await applications.HasPermissionAsync(application, Permissions.GrantTypes.DeviceCode, context.CancellationToken))
                {
                    context.Reject(Errors.UnauthorizedClient, "This client may not use the device code grant.");
                    return;
                }

                var codes = services.GetRequiredService<DeviceCodes>();
                if (!await codes.PollAsync(context.Request.DeviceCode, context.CancellationToken))
                {
                    context.Reject(Errors.SlowDown, "Polls come too often.");
                }
            })
            .SetOrder(OpenIddictServerHandlers.Exchange.ValidateAuthentication.Descriptor.Order - 500)
            .SetType(OpenIddictServerHandlerType.Custom));

        // An approved code is recorded before its entry takes the login, so that it is deleted once it expires.
        _ = options.AddEventHandler<ProcessSignInContext>(handler => handler
            .UseInlineHandler(async context =>
            {
                if (context.EndpointType is not OpenIddictServerEndpointType.EndUserVerification
                    || context.DeviceCodePrincipal is not { } principal
                    || principal.GetTokenId() is not { Length: > 0 } tokenId
                    || principal.GetExpirationDate() is not { } due)
                {
                    return;
                }

                var codes = Services(context.Transaction).GetRequiredService<DeviceCodes>();
                await codes.ApproveAsync(tokenId, due, context.CancellationToken);
            })
            .SetOrder(OpenIddictServerHandlers.UpdateReferenceDeviceCodeEntry.Descriptor.Order - 1)
            .SetType(OpenIddictServerHandlerType.Custom));

        // An approved code's entry is deleted at the poll that redeems it, or that is refused for the account.
        _ = options.AddEventHandler<ApplyTokenResponseContext>(handler => handler
            .UseInlineHandler(async context =>
            {
                if (context.Request?.IsDeviceCodeGrantType() != true)
                {
                    return;
                }

                var authentication = context.Transaction.GetProperty<ProcessAuthenticationContext>(typeof(ProcessAuthenticationContext).FullName!);
                if (authentication?.DeviceCodePrincipal?.GetTokenId() is { Length: > 0 } tokenId)
                {
                    var codes = Services(context.Transaction).GetRequiredService<DeviceCodes>();
                    await codes.ForgetAsync(tokenId, context.CancellationToken);
                }
            })
            .SetOrder(int.MinValue + 50_000)
            .SetType(OpenIddictServerHandlerType.Custom));
    }

    /// <summary>
    /// The verification endpoint. A post from <c>/machine</c> starts a sign-in for the code; the return from GitHub
    /// shows the confirmation; the confirmation's buttons answer. Anything else is sent to <c>/machine</c>.
    /// </summary>
    private static async Task<IResult> VerifyAsync(HttpContext context, IssuerSettings settings, Cookies cookies, TimeProvider time)
    {
        var request = context.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("No verification request.");
        var code = string.IsNullOrEmpty(request.UserCode) ? null : request.UserCode;
        var result = await context.AuthenticateAsync(Scheme);
        var known = result.Principal is { } principal && principal.GetTokenType() == TokenTypeIdentifiers.Private.UserCode ? principal : null;

        if (HttpMethods.IsPost(context.Request.Method))
        {
            if (!SignInEndpoints.IsSameOrigin(context.Request, settings))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var answer = request.GetParameter(AnswerField)?.ToString();
            if (answer is null)
            {
                return Start(context, cookies, code, known);
            }

            return Answer(context, cookies, code, known, answer);
        }

        // A request with a code in its query is answered only when the sign-in cookie names that code.
        var signIn = cookies.ReadSignIn(context);
        if (code is null || signIn is null || signIn.ReturnPath != ReturnPath(code))
        {
            return Results.Redirect(Design.MachinePage);
        }

        if (known is null)
        {
            Cookies.Clear(context, Cookies.SignIn);
            return Results.Redirect(Design.ExpiredPage);
        }

        if (signIn.Denied)
        {
            Cookies.Clear(context, Cookies.SignIn);
            return Refuse(Design.MachineDeclinedPage);
        }

        if (signIn.NoAccount || signIn.Subject is null)
        {
            Cookies.Clear(context, Cookies.SignIn);
            return Refuse(Design.MachineNoAccountPage);
        }

        return Confirmation(context, signIn, code, known, time);
    }

    /// <summary>A code typed on <c>/machine</c>: a known one starts the browser's path, with this code to return to.</summary>
    private static IResult Start(HttpContext context, Cookies cookies, string? code, ClaimsPrincipal? known)
    {
        if (code is null || known is null)
        {
            // Neither the code nor the address: only that there was one, which the alarm counts.
            Console.WriteLine(UnknownCodeLog);
            return Results.Redirect(Design.MachineUnknownPage);
        }

        cookies.SetReturn(context, new ReturnPayload(ReturnPath(code)));
        return Results.Redirect(Design.SignInPage);
    }

    /// <summary>"Sign in the machine" or "Not mine". Either reads and clears the sign-in cookie, which must name this code.</summary>
    private static IResult Answer(HttpContext context, Cookies cookies, string? code, ClaimsPrincipal? known, string answer)
    {
        var signIn = cookies.ReadSignIn(context);
        Cookies.Clear(context, Cookies.SignIn);
        if (code is null || known is null || signIn is null || signIn.ReturnPath != ReturnPath(code)
            || signIn.Denied || signIn.NoAccount || signIn.Subject is null)
        {
            return Results.Redirect(Design.ExpiredPage);
        }

        if (answer != Approve)
        {
            return Refuse(Design.MachineDeclinedPage);
        }

        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        _ = identity.SetClaim(Claims.Subject, signIn.Subject);
        identity.AddClaim(new Claim(Claims.AuthenticationTime, signIn.AuthTime.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
        _ = identity.SetClaim(Design.DeviceClaim, Ids.New());
        _ = identity.SetClaim(Claims.PreferredUsername, signIn.Login);
        _ = identity.SetClaim(Claims.Picture, signIn.Picture);

        var principal = new ClaimsPrincipal(identity);
        _ = principal.SetScopes(known.GetScopes());
        _ = principal.SetResources(Design.Resource);
        Authorization.SetDestinations(principal);
        return Results.SignIn(principal, new AuthenticationProperties { RedirectUri = Design.MachineSignedInPage }, Scheme);
    }

    /// <summary>Declines the code: the machine's next poll is answered <c>access_denied</c>.</summary>
    private static IResult Refuse(string page) =>
        Results.Forbid(new AuthenticationProperties { RedirectUri = page }, [Scheme]);

    /// <summary>The one page the issuer writes itself, from a fixed template with every value HTML-encoded.</summary>
    private static IResult Confirmation(HttpContext context, SignInPayload signIn, string code, ClaimsPrincipal known, TimeProvider time)
    {
        var platform = known.GetClaim(Design.PlatformParameter) switch
        {
            "macos" => "macOS",
            "linux" => "Linux",
            "windows" => "Windows",
            var other => other ?? "an unknown platform",
        };
        var version = known.GetClaim(Design.ChordVersionParameter) ?? "an unknown version";
        var minutes = known.GetCreationDate() is { } created ? (int)Math.Max(0, (time.GetUtcNow() - created).TotalMinutes) : 0;
        var asked = minutes switch
        {
            0 => "less than a minute ago",
            1 => "a minute ago",
            _ => $"{minutes} minutes ago",
        };

        var html = ConfirmationTemplate
            .Replace("{login}", Encode(signIn.Login ?? string.Empty), StringComparison.Ordinal)
            .Replace("{version}", Encode(version), StringComparison.Ordinal)
            .Replace("{platform}", Encode(platform), StringComparison.Ordinal)
            .Replace("{asked}", Encode(asked), StringComparison.Ordinal)
            .Replace("{display}", Encode(Display(code)), StringComparison.Ordinal)
            .Replace("{code}", Encode(code), StringComparison.Ordinal);

        var headers = context.Response.Headers;
        headers.ContentSecurityPolicy = ConfirmationPolicy;
        headers.CacheControl = "no-store";
        // The page's address holds the code, so no other site is sent it. Under no-referrer a browser would send the
        // form with the origin "null", which IsSameOrigin refuses.
        headers["Referrer-Policy"] = "same-origin";
        headers["X-Content-Type-Options"] = "nosniff";
        return Results.Content(html, "text/html; charset=utf-8");
    }

    private static string Encode(string value) => System.Net.WebUtility.HtmlEncode(value);

    private const string ConfirmationPolicy =
        "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

    private const string ConfirmationTemplate = """
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Sign in this machine? · Chord</title>
          <link rel="icon" href="/icon.svg" type="image/svg+xml">
          <link rel="stylesheet" href="/styles.css">
        </head>
        <body>
          <div class="sheet">
            <header><p class="brand"><svg viewBox="0 0 1024 1024" aria-hidden="true"><path fill="currentColor" d="M967.33 663.89A480 480 0 1 1 313.34 75.04Z"/><path class="accent" d="M374.55 52.1A480 480 0 0 1 983.75 600.62Z"/></svg>Chord</p></header>
            <main>
              <div class="card">
                <h1>Sign in this machine?</h1>
                <ul class="facts">
                  <li>Account: <strong>the Chord account of the GitHub user {login}</strong></li>
                  <li>Machine: <strong>chord-remote {version} on {platform}</strong>, which asked for this code {asked}. The platform and the version are what the machine said.</li>
                  <li>Code: <span class="shown">{display}</span>. Check that the machine shows the same one.</li>
                </ul>
                <p class="caution">Enter a code only if you ran <code>chord-remote sign-in</code> yourself, a moment ago, on a machine you use. If someone sent you this code or this link, close this page. Entering it would let their machine into your account.</p>
                <form class="answers" method="post" action="/connect/verify">
                  <input type="hidden" name="user_code" value="{code}">
                  <button class="btn pri" type="submit" name="answer" value="approve">Sign in the machine</button>
                  <button class="btn" type="submit" name="answer" value="decline">Not mine</button>
                </form>
              </div>
            </main>
          </div>
        </body>
        </html>
        """;

    private static IServiceProvider Services(OpenIddictServerTransaction transaction) =>
        transaction.GetHttpRequest()?.HttpContext.RequestServices
        ?? throw new InvalidOperationException("The request is not an ASP.NET Core request.");
}

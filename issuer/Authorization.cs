using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Chord.Account.Issuer;

/// <summary>The authorize and token endpoints' own logic, where OpenIddict passes the request through.</summary>
internal static class Authorization
{
    private const string Scheme = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;

    public static void Map(IEndpointRouteBuilder app)
    {
        _ = app.MapMethods(Design.AuthorizePath, [HttpMethods.Get, HttpMethods.Post], AuthorizeAsync);
        _ = app.MapPost(IssuerServices.TokenPath, TokenAsync);
    }

    /// <summary>
    /// The return path of an authorization request. Every authorization request is pushed, so its client id and
    /// request URI identify it, and the authorize endpoint ignores any other parameter.
    /// </summary>
    public static string ReturnPath(OpenIddictRequest request) =>
        Design.AuthorizePath
        + "?client_id=" + Uri.EscapeDataString(request.ClientId ?? string.Empty)
        + "&request_uri=" + Uri.EscapeDataString(request.RequestUri ?? string.Empty);

    /// <summary>
    /// Answers the authorization request from the sign-in cookie set for it, or sends the browser to the sign-in
    /// page. The cookie is read once: every authorization request goes through GitHub.
    /// </summary>
    private static async Task<IResult> AuthorizeAsync(HttpContext context, Cookies cookies, DeviceHints hints)
    {
        var request = context.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("No authorization request.");
        var returnPath = ReturnPath(request);

        var signIn = cookies.ReadSignIn(context);
        Cookies.Clear(context, Cookies.SignIn);

        if (signIn is null || signIn.ReturnPath != returnPath)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Forbid(Errors.LoginRequired, "The user is not signed in.");
            }

            cookies.SetReturn(context, new ReturnPayload(returnPath, request.GetParameter(Design.OnlyAccountParameter) is not null));
            return Results.Redirect(Design.SignInPage);
        }

        if (signIn.NoAccount)
        {
            return Forbid(Design.NoAccountError, "The GitHub user has no Chord account.");
        }

        if (signIn.Denied || signIn.Subject is null)
        {
            return Forbid(Errors.AccessDenied, "The user did not sign in.");
        }

        var deviceId = await hints.DeviceOfAsync(request.GetParameter(Design.DeviceTokenParameter)?.ToString(), signIn.Subject, context.RequestAborted)
            ?? Ids.New();

        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        _ = identity.SetClaim(Claims.Subject, signIn.Subject);
        identity.AddClaim(new Claim(Claims.AuthenticationTime, signIn.AuthTime.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
        _ = identity.SetClaim(Design.DeviceClaim, deviceId);
        _ = identity.SetClaim(Claims.PreferredUsername, signIn.Login);
        _ = identity.SetClaim(Claims.Picture, signIn.Picture);

        var principal = new ClaimsPrincipal(identity);
        _ = principal.SetScopes(request.GetScopes());
        _ = principal.SetResources(Design.Resource);
        SetDestinations(principal);
        return Results.SignIn(principal, properties: null, Scheme);
    }

    /// <summary>
    /// Exchanges a code, an approved device code, a refresh token or a device ticket. Each is refused while the account is missing or
    /// signed out everywhere since the sign-in or the ticket was drawn, or the device is removed. A refresh for
    /// <c>chord-remote</c> is also refused once its sign-in is an hour old while its device has not registered.
    /// </summary>
    private static async Task<IResult> TokenAsync(HttpContext context, AccountStore accounts, TimeProvider time)
    {
        var request = context.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("No token request.");
        if (request.GrantType == Design.DeviceTicketGrant)
        {
            return await DeviceTickets.RedeemAsync(request, accounts, context.RequestAborted);
        }

        if (!request.IsAuthorizationCodeGrantType() && !request.IsDeviceCodeGrantType() && !request.IsRefreshTokenGrantType())
        {
            return Forbid(Errors.UnsupportedGrantType, "The grant type is not supported.");
        }

        var result = await context.AuthenticateAsync(Scheme);
        if (result.Principal is not { } principal)
        {
            return Forbid(Errors.InvalidGrant, "The grant is not valid.");
        }

        var subject = principal.GetClaim(Claims.Subject);
        var deviceId = principal.GetClaim(Design.DeviceClaim);
        var authTime = principal.GetClaim(Claims.AuthenticationTime);
        if (subject is null || deviceId is null
            || !long.TryParse(authTime, NumberStyles.Integer, CultureInfo.InvariantCulture, out var authTimeSeconds))
        {
            return Forbid(Errors.InvalidGrant, "The grant is no longer valid.");
        }

        var needsDevice = request.IsRefreshTokenGrantType()
            && principal.GetPresenters().Contains(Design.RemoteClientId, StringComparer.Ordinal)
            && Ids.Seconds(time.GetUtcNow()) - authTimeSeconds > (long)Design.UnregisteredRemoteLifetime.TotalSeconds;
        if (!await accounts.MayRefreshAsync(subject, deviceId, authTimeSeconds, needsDevice, context.RequestAborted))
        {
            return Forbid(Errors.InvalidGrant, "The grant is no longer valid.");
        }

        SetDestinations(principal);
        return Results.SignIn(principal, properties: null, Scheme);
    }

    public static void SetDestinations(ClaimsPrincipal principal) =>
        principal.SetDestinations(claim => claim.Type switch
        {
            Claims.Subject or Claims.AuthenticationTime => [Destinations.AccessToken, Destinations.IdentityToken],
            Design.DeviceClaim => [Destinations.AccessToken],
            Claims.PreferredUsername or Claims.Picture => [Destinations.IdentityToken],
            _ => [],
        });

    public static IResult Forbid(string error, string description) =>
        Results.Forbid(new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
        }), [Scheme]);
}

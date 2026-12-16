using System.Buffers.Text;
using System.Globalization;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Chord.Account.Issuer;

/// <summary>
/// The device ticket grant, how a phone gets an access token. The API gives a ticket to a phone that signs with its
/// device key, and the issuer takes the ticket once, for an access token alone.
/// </summary>
internal static class DeviceTickets
{
    public static void Configure(OpenIddictServerBuilder options) => _ = options.AllowCustomFlow(Design.DeviceTicketGrant);

    /// <summary>
    /// Answers a token request with the ticket grant, whose client OpenIddict has already held to its permissions.
    /// The only scope is <c>chord.sync</c>, so there is no refresh token and no ID token.
    /// </summary>
    public static async Task<IResult> RedeemAsync(OpenIddictRequest request, AccountStore accounts, CancellationToken cancellationToken)
    {
        // OpenIddict lets any client ask for openid, so the scope is checked here, before the ticket is spent.
        if (request.GetScopes().Any(scope => scope != Design.SyncScope))
        {
            return Authorization.Forbid(Errors.InvalidScope, "The only scope is chord.sync.");
        }

        if (Decode(request.GetParameter(Design.TicketParameter)?.ToString()) is not { } bytes)
        {
            return Authorization.Forbid(Errors.InvalidGrant, "The ticket is missing or not valid.");
        }

        if (await accounts.TakeTicketAsync(bytes, cancellationToken) is not { } ticket
            || !await accounts.MayRefreshAsync(ticket.AccountId, ticket.DeviceId, ticket.Created, needsDevice: false, cancellationToken))
        {
            return Authorization.Forbid(Errors.InvalidGrant, "The ticket is not valid.");
        }

        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        _ = identity.SetClaim(Claims.Subject, ticket.AccountId);
        identity.AddClaim(new Claim(Claims.AuthenticationTime, ticket.Created.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
        _ = identity.SetClaim(Design.DeviceClaim, ticket.DeviceId);

        var principal = new ClaimsPrincipal(identity);
        _ = principal.SetScopes(Design.SyncScope);
        _ = principal.SetResources(Design.Resource);
        Authorization.SetDestinations(principal);
        return Results.SignIn(principal, properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>The ticket's bytes from their base64url form, or null when it is not a ticket.</summary>
    private static byte[]? Decode(string? ticket)
    {
        if (ticket is null || ticket.Length != Base64Url.GetEncodedLength(Design.TicketBytes) || !Base64Url.IsValid(ticket, out var length) || length != Design.TicketBytes)
        {
            return null;
        }

        return Base64Url.DecodeFromChars(ticket);
    }
}

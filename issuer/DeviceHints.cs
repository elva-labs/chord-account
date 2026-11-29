using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Chord.Account.Issuer;

/// <summary>
/// The <c>device_token</c> hint: an access token this issuer signed, which lets a device that signs in again keep
/// its device id.
/// </summary>
internal sealed class DeviceHints(IssuerSettings settings, IRsaSigner signer, AccountStore accounts)
{
    private readonly JsonWebTokenHandler _handler = new() { MapInboundClaims = false };
    private readonly Lazy<SecurityKey> _key = new(() => new RsaSecurityKey(signer.PublicKey));

    /// <summary>Whether the hint is a current access token of this issuer, checked when the request is pushed.</summary>
    public async Task<bool> IsCurrentAsync(string? token) => await ValidateAsync(token, validateLifetime: true) is not null;

    /// <summary>
    /// The device id the hint carries, when it was issued to the account that has just signed in and that device
    /// may still refresh. The hint may have expired since the request was pushed.
    /// </summary>
    public async Task<string?> DeviceOfAsync(string? token, string subject, CancellationToken cancellationToken)
    {
        if (await ValidateAsync(token, validateLifetime: false) is not { } claims
            || claims.Subject != subject
            || claims.DeviceId is not { Length: > 0 } deviceId)
        {
            return null;
        }

        return await accounts.MayRefreshAsync(subject, deviceId, claims.AuthTime, cancellationToken) ? deviceId : null;
    }

    private async Task<(string Subject, string? DeviceId, long AuthTime)?> ValidateAsync(string? token, bool validateLifetime)
    {
        if (string.IsNullOrEmpty(token))
        {
            return null;
        }

        var result = await _handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = settings.Issuer.AbsoluteUri,
            ValidAudience = Design.Resource,
            ValidTypes = [JsonWebTokenTypes.AccessToken],
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            IssuerSigningKey = _key.Value,
            ValidateLifetime = validateLifetime,
            RequireExpirationTime = true,
        });

        if (!result.IsValid
            || result.SecurityToken is not JsonWebToken jwt
            || !jwt.TryGetPayloadValue(Claims.ClientId, out string? clientId) || clientId != Design.ClientId
            || !jwt.TryGetPayloadValue(Claims.Subject, out string? subject) || string.IsNullOrEmpty(subject)
            || !jwt.TryGetPayloadValue(Claims.AuthenticationTime, out long authTime))
        {
            return null;
        }

        _ = jwt.TryGetPayloadValue(Design.DeviceClaim, out string? deviceId);
        return (subject, deviceId, authTime);
    }
}


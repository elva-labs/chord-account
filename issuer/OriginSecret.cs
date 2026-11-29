using System.Security.Cryptography;
using System.Text;

namespace Chord.Account.Issuer;

/// <summary>
/// Refuses every request whose <see cref="HeaderName"/> header differs from the configured secret, so that only
/// requests through CloudFront reach the issuer. With no secret configured every request is refused.
/// </summary>
internal sealed class OriginSecret(RequestDelegate next, IssuerSettings settings)
{
    public const string HeaderName = "x-chord-origin-secret";

    private readonly bool _configured = settings.OriginSecret.Length > 0;

    // Both sides are compared as SHA-256 hashes, which have one length, so the time taken does not show the secret's.
    private readonly byte[] _expected = Hash(settings.OriginSecret);

    public Task InvokeAsync(HttpContext context)
    {
        var presented = context.Request.Headers[HeaderName];
        if (!_configured || presented.Count != 1 || !CryptographicOperations.FixedTimeEquals(Hash(presented[0] ?? string.Empty), _expected))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        }

        return next(context);
    }

    private static byte[] Hash(string value) => SHA256.HashData(Encoding.UTF8.GetBytes(value));
}

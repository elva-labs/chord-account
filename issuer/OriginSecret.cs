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

    private readonly byte[] _expected = Encoding.UTF8.GetBytes(settings.OriginSecret);

    public Task InvokeAsync(HttpContext context)
    {
        var presented = context.Request.Headers[HeaderName];
        if (_expected.Length == 0 || presented.Count != 1 || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(presented[0] ?? string.Empty), _expected))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        }

        return next(context);
    }
}

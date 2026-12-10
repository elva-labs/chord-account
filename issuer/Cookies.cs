using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.DataProtection;

namespace Chord.Account.Issuer;

/// <summary>
/// The sign-in as GitHub answered it, for the authorization request at <see cref="ReturnPath"/> only. A denied
/// sign-in carries no account, and neither does one that names its account when the GitHub user has none.
/// </summary>
internal sealed record SignInPayload(
    [property: JsonPropertyName("r")] string ReturnPath,
    [property: JsonPropertyName("d")] bool Denied,
    [property: JsonPropertyName("s")] string? Subject = null,
    [property: JsonPropertyName("t")] long AuthTime = 0,
    [property: JsonPropertyName("l")] string? Login = null,
    [property: JsonPropertyName("p")] string? Picture = null,
    [property: JsonPropertyName("x")] bool NoAccount = false);

/// <summary>The authorization request to return to, and whether it names the account it is for.</summary>
internal sealed record ReturnPayload(
    [property: JsonPropertyName("r")] string ReturnPath,
    [property: JsonPropertyName("o")] bool NamesAccount = false);

/// <summary>What the browser holds while it is at GitHub: the nonce the state carries and the PKCE verifier.</summary>
internal sealed record GitHubPayload(
    [property: JsonPropertyName("n")] string Nonce,
    [property: JsonPropertyName("v")] string Verifier);

/// <summary>
/// The state of a GitHub authorization request: where to return, the nonce of the browser that asked, and whether
/// the request names the account it is for.
/// </summary>
internal sealed record GitHubState(
    [property: JsonPropertyName("r")] string ReturnPath,
    [property: JsonPropertyName("n")] string Nonce,
    [property: JsonPropertyName("o")] bool NamesAccount = false);

[JsonSerializable(typeof(SignInPayload))]
[JsonSerializable(typeof(ReturnPayload))]
[JsonSerializable(typeof(GitHubPayload))]
[JsonSerializable(typeof(GitHubState))]
internal sealed partial class CookieJsonContext : JsonSerializerContext;

/// <summary>
/// The issuer's cookies. Each is <c>__Host-</c>, Secure, HttpOnly and SameSite=Lax, lives ten minutes, and is
/// protected with Data Protection under its own purpose and a time limit of its lifetime.
/// </summary>
internal sealed class Cookies(IDataProtectionProvider dataProtection, TimeProvider time)
{
    public const string Return = "__Host-chord-return";
    public const string SignIn = "__Host-chord-signin";
    public const string GitHub = "__Host-chord-github";

    private readonly ITimeLimitedDataProtector _return = Protector(dataProtection, Return);
    private readonly ITimeLimitedDataProtector _signIn = Protector(dataProtection, SignIn);
    private readonly ITimeLimitedDataProtector _gitHub = Protector(dataProtection, GitHub);
    private readonly ITimeLimitedDataProtector _state = Protector(dataProtection, "chord-github-state");

    public void SetReturn(HttpContext context, ReturnPayload payload) =>
        Set(context, Return, _return.Protect(JsonSerializer.Serialize(payload, CookieJsonContext.Default.ReturnPayload), Expiry()));

    public ReturnPayload? ReadReturn(HttpContext context) => Read(_return, context.Request.Cookies[Return], CookieJsonContext.Default.ReturnPayload);

    public void SetSignIn(HttpContext context, SignInPayload payload) =>
        Set(context, SignIn, _signIn.Protect(JsonSerializer.Serialize(payload, CookieJsonContext.Default.SignInPayload), Expiry()));

    public SignInPayload? ReadSignIn(HttpContext context) => Read(_signIn, context.Request.Cookies[SignIn], CookieJsonContext.Default.SignInPayload);

    public void SetGitHub(HttpContext context, GitHubPayload payload) =>
        Set(context, GitHub, _gitHub.Protect(JsonSerializer.Serialize(payload, CookieJsonContext.Default.GitHubPayload), Expiry()));

    public GitHubPayload? ReadGitHub(HttpContext context) => Read(_gitHub, context.Request.Cookies[GitHub], CookieJsonContext.Default.GitHubPayload);

    public string ProtectState(GitHubState state) => _state.Protect(JsonSerializer.Serialize(state, CookieJsonContext.Default.GitHubState), Expiry());

    public GitHubState? UnprotectState(string? state) => Read(_state, state, CookieJsonContext.Default.GitHubState);

    public static void Clear(HttpContext context, string name) => context.Response.Cookies.Delete(name, Options(maxAge: null));

    private DateTimeOffset Expiry() => time.GetUtcNow() + Design.CookieLifetime;

    private static void Set(HttpContext context, string name, string value) => context.Response.Cookies.Append(name, value, Options(Design.CookieLifetime));

    private static CookieOptions Options(TimeSpan? maxAge) => new()
    {
        Path = "/",
        Secure = true,
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        MaxAge = maxAge,
        IsEssential = true,
    };

    private static ITimeLimitedDataProtector Protector(IDataProtectionProvider provider, string purpose) =>
        provider.CreateProtector("chord-issuer", purpose).ToTimeLimitedDataProtector();

    private static string? Unprotect(ITimeLimitedDataProtector protector, string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        try
        {
            return protector.Unprotect(value);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static T? Read<T>(ITimeLimitedDataProtector protector, string? value, JsonTypeInfo<T> type)
        where T : class
    {
        var json = Unprotect(protector, value);
        if (json is null)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(json, type);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

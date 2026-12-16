namespace Chord.Account.Issuer;

/// <summary>The issuer's settings, read from the environment variables the deployment sets.</summary>
internal sealed class IssuerSettings
{
    /// <summary>The issuer's URL, an HTTPS origin and a slash, exactly as the <c>iss</c> claim carries it.</summary>
    public required Uri Issuer { get; init; }

    /// <summary>The value CloudFront sends in <see cref="OriginSecret.HeaderName"/>.</summary>
    public required string OriginSecret { get; init; }

    public required string AccountTable { get; init; }

    public required string OpenIddictTable { get; init; }

    public required string KeyRingTable { get; init; }

    public required string KeyRingKeyArn { get; init; }

    public required string SigningKeyArn { get; init; }

    /// <summary>The GitHub App's client id, empty until the App exists.</summary>
    public required string GitHubClientId { get; init; }

    public required string GitHubClientSecretArn { get; init; }

    public required string GitHubHashKeyArn { get; init; }

    /// <summary>The issuer's origin, the scheme, host and port of <see cref="Issuer"/>.</summary>
    public string Origin => Issuer.GetLeftPart(UriPartial.Authority);

    /// <summary>Reads the settings. A missing value is empty, and fails where it is used.</summary>
    public static IssuerSettings From(IConfiguration configuration)
    {
        string Read(string name) => configuration[name] ?? string.Empty;

        var issuer = Read("CHORD_ISSUER");
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var issuerUri) || issuerUri.Scheme != Uri.UriSchemeHttps
            || issuer != issuerUri.GetLeftPart(UriPartial.Authority) + "/")
        {
            throw new InvalidOperationException("CHORD_ISSUER is the issuer's origin over HTTPS, followed by a slash.");
        }

        return new IssuerSettings
        {
            Issuer = issuerUri,
            OriginSecret = Read("CHORD_ORIGIN_SECRET"),
            AccountTable = Read("CHORD_ACCOUNT_TABLE"),
            OpenIddictTable = Read("CHORD_OPENIDDICT_TABLE"),
            KeyRingTable = Read("CHORD_KEY_RING_TABLE"),
            KeyRingKeyArn = Read("CHORD_KEY_RING_KEY_ARN"),
            SigningKeyArn = Read("CHORD_SIGNING_KEY_ARN"),
            GitHubClientId = Read("CHORD_GITHUB_CLIENT_ID"),
            GitHubClientSecretArn = Read("CHORD_GITHUB_CLIENT_SECRET_ARN"),
            GitHubHashKeyArn = Read("CHORD_GITHUB_HASH_KEY_ARN"),
        };
    }
}

/// <summary>Values fixed by the design and the pages.</summary>
internal static class Design
{
    public const string ClientId = "chord-desktop";

    /// <summary>The client of a machine without a browser, which signs in with the device authorization grant.</summary>
    public const string RemoteClientId = "chord-remote";
    /// <summary>The client of the phone app, whose only grant is <see cref="DeviceTicketGrant"/>.</summary>
    public const string PhoneClientId = "chord-phone";

    /// <summary>The grant that redeems a device ticket, and the token request's parameter that carries the ticket.</summary>
    public const string DeviceTicketGrant = "urn:chord:params:oauth:grant-type:device-ticket";
    public const string TicketParameter = "ticket";
    public const int TicketBytes = 32;

    public const string RedirectUri = "http://127.0.0.1/callback";
    public const string Resource = "chord-account-api";
    public const string SyncScope = "chord.sync";
    public const string DeviceClaim = "did";
    public const string DeviceTokenParameter = "device_token";

    /// <summary>The pushed request parameter that names the account a sign-in is for. Such a sign-in creates no account.</summary>
    public const string OnlyAccountParameter = "only_account";

    /// <summary>The error a sign-in that names its account is answered with when the GitHub user has no account.</summary>
    public const string NoAccountError = "no_account";

    /// <summary>The terms the sign-in page shows. It changes together with the page.</summary>
    public const string TermsVersion = "2026-11-29";

    /// <summary>The device authorization request's parameters, which a device registration carries too.</summary>
    public const string PlatformParameter = "platform";
    public const string ChordVersionParameter = "chord_version";
    public const int ChordVersionBytes = 64;
    public static readonly string[] Platforms = ["macos", "linux", "windows"];

    /// <summary>The characters of a user code: twenty consonants, so that a code spells no word and holds no digit.</summary>
    public const string UserCodeCharset = "BCDFGHJKLMNPQRSTVWXZ";
    public const int UserCodeLength = 8;

    /// <summary>How often a machine polls, and how soon after a poll the next is answered <c>slow_down</c>.</summary>
    public const int PollInterval = 5;
    public const int PollFloor = 4;

    public static readonly TimeSpan DeviceCodeLifetime = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How long after the sign-in a <c>chord-remote</c> refresh is refused while its device has not registered.
    /// </summary>
    public static readonly TimeSpan UnregisteredRemoteLifetime = TimeSpan.FromHours(1);

    public const string DevicePath = "/connect/device";
    public const string VerifyPath = "/connect/verify";
    public const string MachinePage = "/machine";
    public const string MachineUnknownPage = "/machine-unknown";
    public const string MachineNoAccountPage = "/machine-no-account";
    public const string MachineSignedInPage = "/machine-signed-in";
    public const string MachineDeclinedPage = "/machine-declined";

    public const string AuthorizePath = "/connect/authorize";
    public const string SignInPage = "/sign-in";
    public const string ExpiredPage = "/expired";

    public static readonly TimeSpan CookieLifetime = TimeSpan.FromMinutes(10);
}

/// <summary>Ids and times as the account table writes them.</summary>
internal static class Ids
{
    /// <summary>16 random bytes in base64url without padding.</summary>
    public static string New() => System.Buffers.Text.Base64Url.EncodeToString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));

    /// <summary>Whole seconds since 1970.</summary>
    public static long Seconds(DateTimeOffset time) => time.ToUnixTimeSeconds();
}

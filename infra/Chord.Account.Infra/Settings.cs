using Amazon.CDK;
using Amazon.CDK.AWS.Route53;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>What a deployment is given: context values and the account the CDK CLI resolves.</summary>
/// <remarks>
/// Without a <c>domain</c> context value the app synthesises for a name that cannot be deployed, with stand-ins
/// for the functions, so that synthesis needs nothing but the repository. The functions reserve concurrency only
/// when the <c>reserveConcurrency</c> context value is <c>true</c>.
/// </remarks>
internal sealed record Settings(
    string Domain,
    string HostedZoneName,
    string? Account,
    string GitHubClientId,
    string MinChordVersion,
    bool ReserveConcurrency,
    bool IsPlaceholder)
{
    public const string EdgeRegion = "us-east-1";
    public const string MainRegion = "eu-north-1";

    public static Settings From(App app)
    {
        var domain = Context(app, "domain");
        var isPlaceholder = domain is null;
        domain ??= "account.example.invalid";
        var gitHubClientId = Context(app, "githubClientId");
        if (gitHubClientId is null && !isPlaceholder)
        {
            throw new InvalidOperationException("A domain needs the githubClientId context value: sign-in is by GitHub.");
        }

        return new Settings(
            domain,
            Context(app, "hostedZone") ?? domain,
            Environment("CDK_DEFAULT_ACCOUNT"),
            gitHubClientId ?? "",
            Context(app, "minChordVersion") ?? "0.0.0",
            Flag(app, "reserveConcurrency"),
            isPlaceholder);
    }

    /// <summary>The hosted zone, looked up when there is an account to look in.</summary>
    public IHostedZone Zone(Construct scope) =>
        Account is null || IsPlaceholder
            ? HostedZone.FromHostedZoneAttributes(scope, "Zone", new HostedZoneAttributes
            {
                ZoneName = HostedZoneName,
                HostedZoneId = "ZONEIDUNKNOWN",
            })
            : HostedZone.FromLookup(scope, "Zone", new HostedZoneProviderProps { DomainName = HostedZoneName });

    /// <summary>The reserved concurrency a function gets: the figure when the setting is on, none when it is off.</summary>
    public int? Reserved(int concurrency) => ReserveConcurrency ? concurrency : null;

    private static bool Flag(App app, string name) =>
        Context(app, name)?.ToLowerInvariant() switch
        {
            null or "false" => false,
            "true" => true,
            var other => throw new InvalidOperationException($"The {name} context value is true or false, not '{other}'."),
        };

    private static string? Context(App app, string name) =>
        app.Node.TryGetContext(name) is string value && value.Length > 0 ? value : null;

    private static string? Environment(string name) =>
        System.Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;
}

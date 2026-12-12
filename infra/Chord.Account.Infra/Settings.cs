using System.Text.RegularExpressions;
using Amazon.CDK;
using Amazon.CDK.AWS.Route53;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>What a deployment is given: context values and the account the CDK CLI resolves.</summary>
/// <remarks>
/// The <c>stage</c> context value names the deployment, and is <c>prod</c> when not given. Production keeps the
/// names it has always had; every other stage adds its name to the stacks', to the client secret's and to the web
/// ACL's metrics, so that it can stand in the same AWS account without touching production.
/// Without a <c>domain</c> context value the app synthesises for a name that cannot be deployed, with stand-ins
/// for the functions, so that synthesis needs nothing but the repository. The functions reserve concurrency only
/// when the <c>reserveConcurrency</c> context value is <c>true</c>.
/// </remarks>
internal sealed partial record Settings(
    string Stage,
    string Domain,
    string HostedZoneName,
    string? Account,
    string GitHubClientId,
    string MinChordVersion,
    bool ReserveConcurrency,
    bool IsPlaceholder,
    bool RelaySpike,
    string RelaySpikeTestKeys)
{
    public const string EdgeRegion = "us-east-1";
    public const string MainRegion = "eu-north-1";
    public const string Production = "prod";

    public static Settings From(App app)
    {
        var stage = Context(app, "stage") ?? Production;
        if (!StageName().IsMatch(stage))
        {
            throw new InvalidOperationException(
                $"The stage context value is a lowercase letter followed by up to 15 lowercase letters or digits, not '{stage}'.");
        }

        if (stage == Production && Flag(app, "relaySpike"))
        {
            throw new InvalidOperationException("The relay spike is never synthesised for production.");
        }

        var domain = Context(app, "domain");
        var isPlaceholder = domain is null;
        domain ??= "account.example.invalid";
        var gitHubClientId = Context(app, "githubClientId");
        if (gitHubClientId is null && !isPlaceholder)
        {
            throw new InvalidOperationException("A domain needs the githubClientId context value: sign-in is by GitHub.");
        }

        return new Settings(
            stage,
            domain,
            Context(app, "hostedZone") ?? domain,
            Environment("CDK_DEFAULT_ACCOUNT"),
            gitHubClientId ?? "",
            Context(app, "minChordVersion") ?? "0.0.0",
            Flag(app, "reserveConcurrency"),
            isPlaceholder,
            Flag(app, "relaySpike"),
            Context(app, "relaySpikeTestKeys") ?? """{"keys":[]}""");
    }

    public bool IsProduction => Stage == Production;

    /// <summary>A name as production has it, with the stage added for any other stage.</summary>
    public string Staged(string name) => IsProduction ? name : $"{name}-{Stage}";

    public string EdgeStackName => Staged("ChordAccountEdge");

    public string MainStackName => Staged("ChordAccount");

    public string RelaySpikeStackName => Staged("ChordRelaySpike");

    /// <summary>
    /// The secret the Deploy workflow writes the GitHub App's client secret into. Another stage's name extends
    /// production's, so the deploy role's grant on <c>chord-account/github-app-client-secret-*</c> covers both.
    /// </summary>
    public string GitHubClientSecretName => Staged("chord-account/github-app-client-secret");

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

    [GeneratedRegex("^[a-z][a-z0-9]{0,15}$")]
    private static partial Regex StageName();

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

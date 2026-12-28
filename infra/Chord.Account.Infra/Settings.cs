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
/// for the functions, so that synthesis needs nothing but the repository. Apart from the relay check, functions reserve concurrency only
/// when the <c>reserveConcurrency</c> context value is <c>true</c>. The relay is on only for the accounts the
/// <c>relayAccounts</c> context value lists, and for none when it is not given. The <c>deployRole</c> context value
/// is the ARN of the role the deploy workflow runs as, which the OpenTofu state bucket's policy grants its access.
/// Notifications are on only for the accounts the <c>notificationAccounts</c> context value lists, and for none when it
/// is not given; <see cref="Checks"/> refuses a list on a stage that may not turn them on. The mailbox is on only for
/// the accounts the <c>messageAccounts</c> context value lists, and for none when it is not given.
/// </remarks>
internal sealed partial record Settings(
    string Stage,
    string Domain,
    string HostedZoneName,
    string? Account,
    string GitHubClientId,
    string MinChordVersion,
    bool ReserveConcurrency,
    bool ReserveRelayCheck,
    bool IsPlaceholder,
    string MinRelayChordVersion,
    string RelayAccounts,
    int RelayBudget,
    string? AlarmEmail,
    string CentralTopic,
    string DevAccount,
    string GitHubSubject,
    bool OwnRelay,
    bool RelayTickets,
    bool RequireRelayTickets,
    string FirstTicketVersion,
    bool RelayProbe,
    bool PushProof,
    string? DeployRole,
    string NotificationAccounts,
    string MessageAccounts,
    Firebase? Firebase,
    Apns[] Apple)
{
    public const string EdgeRegion = "us-east-1";
    public const string MainRegion = "eu-north-1";
    public const string Production = "prod";

    public bool HasSender => Firebase is not null || Apple.Length > 0;

    public static Settings From(App app)
    {
        var stage = Context(app, "stage") ?? Production;
        if (!StageName().IsMatch(stage))
        {
            throw new InvalidOperationException(
                $"The stage context value is a lowercase letter followed by up to 15 lowercase letters or digits, not '{stage}'.");
        }

        var domain = Context(app, "domain");
        var isPlaceholder = domain is null;
        domain ??= "account.example.invalid";
        var gitHubClientId = Context(app, "githubClientId");
        if (gitHubClientId is null && !isPlaceholder)
        {
            throw new InvalidOperationException("A domain needs the githubClientId context value: sign-in is by GitHub.");
        }

        var minChordVersion = Version(app, "minChordVersion");
        var minRelayChordVersion = Version(app, "minRelayChordVersion");

        var ownRelay = Flag(app, "ownRelay");
        if (ownRelay && stage is not ("dev" or Production))
        {
            throw new InvalidOperationException("Only dev and prod support ownRelay.");
        }

        var relayProbe = Flag(app, "relayProbe");
        if (relayProbe && stage == Production)
        {
            throw new InvalidOperationException("The relay probe is for a stage other than production.");
        }

        var pushProof = Flag(app, "pushProof");
        if (pushProof && stage == Production)
        {
            throw new InvalidOperationException("The push proof is for a stage other than production.");
        }

        var firebase = Firebase.Of(stage, Context(app, "googleProvider"), Context(app, "googleServiceAccount"));
        if (pushProof && firebase is null)
        {
            throw new InvalidOperationException($"The push proof needs a Firebase project, which the stage '{stage}' has not.");
        }

        var deployRole = Context(app, "deployRole");
        if (deployRole is not null && !RoleArn().IsMatch(deployRole))
        {
            throw new InvalidOperationException($"The deployRole context value is the ARN of an IAM role, not '{deployRole}'.");
        }

        var relayAccounts = Accounts(app, "relayAccounts");
        var listed = relayAccounts.Split(',', StringSplitOptions.RemoveEmptyEntries);

        var notificationAccounts = Accounts(app, "notificationAccounts");
        var messageAccounts = Accounts(app, "messageAccounts");

        if (relayProbe && relayAccounts != "*")
        {
            listed = listed.Append(RelayProbeAccount).Distinct().ToArray();
        }

        var budget = Context(app, "relayBudget") ?? "0";
        if (!int.TryParse(budget, System.Globalization.NumberStyles.None, null, out var relayBudget) || relayBudget < 1)
        {
            throw new InvalidOperationException($"The relayBudget context value is a whole number of US dollars, not '{budget}'.");
        }

        var gitHubSubject = Context(app, "githubSubject")
            ?? throw new InvalidOperationException("The githubSubject context value names the repository GitHub's tokens come from.");

        var tickets = Flag(app, "relayTickets");
        var requireTickets = Flag(app, "requireRelayTickets");
        if (requireTickets && !tickets)
        {
            throw new InvalidOperationException("Requiring relay tickets needs relayTickets enabled.");
        }

        if (requireTickets && !minRelayChordVersion.Split('-', '+')[0].Any(c => c is >= '1' and <= '9'))
        {
            throw new InvalidOperationException("Requiring relay tickets needs a nonzero minRelayChordVersion.");
        }

        var firstTicketVersion = Context(app, "firstTicketChordVersion") ?? "disabled";
        if (stage == Production)
        {
            if (ownRelay && (string.IsNullOrWhiteSpace(Context(app, "alarmEmail"))
                || Context(app, "reserveRelayCheck") is not null && !Flag(app, "reserveRelayCheck")))
            {
                throw new InvalidOperationException("Production ownRelay needs alarmEmail and reserved check concurrency.");
            }

            // The first ticket release is an independent operator attestation. Beta 42 still uses access tokens.
            if (requireTickets && (!TicketRelease(firstTicketVersion) || minRelayChordVersion != firstTicketVersion))
            {
                throw new InvalidOperationException("Required production tickets need minRelayChordVersion equal to the first ticket release.");
            }
        }

        if (Context(app, "centralTopic") is { } topic
            && !Regex.IsMatch(topic, @"\Aarn:aws:sns:us-east-1:[0-9]{12}:ChordAccountEdge-BudgetTopic[A-Za-z0-9-]+\z"))
        {
            throw new InvalidOperationException("Set ALARM_TOPIC_ARN to the production edge budget topic ARN.");
        }

        return new Settings(
            stage,
            domain,
            Context(app, "hostedZone") ?? domain,
            Environment("CDK_DEFAULT_ACCOUNT"),
            gitHubClientId ?? "",
            minChordVersion,
            Flag(app, "reserveConcurrency"),
            Context(app, "reserveRelayCheck") is null ? stage == Production : Flag(app, "reserveRelayCheck"),
            isPlaceholder,
            minRelayChordVersion,
            relayAccounts == "*" ? "*" : string.Join(',', listed),
            relayBudget,
            Context(app, "alarmEmail"),
            Context(app, "centralTopic") ?? $"arn:aws:sns:us-east-1:{new string('0', 12)}:fixture",
            Context(app, "devAccount") ?? new string('0', 12),
            gitHubSubject,
            ownRelay,
            tickets,
            requireTickets,
            firstTicketVersion,
            relayProbe,
            pushProof,
            deployRole,
            notificationAccounts,
            messageAccounts,
            firebase,
            AppleSettings(app, stage).ToArray());
    }

    private static IEnumerable<Apns> AppleSettings(App app, string stage)
    {
        foreach (var name in new[] { "Sandbox", "Production" })
        {
            var arn = Context(app, $"apns{name}SecretArn");
            var topic = Context(app, $"apns{name}Topic");
            if (arn is null)
            {
                continue;
            }

            var account = Environment("CDK_DEFAULT_ACCOUNT");
            var environment = name.ToLowerInvariant();
            if (arn.Split(':') is not ["arn", "aws", "secretsmanager", MainRegion, var owner, "secret", var secret]
                || owner.Length != 12 || !owner.All(char.IsAsciiDigit) || (account is not null && owner != account)
                || secret.Length < 7 || secret[..^6] != $"chord-account/{stage}/apns-{environment}-"
                || !secret[^6..].All(char.IsAsciiLetterOrDigit)
                || topic is null || !BundleId().IsMatch(topic))
            {
                throw new InvalidOperationException($"APNs {environment} needs the stage secret's complete ARN and the app's bundle id.");
            }

            yield return new Apns(environment, arn, topic);
        }
    }

    [GeneratedRegex(@"\A[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\z")]
    private static partial Regex BundleId();

    /// <summary>A list of accounts: <c>*</c>, or account ids separated by commas, written without spaces; empty for none.</summary>
    private static string Accounts(App app, string name)
    {
        var value = Context(app, name)?.Trim() ?? "";
        var listed = value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (value != "*" && !listed.All(AccountId().IsMatch))
        {
            throw new InvalidOperationException(
                $"The {name} context value is * or account ids separated by commas. The value is not shown, since the log is public.");
        }

        return value == "*" ? "*" : string.Join(',', listed);
    }

    /// <summary>
    /// The account the relay probe signs in as, which the relay is on for wherever the probe is. The probe's other
    /// account, which the relay is not on for, is <see cref="RelayProbeOffAccount"/>. Neither is an account anyone
    /// signed in to: both are made by the probe.
    /// </summary>
    public const string RelayProbeAccount = "cHJvYmUtcmVsYXktb24hIQ";

    public const string RelayProbeOffAccount = "cHJvYmUtcmVsYXktb2ZmIQ";

    public string RelayDomain => $"relay.{Domain}";

    /// <summary>The role the notification sender runs as, which the stage's Firebase project trusts by this name.</summary>
    public string SenderRoleName => Staged("chord-account-push-sender");

    /// <summary>The custom authorizer's name and the domain configuration's, which IoT keys by name.</summary>
    public string RelayName => Staged("chord-relay");

    /// <summary>The GitHub environment a stage deploys from, and that its roles for workflows trust.</summary>
    public string GitHubEnvironment => IsProduction ? "prod" : Stage;

    public bool IsProduction => Stage == Production;

    /// <summary>A name as production has it, with the stage added for any other stage.</summary>
    public string Staged(string name) => IsProduction ? name : $"{name}-{Stage}";

    public string EdgeStackName => Staged("ChordAccountEdge");

    public string BudgetArn(string prefix) =>
        $"arn:{Aws.PARTITION}:sns:{EdgeRegion}:{Aws.ACCOUNT_ID}:{EdgeStackName}-{prefix}*";

    public string MainStackName => Staged("ChordAccount");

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

    [GeneratedRegex(@"^arn:aws:iam::[0-9]{12}:role(/[A-Za-z0-9+=,.@_-]+)*/[A-Za-z0-9+=,.@_-]{1,64}$")]
    private static partial Regex RoleArn();

    [GeneratedRegex("^[A-Za-z0-9_-]{22}$")]
    private static partial Regex AccountId();

    /// <summary>A version as the API reads one: up to three numbers, a pre-release and build metadata.</summary>
    [GeneratedRegex(@"^[0-9]+(\.[0-9]+){0,2}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")]
    private static partial Regex VersionText();

    private static bool TicketRelease(string value)
    {
        if (!Regex.IsMatch(value, @"\A[1-9][0-9]{0,8}\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-beta\.[1-9][0-9]{0,8})?\z"))
        {
            return false;
        }

        const string prefix = "1.0.0-beta.";
        return !value.StartsWith(prefix, StringComparison.Ordinal)
            || int.Parse(value[prefix.Length..], System.Globalization.CultureInfo.InvariantCulture) > 42;
    }

    private static string Version(App app, string name)
    {
        var version = Context(app, name) ?? "0.0.0";
        return VersionText().IsMatch(version)
            ? version
            : throw new InvalidOperationException($"The {name} context value is a version, not '{version}'.");
    }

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

/// <summary>One topic-specific key supplied by the stage owner.</summary>
internal sealed record Apns(string Environment, string SecretArn, string Topic)
{
    public string SecretVariable => $"CHORD_APNS_{Environment.ToUpperInvariant()}_SECRET_ARN";
    public string TopicVariable => $"CHORD_APNS_{Environment.ToUpperInvariant()}_TOPIC";
}

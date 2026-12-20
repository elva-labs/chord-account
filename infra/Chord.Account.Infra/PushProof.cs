using Amazon.CDK;
using Amazon.CDK.AWS.Lambda;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>
/// The proof that a function's role can send to phones through Firebase Cloud Messaging, for a stage other than
/// production. Google trusts the role by its name and the AWS account alone, so the role has a fixed name and holds
/// nothing but writing to its own log group: the request Google checks it with needs no permission. Nothing invokes
/// the function but someone who may do so in the AWS account.
/// </summary>
internal sealed class PushProof : Construct
{
    /// <summary>The Firebase project of the dev stage, and what docs/push-proof.md has made in it.</summary>
    public const string Project = "chord-dev-30fd8";

    public const string Audience =
        "//iam.googleapis.com/projects/93345804309/locations/global/workloadIdentityPools/chord-account/providers/aws-lambda";

    public const string ServiceAccount = $"fcm-sender@{Project}.iam.gserviceaccount.com";

    public PushProof(Construct scope, string id, Settings settings, string codePath)
        : base(scope, id)
    {
        var sender = new ServiceFunction(this, "Sender", new ServiceFunctionProps(
            "Chord account: the proof of sending through FCM",
            codePath,
            MemorySize: 256,
            Timeout: Duration.Seconds(30),
            ReservedConcurrency: null,
            new Dictionary<string, string>
            {
                ["CHORD_PUSH_PROJECT"] = Project,
                ["CHORD_PUSH_AUDIENCE"] = Audience,
                ["CHORD_PUSH_SERVICE_ACCOUNT"] = ServiceAccount,
                ["RUST_LOG"] = "warn",
            },
            RoleName: RoleName(settings)));
        Function = sender.Function;
    }

    public Function Function { get; }

    public static string RoleName(Settings settings) => settings.Staged("chord-account-push-sender");
}

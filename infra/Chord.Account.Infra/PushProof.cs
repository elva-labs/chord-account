using Amazon.CDK;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.Lambda;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>
/// The proof that a function's role can send to phones through Firebase Cloud Messaging, for a stage with a Firebase
/// project other than production. Google trusts one role of the stage by its name, the notification sender's, so the
/// proof's function runs as that role: the request Google checks it with needs no permission. Nothing invokes the
/// function but someone who may do so in the AWS account, and the role the Push proof workflow assumes. The function
/// has a fixed name, so that the workflow needs no permission to learn it.
/// </summary>
internal sealed class PushProof : Construct
{
    public PushProof(Construct scope, string id, Settings settings, Firebase firebase, Role senderRole, string codePath)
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
                ["CHORD_PUSH_PROJECT"] = firebase.Project,
                ["CHORD_PUSH_AUDIENCE"] = firebase.Audience,
                ["CHORD_PUSH_SERVICE_ACCOUNT"] = firebase.ServiceAccount,
                ["RUST_LOG"] = "warn",
            },
            FunctionName: FunctionName(settings),
            Role: senderRole));
        Function = sender.Function;

        // Invokes the function and nothing else. Anyone who can run the workflow can already deploy this stage from
        // any branch.
        var runner = new Role(this, "RunnerRole", new RoleProps
        {
            RoleName = settings.Staged("chord-account-push-proof"),
            Description = "Chord account: the Push proof workflow of a stage other than production",
            AssumedBy = Relay.GitHub(settings),
            MaxSessionDuration = Duration.Hours(1),
        });
        runner.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = new[] { "lambda:InvokeFunction" },
            Resources = new[] { Function.FunctionArn },
        }));
    }

    public Function Function { get; }

    public static string FunctionName(Settings settings) => settings.Staged("chord-account-push-proof-sender");
}

using Amazon.CDK;
using Amazon.CDK.AWS.CodeBuild;
using Amazon.CDK.AWS.IAM;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>One worker holds every connection for the entire dev measurement.</summary>
internal sealed class RelayLoad : Construct
{
    internal RelayLoad(Construct scope, Settings settings, Storage storage, OwnRelay server, ServiceFunction check)
        : base(scope, "Load")
    {
        if (settings.Stage != "dev" || !settings.OwnRelay)
        {
            throw new InvalidOperationException("The relay load worker requires the dev relay.");
        }

        var region = $"arn:{Aws.PARTITION}";
        var account = $"{Aws.REGION}:{Aws.ACCOUNT_ID}";
        const string name = "chord-relay-load-dev";
        var runner = new Role(this, "Runner", new RoleProps
        {
            RoleName = settings.Staged("chord-account-relay-load"), AssumedBy = Relay.GitHub(settings),
            MaxSessionDuration = Duration.Hours(6),
        });
        var worker = new Role(this, "Worker", new RoleProps
        {
            AssumedBy = new ServicePrincipal("codebuild.amazonaws.com", new ServicePrincipalOpts
            {
                Conditions = new Dictionary<string, object>
                {
                    ["StringEquals"] = new Dictionary<string, string>
                    {
                        ["aws:SourceArn"] = $"{region}:codebuild:{account}:project/{name}",
                    },
                },
            }),
        });
        var mode = settings.RelayAccounts != "*" ? "listed" : settings.RelayTickets ? "tickets" : "access";
        _ = new CfnOutput(scope, "RelayLoadMode", new CfnOutputProps { Value = mode });
        _ = new CfnOutput(scope, "RelayLoadCommit", new CfnOutputProps
        {
            Value = System.Environment.GetEnvironmentVariable("GITHUB_SHA") ?? "unverified",
        });
        var table = storage.AccountTable;
        var project = new CfnProject(this, "Project", new CfnProjectProps
        {
            Name = name, ServiceRole = worker.RoleArn,
            ConcurrentBuildLimit = 1, TimeoutInMinutes = 1620, QueuedTimeoutInMinutes = 10,
            Source = new CfnProject.SourceProperty
            {
                Type = "NO_SOURCE", BuildSpec = File.ReadAllText("../ops/load/buildspec.yml"),
            },
            Artifacts = new CfnProject.ArtifactsProperty { Type = "NO_ARTIFACTS" },
            LogsConfig = new CfnProject.LogsConfigProperty
            {
                CloudWatchLogs = new CfnProject.CloudWatchLogsConfigProperty { Status = "DISABLED" },
            },
            Environment = new CfnProject.EnvironmentProperty
            {
                Type = "LINUX_CONTAINER", ComputeType = "BUILD_GENERAL1_SMALL", Image = "aws/codebuild/standard:8.0",
                EnvironmentVariables = new Dictionary<string, string>
                {
                    ["DOMAIN"] = settings.Domain, ["TABLE"] = table.TableName, ["SIGNING"] = storage.SigningKey.KeyArn,
                    ["CHECK"] = check.Function.FunctionName, ["CHECK_LOGS"] = check.Logs.LogGroupName,
                    ["INSTANCE"] = server.Instance, ["MONITOR"] = settings.Staged("chord-relay-monitor"),
                    ["VERSION"] = settings.MinRelayChordVersion == "0.0.0" ? "1.0.0" : settings.MinRelayChordVersion,
                    ["LOAD_MODE"] = mode,
                }.Select(pair => new CfnProject.EnvironmentVariableProperty { Name = pair.Key, Value = pair.Value }).ToArray(),
            },
        });

        static void Allow(Role role, string actions, string resource, Dictionary<string, object>? condition = null) =>
            role.AddToPolicy(new PolicyStatement(new PolicyStatementProps
            {
                Actions = actions.Split(' '), Resources = new[] { resource }, Conditions = condition,
            }));

        Allow(runner, "cloudformation:DescribeStacks", $"{region}:cloudformation:{account}:stack/{settings.MainStackName}/*");
        Allow(runner, "codebuild:StartBuild", project.AttrArn, new()
        {
            ["Null"] = new Dictionary<string, string>
            {
                ["codebuild:source.buildspec"] = "true", ["codebuild:source.location"] = "true",
                ["codebuild:environment.image"] = "true", ["codebuild:environment.environmentVariables.name"] = "true",
            },
        });
        Allow(runner, "codebuild:BatchGetBuilds", project.AttrArn);
        foreach (var role in new[] { runner, worker })
        {
            Allow(role, "dynamodb:GetItem", table.TableArn, Relay.Attributes("RELAY", new[] { "pk", "sk", "destination", "revision", "enrolment" }));
            Allow(role, role == runner ? "dynamodb:GetItem dynamodb:PutItem dynamodb:UpdateItem dynamodb:DeleteItem" : "dynamodb:GetItem dynamodb:UpdateItem",
                table.TableArn, Keys("RELAY_LOAD"));
        }
        // Only the leading complete base64 groups of the synthetic account namespace.
        var prefix = Convert.ToBase64String("chord-load-dev"u8)[..18];
        Allow(worker, "dynamodb:PutItem dynamodb:DeleteItem", table.TableArn, Keys($"ACCOUNT#{prefix}????"));
        Allow(worker, "kms:Sign", storage.SigningKey.KeyArn, new()
        {
            ["StringEquals"] = new Dictionary<string, string> { ["kms:SigningAlgorithm"] = "RSASSA_PKCS1_V1_5_SHA_256" },
        });
        Allow(worker, "ssm:GetParameter", $"{region}:ssm:{account}:parameter/chord-account/dev/relay/stats");
        Allow(worker, "cloudwatch:GetMetricStatistics lightsail:GetInstanceMetricData", "*");
    }

    private static Dictionary<string, object> Keys(string pattern) => new()
    {
        ["ForAllValues:StringLike"] = new Dictionary<string, string> { ["dynamodb:LeadingKeys"] = pattern },
        ["Null"] = new Dictionary<string, string> { ["dynamodb:LeadingKeys"] = "false" },
    };
}

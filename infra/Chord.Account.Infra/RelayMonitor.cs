using Amazon.CDK;
using Amazon.CDK.AWS.CloudWatch;
using Amazon.CDK.AWS.CloudWatch.Actions;
using Amazon.CDK.AWS.Events;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.Lambda;
using Amazon.CDK.AWS.Logs;
using Amazon.CDK.AWS.SNS;
using Constructs;

namespace Chord.Account.Infra;

internal sealed class RelayMonitor : Construct
{
    internal RelayMonitor(Construct scope, Settings settings, Storage storage, OwnRelay server,
        string endpoint, Topic topic, Function check) : base(scope, "Watch")
    {
        const string metrics = "Chord/Relay";
        var table = storage.AccountTable;
        Function Worker(string name, string handler, int seconds)
        {
            var logs = new LogGroup(this, $"{name}Logs", new LogGroupProps
            {
                Retention = RetentionDays.ONE_MONTH, RemovalPolicy = RemovalPolicy.DESTROY,
            });
            var role = new Role(this, $"{name}Role", new RoleProps
            {
                AssumedBy = new ServicePrincipal("lambda.amazonaws.com"),
            });
            logs.GrantWrite(role);
            return new Function(this, name, new FunctionProps
            {
                Role = role, LogGroup = logs, Code = Code.FromAsset("../ops/watch"),
                Runtime = new Runtime("python3.15", RuntimeFamily.PYTHON),
                Architecture = Architecture.ARM_64, Handler = $"handlers.{handler}",
                Timeout = Duration.Seconds(seconds), MemorySize = 256,
                Environment = new Dictionary<string, string> { ["TABLE"] = table.TableName },
                FunctionName = settings.Staged($"chord-relay-{handler}"),
            });
        }
        var guard = Worker("Guard", "guard", 20);
        var writer = Worker("Writer", "writer", 8);
        var drain = Worker("Drain", "disconnect", 900);
        var probe = Worker("Probe", "monitor", 55);
        void Allow(Function function, string actions, string resource, Dictionary<string, object>? condition = null)
        {
            function.AddToRolePolicy(new PolicyStatement(new PolicyStatementProps
            {
                Actions = actions.Split(' '), Resources = new[] { resource }, Conditions = condition,
            }));
        }
        // IAM can constrain the partition only. The writer fixes the sort key and the update expression.
        var keys = new[] { "pk", "sk", "destination", "revision", "monitor", "serialNo" };
        Allow(writer, "dynamodb:UpdateItem", table.TableArn, Relay.Attributes("RELAY", keys));
        foreach (var reader in new[] { drain, probe })
        {
            Allow(reader, "dynamodb:GetItem", table.TableArn, Relay.Attributes("RELAY", keys));
        }
        Allow(drain, "dynamodb:Scan", table.TableArn, new()
        {
            ["ForAllValues:StringEquals"] = new Dictionary<string, object> { ["dynamodb:Attributes"] = new[] { "pk", "sk" } },
            ["StringEquals"] = new Dictionary<string, object> { ["dynamodb:Select"] = "SPECIFIC_ATTRIBUTES" },
            ["Null"] = new Dictionary<string, object> { ["dynamodb:Attributes"] = "false" },
        });
        Allow(drain, "iot:DeleteConnection", $"arn:{Aws.PARTITION}:iot:{Aws.REGION}:{Aws.ACCOUNT_ID}:client/*");
        drain.AddEnvironment("ENDPOINT", endpoint);
        probe.AddEnvironment("STAGE", settings.Stage);
        probe.AddEnvironment("HOST", $"link-1.{settings.Domain}");
        probe.AddEnvironment("INSTANCE", server.Instance);
        probe.AddEnvironment("TOPIC", topic.TopicArn);
        probe.AddEnvironment("WRITER", writer.FunctionName);
        probe.AddEnvironment("DRAIN", drain.FunctionName);
        Allow(probe, "lambda:InvokeFunction", writer.FunctionArn);
        Allow(probe, "lambda:InvokeFunction", drain.FunctionArn);
        Allow(probe, "sns:Publish", topic.TopicArn);
        Allow(probe, "cloudwatch:PutMetricData", "*", new()
        {
            ["StringEquals"] = new Dictionary<string, string> { ["cloudwatch:namespace"] = metrics },
        });
        Allow(probe, "cloudwatch:GetMetricStatistics lightsail:GetInstanceState lightsail:GetInstanceMetricData", "*");
        var runner = new Role(this, "Operator", new RoleProps
        {
            RoleName = settings.Staged("chord-account-relay-switch"), AssumedBy = Relay.GitHub(settings),
        });
        runner.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = new[] { "lambda:InvokeFunction" }, Resources = new[] { probe.FunctionArn },
        }));
        guard.AddEnvironment("INSTANCE", server.Instance);
        guard.AddEnvironment("LEASE", $"/chord-account/{settings.Stage}/relay/ssh-until");
        Allow(guard, "ssm:GetParameter",
            $"arn:{Aws.PARTITION}:ssm:{Aws.REGION}:{Aws.ACCOUNT_ID}:parameter/chord-account/{settings.Stage}/relay/ssh-until");
        Allow(guard, "lightsail:PutInstancePublicPorts", server.InstanceArn);
        Allow(guard, "lightsail:GetInstancePortStates", "*");
        var cleanup = new Rule(this, "Cleanup", new RuleProps { Schedule = Schedule.Rate(Duration.Minutes(1)) });
        cleanup.AddTarget(new Amazon.CDK.AWS.Events.Targets.LambdaFunction(guard));
        var rule = new Rule(this, "Minute", new RuleProps { Schedule = Schedule.Rate(Duration.Minutes(1)) });
        rule.AddTarget(new Amazon.CDK.AWS.Events.Targets.LambdaFunction(probe));
        probe.ConfigureAsyncInvoke(new EventInvokeConfigOptions { RetryAttempts = 0, MaxEventAge = Duration.Minutes(1) });

        void Watch(string name, double threshold = 1, bool low = false, int periods = 1, IMetric? metric = null)
        {
            var transfer = name.StartsWith("Transfer", StringComparison.Ordinal);
            var alarm = new Alarm(this, name, new AlarmProps
            {
                AlarmDescription = $"Chord {settings.Stage} relay {name}",
                Metric = metric ?? new Metric(new MetricProps
                {
                    Namespace = metrics, MetricName = transfer ? "TransferPercent" : name,
                    DimensionsMap = new Dictionary<string, string> { ["Stage"] = settings.Stage },
                    Statistic = low ? "Minimum" : "Maximum", Period = Duration.Minutes(transfer ? 5 : 1),
                }),
                Threshold = threshold, EvaluationPeriods = periods,
                ComparisonOperator = low ? ComparisonOperator.LESS_THAN_THRESHOLD : ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
                TreatMissingData = name == "Heartbeat" ? TreatMissingData.BREACHING : TreatMissingData.NOT_BREACHING,
            });
            alarm.AddAlarmAction(new SnsAction(topic));
        }
        Watch("Heartbeat", low: true, periods: 2);
        Watch("WriteFailed");
        Watch("InstanceDown");
        Watch("OnIoT");
        Watch("MailPending");
        Watch("Transfer50", 50);
        Watch("Transfer80", 80);
        Watch("CertificateDays", 30, low: true);
        Watch("MemoryLimit");
        var minute = new MetricOptions { Period = Duration.Minutes(1), Statistic = "Sum" };
        Watch("GuardErrors", metric: guard.MetricErrors(minute));
        Watch("CheckErrors", metric: check.MetricErrors(minute));
        Watch("CheckUnavailable", metric: check.Metric("Url5xxCount", minute));
        Watch("ProbeErrors", metric: probe.MetricErrors(minute));
        Watch("DrainErrors", metric: drain.MetricErrors(minute));
    }
}

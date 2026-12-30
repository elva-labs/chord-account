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
        string endpoint, Topic topic, Function check, string centralTopic) : base(scope, "Watch")
    {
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
            var worker = new Function(this, name, new FunctionProps
            {
                Role = role, LogGroup = logs, Code = Code.FromAsset("../ops/watch"),
                Runtime = new Runtime("python3.15", RuntimeFamily.PYTHON),
                Architecture = Architecture.ARM_64, Handler = $"handlers.{handler}",
                Timeout = Duration.Seconds(seconds), MemorySize = 256,
                Environment = new Dictionary<string, string> { ["TABLE"] = table.TableName },
                FunctionName = settings.Staged($"chord-relay-{handler}"),
            });
            Tags.Of(worker).Add(Notifications.CostTagKey, "relay-check");
            Tags.Of(logs).Add(Notifications.CostTagKey, "relay-check");
            return worker;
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
        var keys = new[] { "pk", "sk", "destination", "revision", "monitor", "serialNo", "enrolment" };
        Allow(writer, "dynamodb:UpdateItem", table.TableArn, Relay.Attributes("RELAY", keys));
        foreach (var reader in new[] { drain, probe })
        {
            Allow(reader, "dynamodb:GetItem", table.TableArn, Relay.Attributes("RELAY", keys));
        }
        Allow(drain, "dynamodb:Query", table.TableArn, Relay.Attributes("IOT#*", new[] { "pk", "sk", "ownerHash", "ttl" }));
        drain.AddEnvironment("STAGE", settings.Stage);
        foreach (var gate in new[] { writer, probe })
        {
            gate.AddEnvironment("STAGE", settings.Stage);
            gate.AddEnvironment("REQUIRE_TICKETS", settings.RequireRelayTickets ? "true" : "false");
            gate.AddEnvironment("FIRST_TICKET_VERSION", settings.FirstTicketVersion);
            gate.AddEnvironment("MIN_VERSION", settings.MinRelayChordVersion);
        }
        Allow(drain, "iot:DeleteConnection", $"arn:{Aws.PARTITION}:iot:{Aws.REGION}:{Aws.ACCOUNT_ID}:client/*");
        drain.AddEnvironment("ENDPOINT", endpoint);
        probe.AddEnvironment("HOST", $"link-1.{settings.Domain}");
        probe.AddEnvironment("INSTANCE", server.Instance);
        probe.AddEnvironment("TOPIC", topic.TopicArn);
        probe.AddEnvironment("WRITER", writer.FunctionName);
        probe.AddEnvironment("DRAIN", drain.FunctionName);
        Allow(probe, "lambda:InvokeFunction", writer.FunctionArn);
        Allow(probe, "lambda:InvokeFunction", drain.FunctionArn);
        Allow(probe, "sns:Publish sns:ListSubscriptionsByTopic", topic.TopicArn);
        probe.AddEnvironment("FORWARDER", AlarmDelivery.Arn(settings));
        Allow(probe, "sns:ListSubscriptionsByTopic", centralTopic);
        probe.AddEnvironment("CENTRAL", centralTopic);
        var served = $"/chord-account/{settings.Stage}/relay/served";
        var marker = $"arn:{Aws.PARTITION}:ssm:{Aws.REGION}:{Aws.ACCOUNT_ID}:parameter{served}";
        writer.AddEnvironment("SERVED", served);
        probe.AddEnvironment("SERVED", served);
        Allow(writer, "ssm:PutParameter", marker);
        Allow(probe, "ssm:GetParameter", marker);
        var restart = $"/chord-account/{settings.Stage}/relay/restart";
        probe.AddEnvironment("RESTART", restart);
        Allow(probe, "ssm:GetParameter", $"arn:{Aws.PARTITION}:ssm:{Aws.REGION}:{Aws.ACCOUNT_ID}:parameter{restart}");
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
        var rule = new Rule(this, "Minute", new RuleProps { Schedule = Schedule.Rate(Duration.Minutes(1)) });
        rule.AddTarget(new Amazon.CDK.AWS.Events.Targets.LambdaFunction(guard));
        rule.AddTarget(new Amazon.CDK.AWS.Events.Targets.LambdaFunction(probe));
        probe.ConfigureAsyncInvoke(new EventInvokeConfigOptions { RetryAttempts = 0, MaxEventAge = Duration.Minutes(1) });

        void Watch(string name, IMetric metric, bool heartbeat = false, bool once = true)
        {
            var alarm = new Alarm(this, name, new AlarmProps
            {
                AlarmDescription = $"Chord {settings.Stage} relay {name}",
                Metric = metric, Threshold = 1, EvaluationPeriods = heartbeat ? 2 : once ? 1 : 3,
                DatapointsToAlarm = heartbeat || !once ? 2 : 1,
                ComparisonOperator = heartbeat ? ComparisonOperator.LESS_THAN_THRESHOLD : ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
                TreatMissingData = heartbeat ? TreatMissingData.BREACHING : TreatMissingData.NOT_BREACHING,
            });
            alarm.AddAlarmAction(new SnsAction(topic));
            alarm.AddOkAction(new SnsAction(topic));
        }
        var minute = new MetricOptions { Period = Duration.Minutes(1), Statistic = "Sum" };
        Watch("Heartbeat", probe.MetricInvocations(minute), heartbeat: true);
        Watch("GuardHeartbeat", guard.MetricInvocations(minute), heartbeat: true);
        Watch("WriterErrors", writer.MetricErrors(minute));
        // The next run, a minute later, does all that a failed one left undone.
        Watch("GuardErrors", metric: guard.MetricErrors(minute), once: false);
        Watch("CheckErrors", metric: check.MetricErrors(minute));
        Watch("CheckUnavailable", metric: check.Metric("Url5xxCount", minute));
        Watch("ProbeErrors", metric: probe.MetricErrors(minute));
        Watch("DrainErrors", metric: drain.MetricErrors(minute));
    }
}

using Amazon.CDK;
using Amazon.CDK.AWS.CloudWatch;
using Amazon.CDK.AWS.CloudWatch.Actions;
using Amazon.CDK.AWS.DynamoDB;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.Lambda;
using Amazon.CDK.AWS.Logs;
using Amazon.CDK.AWS.SNS;
using Amazon.CDK.AWS.SQS;
using Constructs;

namespace Chord.Account.Infra;

internal sealed class AlarmDelivery
{
    internal const string Model = "amazon.ergo-1.0";
    internal const string Profile = "global." + Model;

    internal static string Name(Settings settings) => settings.Staged("chord-account-forward");
    internal static string Arn(Settings settings) =>
        $"arn:{Aws.PARTITION}:lambda:{Settings.EdgeRegion}:{Aws.ACCOUNT_ID}:function:{Name(settings)}";

    internal string CentralArn { get; }

    internal AlarmDelivery(Stack edge, Settings settings, Topic relay, Topic notifications)
    {
        var role = new Role(edge, "MailPublisher", new RoleProps
        {
            RoleName = Name(settings), AssumedBy = new ServicePrincipal("lambda.amazonaws.com"),
        });
        var central = Relay.Operators(edge, "BudgetTopic", settings, "Chord account: the relay's budget");
        CentralArn = central.TopicArn;
        _ = new CfnOutput(edge, "CentralTopic", new CfnOutputProps { Value = CentralArn });

        var profile = $"arn:{Aws.PARTITION}:bedrock:{Settings.MainRegion}:{Aws.ACCOUNT_ID}:inference-profile/{Profile}";
        role.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = new[] { "bedrock:InvokeModel" }, Resources = new[] { profile },
        }));
        role.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = new[] { "bedrock:InvokeModel" },
            Resources = new[] { Settings.MainRegion, "" }
                .Select(region => $"arn:{Aws.PARTITION}:bedrock:{region}::foundation-model/{Model}").ToArray(),
            Conditions = new Dictionary<string, object>
            {
                ["StringEquals"] = new Dictionary<string, string> { ["bedrock:InferenceProfileArn"] = profile },
            },
        }));
        var table = new Table(edge, "MailWindows", new TableProps
        {
            PartitionKey = new Amazon.CDK.AWS.DynamoDB.Attribute { Name = "category", Type = AttributeType.STRING },
            BillingMode = BillingMode.PAY_PER_REQUEST, TimeToLiveAttribute = "untilTime",
            RemovalPolicy = RemovalPolicy.DESTROY,
        });
        var dead = new Queue(edge, "MailFailures", new QueueProps
        {
            EnforceSSL = true, Encryption = QueueEncryption.SQS_MANAGED, RetentionPeriod = Duration.Days(14),
        });
        var logs = new LogGroup(edge, "MailLogs", new LogGroupProps
        {
            Retention = RetentionDays.ONE_WEEK, RemovalPolicy = RemovalPolicy.DESTROY,
        });
        logs.GrantWrite(role);
        table.Grant(role, "dynamodb:UpdateItem");
        role.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = new[] { "sns:Publish" }, Resources = new[] { CentralArn },
        }));
        var worker = new Function(edge, "MailForwarder", new FunctionProps
        {
            Role = role, FunctionName = Name(settings), Code = Code.FromAsset("../ops/mail"),
            LogGroup = logs, Handler = "forward.handler", Architecture = Architecture.ARM_64,
            Runtime = new Runtime("python3.15", RuntimeFamily.PYTHON),
            // Loading the AWS SDK takes seconds at the default memory, and a failover mail waits for it.
            MemorySize = 512,
            Timeout = Duration.Seconds(60), DeadLetterQueue = dead, RetryAttempts = 2,
            Environment = new Dictionary<string, string> { ["CENTRAL"] = CentralArn,
                ["TABLE"] = table.TableName, ["STAGE"] = settings.Stage, ["MAIL_PROFILE"] = Profile },
        });
        foreach (var topic in new[] { relay, notifications })
        {
            worker.AddPermission(topic.Node.Id, new Permission
            {
                Principal = new ServicePrincipal("sns.amazonaws.com"), SourceArn = topic.TopicArn,
            });
            Subscribe(edge, topic, worker.FunctionArn);
        }
        _ = new CfnOutput(edge, "BudgetInputs", new CfnOutputProps
        {
            Value = Fn.Join(",", new[] { relay.TopicArn, notifications.TopicArn }),
        });
        foreach (var prefix in new[] { "IssuerAlarms", "NotificationAlarms", "RelayAlarms" })
        {
            worker.AddPermission(prefix, new Permission
            {
                Principal = new ServicePrincipal("sns.amazonaws.com"), SourceAccount = Aws.ACCOUNT_ID,
                SourceArn = $"arn:{Aws.PARTITION}:sns:{Settings.MainRegion}:{Aws.ACCOUNT_ID}:{settings.MainStackName}-{prefix}*",
            });
        }
        var minute = new MetricOptions { Period = Duration.Minutes(1), Statistic = "Sum" };
        var alarm = new Alarm(edge, "MailTrouble", new AlarmProps
        {
            AlarmName = Name(settings), Threshold = 0, EvaluationPeriods = 1,
            AlarmDescription = "Alarm delivery failed or throttled. Check Lambda permissions and the mail dead-letter queue.",
            ComparisonOperator = ComparisonOperator.GREATER_THAN_THRESHOLD,
            TreatMissingData = TreatMissingData.NOT_BREACHING,
            Metric = new MathExpression(new MathExpressionProps
            {
                Expression = "errors + throttles + dropped + dead", Period = Duration.Minutes(1),
                UsingMetrics = new Dictionary<string, IMetric>
                {
                    ["errors"] = worker.MetricErrors(minute), ["throttles"] = worker.MetricThrottles(minute),
                    ["dropped"] = worker.Metric("AsyncEventsDropped", minute),
                    ["dead"] = dead.MetricNumberOfMessagesSent(minute),
                },
            }),
        });
        alarm.AddAlarmAction(new SnsAction(central));
        central.AddToResourcePolicy(new PolicyStatement(new PolicyStatementProps
        {
            Principals = new[] { new ServicePrincipal("cloudwatch.amazonaws.com") },
            Actions = new[] { "sns:Publish" }, Resources = new[] { CentralArn },
            Conditions = new Dictionary<string, object>
            {
                ["ArnEquals"] = new Dictionary<string, string>
                {
                    ["aws:SourceArn"] = $"arn:{Aws.PARTITION}:cloudwatch:{Aws.REGION}:{Aws.ACCOUNT_ID}:alarm:{Name(settings)}",
                },
            },
        }));
    }

    internal static void Subscribe(Construct scope, Topic topic, string function)
    {
        _ = new CfnSubscription(scope, topic.Node.Id + "Delivery", new CfnSubscriptionProps
        {
            Protocol = "lambda", TopicArn = topic.TopicArn, Endpoint = function,
        });
    }
}

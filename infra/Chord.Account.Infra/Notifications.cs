using Amazon.CDK;
using Amazon.CDK.AWS.Budgets;
using Amazon.CDK.AWS.CloudWatch;
using Amazon.CDK.AWS.CloudWatch.Actions;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.Lambda.EventSources;
using Amazon.CDK.AWS.Logs;
using Amazon.CDK.AWS.SNS;
using Amazon.CDK.AWS.SQS;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>
/// What wakes the phones beside the inbox and its worker: on a stage with a push provider, the queue of messages,
/// its dead-letter queue and the sender, and on every stage the role of the workflow that sets the stop switch. The
/// table, the queues and the two functions share a cost tag, which the budget in the edge stack filters on.
/// </summary>
internal sealed class Notifications : Construct
{
    /// <summary>The cost tag the notifications' resources share.</summary>
    public const string CostTagKey = "chord-cost";

    public const string CostTagValue = "notifications";

    /// <summary>The times a message is tried, as the sender counts them.</summary>
    public const int Tries = 5;

    /// <summary>
    /// The logical id the sender's role had as the push proof's own role. The role keeps it, so that a stage where the
    /// proof was on updates the role in place rather than creating a second one under the name Google trusts.
    /// </summary>
    private const string SenderRoleLogicalId = "PushProofSenderRole3A6EF04E";

    public Notifications(Construct scope, string id, Settings settings, Storage storage, Topic alarms, string codePath)
        : base(scope, id)
    {
        Tags.Of(storage.NotificationsTable).Add(CostTagKey, CostTagValue);

        // Sets and clears the stop switch, and reaches nothing else of the table. The switch is the only item in its
        // partition. Anyone who can run its workflow can already deploy the stage.
        var stack = Stack.Of(this);
        StopRole = new Role(this, "StopRole", new RoleProps
        {
            RoleName = settings.Staged("chord-account-push-stop"),
            Description = "Chord account: sets and clears the notifications' stop switch",
            AssumedBy = Relay.GitHub(settings),
            MaxSessionDuration = Duration.Hours(1),
        });
        StopRole.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = new[] { "cloudformation:DescribeStacks" },
            Resources = new[] { $"arn:{Aws.PARTITION}:cloudformation:{Aws.REGION}:{Aws.ACCOUNT_ID}:stack/{stack.StackName}/*" },
        }));
        StopRole.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = new[] { "dynamodb:DeleteItem", "dynamodb:PutItem" },
            Resources = new[] { storage.NotificationsTable.TableArn },
            Conditions = new Dictionary<string, object>
            {
                ["ForAllValues:StringEquals"] = new Dictionary<string, object>
                {
                    ["dynamodb:LeadingKeys"] = new[] { "SENDER" },
                    ["dynamodb:Attributes"] = StopAttributes,
                },
                ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
            },
        }));

        if (!settings.HasSender)
        {
            return;
        }

        DeadLetters = new Queue(this, "DeadLetters", new QueueProps
        {
            Encryption = QueueEncryption.SQS_MANAGED,
            EnforceSSL = true,
            RetentionPeriod = Duration.Days(1),
        });
        // A message is of no use after its event's 15 minutes, and the sender drops one older than that.
        Queue = new Queue(this, "Queue", new QueueProps
        {
            Encryption = QueueEncryption.SQS_MANAGED,
            EnforceSSL = true,
            RetentionPeriod = Duration.Minutes(15),
            // Six times the sender's timeout, as Lambda asks of a queue it reads.
            VisibilityTimeout = Duration.Minutes(3),
            DeadLetterQueue = new DeadLetterQueue { Queue = DeadLetters, MaxReceiveCount = Tries },
        });

        var environment = new Dictionary<string, string>
        {
            ["CHORD_ACCOUNT_TABLE"] = storage.AccountTable.TableName,
            ["CHORD_NOTIFICATIONS_TABLE"] = storage.NotificationsTable.TableName,
            ["CHORD_NOTIFICATIONS_QUEUE"] = Queue.QueueUrl,
            ["RUST_LOG"] = "warn,chord_account_api=info",
        };
        if (settings.Firebase is { } firebase)
        {
            environment["CHORD_NOTIFICATIONS_ENVIRONMENT"] = firebase.Environment;
            environment["CHORD_PUSH_PROJECT"] = firebase.Project;
            environment["CHORD_PUSH_AUDIENCE"] = firebase.Audience;
            environment["CHORD_PUSH_SERVICE_ACCOUNT"] = firebase.ServiceAccount;
        }

        foreach (var apple in settings.Apple)
        {
            environment[apple.SecretVariable] = apple.SecretArn;
            environment[apple.TopicVariable] = apple.Topic;
        }

        Sender = new ServiceFunction(this, "Sender", new ServiceFunctionProps(
            "Chord account: the notification sender",
            codePath,
            MemorySize: 256,
            Timeout: Duration.Seconds(30),
            // The queue's event source holds it to five messages at a time.
            ReservedConcurrency: null,
            environment,
            RoleName: settings.SenderRoleName));
        ((CfnRole)Sender.Role.Node.DefaultChild!).OverrideLogicalId(SenderRoleLogicalId);

        if (settings.Apple.Length > 0)
        {
            // The dev push proof shares the role. Only requests made by the sender function may read keys.
            // A separate policy can reference the function ARN without a dependency cycle.
            _ = new Amazon.CDK.AWS.IAM.Policy(this, "AppleKeys", new Amazon.CDK.AWS.IAM.PolicyProps
            {
                Roles = new[] { Sender.Role },
                Statements = new[]
                {
                    new PolicyStatement(new PolicyStatementProps
                    {
                        Actions = new[] { "secretsmanager:GetSecretValue" },
                        Resources = settings.Apple.Select(apple => apple.SecretArn).ToArray(),
                        Conditions = new Dictionary<string, object>
                        {
                            ["ArnEquals"] = new Dictionary<string, object>
                            {
                                ["lambda:SourceFunctionArn"] = Sender.Function.FunctionArn,
                            },
                        },
                    }),
                },
            });
        }

        // META, DEVICE and REVOKED, and of them only what it checks.
        Sender.Allow(
            new[] { "dynamodb:BatchGetItem" },
            new[] { storage.AccountTable.TableArn },
            Attributes(new[] { "ACCOUNT#*" }, SenderAccountAttributes));
        // Removes a registration the provider no longer knows, or one not refreshed for 270 days.
        Sender.Allow(
            new[] { "dynamodb:UpdateItem" },
            new[] { storage.AccountTable.TableArn },
            Attributes(new[] { "ACCOUNT#*" }, new[] { "pk", "sk", "push" }));
        // The stop switch and an event, without its envelope.
        Sender.Allow(
            new[] { "dynamodb:BatchGetItem" },
            new[] { storage.NotificationsTable.TableArn },
            Attributes(new[] { "ACCOUNT#*", "SENDER" }, SenderEventAttributes));
        // Puts off the next try of a message.
        Sender.Allow(new[] { "sqs:ChangeMessageVisibility" }, new[] { Queue.QueueArn });
        Sender.Function.AddEventSource(new SqsEventSource(Queue, new SqsEventSourceProps
        {
            BatchSize = 1,
            MaxConcurrency = 5,
            ReportBatchItemFailures = true,
        }));

        foreach (var tagged in new IConstruct[] { Queue, DeadLetters, Sender })
        {
            Tags.Of(tagged).Add(CostTagKey, CostTagValue);
        }

        var deadLetters = new Alarm(this, "DeadLettersAlarm", new AlarmProps
        {
            AlarmDescription = "Chord account: a message to a phone failed five times and is in the dead-letter queue, "
                + "where it is kept for a day.",
            Metric = DeadLetters.MetricApproximateNumberOfMessagesVisible(new MetricOptions
            {
                Statistic = "Maximum",
                Period = Duration.Minutes(5),
            }),
            Threshold = 0,
            ComparisonOperator = ComparisonOperator.GREATER_THAN_THRESHOLD,
            EvaluationPeriods = 1,
            TreatMissingData = TreatMissingData.NOT_BREACHING,
        });
        deadLetters.AddAlarmAction(new SnsAction(alarms));
        deadLetters.AddOkAction(new SnsAction(alarms));
        ErrorAlarm(this, "SenderErrorsAlarm", Sender, "the notification sender", alarms);

        // The sender finishes with a message a provider refused, so a broken trust fails no invocation and fills no
        // dead-letter queue; its log lines are counted instead.
        var refused = new MetricFilter(this, "SenderRefused", new MetricFilterProps
        {
            LogGroup = Sender.Logs,
            FilterPattern = settings.Apple.Length == 0
                ? FilterPattern.AnyTerm("chord_push_refused", "chord_push_credentials")
                : FilterPattern.AnyTerm("chord_push_refused", "chord_push_credentials", "chord_push_apns_server_error"),
            MetricNamespace = settings.Staged("chord-account"),
            MetricName = "SenderRefused",
            MetricValue = "1",
        });
        var refusedAlarm = new Alarm(this, "SenderRefusedAlarm", new AlarmProps
        {
            AlarmDescription = settings.Apple.Length == 0
                ? "Chord account: Google refused the notification sender, or the sender had no AWS "
                    + "credentials to show it. The trust between the AWS account and the Firebase project, or the "
                    + "project's settings, is likely broken, and every message is dropped until it is mended."
                : "Chord account: check the sender log for the failed provider and step. "
                    + "For APNs check Apple service status, the key, environment and topic."
                    + (settings.Firebase is null ? "" : " For Firebase check the Google trust and project."),
            Metric = refused.Metric(new MetricOptions { Statistic = "Sum", Period = Duration.Minutes(5) }),
            Threshold = 0,
            ComparisonOperator = ComparisonOperator.GREATER_THAN_THRESHOLD,
            EvaluationPeriods = 1,
            TreatMissingData = TreatMissingData.NOT_BREACHING,
        });
        refusedAlarm.AddAlarmAction(new SnsAction(alarms));
        refusedAlarm.AddOkAction(new SnsAction(alarms));
    }

    /// <summary>The attributes the stop switch's workflow writes: the keys and the switch.</summary>
    public static readonly string[] StopAttributes = { "pk", "sk", "stopped" };

    /// <summary>What the sender reads of META, DEVICE and REVOKED items.</summary>
    public static readonly string[] SenderAccountAttributes = { "pk", "sk", "generation", "push", "ttl" };

    /// <summary>What the sender reads of the stop switch and of an event: everything but the envelope.</summary>
    public static readonly string[] SenderEventAttributes =
        { "pk", "sk", "stopped", "host", "state", "created", "expires", "gen" };

    public Role StopRole { get; }

    public Queue? Queue { get; }

    public Queue? DeadLetters { get; }

    public ServiceFunction? Sender { get; }

    /// <summary>Lets a function put messages on the queue, when there is one, and not take them.</summary>
    public void AllowQueueing(ServiceFunction function)
    {
        if (Queue is null)
        {
            return;
        }

        function.Allow(new[] { "sqs:SendMessage" }, new[] { Queue.QueueArn });
    }

    /// <summary>
    /// An alarm when the function fails, a timeout included, in two minutes of three.
    /// </summary>
    public static void ErrorAlarm(Construct scope, string id, ServiceFunction function, string name, Topic topic)
    {
        var alarm = new Alarm(scope, id, new AlarmProps
        {
            AlarmDescription = $"Chord account: {name} failed or timed out in two minutes of three.",
            Metric = function.Function.MetricErrors(new MetricOptions { Statistic = "Sum", Period = Duration.Minutes(1) }),
            Threshold = 0,
            ComparisonOperator = ComparisonOperator.GREATER_THAN_THRESHOLD,
            EvaluationPeriods = 3,
            DatapointsToAlarm = 2,
            TreatMissingData = TreatMissingData.NOT_BREACHING,
        });
        alarm.AddAlarmAction(new SnsAction(topic));
        alarm.AddOkAction(new SnsAction(topic));
    }

    /// <summary>
    /// The budget on what the notifications' cost tag covers, which notifies the operators when the month's actual
    /// cost passes 80% of 50 dollars and when its forecast passes all of it. The tag counts only once it is activated
    /// as a cost allocation tag in the AWS account's billing settings.
    /// </summary>
    public static Topic Budget(Construct scope, Settings settings)
    {
        var topic = Relay.BudgetTopic(scope, "NotificationBudgetTopic", settings, "Chord account: the notifications' budget");
        _ = new CfnBudget(scope, "NotificationBudget", new CfnBudgetProps
        {
            Budget = new CfnBudget.BudgetDataProperty
            {
                BudgetName = settings.Staged("chord-notifications"),
                BudgetType = "COST",
                TimeUnit = "MONTHLY",
                BudgetLimit = new CfnBudget.SpendProperty { Amount = 50, Unit = "USD" },
                CostFilters = new Dictionary<string, object>
                {
                    ["TagKeyValue"] = new[] { $"user:{CostTagKey}${CostTagValue}" },
                },
            },
            NotificationsWithSubscribers = new[]
            {
                Relay.BudgetNotification("ACTUAL", 80, topic),
                Relay.BudgetNotification("FORECASTED", 100, topic),
            },
        });
        return topic;
    }

    private static Dictionary<string, object> Attributes(string[] leadingKeys, string[] attributes) => new()
    {
        ["ForAllValues:StringLike"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = leadingKeys },
        ["ForAllValues:StringEquals"] = new Dictionary<string, object> { ["dynamodb:Attributes"] = attributes },
        // ForAllValues holds for a request that names no key or no attribute at all.
        ["Null"] = new Dictionary<string, object>
        {
            ["dynamodb:LeadingKeys"] = "false",
            ["dynamodb:Attributes"] = "false",
        },
    };
}

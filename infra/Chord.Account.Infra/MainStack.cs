using Amazon.CDK;
using Amazon.CDK.AWS.Apigatewayv2;
using Amazon.CDK.AWS.CloudWatch;
using Amazon.CDK.AWS.CloudWatch.Actions;
using Amazon.CDK.AWS.Events;
using Amazon.CDK.AWS.Events.Targets;
using Amazon.CDK.AwsApigatewayv2Authorizers;
using Amazon.CDK.AwsApigatewayv2Integrations;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.Logs;
using Amazon.CDK.AWS.S3;
using Amazon.CDK.AWS.SNS;
using Constructs;
using HttpMethod = Amazon.CDK.AWS.Apigatewayv2.HttpMethod;

namespace Chord.Account.Infra;

/// <summary>
/// The issuer, the sync API, their storage, the pages, the relay, and what puts them under one domain.
/// Each stage keeps its OpenTofu state in a separate bucket.
/// </summary>
internal sealed class MainStack : Stack
{
    public const string OriginSecretHeader = "x-chord-origin-secret";
    public const string Audience = "chord-account-api";
    public const string Scope = "chord.sync";

    /// <summary>
    /// The limits of an account and the Chord that may sync, given to the API as environment variables.
    /// </summary>
    private static readonly Dictionary<string, long> Limits = new()
    {
        ["CHORD_LIMIT_RECORDS"] = 1_000_000,
        ["CHORD_LIMIT_RECORD_BYTES"] = 256L * 1024,
        ["CHORD_LIMIT_TOTAL_RECORD_BYTES"] = 4L * 1024 * 1024 * 1024,
        ["CHORD_LIMIT_STORAGE_BYTES"] = 1024L * 1024 * 1024,
        ["CHORD_LIMIT_SEGMENT_BYTES"] = 16L * 1024 * 1024,
        ["CHORD_LIMIT_ASSETS"] = 32,
        ["CHORD_LIMIT_ASSET_BYTES"] = 8L * 1024 * 1024,
        ["CHORD_LIMIT_TOTAL_ASSET_BYTES"] = 256L * 1024 * 1024,
        ["CHORD_LIMIT_DEVICES"] = 20,
        ["CHORD_LIMIT_WRITES_PER_HOUR"] = 1_200,
        ["CHORD_LIMIT_SEGMENTS_PER_HOUR"] = 240,
        ["CHORD_LIMIT_PAIRINGS_PER_HOUR"] = 5,
        ["CHORD_LIMIT_PHONE_PAIRINGS_PER_HOUR"] = 10,
        ["CHORD_LIMIT_LABELS_PER_HOUR"] = 120,
        ["CHORD_LIMIT_ROTATIONS_PER_HOUR"] = 5,
        ["CHORD_LIMIT_NOTIFICATIONS_PER_MINUTE"] = 10,
        ["CHORD_LIMIT_NOTIFICATIONS_PER_DAY"] = 500,
        ["CHORD_LIMIT_PUSH_REGISTRATIONS_PER_HOUR"] = 10,
        ["CHORD_LIMIT_MESSAGES_PER_MINUTE"] = 30,
        ["CHORD_LIMIT_MESSAGES_PER_DAY"] = 2_000,
        ["CHORD_LIMIT_MESSAGES_WAITING"] = 500,
        ["CHORD_LIMIT_MESSAGE_BYTES_WAITING"] = 256L * 1024 * 1024,
    };

    /// <summary>
    /// The sync API's routes that take no token: the phone's side of a phone pairing, the device ticket, and a phone's
    /// deposit and take-back of a message. API Gateway prefers them to the route for every other path, which checks one.
    /// </summary>
    internal static readonly (HttpMethod Method, string Path)[] OpenRoutes =
    {
        (HttpMethod.GET, "/v1/phone-pairings/{id}/offer"),
        (HttpMethod.POST, "/v1/phone-pairings/{id}/join"),
        (HttpMethod.POST, "/v1/phone-pairings/{id}/poll"),
        (HttpMethod.POST, "/v1/phone-pairings/{id}/finish"),
        (HttpMethod.POST, "/v1/device-tickets"),
        (HttpMethod.POST, "/v1/messages"),
        (HttpMethod.POST, "/v1/messages/{id}/take-back"),
    };

    public MainStack(Construct scope, string id, Settings settings, EdgeStack edge, IStackProps props)
        : base(scope, id, props)
    {
        var storage = new Storage(this, "Storage", settings);
        // The value of the `iss` claim, which the authorizer compares as it stands.
        var issuerUrl = $"https://{settings.Domain}/";
        // Resolved by CloudFormation, so the value is in no template.
        var originSecret = storage.OriginSecret.SecretValue.UnsafeUnwrap();

        var zone = settings.Zone(this);

        var issuer = Issuer(settings, storage, issuerUrl, originSecret);
        var relay = new Relay(this, "Relay", settings, storage, issuerUrl, zone, CodePath(settings, "api"));
        var notificationAlarms = Relay.AlarmTopic(
            this, "NotificationAlarms", settings, "Chord account: the notifications' alarms");
        var notifications = new Notifications(
            this, "Notifications", settings, storage, notificationAlarms, CodePath(settings, "api"));
        var syncEnvironment = SyncEnvironment(settings, storage, originSecret, relay, notifications);
        var api = SyncApi(settings, storage, syncEnvironment);
        if (settings.OwnRelay)
        {
            relay.AllowSwitchReads(api, storage, settings);
        }
        Relay.AllowTickets(api, settings);
        if (settings.RelayTickets && !settings.RequireRelayTickets)
        {
            var filter = new MetricFilter(this, "RelayTicketFallback", new MetricFilterProps
            {
                LogGroup = api.Logs,
                FilterPattern = FilterPattern.AllTerms("chord_relay_ticket_fallback"),
                MetricNamespace = settings.Staged("chord-account"),
                MetricName = "RelayTicketFallback",
                MetricValue = "1",
            });
            var alarm = new Alarm(this, "RelayTicketFallbackAlarm", new AlarmProps
            {
                AlarmDescription = "The API could not issue a relay ticket. Devices may send access tokens to the relay.",
                Metric = filter.Metric(new MetricOptions { Statistic = "Sum", Period = Duration.Minutes(1) }),
                Threshold = 0,
                ComparisonOperator = ComparisonOperator.GREATER_THAN_THRESHOLD,
                EvaluationPeriods = 1,
                TreatMissingData = TreatMissingData.NOT_BREACHING,
            });
            alarm.AddAlarmAction(new SnsAction(relay.Alarms));
            alarm.AddOkAction(new SnsAction(relay.Alarms));
        }
        Relay.AllowEndingConnections(api);
        Relay.AllowHints(api);
        notifications.AllowQueueing(api);
        foreach (var apple in settings.Apple)
        {
            api.Function.AddEnvironment(apple.SecretVariable, apple.SecretArn);
            api.Allow(new[] { "secretsmanager:DescribeSecret" }, new[] { apple.SecretArn });
        }

        var sweeper = Sweeper(settings, storage, syncEnvironment);
        if (settings.OwnRelay)
        {
            var host = $"link-1.{settings.Domain}";
            var parameter = $"/chord-account/{settings.Stage}/relay/command";
            var resource = $"arn:{Aws.PARTITION}:ssm:{Aws.REGION}:{Aws.ACCOUNT_ID}:parameter{parameter}";
            api.Function.AddEnvironment("CHORD_RELAY_COMMAND_HOST", host);
            api.Function.AddEnvironment("CHORD_RELAY_COMMAND_PARAMETER", parameter);
            api.Allow(new[] { "ssm:GetParameter" }, new[] { resource });
            relay.BlockRole.AddToPrincipalPolicy(new PolicyStatement(new PolicyStatementProps
            {
                Actions = new[] { "ssm:GetParameter" },
                Resources = new[] { resource },
            }));
            _ = new CfnOutput(this, "RelayCommandParameter", new CfnOutputProps { Value = parameter });
        }
        var inbox = InboxWorker(settings, storage, notifications);
        InboxAlarms(settings, inbox, notificationAlarms);
        var prune = DeviceCodePrune(settings, storage, issuerUrl);
        var issuerAlarms = Relay.AlarmTopic(this, "IssuerAlarms", settings, "Chord account: the issuer's alarms");
        UnknownCodeAlarm(settings, issuer, issuerAlarms);
        AlarmMail(settings, issuerAlarms, notificationAlarms, relay.Alarms);

        var issuerHttp = NewHttpApi("IssuerHttpApi", "Chord account: the issuer");
        issuerHttp.AddRoutes(new AddRoutesOptions
        {
            Path = "/{proxy+}",
            Methods = new[] { HttpMethod.ANY },
            Integration = new HttpLambdaIntegration("Issuer", issuer.Function),
        });

        var syncHttp = NewHttpApi("SyncHttpApi", "Chord account: the sync API");
        var sync = new HttpLambdaIntegration("Sync", api.Function);
        syncHttp.AddRoutes(new AddRoutesOptions
        {
            Path = "/v1/{proxy+}",
            Methods = new[] { HttpMethod.ANY },
            Integration = sync,
            Authorizer = new HttpJwtAuthorizer("Tokens", issuerUrl, new HttpJwtAuthorizerProps
            {
                JwtAudience = new[] { Audience },
            }),
            AuthorizationScopes = new[] { Scope },
        });
        foreach (var (method, path) in OpenRoutes)
        {
            syncHttp.AddRoutes(new AddRoutesOptions { Path = path, Methods = new[] { method }, Integration = sync });
        }

        _ = new Rule(this, "Sweep", new RuleProps
        {
            Description = "Chord account: runs the sweep",
            Schedule = Schedule.Rate(Duration.Hours(1)),
            Targets = new IRuleTarget[]
            {
                new LambdaFunction(sweeper.Function, new LambdaFunctionProps
                {
                    Event = RuleTargetInput.FromObject(new Dictionary<string, object>
                    {
                        ["source"] = "chord.sweep",
                    }),
                }),
            },
        });

        _ = new Rule(this, "WorkInbox", new RuleProps
        {
            Description = "Chord account: runs the inbox worker",
            Schedule = Schedule.Rate(Duration.Minutes(1)),
            Targets = new IRuleTarget[]
            {
                new LambdaFunction(inbox.Function, new LambdaFunctionProps
                {
                    Event = RuleTargetInput.FromObject(new Dictionary<string, object>
                    {
                        ["source"] = "chord.inbox",
                    }),
                }),
            },
        });

        _ = new Rule(this, "PruneDeviceCodes", new RuleProps
        {
            Description = "Chord account: deletes approved device codes that were not redeemed in time",
            Schedule = Schedule.Rate(Duration.Minutes(5)),
            Targets = new IRuleTarget[] { new LambdaFunction(prune.Function) },
        });

        var web = new Web(this, "Web", new WebProps(
            settings.Domain, zone, edge, issuerHttp, syncHttp, originSecret));

        // API Gateway reads the issuer's discovery document and key set at the domain when it creates or updates the
        // authorizer, and refuses the authorizer when they do not answer. The authorizer waits for the check that
        // they do, which itself follows the distribution and the records.
        var ready = new IssuerReady(this, "IssuerReady", issuerUrl, web.Distribution, web.Serving);
        ready.Check.Node.AddDependency(issuerHttp);
        foreach (var authorizer in syncHttp.Node.FindAll().OfType<CfnAuthorizer>())
        {
            authorizer.Node.AddDependency(ready.Check);
        }

        // What the relay's workflows read to find the table and the endpoint they work on.
        _ = new CfnOutput(this, "AccountTable", new CfnOutputProps { Value = storage.AccountTable.TableName });
        // What the stop switch's workflow reads to find the table it writes to.
        _ = new CfnOutput(this, "NotificationsTable", new CfnOutputProps { Value = storage.NotificationsTable.TableName });
        _ = new CfnOutput(this, "RelayDataEndpoint", new CfnOutputProps { Value = relay.DataEndpoint });
        if (settings.RelayProbe)
        {
            _ = new CfnOutput(this, "SigningKey", new CfnOutputProps { Value = storage.SigningKey.KeyArn });
        }

        _ = TofuState(settings);

        if (settings.PushProof)
        {
            // Settings refuses the proof on a stage without a Firebase project.
            var proof = new PushProof(
                this, "PushProof", settings, settings.Firebase!, notifications.Sender!.Role, CodePath(settings, "push-proof"));
            _ = new CfnOutput(this, "PushProofFunction", new CfnOutputProps { Value = proof.Function.FunctionName });
        }
    }

    /// <summary>
    /// The bucket the state of <c>infra/google</c> is kept in. It does not depend on the push proof, since removing what
    /// Google holds needs the state. No function or role of the service is given access to it. Its policy grants the
    /// role the deploy workflow runs as, when the app is given it, what the S3 backend needs of the state object and
    /// its lock file, and nothing else.
    /// </summary>
    private Bucket TofuState(Settings settings)
    {
        var bucket = new Bucket(this, "TofuState", new BucketProps
        {
            BucketName = $"chord-account-{settings.Stage}-tofu-state",
            BlockPublicAccess = BlockPublicAccess.BLOCK_ALL,
            Encryption = BucketEncryption.S3_MANAGED,
            EnforceSSL = true,
            Versioned = true,
            RemovalPolicy = RemovalPolicy.RETAIN,
            LifecycleRules = new ILifecycleRule[]
            {
                new LifecycleRule { NoncurrentVersionExpiration = Duration.Days(90) },
            },
        });
        if (settings.DeployRole is { } role)
        {
            var principal = new IPrincipal[] { new ArnPrincipal(role) };
            bucket.AddToResourcePolicy(new PolicyStatement(new PolicyStatementProps
            {
                Principals = principal,
                Actions = new[] { "s3:GetObject", "s3:PutObject" },
                Resources = new[] { bucket.ArnForObjects(TofuStateKey) },
            }));
            bucket.AddToResourcePolicy(new PolicyStatement(new PolicyStatementProps
            {
                Principals = principal,
                Actions = new[] { "s3:GetObject", "s3:PutObject", "s3:DeleteObject" },
                Resources = new[] { bucket.ArnForObjects(TofuStateKey + ".tflock") },
            }));
            bucket.AddToResourcePolicy(new PolicyStatement(new PolicyStatementProps
            {
                Principals = principal,
                Actions = new[] { "s3:ListBucket" },
                Resources = new[] { bucket.BucketArn },
            }));
        }

        return bucket;
    }

    /// <summary>The key of the state in the OpenTofu state bucket, as <c>backend-&lt;stage&gt;.hcl</c> names it.</summary>
    private const string TofuStateKey = "google/push.tfstate";

    private ServiceFunction Issuer(Settings settings, Storage storage, string issuerUrl, string originSecret)
    {
        var issuer = new ServiceFunction(this, "Issuer", new ServiceFunctionProps(
            "Chord account: the issuer",
            CodePath(settings, "issuer"),
            MemorySize: 1024,
            Timeout: Duration.Seconds(29),
            ReservedConcurrency: settings.Reserved(20),
            new Dictionary<string, string>
            {
                ["CHORD_ISSUER"] = issuerUrl,
                ["CHORD_ORIGIN_SECRET"] = originSecret,
                ["CHORD_ACCOUNT_TABLE"] = storage.AccountTable.TableName,
                ["CHORD_OPENIDDICT_TABLE"] = storage.OpenIddictTable.TableName,
                ["CHORD_KEY_RING_TABLE"] = storage.KeyRingTable.TableName,
                ["CHORD_KEY_RING_KEY_ARN"] = storage.KeyRingKey.KeyArn,
                ["CHORD_SIGNING_KEY_ARN"] = storage.SigningKey.KeyArn,
                ["CHORD_GITHUB_CLIENT_ID"] = settings.GitHubClientId,
                ["CHORD_GITHUB_CLIENT_SECRET_ARN"] = storage.GitHubClientSecret.Ref,
                ["CHORD_GITHUB_HASH_KEY_ARN"] = storage.GitHubHashKey.SecretArn,
            }));

        // Reads LINK, META, REVOKED and DEVICE, creates an account in a transaction of two puts, updates META,
        // writes a device code's POLL item, and writes the record of an approved device code.
        issuer.Allow(
            new[] { "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem" },
            new[] { storage.AccountTable.TableArn },
            new Dictionary<string, object>
            {
                ["ForAllValues:StringLike"] = new Dictionary<string, object>
                {
                    ["dynamodb:LeadingKeys"] = new[] { "ACCOUNT#*", "GITHUB#*", "POLL#*", "DEVICECODE" },
                },
                // ForAllValues holds for a request that names no key at all.
                ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
            });
        // Deletes the record of an approved device code once the code is redeemed or refused.
        issuer.Allow(
            new[] { "dynamodb:DeleteItem" },
            new[] { storage.AccountTable.TableArn },
            new Dictionary<string, object>
            {
                ["ForAllValues:StringEquals"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = new[] { "DEVICECODE" } },
                ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
            });
        // Redeems a device ticket: the API writes it, and the issuer reads it as it deletes it.
        issuer.Allow(
            new[] { "dynamodb:DeleteItem", "dynamodb:GetItem" },
            new[] { storage.AccountTable.TableArn },
            new Dictionary<string, object>
            {
                ["ForAllValues:StringLike"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = new[] { "TICKET#*" } },
                ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
            });
        // What the OpenIddict stores call while serving requests. The issuer neither sets the table up nor prunes it,
        // which are the only callers of DescribeTable, DescribeTimeToLive and Scan.
        issuer.Allow(
            new[]
            {
                "dynamodb:BatchGetItem", "dynamodb:BatchWriteItem", "dynamodb:DeleteItem", "dynamodb:GetItem",
                "dynamodb:PutItem", "dynamodb:Query", "dynamodb:UpdateItem",
            },
            new[] { storage.OpenIddictTable.TableArn });
        issuer.Allow(
            new[] { "dynamodb:Query" },
            new[]
            {
                $"{storage.OpenIddictTable.TableArn}/index/ApplicationId-index",
                $"{storage.OpenIddictTable.TableArn}/index/Subject-index",
            });
        issuer.Allow(
            new[] { "dynamodb:PutItem", "dynamodb:Scan" },
            new[] { storage.KeyRingTable.TableArn });
        issuer.Allow(new[] { "kms:GetPublicKey" }, new[] { storage.SigningKey.KeyArn });
        issuer.Allow(
            new[] { "kms:Sign" },
            new[] { storage.SigningKey.KeyArn },
            new Dictionary<string, object>
            {
                ["StringEquals"] = new Dictionary<string, object>
                {
                    ["kms:SigningAlgorithm"] = "RSASSA_PKCS1_V1_5_SHA_256",
                },
            });
        issuer.Allow(new[] { "kms:Decrypt", "kms:Encrypt" }, new[] { storage.KeyRingKey.KeyArn });
        issuer.Allow(
            new[] { "secretsmanager:GetSecretValue" },
            new[] { storage.GitHubHashKey.SecretArn, storage.GitHubClientSecret.Ref });

        return issuer;
    }

    /// <summary>
    /// The issuer's binary run as its scheduled task: it deletes the entries of approved device codes that were not
    /// redeemed in time. The schedule is the only caller.
    /// </summary>
    private ServiceFunction DeviceCodePrune(Settings settings, Storage storage, string issuerUrl)
    {
        var prune = new ServiceFunction(this, "DeviceCodePrune", new ServiceFunctionProps(
            "Chord account: deletes approved device codes that were not redeemed in time",
            CodePath(settings, "issuer"),
            MemorySize: 512,
            Timeout: Duration.Minutes(1),
            // A run ends long before the next one starts.
            ReservedConcurrency: null,
            new Dictionary<string, string>
            {
                ["CHORD_ISSUER_TASK"] = "prune-device-codes",
                ["CHORD_ISSUER"] = issuerUrl,
                ["CHORD_ACCOUNT_TABLE"] = storage.AccountTable.TableName,
                ["CHORD_OPENIDDICT_TABLE"] = storage.OpenIddictTable.TableName,
            }));

        prune.Allow(
            new[] { "dynamodb:DeleteItem", "dynamodb:Query" },
            new[] { storage.AccountTable.TableArn },
            new Dictionary<string, object>
            {
                ["ForAllValues:StringEquals"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = new[] { "DEVICECODE" } },
                ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
            });
        // Finds a token entry by its id and deletes it with its lookups, then lowers the store's count.
        prune.Allow(
            new[] { "dynamodb:DeleteItem", "dynamodb:GetItem", "dynamodb:Query", "dynamodb:UpdateItem" },
            new[] { storage.OpenIddictTable.TableArn });

        return prune;
    }

    /// <summary>An alarm when more than 1,000 codes the issuer does not know are entered in an hour.</summary>
    private void UnknownCodeAlarm(Settings settings, ServiceFunction issuer, Topic topic)
    {
        var filter = new MetricFilter(this, "UnknownUserCodes", new MetricFilterProps
        {
            LogGroup = issuer.Logs,
            FilterPattern = FilterPattern.AllTerms("chord_unknown_user_code"),
            MetricNamespace = settings.Staged("chord-account"),
            MetricName = "UnknownUserCodes",
            MetricValue = "1",
        });
        var alarm = new Alarm(this, "UnknownUserCodesAlarm", new AlarmProps
        {
            AlarmDescription = "Chord account: more than 1,000 machine sign-in codes the issuer does not know were "
                + "entered in an hour, which can be someone guessing codes.",
            Metric = filter.Metric(new MetricOptions { Statistic = "Sum", Period = Duration.Hours(1) }),
            Threshold = 1000,
            ComparisonOperator = ComparisonOperator.GREATER_THAN_THRESHOLD,
            EvaluationPeriods = 1,
            TreatMissingData = TreatMissingData.NOT_BREACHING,
        });
        alarm.AddAlarmAction(new SnsAction(topic));
        alarm.AddOkAction(new SnsAction(topic));
    }

    private void AlarmMail(Settings settings, params Topic[] topics)
    {
        var arns = topics.Select(topic => topic.TopicArn).ToArray();
        _ = new CfnOutput(this, "AlarmTopics", new CfnOutputProps { Value = Fn.Join(",", arns) });
        var role = new Role(this, "AlarmMail", new RoleProps
        {
            RoleName = settings.Staged("chord-account-alarm-mail"),
            AssumedBy = Relay.GitHub(settings),
        });
        foreach (var topic in topics)
        {
            AlarmDelivery.Subscribe(this, topic, AlarmDelivery.Arn(settings));
        }
        void Allow(string actions, params string[] resources) => role.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = actions.Split(' '), Resources = resources,
        }));
        Allow("cloudformation:DescribeStacks",
            $"arn:{Aws.PARTITION}:cloudformation:{Aws.REGION}:{Aws.ACCOUNT_ID}:stack/{settings.MainStackName}/*",
            $"arn:{Aws.PARTITION}:cloudformation:{Settings.EdgeRegion}:{Aws.ACCOUNT_ID}:stack/{settings.EdgeStackName}/*");
        Allow("sns:ListSubscriptionsByTopic", arns.Concat(new[]
        {
            settings.BudgetArn("NotificationBudgetTopic"),
            settings.BudgetArn(settings.IsProduction ? "RelayBudgetInput" : "BudgetTopic"),
        }).ToArray());
        Allow("sns:Publish", topics.Last().TopicArn);
        Allow("lambda:GetPolicy", AlarmDelivery.Arn(settings));
        if (settings.IsProduction)
        {
            Allow("sns:ListSubscriptionsByTopic sns:GetTopicAttributes sns:Publish", settings.CentralTopic);
            role.AddToPolicy(new PolicyStatement(new PolicyStatementProps
            {
                Actions = new[] { "sns:Subscribe" }, Resources = new[] { settings.CentralTopic },
                Conditions = new Dictionary<string, object>
                {
                    ["StringEquals"] = new Dictionary<string, string>
                    {
                        ["sns:Protocol"] = "email", ["sns:Endpoint"] = settings.AlarmEmail ?? "fixture",
                    },
                },
            }));
        }
        else
        {
            Allow("cloudwatch:DescribeAlarmHistory",
                $"arn:{Aws.PARTITION}:cloudwatch:{Settings.EdgeRegion}:{Aws.ACCOUNT_ID}:alarm:{AlarmDelivery.Name(settings)}");
        }
    }

    /// <summary>
    /// The inbox worker's alarms: when it finds an item that has been due for 15 minutes, cannot read what is due, or
    /// fails to hand an intent to wake phones to the queue, in two runs of three; when it fails or times out; and when
    /// it has not run for five minutes.
    /// </summary>
    private void InboxAlarms(Settings settings, ServiceFunction inbox, Topic topic)
    {
        var filter = new MetricFilter(this, "InboxBehind", new MetricFilterProps
        {
            LogGroup = inbox.Logs,
            FilterPattern = FilterPattern.AnyTerm("chord_inbox_long_due", "chord_inbox_unreadable", "chord_inbox_failed"),
            MetricNamespace = settings.Staged("chord-account"),
            MetricName = "InboxBehind",
            MetricValue = "1",
        });
        var alarm = new Alarm(this, "InboxBehindAlarm", new AlarmProps
        {
            AlarmDescription = "Chord account: the inbox worker is behind. A notification event, a message, a count or an "
                + "intent to wake phones has been due for 15 minutes, the worker cannot read what is due, or it could not queue "
                + "the messages of an intent to wake phones.",
            Metric = filter.Metric(new MetricOptions { Statistic = "Sum", Period = Duration.Minutes(1) }),
            Threshold = 0,
            ComparisonOperator = ComparisonOperator.GREATER_THAN_THRESHOLD,
            EvaluationPeriods = 3,
            DatapointsToAlarm = 2,
            TreatMissingData = TreatMissingData.NOT_BREACHING,
        });
        alarm.AddAlarmAction(new SnsAction(topic));
        alarm.AddOkAction(new SnsAction(topic));

        Notifications.ErrorAlarm(this, "InboxErrorsAlarm", inbox, "the inbox worker", topic);

        var idle = new Alarm(this, "InboxIdleAlarm", new AlarmProps
        {
            AlarmDescription = "Chord account: the inbox worker has not run for five minutes, so nothing deletes expired "
                + "events and messages and no intent to wake phones that a request left is queued.",
            Metric = inbox.Function.MetricInvocations(new MetricOptions { Statistic = "Sum", Period = Duration.Minutes(5) }),
            Threshold = 1,
            ComparisonOperator = ComparisonOperator.LESS_THAN_THRESHOLD,
            EvaluationPeriods = 1,
            TreatMissingData = TreatMissingData.BREACHING,
        });
        idle.AddAlarmAction(new SnsAction(topic));
        idle.AddOkAction(new SnsAction(topic));
    }

    /// <summary>The sync API and the sweep are one program, and both are given the same.</summary>
    private static Dictionary<string, string> SyncEnvironment(
        Settings settings, Storage storage, string originSecret, Relay relay, Notifications notifications)
    {
        var environment = new Dictionary<string, string>(relay.Environment)
        {
            ["CHORD_ORIGIN_SECRET"] = originSecret,
            ["CHORD_ACCOUNT_TABLE"] = storage.AccountTable.TableName,
            ["CHORD_NOTIFICATIONS_TABLE"] = storage.NotificationsTable.TableName,
            ["CHORD_MESSAGES_TABLE"] = storage.MessagesTable.TableName,
            ["CHORD_BUCKET"] = storage.Bucket.BucketName,
            ["CHORD_MIN_VERSION"] = settings.MinChordVersion,
            ["CHORD_RELAY_DATA_ENDPOINT"] = relay.DataEndpoint,
        };
        foreach (var (name, value) in Limits)
        {
            environment[name] = value.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        if (settings.Firebase is { } firebase)
        {
            environment["CHORD_NOTIFICATIONS_ENVIRONMENT"] = firebase.Environment;
        }

        if (settings.NotificationAccounts.Length > 0)
        {
            environment["CHORD_NOTIFICATIONS_ACCOUNTS"] = settings.NotificationAccounts;
        }

        if (settings.MessageAccounts.Length > 0)
        {
            environment["CHORD_MESSAGES_ACCOUNTS"] = settings.MessageAccounts;
        }

        if (notifications.Queue is { } queue)
        {
            environment["CHORD_NOTIFICATIONS_QUEUE"] = queue.QueueUrl;
        }

        return environment;
    }

    private ServiceFunction SyncApi(Settings settings, Storage storage, Dictionary<string, string> environment)
    {
        // API Gateway gives up on a request after 30 seconds.
        var api = new ServiceFunction(this, "Api", new ServiceFunctionProps(
            "Chord account: the sync API",
            CodePath(settings, "api"),
            MemorySize: 512,
            Timeout: Duration.Seconds(29),
            ReservedConcurrency: settings.Reserved(50),
            environment));

        api.Allow(
            new[]
            {
                "dynamodb:BatchGetItem", "dynamodb:BatchWriteItem", "dynamodb:ConditionCheckItem",
                "dynamodb:DeleteItem", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query",
                "dynamodb:UpdateItem",
            },
            new[] { storage.AccountTable.TableArn },
            OutsideRelay(settings));
        // The index holds an account's transcripts in the order the limit removes them.
        api.Allow(new[] { "dynamodb:Query" }, new[] { $"{storage.AccountTable.TableArn}/index/sweep" });
        // Reads an account's events and their count, and the stop switch.
        api.Allow(
            new[] { "dynamodb:BatchGetItem", "dynamodb:Query" },
            new[] { storage.NotificationsTable.TableArn });
        // Writes in the accounts' partitions alone, so it cannot move the stop switch.
        api.Allow(
            new[] { "dynamodb:PutItem", "dynamodb:UpdateItem" },
            new[] { storage.NotificationsTable.TableArn },
            AccountPartitions());
        // Holds an account's messages, and reaches the accounts' partitions alone.
        api.Allow(
            new[]
            {
                "dynamodb:BatchGetItem", "dynamodb:DeleteItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:UpdateItem",
            },
            new[] { storage.MessagesTable.TableArn },
            AccountPartitions());
        // A presigned URL can do what its signer can, so the API can read and write objects but not delete
        // them: the sweep deletes them, and the inbox worker the parts of messages.
        api.Allow(
            new[] { "s3:GetObject", "s3:PutObject" },
            AccountObjects(storage));

        return api;
    }

    private static Dictionary<string, object>? OutsideRelay(Settings settings) =>
            settings.OwnRelay ? new Dictionary<string, object>
            {
                ["ForAllValues:StringNotEquals"] = new Dictionary<string, object>
                {
                    ["dynamodb:LeadingKeys"] = new[] { "RELAY" },
                },
                ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
            } : null;

    private ServiceFunction Sweeper(Settings settings, Storage storage, Dictionary<string, string> environment)
    {
        // The schedule is the only caller. With reserved concurrency on, one run goes at a time.
        var sweeper = new ServiceFunction(this, "Sweeper", new ServiceFunctionProps(
            "Chord account: the sweep",
            CodePath(settings, "api"),
            MemorySize: 512,
            Timeout: Duration.Minutes(5),
            ReservedConcurrency: settings.Reserved(1),
            environment));

        sweeper.Allow(
            new[]
            {
                "dynamodb:BatchGetItem", "dynamodb:BatchWriteItem", "dynamodb:ConditionCheckItem",
                "dynamodb:DeleteItem", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query",
                "dynamodb:UpdateItem",
            },
            new[] { storage.AccountTable.TableArn }, OutsideRelay(settings));
        sweeper.Allow(new[] { "dynamodb:Query" }, new[] { $"{storage.AccountTable.TableArn}/index/sweep" });
        // Deletes the events and the messages of a deleted account.
        sweeper.Allow(
            new[] { "dynamodb:BatchWriteItem", "dynamodb:Query" },
            new[] { storage.NotificationsTable.TableArn, storage.MessagesTable.TableArn },
            AccountPartitions());
        sweeper.Allow(
            new[] { "s3:DeleteObject" },
            AccountObjects(storage));
        // Finds which parts of messages a message still names.
        sweeper.Allow(
            new[] { "dynamodb:BatchGetItem" },
            new[] { storage.MessagesTable.TableArn },
            AccountPartitions());
        // Finds the objects no item names any more.
        sweeper.Allow(
            new[] { "s3:ListBucket" },
            new[] { storage.Bucket.BucketArn },
            new Dictionary<string, object>
            {
                ["StringLike"] = new Dictionary<string, object> { ["s3:prefix"] = new[] { "a/*", "m/*", "t/*" } },
            });

        return sweeper;
    }

    /// <summary>
    /// The API's program run every minute: it deletes notification events that have expired and counts whose day has
    /// ended, and queues the messages of the intents to wake phones that no request has handled. It expires the
    /// messages for computers whose time ran out and deletes those the account no longer holds. It finds when the parts
    /// of a message have arrived, and deletes them once the message has ended. The schedule is the only caller, and it
    /// is given the names of the tables, the bucket and the queue and nothing else.
    /// </summary>
    private ServiceFunction InboxWorker(Settings settings, Storage storage, Notifications notifications)
    {
        var environment = new Dictionary<string, string>
        {
            ["CHORD_ACCOUNT_TABLE"] = storage.AccountTable.TableName,
            ["CHORD_NOTIFICATIONS_TABLE"] = storage.NotificationsTable.TableName,
            ["CHORD_MESSAGES_TABLE"] = storage.MessagesTable.TableName,
            ["CHORD_BUCKET"] = storage.Bucket.BucketName,
            // What each run did is logged at info, in counts alone.
            ["RUST_LOG"] = "warn,chord_account_api=info",
        };
        if (notifications.Queue is { } queue)
        {
            environment["CHORD_NOTIFICATIONS_QUEUE"] = queue.QueueUrl;
        }

        var inbox = new ServiceFunction(this, "InboxWorker", new ServiceFunctionProps(
            "Chord account: the inbox worker",
            CodePath(settings, "api"),
            MemorySize: 256,
            // A run starts nothing after 45 seconds.
            Timeout: Duration.Minutes(1),
            // Two runs at once do no harm: each deletes only what is still due.
            ReservedConcurrency: null,
            environment));
        Amazon.CDK.Tags.Of(inbox).Add(Notifications.CostTagKey, Notifications.CostTagValue);

        inbox.Allow(
            new[] { "dynamodb:BatchGetItem", "dynamodb:DeleteItem" },
            new[] { storage.NotificationsTable.TableArn },
            AccountPartitions());
        inbox.Allow(new[] { "dynamodb:Query" }, new[] { $"{storage.NotificationsTable.TableArn}/index/due" });
        inbox.Allow(
            new[] { "dynamodb:BatchGetItem", "dynamodb:DeleteItem", "dynamodb:PutItem", "dynamodb:UpdateItem" },
            new[] { storage.MessagesTable.TableArn },
            AccountPartitions());
        inbox.Allow(new[] { "dynamodb:Query" }, new[] { $"{storage.MessagesTable.TableArn}/index/due" });
        // Reads the size and checksum of a message's parts, and deletes them.
        inbox.Allow(
            new[] { "s3:GetObject", "s3:DeleteObject" },
            new[] { storage.Bucket.ArnForObjects("m/*") });
        // Finds whether an account still holds a message, by its generation and the keys of the two devices alone.
        inbox.Allow(
            new[] { "dynamodb:BatchGetItem" },
            new[] { storage.AccountTable.TableArn },
            new Dictionary<string, object>
            {
                ["ForAllValues:StringLike"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = new[] { "ACCOUNT#*" } },
                ["ForAllValues:StringEquals"] = new Dictionary<string, object>
                {
                    ["dynamodb:Attributes"] = new[] { "pk", "sk", "generation" },
                },
                ["Null"] = new Dictionary<string, object>
                {
                    ["dynamodb:LeadingKeys"] = "false",
                    ["dynamodb:Attributes"] = "false",
                },
            });
        // Finds an account's phones that hold a push registration, by their keys alone.
        inbox.Allow(
            new[] { "dynamodb:Query" },
            new[] { storage.AccountTable.TableArn },
            new Dictionary<string, object>
            {
                ["ForAllValues:StringLike"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = new[] { "ACCOUNT#*" } },
                ["ForAllValues:StringEquals"] = new Dictionary<string, object>
                {
                    ["dynamodb:Attributes"] = new[] { "pk", "sk", "push" },
                },
                ["Null"] = new Dictionary<string, object>
                {
                    ["dynamodb:LeadingKeys"] = "false",
                    ["dynamodb:Attributes"] = "false",
                },
            });
        notifications.AllowQueueing(inbox);

        return inbox;
    }

    /// <summary>The objects accounts hold: assets, the parts of messages, and the segments of transcripts.</summary>
    private static string[] AccountObjects(Storage storage) =>
        new[] { "a/*", "m/*", "t/*" }.Select(keys => storage.Bucket.ArnForObjects(keys)).ToArray();

    /// <summary>The condition that a request names keys of the accounts' partitions and no others.</summary>
    private static Dictionary<string, object> AccountPartitions() => new()
    {
        ["ForAllValues:StringLike"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = new[] { "ACCOUNT#*" } },
        // ForAllValues holds for a request that names no key at all.
        ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
    };

    private static string CodePath(Settings settings, string name) =>
        settings.IsPlaceholder ? "placeholder" : $"../out/{name}";

    private HttpApi NewHttpApi(string id, string description)
    {
        var api = new HttpApi(this, id, new HttpApiProps
        {
            ApiName = $"{StackName}-{id}",
            Description = description,
            CreateDefaultStage = false,
        });
        // No access log: it would keep IP addresses.
        api.AddStage("Stage", new HttpStageOptions
        {
            StageName = "$default",
            AutoDeploy = true,
            Throttle = new ThrottleSettings { BurstLimit = 2000, RateLimit = 1000 },
        });
        return api;
    }
}

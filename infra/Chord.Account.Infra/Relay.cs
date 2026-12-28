using Amazon.CDK;
using Amazon.CDK.AWS.Budgets;
using Amazon.CDK.AWS.CertificateManager;
using Amazon.CDK.AWS.CloudWatch;
using Amazon.CDK.AWS.CloudWatch.Actions;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.IoT;
using Amazon.CDK.AWS.Lambda;
using Amazon.CDK.AWS.Route53;
using Amazon.CDK.AWS.SNS;
using Amazon.CDK.AWS.SNS.Subscriptions;
using Amazon.CDK.CustomResources;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>
/// The relay: IoT Core at <c>relay.&lt;domain&gt;</c>, with the authorizer that checks every connection, the alarms
/// that watch its rates, and the role the workflow that blocks an account runs as. Its budget is in the edge stack. IoT's logging
/// setting, one for the AWS account and region, is not created here and stays off, since its logs carry client
/// addresses.
/// </summary>
internal sealed class Relay : Construct
{
    /// <summary>The account quotas in eu-north-1, a second, that the alarms fire at half of.</summary>
    public const int PublishQuota = 2000;

    public const int ConnectQuota = 100;

    public Relay(Construct scope, string id, Settings settings, Storage storage, string issuerUrl, IHostedZone zone,
        string codePath, string centralTopic)
        : base(scope, id)
    {
        var stack = Stack.Of(this);
        var iotArn = $"arn:{Aws.PARTITION}:iot:{Aws.REGION}:{Aws.ACCOUNT_ID}";

        // The AWS account's data endpoint, which `relay.<domain>` points at and the API ends connections through.
        DataEndpoint = new AwsCustomResource(this, "Endpoint", new AwsCustomResourceProps
        {
            OnUpdate = new AwsSdkCall
            {
                Service = "Iot",
                Action = "describeEndpoint",
                Parameters = new Dictionary<string, object> { ["endpointType"] = "iot:Data-ATS" },
                PhysicalResourceId = PhysicalResourceId.Of("iot-data-ats"),
            },
            Policy = AwsCustomResourcePolicy.FromStatements(new[]
            {
                // DescribeEndpoint takes no resource.
                new PolicyStatement(new PolicyStatementProps
                {
                    Actions = new[] { "iot:DescribeEndpoint" },
                    Resources = new[] { "*" },
                }),
            }),
            InstallLatestAwsSdk = false,
        }).GetResponseField("endpointAddress");

        Environment = new Dictionary<string, string>
        {
            ["CHORD_RELAY_HOST"] = settings.RelayDomain,
            ["CHORD_RELAY_MIN_VERSION"] = settings.MinRelayChordVersion,
        };
        if (settings.RelayAccounts.Length > 0)
        {
            Environment["CHORD_RELAY_ACCOUNTS"] = settings.RelayAccounts;
        }

        // IoT gives the authorizer five seconds.
        var authorizerEnvironment = new Dictionary<string, string>(Environment)
        {
            ["CHORD_ACCOUNT_TABLE"] = storage.AccountTable.TableName,
            ["CHORD_ISSUER"] = issuerUrl,
            ["CHORD_RELAY_IOT_ARN"] = iotArn,
            // The reason for each refusal is logged at info.
            ["RUST_LOG"] = "warn,chord_account_api=info",
        };
        Authorizer = new ServiceFunction(this, "Authorizer", new ServiceFunctionProps(
            "Chord account: the relay's authorizer",
            codePath,
            MemorySize: 256,
            Timeout: Duration.Seconds(5),
            ReservedConcurrency: settings.Reserved(10),
            authorizerEnvironment));
        // META, DEVICE and REVOKED, and of them only the attributes it checks.
        Authorizer.Allow(new[] { "dynamodb:GetItem" }, new[] { storage.AccountTable.TableArn },
            Attributes("ACCOUNT#*", AuthorizerAttributes));

        AllowTickets(Authorizer, settings);
        ServiceFunction? checkFunction = null;
        if (settings.OwnRelay)
        {
            Authorizer.Allow(new[] { "dynamodb:PutItem" }, new[] { storage.AccountTable.TableArn },
                Attributes("IOT#*", new[] { "pk", "sk", "ownerHash", "ttl" }));
            var parameter = $"/chord-account/{settings.Stage}/relay/check";
            var environment = new Dictionary<string, string>(Environment)
            {
                ["CHORD_ACCOUNT_TABLE"] = storage.AccountTable.TableName,
                ["CHORD_ISSUER"] = issuerUrl,
                ["CHORD_RELAY_CHECK_PARAMETER"] = parameter,
                ["RUST_LOG"] = "off,chord_account_api=warn",
            };
            var check = new ServiceFunction(this, "Check", new ServiceFunctionProps(
                "Chord account relay check", codePath, MemorySize: 256, Timeout: Duration.Seconds(4),
                ReservedConcurrency: settings.ReserveRelayCheck ? 10 : null, environment));
            check.Allow(new[] { "dynamodb:GetItem" }, new[] { storage.AccountTable.TableArn },
                Attributes("ACCOUNT#*", AuthorizerAttributes));
            AllowTickets(check, settings);
            AllowSwitchRead(check, storage, settings);
            check.Allow(new[] { "ssm:GetParameter" },
                new[] { $"arn:{Aws.PARTITION}:ssm:{Aws.REGION}:{Aws.ACCOUNT_ID}:parameter{parameter}" });
            Tags.Of(check.Function).Add(Notifications.CostTagKey, "relay-check");
            Tags.Of(check.Logs).Add(Notifications.CostTagKey, "relay-check");
            checkFunction = check;
            _ = check.Function.AddFunctionUrl(new FunctionUrlOptions { AuthType = FunctionUrlAuthType.NONE });
        }

        var authorizer = new CfnAuthorizer(this, "IotAuthorizer", new CfnAuthorizerProps
        {
            AuthorizerName = settings.RelayName,
            AuthorizerFunctionArn = Authorizer.Function.FunctionArn,
            // The function verifies the access token itself.
            SigningDisabled = true,
            Status = "ACTIVE",
        });
        _ = new CfnPermission(this, "IotInvokesAuthorizer", new CfnPermissionProps
        {
            Action = "lambda:InvokeFunction",
            FunctionName = Authorizer.Function.FunctionName,
            Principal = "iot.amazonaws.com",
            SourceArn = authorizer.AttrArn,
            SourceAccount = Aws.ACCOUNT_ID,
        });

        var certificate = new Certificate(this, "Certificate", new CertificateProps
        {
            DomainName = settings.RelayDomain,
            Validation = CertificateValidation.FromDns(zone),
        });
        var domain = new CfnDomainConfiguration(this, "Domain", new CfnDomainConfigurationProps
        {
            DomainConfigurationName = settings.RelayName,
            DomainName = settings.RelayDomain,
            ServiceType = "DATA",
            DomainConfigurationStatus = "ENABLED",
            ServerCertificateArns = new[] { certificate.CertificateArn },
            AuthorizerConfig = new CfnDomainConfiguration.AuthorizerConfigProperty
            {
                DefaultAuthorizerName = settings.RelayName,
                AllowAuthorizerOverride = false,
            },
            TlsConfig = new CfnDomainConfiguration.TlsConfigProperty
            {
                SecurityPolicy = "IoTSecurityPolicy_TLS13_1_3_2022_10",
            },
        });
        // The domain configuration names the authorizer by name, not by a reference.
        domain.Node.AddDependency(authorizer);
        _ = new CnameRecord(this, "Record", new CnameRecordProps
        {
            Zone = zone,
            RecordName = settings.RelayDomain,
            DomainName = DataEndpoint,
            Ttl = Duration.Minutes(5),
        });

        Alarms = AlarmTopic(this, "Alarms", settings, "Chord account: the relay's alarms");

        if (checkFunction is not null)
        {
            var server = new OwnRelay(Stack.Of(this), settings, zone, checkFunction.Function, Alarms, centralTopic);
            if (settings.Stage == "dev")
            {
                _ = new RelayLoad(Stack.Of(this), settings, storage, server, checkFunction);
            }
            _ = new RelayMonitor(Stack.Of(this), settings, storage, server, DataEndpoint, Alarms, checkFunction.Function, centralTopic);
        }

        Metric Iot(string name, string protocol) => new(new MetricProps
        {
            Namespace = "AWS/IoT",
            MetricName = name,
            DimensionsMap = new Dictionary<string, string> { ["Protocol"] = protocol },
            Statistic = "Sum",
            Period = Duration.Minutes(1),
        });
        // A device publishes over MQTT, and the API over HTTP.
        var publishIn = new MathExpression(new MathExpressionProps
        {
            Expression = "FILL(mqtt, 0) + FILL(http, 0)",
            UsingMetrics = new Dictionary<string, IMetric>
            {
                ["mqtt"] = Iot("PublishIn.Success", "MQTT"),
                ["http"] = Iot("PublishIn.Success", "HTTP"),
            },
            Period = Duration.Minutes(1),
            Label = "PublishIn.Success",
        });
        foreach (var (name, metric, quota) in new (string, IMetric, int)[]
        {
            ("PublishIn", publishIn, PublishQuota),
            ("PublishOut", Iot("PublishOut.Success", "MQTT"), PublishQuota),
            ("Connect", Iot("Connect.Success", "MQTT"), ConnectQuota),
        })
        {
            var alarm = new Alarm(this, $"{name}Alarm", new AlarmProps
            {
                AlarmDescription = $"Chord account: the relay's {name} rate is past half of the account's quota "
                    + $"of {quota} a second. Ask for a raise when this fires twice in a week.",
                Metric = metric,
                // Half the quota a second, over a minute.
                Threshold = quota / 2 * 60,
                ComparisonOperator = ComparisonOperator.GREATER_THAN_THRESHOLD,
                EvaluationPeriods = 3,
                DatapointsToAlarm = 2,
                TreatMissingData = TreatMissingData.NOT_BREACHING,
            });
            alarm.AddAlarmAction(new SnsAction(Alarms));
            alarm.AddOkAction(new SnsAction(Alarms));
        }

        // What the workflow that blocks or clears an account runs as.
        var github = $"arn:{Aws.PARTITION}:iam::{Aws.ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com";
        var stackArn = $"arn:{Aws.PARTITION}:cloudformation:{Aws.REGION}:{Aws.ACCOUNT_ID}:stack/{stack.StackName}/*";
        BlockRole = new Role(this, "BlockRole", new RoleProps
        {
            RoleName = settings.Staged("chord-account-relay-block"),
            Description = "Chord account: blocks an account from the relay, or clears the block",
            AssumedBy = GitHub(github, settings),
            MaxSessionDuration = Duration.Hours(1),
        });
        Allow(BlockRole, new[] { "cloudformation:DescribeStacks" }, new[] { stackArn });
        Allow(BlockRole, new[] { "dynamodb:UpdateItem" }, new[] { storage.AccountTable.TableArn },
            Attributes("ACCOUNT#*", BlockAttributes));
        Allow(BlockRole, new[] { "dynamodb:Query" }, new[] { storage.AccountTable.TableArn },
            Attributes("ACCOUNT#*", new[] { "pk", "sk" }));
        Allow(BlockRole, new[] { "iot:DeleteConnection" }, new[] { $"{iotArn}:client/*" });

        if (settings.IsProduction && settings.OwnRelay)
        {
            // The production probe verifies installation without issuer or account access.
            ProbeRole = new Role(this, "ProbeRole", new RoleProps
            {
                RoleName = settings.Staged("chord-account-relay-probe"),
                AssumedBy = GitHub(github, settings),
            });
            Allow(ProbeRole, new[] { "cloudformation:DescribeStacks" }, new[] { stackArn });
        }
        else if (settings.RelayProbe)
        {
            ProbeRole = new Role(this, "ProbeRole", new RoleProps
            {
                RoleName = settings.Staged("chord-account-relay-probe"),
                Description = "Chord account: the relay probe of a stage other than production",
                AssumedBy = GitHub(github, settings),
                MaxSessionDuration = Duration.Hours(1),
            });
            Allow(ProbeRole, new[] { "cloudformation:DescribeStacks" }, new[] { stackArn });
            if (settings.OwnRelay)
            {
                Allow(ProbeRole, new[] { "dynamodb:GetItem" }, new[] { storage.AccountTable.TableArn },
                    Attributes("RELAY", new[] { "pk", "sk", "destination", "enrolment" }));
            }
            Allow(ProbeRole, new[] { "kms:Sign" }, new[] { storage.SigningKey.KeyArn },
                new Dictionary<string, object>
                {
                    ["StringEquals"] = new Dictionary<string, object>
                    {
                        ["kms:SigningAlgorithm"] = "RSASSA_PKCS1_V1_5_SHA_256",
                    },
                });
            Allow(ProbeRole,
                new[] { "dynamodb:DeleteItem", "dynamodb:PutItem", "dynamodb:UpdateItem" },
                new[] { storage.AccountTable.TableArn },
                new Dictionary<string, object>
                {
                    ["ForAllValues:StringEquals"] = new Dictionary<string, object>
                    {
                        ["dynamodb:LeadingKeys"] = new[]
                        {
                            $"ACCOUNT#{Settings.RelayProbeAccount}", $"ACCOUNT#{Settings.RelayProbeOffAccount}",
                        },
                    },
                    ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
                });
        }
    }

    /// <summary>The attributes the authorizer reads: the keys, and of META, REVOKED and DEVICE what it checks.</summary>
    public static readonly string[] AuthorizerAttributes = { "pk", "sk", "relay_blocked", "signed_out_at", "ttl" };

    /// <summary>The attributes the block workflow writes: the keys and the block.</summary>
    public static readonly string[] BlockAttributes = { "pk", "sk", "relay_blocked" };

    public static void AllowTickets(ServiceFunction function, Settings settings)
    {
        if (!settings.RelayTickets)
        {
            return;
        }

        var parameter = $"/chord-account/{settings.Stage}/relay/ticket";
        function.Function.AddEnvironment("CHORD_RELAY_TICKET_PARAMETER", parameter);
        function.Function.AddEnvironment("CHORD_RELAY_REQUIRE_TICKETS", settings.RequireRelayTickets ? "true" : "false");
        function.Allow(new[] { "ssm:GetParameter" },
            new[] { $"arn:{Aws.PARTITION}:ssm:{Aws.REGION}:{Aws.ACCOUNT_ID}:parameter{parameter}" });
    }

    public Topic Alarms { get; }

    public ServiceFunction Authorizer { get; }

    /// <summary>The settings the API and the sweep are given, besides the data endpoint.</summary>
    public Dictionary<string, string> Environment { get; }

    /// <summary>The AWS account's IoT data endpoint, a host name.</summary>
    public string DataEndpoint { get; }

    public Role BlockRole { get; }

    public Role? ProbeRole { get; }

    /// <summary>Lets the API end a removed device's connection: <c>DeleteConnection</c> on any client, and no more.</summary>
    public static void AllowEndingConnections(ServiceFunction function) =>
        function.Allow(
            new[] { "iot:DeleteConnection" },
            new[] { $"arn:{Aws.PARTITION}:iot:{Aws.REGION}:{Aws.ACCOUNT_ID}:client/*" });

    /// <summary>
    /// Lets the API tell a device that a message waits for it, and all of them that the feed has moved on: a publish to
    /// the topics that carry the service's own frames, which no device may publish to, and no more.
    /// </summary>
    public static void AllowHints(ServiceFunction function) =>
        function.Allow(
            new[] { "iot:Publish" },
            new[] { $"arn:{Aws.PARTITION}:iot:{Aws.REGION}:{Aws.ACCOUNT_ID}:topic/chord/v1/*/*/server" });

    /// <summary>GitHub's OIDC provider in the stack's account, as the workflows' roles trust it.</summary>
    public static WebIdentityPrincipal GitHub(Settings settings) =>
        GitHub($"arn:{Aws.PARTITION}:iam::{Aws.ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com", settings);

    private static WebIdentityPrincipal GitHub(string provider, Settings settings) =>
        new(provider, new Dictionary<string, object>
        {
            ["StringEquals"] = new Dictionary<string, object>
            {
                ["token.actions.githubusercontent.com:aud"] = "sts.amazonaws.com",
                ["token.actions.githubusercontent.com:sub"] =
                    $"{settings.GitHubSubject}:environment:{settings.GitHubEnvironment}",
            },
        });

    public void AllowSwitchReads(ServiceFunction api, Storage storage, Settings settings)
    {
        AllowSwitchRead(api, storage, settings);
        AllowSwitchRead(Authorizer, storage, settings);
    }

    private static void AllowSwitchRead(ServiceFunction reader, Storage storage, Settings settings)
    {
        reader.Function.AddEnvironment("CHORD_RELAY_OWN_HOST", $"link-1.{settings.Domain}");
        if (settings.IsProduction)
        {
            reader.Function.AddEnvironment("CHORD_RELAY_FIRST_TICKET_VERSION", settings.FirstTicketVersion);
        }
        reader.Allow(new[] { "dynamodb:GetItem" }, new[] { storage.AccountTable.TableArn },
            Attributes("RELAY", new[] { "pk", "sk", "destination", "revision", "enrolment" }));
    }

    internal static Dictionary<string, object> Attributes(string leadingKeys, string[] attributes) => new()
    {
        ["ForAllValues:StringLike"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = new[] { leadingKeys } },
        ["ForAllValues:StringEquals"] = new Dictionary<string, object> { ["dynamodb:Attributes"] = attributes },
        ["Null"] = new Dictionary<string, object>
        {
            ["dynamodb:LeadingKeys"] = "false",
            ["dynamodb:Attributes"] = "false",
        },
    };

    private static void Allow(Role role, string[] actions, string[] resources,
        Dictionary<string, object>? conditions = null) =>
        role.AddToPolicy(new PolicyStatement(new PolicyStatementProps
        {
            Actions = actions,
            Resources = resources,
            Conditions = conditions,
        }));

    /// <summary>A topic that notifies the operators of the stack's alarms.</summary>
    public static Topic AlarmTopic(Construct scope, string id, Settings settings, string name)
    {
        var topic = Operators(scope, id, settings, name);
        // The topic's policy holds only what is written here, so CloudWatch is let publish for the stack's alarms.
        topic.AddToResourcePolicy(new PolicyStatement(new PolicyStatementProps
        {
            Principals = new IPrincipal[] { new ServicePrincipal("cloudwatch.amazonaws.com") },
            Actions = new[] { "sns:Publish" },
            Resources = new[] { topic.TopicArn },
            Conditions = new Dictionary<string, object>
            {
                ["StringEquals"] = new Dictionary<string, object> { ["aws:SourceAccount"] = Aws.ACCOUNT_ID },
                ["ArnLike"] = new Dictionary<string, object>
                {
                    ["aws:SourceArn"] = $"arn:{Aws.PARTITION}:cloudwatch:{Aws.REGION}:{Aws.ACCOUNT_ID}:alarm:*",
                },
            },
        }));
        return topic;
    }

    /// <summary>A topic that notifies the operators, at the address the deployment names when it names one.</summary>
    public static Topic Operators(Construct scope, string id, Settings settings, string name)
    {
        var topic = new Topic(scope, id, new TopicProps { DisplayName = name, EnforceSSL = true });
        if (id == "BudgetTopic" && settings.AlarmEmail is { } email)
        {
            if (settings.IsProduction)
            {
                topic.AddSubscription(new EmailSubscription(email));
            }
            else
            {
                // A fixed subscription identity for the stage, independent of any pending budget subscription.
                _ = new CfnSubscription(scope, "StageAlarmEmail", new CfnSubscriptionProps
                {
                    TopicArn = topic.TopicArn, Protocol = "email", Endpoint = email,
                });
            }
        }

        return topic;
    }

    /// <summary>
    /// The budget on AWS IoT and the tagged relay check's cost for the AWS account, which notifies the operators when the month's actual cost
    /// passes 80% of the amount and when its forecast passes all of it. AWS Budgets is in us-east-1 alone, so the
    /// edge stack holds it, with a topic of its own.
    /// </summary>
    public static Topic Budget(Construct scope, Settings settings)
    {
        var topic = BudgetTopic(scope, "RelayBudgetInput", settings, "Chord account: the relay's budget");
        _ = new CfnBudget(scope, "RelayBudget", new CfnBudgetProps
        {
            Budget = new CfnBudget.BudgetDataProperty
            {
                // Changing subscribers replaces the budget, so its name must change with them.
                BudgetName = settings.Staged("chord-relay-mail"),
                BudgetType = "COST",
                TimeUnit = "MONTHLY",
                BudgetLimit = new CfnBudget.SpendProperty { Amount = settings.RelayBudget, Unit = "USD" },
                CostFilters = settings.OwnRelay ? null : new Dictionary<string, object> { ["Service"] = new[] { "AWS IoT" } },
                Metrics = settings.OwnRelay ? new[] { "UnblendedCost" } : null,
                FilterExpression = settings.OwnRelay ? new CfnBudget.ExpressionProperty
                {
                    Or = new[]
                    {
                        new CfnBudget.ExpressionProperty
                        {
                            Dimensions = new CfnBudget.ExpressionDimensionValuesProperty
                            {
                                Key = "SERVICE", Values = new[] { "AWS IoT", "Amazon Lightsail" },
                            },
                        },
                        new CfnBudget.ExpressionProperty
                        {
                            Tags = new CfnBudget.TagValuesProperty
                            {
                                Key = Notifications.CostTagKey, Values = new[] { "relay-check" },
                            },
                        },
                    },
                } : null,
            },
            NotificationsWithSubscribers = new[]
            {
                BudgetNotification("ACTUAL", 80, topic),
                BudgetNotification("FORECASTED", 100, topic),
            },
        });
        return topic;
    }

    /// <summary>A topic that notifies the operators, which AWS Budgets may publish to for the stack's account.</summary>
    public static Topic BudgetTopic(Construct scope, string id, Settings settings, string name)
    {
        var topic = Operators(scope, id, settings, name);
        topic.AddToResourcePolicy(new PolicyStatement(new PolicyStatementProps
        {
            Principals = new IPrincipal[] { new ServicePrincipal("budgets.amazonaws.com") },
            Actions = new[] { "sns:Publish" },
            Resources = new[] { topic.TopicArn },
            Conditions = new Dictionary<string, object>
            {
                ["StringEquals"] = new Dictionary<string, object> { ["aws:SourceAccount"] = Aws.ACCOUNT_ID },
            },
        }));
        return topic;
    }

    public static CfnBudget.NotificationWithSubscribersProperty BudgetNotification(
        string type, int percent, Topic topic) => new()
    {
        Notification = new CfnBudget.NotificationProperty
        {
            NotificationType = type,
            ComparisonOperator = "GREATER_THAN",
            Threshold = percent,
            ThresholdType = "PERCENTAGE",
        },
        Subscribers = new[]
        {
            new CfnBudget.SubscriberProperty { SubscriptionType = "SNS", Address = topic.TopicArn },
        },
    };
}

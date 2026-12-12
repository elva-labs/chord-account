using Amazon.CDK;
using Amazon.CDK.AWS.CertificateManager;
using Amazon.CDK.AWS.DynamoDB;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.IoT;
using Amazon.CDK.AWS.Lambda;
using Amazon.CDK.AWS.Route53;
using Amazon.CDK.CustomResources;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>
/// Throwaway: the relay spike. IoT Core with a custom authorizer that checks the stage's access tokens, a custom
/// domain for it, a probe that removes connections and made-up devices, and a table of made-up accounts the bench
/// signs its own test tokens for. Synthesised only for a stage other than production, with <c>relaySpike</c> on.
/// </summary>
internal sealed class RelaySpikeStack : Stack
{
    public RelaySpikeStack(Construct scope, string id, Settings settings, MainStack main, IStackProps props)
        : base(scope, id, props)
    {
        var accountTable = main.AccountTable;
        var spikeTable = new Table(this, "SpikeTable", new TableProps
        {
            PartitionKey = new Amazon.CDK.AWS.DynamoDB.Attribute { Name = "pk", Type = AttributeType.STRING },
            SortKey = new Amazon.CDK.AWS.DynamoDB.Attribute { Name = "sk", Type = AttributeType.STRING },
            BillingMode = BillingMode.PAY_PER_REQUEST,
            TimeToLiveAttribute = "ttl",
            RemovalPolicy = RemovalPolicy.DESTROY,
        });

        var endpoint = new AwsCustomResource(this, "Endpoint", new AwsCustomResourceProps
        {
            OnUpdate = new AwsSdkCall
            {
                Service = "Iot",
                Action = "describeEndpoint",
                Parameters = new Dictionary<string, object> { ["endpointType"] = "iot:Data-ATS" },
                PhysicalResourceId = PhysicalResourceId.Of("ats-endpoint"),
            },
            Policy = AwsCustomResourcePolicy.FromSdkCalls(new SdkCallsPolicyOptions
            {
                Resources = AwsCustomResourcePolicy.ANY_RESOURCE,
            }),
            InstallLatestAwsSdk = false,
        }).GetResponseField("endpointAddress");

        var authorizers = new Dictionary<int, CfnAuthorizer>();
        foreach (var memory in new[] { 128, 256 })
        {
            var function = new ServiceFunction(this, $"Authorizer{memory}", new ServiceFunctionProps(
                $"Chord relay spike: the IoT authorizer, {memory} MB",
                CodePath(settings, "authorizer"),
                MemorySize: memory,
                Timeout: Duration.Seconds(5),
                ReservedConcurrency: null,
                new Dictionary<string, string>
                {
                    ["CHORD_ISSUER"] = $"https://{settings.Domain}/",
                    ["CHORD_ACCOUNT_TABLE"] = accountTable.TableName,
                    ["CHORD_SPIKE_TABLE"] = spikeTable.TableName,
                    ["CHORD_SPIKE_TEST_KEYS"] = settings.RelaySpikeTestKeys,
                    ["CHORD_SPIKE_REFRESH_AFTER"] = "300",
                    ["CHORD_AWS_ACCOUNT"] = Aws.ACCOUNT_ID,
                }));
            function.Allow(
                new[] { "dynamodb:GetItem" },
                new[] { accountTable.TableArn },
                new Dictionary<string, object>
                {
                    ["ForAllValues:StringLike"] = new Dictionary<string, object>
                    {
                        ["dynamodb:LeadingKeys"] = new[] { "ACCOUNT#*" },
                    },
                    ["Null"] = new Dictionary<string, object> { ["dynamodb:LeadingKeys"] = "false" },
                });
            function.Allow(new[] { "dynamodb:GetItem" }, new[] { spikeTable.TableArn });

            var authorizer = new CfnAuthorizer(this, $"IotAuthorizer{memory}", new CfnAuthorizerProps
            {
                AuthorizerName = $"chord-relay-spike-{memory}-{settings.Stage}",
                AuthorizerFunctionArn = function.Function.FunctionArn,
                SigningDisabled = true,
                Status = "ACTIVE",
            });
            _ = new CfnPermission(this, $"IotInvokes{memory}", new CfnPermissionProps
            {
                Action = "lambda:InvokeFunction",
                FunctionName = function.Function.FunctionName,
                Principal = "iot.amazonaws.com",
                SourceArn = authorizer.AttrArn,
            });
            authorizers[memory] = authorizer;
        }

        var zone = settings.Zone(this);
        var relayDomain = $"relay.{settings.Domain}";
        var certificate = new Certificate(this, "Certificate", new CertificateProps
        {
            DomainName = relayDomain,
            Validation = CertificateValidation.FromDns(zone),
        });
        var domain = new CfnDomainConfiguration(this, "Domain", new CfnDomainConfigurationProps
        {
            DomainConfigurationName = $"chord-relay-spike-{settings.Stage}",
            DomainName = relayDomain,
            ServiceType = "DATA",
            DomainConfigurationStatus = "ENABLED",
            ServerCertificateArns = new[] { certificate.CertificateArn },
            AuthorizerConfig = new CfnDomainConfiguration.AuthorizerConfigProperty
            {
                DefaultAuthorizerName = authorizers[128].AuthorizerName,
                AllowAuthorizerOverride = false,
            },
            TlsConfig = new CfnDomainConfiguration.TlsConfigProperty
            {
                SecurityPolicy = "IoTSecurityPolicy_TLS13_1_3_2022_10",
            },
        });
        domain.Node.AddDependency(authorizers[128]);
        _ = new CnameRecord(this, "RelayRecord", new CnameRecordProps
        {
            Zone = zone,
            RecordName = relayDomain,
            DomainName = endpoint,
            Ttl = Duration.Minutes(5),
        });

        var probe = new ServiceFunction(this, "Probe", new ServiceFunctionProps(
            "Chord relay spike: the probe",
            CodePath(settings, "probe"),
            MemorySize: 128,
            Timeout: Duration.Seconds(30),
            ReservedConcurrency: null,
            new Dictionary<string, string>
            {
                ["CHORD_SPIKE_TABLE"] = spikeTable.TableName,
                ["CHORD_IOT_ENDPOINT"] = endpoint,
            }));
        probe.Allow(
            new[] { "iot:DeleteConnection" },
            new[] { $"arn:{Aws.PARTITION}:iot:{Aws.REGION}:{Aws.ACCOUNT_ID}:client/*" });
        probe.Allow(
            new[] { "iot:Publish" },
            new[] { $"arn:{Aws.PARTITION}:iot:{Aws.REGION}:{Aws.ACCOUNT_ID}:topic/spike/result/*" });
        probe.Allow(new[] { "dynamodb:PutItem", "dynamodb:DeleteItem" }, new[] { spikeTable.TableArn });

        var rule = new CfnTopicRule(this, "ProbeRule", new CfnTopicRuleProps
        {
            TopicRulePayload = new CfnTopicRule.TopicRulePayloadProperty
            {
                Sql = "SELECT *, topic(3) AS from_account, topic(4) AS from_device, timestamp() AS rule_ms "
                    + "FROM 'spike/probe/+/+'",
                AwsIotSqlVersion = "2016-03-23",
                RuleDisabled = false,
                Actions = new[]
                {
                    new CfnTopicRule.ActionProperty
                    {
                        Lambda = new CfnTopicRule.LambdaActionProperty { FunctionArn = probe.Function.FunctionArn },
                    },
                },
            },
        });
        _ = new CfnPermission(this, "RuleInvokesProbe", new CfnPermissionProps
        {
            Action = "lambda:InvokeFunction",
            FunctionName = probe.Function.FunctionName,
            Principal = "iot.amazonaws.com",
            SourceArn = rule.AttrArn,
        });

        // Seeds the made-up accounts on every deploy.
        var seed = new AwsSdkCall
        {
            Service = "Lambda",
            Action = "invoke",
            Parameters = new Dictionary<string, object>
            {
                ["FunctionName"] = probe.Function.FunctionName,
                ["Payload"] = """{"action":"seed"}""",
            },
            PhysicalResourceId = PhysicalResourceId.Of(DateTime.UtcNow.ToString("O")),
        };
        _ = new AwsCustomResource(this, "Seed", new AwsCustomResourceProps
        {
            OnCreate = seed,
            OnUpdate = seed,
            Policy = AwsCustomResourcePolicy.FromStatements(new[]
            {
                new PolicyStatement(new PolicyStatementProps
                {
                    Actions = new[] { "lambda:InvokeFunction" },
                    Resources = new[] { probe.Function.FunctionArn },
                }),
            }),
            InstallLatestAwsSdk = false,
        });

        _ = new CfnOutput(this, "AtsEndpoint", new CfnOutputProps { Value = endpoint });
        _ = new CfnOutput(this, "RelayDomain", new CfnOutputProps { Value = relayDomain });
    }

    private static string CodePath(Settings settings, string name) =>
        settings.IsPlaceholder ? "placeholder" : $"../out/relay-spike/{name}";
}

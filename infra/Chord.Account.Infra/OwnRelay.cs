using Amazon.CDK;
using Amazon.CDK.AWS.IAM;
using CertificateManager = Amazon.CDK.AWS.CertificateManager;
using Amazon.CDK.AWS.Lightsail;
using Amazon.CDK.AWS.Route53;
using Constructs;

namespace Chord.Account.Infra;

internal sealed class OwnRelay : Construct
{
    public string Instance { get; }
    public string InstanceArn { get; }

    public OwnRelay(Construct scope, Settings settings, IHostedZone zone, Amazon.CDK.AWS.Lambda.Function check, Amazon.CDK.AWS.SNS.Topic topic) : base(scope, "Own")
    {
        // CloudFormation retains this parameter between deployments. Changing it replaces only the machine.
        var generation = new CfnParameter(Stack.Of(this), "RelayGeneration", new CfnParameterProps
        {
            Type = "String", Default = "1", AllowedPattern = "[0-9]{1,20}",
        });
        var host = $"link-1.{settings.Domain}";
        var certificate = new CertificateManager.CfnCertificate(this, "Certificate", new CertificateManager.CfnCertificateProps
        {
            DomainName = host,
            CertificateExport = "ENABLED",
            ValidationMethod = "DNS",
            DomainValidationOptions = new[] { new CertificateManager.CfnCertificate.DomainValidationOptionProperty
            {
                DomainName = host, HostedZoneId = zone.HostedZoneId,
            } },
        });
        _ = new CfnOutput(Stack.Of(this), "RelayCertificateArn", new CfnOutputProps { Value = certificate.Ref });
        var server = new CfnInstance(this, "Server", new CfnInstanceProps
        {
            InstanceName = $"{settings.RelayName}-{generation.ValueAsString}",
            AvailabilityZone = $"{Settings.MainRegion}a",
            BundleId = "micro_3_0",
            BlueprintId = "ubuntu_24_04",
            UserData = File.ReadAllText("../ops/host/setup.sh"),
            Networking = new CfnInstance.NetworkingProperty
            {
                Ports = new[] { 443, 8443 }.Select(port => new CfnInstance.PortProperty
                {
                    Protocol = "tcp", FromPort = port, ToPort = port, Cidrs = new[] { "0.0.0.0/0" },
                    Ipv6Cidrs = Array.Empty<string>(),
                }).ToArray(),
            },
        });
        Instance = server.Ref;
        InstanceArn = server.AttrInstanceArn;
        var release = new Role(this, "Release", new RoleProps
        {
            RoleName = settings.Staged("chord-account-relay-release"), AssumedBy = Relay.GitHub(settings),
        });
        void Grant(string actions, params string[] resources) =>
            release.AddToPolicy(new PolicyStatement(new PolicyStatementProps
            {
                Actions = actions.Split(' '), Resources = resources,
            }));
        var region = $"arn:{Aws.PARTITION}";
        var account = $"{Aws.REGION}:{Aws.ACCOUNT_ID}";
        var parameter = $"{region}:ssm:{account}:parameter/chord-account/{settings.Stage}/relay";
        Grant("ssm:GetParameter ssm:PutParameter", $"{parameter}/check", $"{parameter}/command", $"{parameter}/ticket");
        if (settings.Stage == "dev")
        {
            Grant("ssm:GetParameter ssm:PutParameter", $"{parameter}/stats");
        }
        Grant("sns:ListSubscriptionsByTopic", topic.TopicArn);
        if (settings.IsProduction)
        {
            Grant("sns:ListSubscriptionsByTopic", settings.CentralTopic);
        }
        _ = new CfnOutput(Stack.Of(this), "MailForwarder", new CfnOutputProps { Value = AlarmDelivery.Arn(settings) });
        _ = new CfnOutput(Stack.Of(this), "RelayAlarmTopic", new CfnOutputProps { Value = topic.TopicArn });
        Grant("ssm:PutParameter", $"{parameter}/ssh-until");
        Grant("lambda:GetFunctionUrlConfig", check.FunctionArn);
        _ = new CfnOutput(Stack.Of(this), "RelayCheckName", new CfnOutputProps { Value = check.FunctionName });
        Grant("acm:ExportCertificate", certificate.Ref);
        Grant("lightsail:GetInstanceAccessDetails lightsail:PutInstancePublicPorts", InstanceArn);
        Grant("lightsail:GetInstance lightsail:GetInstancePortStates", "*");
        Grant("cloudformation:DescribeStacks", $"{region}:cloudformation:{account}:stack/{settings.MainStackName}/*");
        var address = new CfnStaticIp(this, "Address", new CfnStaticIpProps
        {
            StaticIpName = settings.RelayName,
            AttachedTo = server.Ref,
        });
        _ = new ARecord(this, "Link", new ARecordProps
        {
            Zone = zone, RecordName = host,
            Target = RecordTarget.FromIpAddresses(address.AttrIpAddress),
            Ttl = Duration.Minutes(1),
        });
        _ = new CfnOutput(Stack.Of(this), "RelayInstance", new CfnOutputProps { Value = server.Ref });
    }
}

using Amazon.CDK;
using CertificateManager = Amazon.CDK.AWS.CertificateManager;
using Amazon.CDK.AWS.Lightsail;
using Amazon.CDK.AWS.Route53;
using Constructs;

namespace Chord.Account.Infra;

internal sealed class OwnRelay : Construct
{
    public string Instance { get; }

    public OwnRelay(Construct scope, Settings settings, IHostedZone zone) : base(scope, "Own")
    {
        if (settings.Stage != "dev")
        {
            throw new InvalidOperationException("The own relay is for dev only.");
        }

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

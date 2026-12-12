using Amazon.CDK;
using Amazon.CDK.AWS.CertificateManager;
using Amazon.CDK.AWS.WAFv2;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>
/// The certificate and the web ACL, which CloudFront takes from us-east-1 only, and the relay's budget, which AWS
/// Budgets keeps there.
/// </summary>
internal sealed class EdgeStack : Stack
{
    public EdgeStack(Construct scope, string id, Settings settings, IStackProps props)
        : base(scope, id, props)
    {
        Certificate = new Certificate(this, "Certificate", new CertificateProps
        {
            DomainName = settings.Domain,
            Validation = CertificateValidation.FromDns(settings.Zone(this)),
        });

        var acl = new CfnWebACL(this, "WebAcl", new CfnWebACLProps
        {
            Scope = "CLOUDFRONT",
            DefaultAction = new CfnWebACL.DefaultActionProperty { Allow = new CfnWebACL.AllowActionProperty() },
            // Sampled requests hold the caller's IP address, which nothing here keeps.
            VisibilityConfig = Visibility(settings.Staged("chord-account")),
            Rules = new object[]
            {
                // A machine's sign-in makes four of these: the code, the code typed, the return from GitHub, the answer.
                RateLimit(settings, "machine", priority: 0, limit: 10, "/connect/device", "/connect/verify"),
                RateLimit(settings, "sign-in", priority: 1, limit: 100, "/connect/", "/auth/"),
                RateLimit(settings, "api", priority: 2, limit: 1500, "/v1/"),
            },
        });
        WebAclArn = acl.AttrArn;

        Relay.Budget(this, settings);
    }

    public ICertificate Certificate { get; }

    public string WebAclArn { get; }

    private static CfnWebACL.VisibilityConfigProperty Visibility(string metric) => new()
    {
        CloudWatchMetricsEnabled = true,
        MetricName = metric,
        SampledRequestsEnabled = false,
    };

    /// <summary>A limit per IP address in five minutes on the paths that start with one of the prefixes.</summary>
    private static CfnWebACL.RuleProperty RateLimit(Settings settings, string name, int priority, int limit, params string[] prefixes)
    {
        var matches = prefixes.Select(StartsWith).ToArray();

        return new CfnWebACL.RuleProperty
        {
            Name = name,
            Priority = priority,
            Statement = new CfnWebACL.StatementProperty
            {
                RateBasedStatement = new CfnWebACL.RateBasedStatementProperty
                {
                    AggregateKeyType = "IP",
                    EvaluationWindowSec = 300,
                    Limit = limit,
                    ScopeDownStatement = matches.Length == 1
                        ? matches[0]
                        : new CfnWebACL.StatementProperty
                        {
                            OrStatement = new CfnWebACL.OrStatementProperty { Statements = matches },
                        },
                },
            },
            Action = new CfnWebACL.RuleActionProperty
            {
                Block = new CfnWebACL.BlockActionProperty
                {
                    CustomResponse = new CfnWebACL.CustomResponseProperty { ResponseCode = 429 },
                },
            },
            VisibilityConfig = Visibility($"{settings.Staged("chord-account")}-{name}"),
        };
    }

    private static CfnWebACL.StatementProperty StartsWith(string prefix) => new()
    {
        ByteMatchStatement = new CfnWebACL.ByteMatchStatementProperty
        {
            FieldToMatch = new CfnWebACL.FieldToMatchProperty { UriPath = new Dictionary<string, object>() },
            PositionalConstraint = "STARTS_WITH",
            SearchString = prefix,
            TextTransformations = new object[]
            {
                new CfnWebACL.TextTransformationProperty { Priority = 0, Type = "URL_DECODE" },
                new CfnWebACL.TextTransformationProperty { Priority = 1, Type = "NORMALIZE_PATH" },
                // The issuer matches its paths in any case, so the limits do too.
                new CfnWebACL.TextTransformationProperty { Priority = 2, Type = "LOWERCASE" },
            },
        },
    };
}

using Amazon.CDK;
using Amazon.CDK.AWS.CertificateManager;
using Amazon.CDK.AWS.WAFv2;
using Constructs;

namespace Chord.Account.Infra;

/// <summary>
/// The certificate and the web ACL, which CloudFront takes from us-east-1 only, and the budgets of the relay and of
/// notifications, which AWS Budgets keeps there.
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
                RateLimit(settings, "machine", priority: 0, limit: 10, StartsWith("/connect/device"), StartsWith("/connect/verify")),
                RateLimit(settings, "sign-in", priority: 1, limit: 100, StartsWith("/connect/"), StartsWith("/auth/")),
                // A phone that waits for its desktop polls 150 times in five minutes.
                RateLimit(settings, "phone", priority: 2, limit: 600, Matches(OpenPaths)),
                RateLimit(settings, "api", priority: 3, limit: 1500, StartsWith("/v1/")),
            },
        });
        WebAclArn = acl.AttrArn;

        Mail = new AlarmDelivery(this, settings, Relay.Budget(this, settings), Notifications.Budget(this, settings));
    }

    /// <summary>
    /// The sync API's paths that take no token. The id is any text, since one that decodes to more than a segment
    /// reaches the same route. The listing of messages, which takes a token, shares the path of their deposit.
    /// </summary>
    internal const string OpenPaths = "^/v1/(phone-pairings/.+/(offer|join|poll|finish)|device-tickets|messages(/.+/take-back)?)$";

    public AlarmDelivery Mail { get; }

    public ICertificate Certificate { get; }

    public string WebAclArn { get; }

    private static CfnWebACL.VisibilityConfigProperty Visibility(string metric) => new()
    {
        CloudWatchMetricsEnabled = true,
        MetricName = metric,
        SampledRequestsEnabled = false,
    };

    /// <summary>A limit per IP address in five minutes on the paths that match one of the statements.</summary>
    private static CfnWebACL.RuleProperty RateLimit(Settings settings, string name, int priority, int limit, params CfnWebACL.StatementProperty[] matches)
    {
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
            TextTransformations = Transformations(),
        },
    };

    private static CfnWebACL.StatementProperty Matches(string expression) => new()
    {
        RegexMatchStatement = new CfnWebACL.RegexMatchStatementProperty
        {
            FieldToMatch = new CfnWebACL.FieldToMatchProperty { UriPath = new Dictionary<string, object>() },
            RegexString = expression,
            TextTransformations = Transformations(),
        },
    };

    private static object[] Transformations() => new object[]
    {
        new CfnWebACL.TextTransformationProperty { Priority = 0, Type = "URL_DECODE" },
        new CfnWebACL.TextTransformationProperty { Priority = 1, Type = "NORMALIZE_PATH" },
        // The issuer matches its paths in any case, so the limits do too.
        new CfnWebACL.TextTransformationProperty { Priority = 2, Type = "LOWERCASE" },
    };
}

using Amazon.CDK;
using Amazon.CDK.AWS.Apigatewayv2;
using Amazon.CDK.AWS.CloudFront;
using Amazon.CDK.AWS.CloudFront.Origins;
using Amazon.CDK.AWS.Route53;
using Amazon.CDK.AWS.Route53.Targets;
using Amazon.CDK.AWS.S3;
using Amazon.CDK.AWS.S3.Deployment;
using Constructs;
using CloudFrontFunction = Amazon.CDK.AWS.CloudFront.Function;
using CloudFrontFunctionProps = Amazon.CDK.AWS.CloudFront.FunctionProps;

namespace Chord.Account.Infra;

/// <summary>The one domain: CloudFront in front of both HTTP APIs and the pages, and the records for it.</summary>
internal sealed class Web : Construct
{
    private const string PagesDirectory = "../pages";

    /// <summary>
    /// No script and nothing from elsewhere. A browser may hold a redirect that follows a form post to
    /// <c>form-action</c> too, and the sign-in forms are redirected to the issuer on this origin, to GitHub and to
    /// Chord's loopback listener on any port.
    /// </summary>
    private const string PagesContentSecurityPolicy =
        "default-src 'none'; style-src 'self'; img-src 'self'; "
        + "form-action 'self' https://github.com http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'";

    /// <summary>The icon styles itself inline, and is the one file allowed to.</summary>
    private const string IconContentSecurityPolicy =
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'";

    public Web(Construct scope, string id, WebProps props)
        : base(scope, id)
    {
        var pages = new Bucket(this, "Pages", new BucketProps
        {
            BlockPublicAccess = BlockPublicAccess.BLOCK_ALL,
            Encryption = BucketEncryption.S3_MANAGED,
            EnforceSSL = true,
            // Every deploy fills it from the repository.
            RemovalPolicy = RemovalPolicy.DESTROY,
            AutoDeleteObjects = true,
        });
        var pagesOrigin = S3BucketOrigin.WithOriginAccessControl(pages);
        var (pageRequest, pageResponse) = PageFunctions();

        var function = (HttpApi api) => (IBehaviorOptions)new BehaviorOptions
        {
            Origin = new HttpOrigin(
                $"{api.ApiId}.execute-api.{Stack.Of(this).Region}.{Stack.Of(this).UrlSuffix}",
                new HttpOriginProps
                {
                    ProtocolPolicy = OriginProtocolPolicy.HTTPS_ONLY,
                    CustomHeaders = new Dictionary<string, string>
                    {
                        [MainStack.OriginSecretHeader] = props.OriginSecret,
                    },
                }),
            AllowedMethods = AllowedMethods.ALLOW_ALL,
            CachePolicy = CachePolicy.CACHING_DISABLED,
            Compress = false,
            // API Gateway answers only to its own host name.
            OriginRequestPolicy = OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
            ViewerProtocolPolicy = ViewerProtocolPolicy.HTTPS_ONLY,
            ResponseHeadersPolicy = ResponseHeadersPolicy.SECURITY_HEADERS,
        };

        // No access log: it would keep IP addresses. No custom error responses: they apply to every behaviour,
        // and the APIs' own error answers have to arrive as they are.
        var distribution = new Distribution(this, "Distribution", new DistributionProps
        {
            Comment = "Chord account",
            DomainNames = new[] { props.Domain },
            Certificate = props.Edge.Certificate,
            WebAclId = props.Edge.WebAclArn,
            MinimumProtocolVersion = SecurityPolicyProtocol.TLS_V1_2_2021,
            HttpVersion = HttpVersion.HTTP2_AND_3,
            DefaultBehavior = new BehaviorOptions
            {
                Origin = pagesOrigin,
                ViewerProtocolPolicy = ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                ResponseHeadersPolicy = PageHeaders("PagesHeaders", PagesContentSecurityPolicy),
                FunctionAssociations = new IFunctionAssociation[]
                {
                    new FunctionAssociation { Function = pageRequest, EventType = FunctionEventType.VIEWER_REQUEST },
                    new FunctionAssociation { Function = pageResponse, EventType = FunctionEventType.VIEWER_RESPONSE },
                },
            },
            AdditionalBehaviors = new Dictionary<string, IBehaviorOptions>
            {
                ["/connect/*"] = function(props.Issuer),
                ["/.well-known/*"] = function(props.Issuer),
                ["/auth/*"] = function(props.Issuer),
                ["/v1/*"] = function(props.Sync),
                ["/icon.svg"] = new BehaviorOptions
                {
                    Origin = pagesOrigin,
                    ViewerProtocolPolicy = ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                    ResponseHeadersPolicy = PageHeaders("IconHeaders", IconContentSecurityPolicy),
                },
            },
        });

        // The bucket is filled only once the resource that empties it on delete exists, so that a stack whose
        // creation fails can still delete the bucket as it rolls back.
        var content = new BucketDeployment(this, "PagesContent", new BucketDeploymentProps
        {
            Sources = new[] { Source.Asset(PagesDirectory) },
            DestinationBucket = pages,
            // Short enough that a deploy needs no invalidation.
            CacheControl = new[] { CacheControl.MaxAge(Duration.Minutes(5)) },
        });
        content.Node.AddDependency(pages.Node.FindChild("AutoDeleteObjectsCustomResource"));

        var target = RecordTarget.FromAlias(new CloudFrontTarget(distribution));
        var a = new ARecord(this, "Address", new ARecordProps
        {
            Zone = props.Zone,
            RecordName = $"{props.Domain}.",
            Target = target,
        });
        var aaaa = new AaaaRecord(this, "Address6", new AaaaRecordProps
        {
            Zone = props.Zone,
            RecordName = $"{props.Domain}.",
            Target = target,
        });
        Distribution = distribution;
        Serving = new IConstruct[] { distribution, a, aaaa };
    }

    public Distribution Distribution { get; }

    /// <summary>What has to exist for the domain to answer.</summary>
    public IConstruct[] Serving { get; }

    private ResponseHeadersPolicy PageHeaders(string id, string contentSecurityPolicy) =>
        new(this, id, new ResponseHeadersPolicyProps
        {
            SecurityHeadersBehavior = new ResponseSecurityHeadersBehavior
            {
                ContentSecurityPolicy = new ResponseHeadersContentSecurityPolicy
                {
                    ContentSecurityPolicy = contentSecurityPolicy,
                    Override = true,
                },
                ContentTypeOptions = new ResponseHeadersContentTypeOptions { Override = true },
                FrameOptions = new ResponseHeadersFrameOptions
                {
                    FrameOption = HeadersFrameOption.DENY,
                    Override = true,
                },
                ReferrerPolicy = new ResponseHeadersReferrerPolicy
                {
                    ReferrerPolicy = HeadersReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN,
                    Override = true,
                },
                StrictTransportSecurity = new ResponseHeadersStrictTransportSecurity
                {
                    AccessControlMaxAge = Duration.Days(365),
                    Override = true,
                },
            },
        });

    /// <summary>
    /// A page is referred to without its extension, and an unknown path gets <c>404.html</c> with the status 404.
    /// CloudFront runs no function on an origin's error and its custom error responses cover every behaviour, so
    /// the functions know the pages and never ask the bucket for one it lacks.
    /// </summary>
    private (CloudFrontFunction Request, CloudFrontFunction Response) PageFunctions()
    {
        var files = Directory.EnumerateFiles(PagesDirectory, "*", SearchOption.AllDirectories)
            .Select(file => "/" + Path.GetRelativePath(PagesDirectory, file).Replace(Path.DirectorySeparatorChar, '/'))
            .Order(StringComparer.Ordinal)
            .ToList();
        if (!files.Contains("/404.html"))
        {
            throw new InvalidOperationException("The pages need a 404.html.");
        }

        var known = System.Text.Json.JsonSerializer.Serialize(files.ToDictionary(file => file, _ => 1));
        var resolve = $$"""
            var files = {{known}};
            function resolve(uri) {
              if (uri.endsWith('/')) {
                uri += 'index.html';
              } else if (uri.lastIndexOf('.') < uri.lastIndexOf('/')) {
                uri += '.html';
              }
              return files[uri] ? uri : '/404.html';
            }

            """;

        return (
            NewFunction("PageRequest", resolve + """
                function handler(event) {
                  var request = event.request;
                  request.uri = resolve(request.uri);
                  return request;
                }
                """),
            NewFunction("PageResponse", resolve + """
                function handler(event) {
                  var response = event.response;
                  if (response.statusCode === 200 && resolve(event.request.uri) === '/404.html') {
                    response.statusCode = 404;
                    response.statusDescription = 'Not Found';
                  }
                  return response;
                }
                """));
    }

    private CloudFrontFunction NewFunction(string id, string code) =>
        new(this, id, new CloudFrontFunctionProps
        {
            Runtime = FunctionRuntime.JS_2_0,
            Code = FunctionCode.FromInline(code),
        });
}

internal sealed record WebProps(
    string Domain,
    IHostedZone Zone,
    EdgeStack Edge,
    HttpApi Issuer,
    HttpApi Sync,
    string OriginSecret);

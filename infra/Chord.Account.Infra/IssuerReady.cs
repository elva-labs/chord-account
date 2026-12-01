using Amazon.CDK;
using Amazon.CDK.AWS.IAM;
using Amazon.CDK.AWS.Lambda;
using Amazon.CDK.AWS.Logs;
using Constructs;
using IDistribution = Amazon.CDK.AWS.CloudFront.IDistribution;

namespace Chord.Account.Infra;

/// <summary>
/// A custom resource that completes once the issuer answers at its domain as API Gateway's JWT authorizer reads it:
/// the discovery document names the issuer and puts the key set under it, and the key set holds a key. API Gateway
/// fetches both when it creates or updates the authorizer and refuses the authorizer when they do not answer, so the
/// authorizer depends on this. It asks again whenever the issuer's URL or what serves the domain is replaced.
/// </summary>
internal sealed class IssuerReady : Construct
{
    /// <summary>The handler. It waits up to 12 minutes, inside the function's 15, and answers CloudFormation itself.</summary>
    private const string Code = """
        const WAIT_MS = 12 * 60 * 1000;
        const PAUSE_MS = 10 * 1000;

        class Wrong extends Error {}

        async function get(url) {
          const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(10 * 1000) });
          if (!response.ok) {
            throw new Error(`${url} answered ${response.status}`);
          }
          return response.json();
        }

        // Fails at once on an answer that names the wrong addresses, which waiting does not change, and waits out
        // anything else: a domain, distribution or function that does not answer yet.
        async function ready(issuer) {
          const deadline = Date.now() + WAIT_MS;
          let last = 'no answer';
          for (;;) {
            try {
              const discovery = await get(`${issuer}.well-known/openid-configuration`);
              if (discovery.issuer !== issuer) {
                throw new Wrong(`the discovery document names the issuer ${discovery.issuer}, not ${issuer}`);
              }
              if (typeof discovery.jwks_uri !== 'string' || !discovery.jwks_uri.startsWith(issuer)) {
                throw new Wrong(`the discovery document puts the keys at ${discovery.jwks_uri}, not under ${issuer}`);
              }
              const keys = await get(discovery.jwks_uri);
              if (!Array.isArray(keys.keys) || keys.keys.length === 0) {
                throw new Error(`${discovery.jwks_uri} holds no key`);
              }
              return;
            } catch (error) {
              if (error instanceof Wrong) {
                throw error;
              }
              last = error.message;
            }
            if (Date.now() + PAUSE_MS > deadline) {
              throw new Error(`${issuer} did not answer with its keys within ${WAIT_MS / 60000} minutes: ${last}`);
            }
            await new Promise((resolve) => setTimeout(resolve, PAUSE_MS));
          }
        }

        exports.handler = async (event) => {
          let status = 'SUCCESS';
          let reason = 'The issuer answers with its keys.';
          try {
            if (event.RequestType !== 'Delete') {
              await ready(event.ResourceProperties.Issuer);
            }
          } catch (error) {
            status = 'FAILED';
            reason = String(error.message).slice(0, 1000);
          }
          console.log(status, reason);
          await fetch(event.ResponseURL, {
            method: 'PUT',
            headers: { 'content-type': '' },
            body: JSON.stringify({
              Status: status,
              Reason: reason,
              PhysicalResourceId: 'issuer-ready',
              StackId: event.StackId,
              RequestId: event.RequestId,
              LogicalResourceId: event.LogicalResourceId,
            }),
          });
        };
        """;

    public IssuerReady(Construct scope, string id, string issuerUrl, IDistribution distribution, IEnumerable<IConstruct> serving)
        : base(scope, id)
    {
        var logs = new LogGroup(this, "Logs", new LogGroupProps
        {
            Retention = RetentionDays.ONE_WEEK,
            RemovalPolicy = RemovalPolicy.DESTROY,
        });
        var role = new Role(this, "Role", new RoleProps
        {
            AssumedBy = new ServicePrincipal("lambda.amazonaws.com"),
        });
        logs.GrantWrite(role);

        var handler = new Function(this, "Handler", new FunctionProps
        {
            Description = "Chord account: waits for the issuer to answer at its domain",
            Runtime = Runtime.NODEJS_26_X,
            Architecture = Architecture.ARM_64,
            Handler = "index.handler",
            Code = Amazon.CDK.AWS.Lambda.Code.FromInline(Code),
            MemorySize = 256,
            Timeout = Duration.Minutes(15),
            LogGroup = logs,
            Role = role,
        });

        // A new issuer URL or a new distribution makes the check ask again.
        Check = new CustomResource(this, "Check", new CustomResourceProps
        {
            ServiceToken = handler.FunctionArn,
            ResourceType = "Custom::IssuerReady",
            Properties = new Dictionary<string, object>
            {
                ["Issuer"] = issuerUrl,
                ["Distribution"] = distribution.DistributionId,
            },
            ServiceTimeout = Duration.Minutes(16),
        });
        foreach (var part in serving)
        {
            Check.Node.AddDependency(part);
        }
    }

    /// <summary>What the authorizer waits for.</summary>
    public CustomResource Check { get; }
}

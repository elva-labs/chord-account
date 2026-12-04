using System.Runtime.CompilerServices;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Amazon.KeyManagementService;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.AmazonDynamoDB;

namespace Chord.Account.Issuer.Tests;

/// <summary>
/// The issuer against DynamoDB Local, with its own three tables, a key in memory for signing and for the key
/// ring, and GitHub faked at the HTTP level. DynamoDB Local is at <c>AWS_ENDPOINT_URL_DYNAMODB</c>, or on port
/// 8000 when that is not set.
/// </summary>
public sealed class IssuerFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string Issuer = "https://localhost/";
    public const string Origin = "https://localhost";

    /// <summary>The HTTP API's own address, the host a request has when it reaches the issuer through CloudFront.</summary>
    public const string ApiGatewayAddress = "https://5esjjjk3n9.execute-api.eu-north-1.amazonaws.com/";
    public const string OriginSecretValue = "test-origin-secret";
    public const string GitHubClientId = "Iv23-test-client";
    public const string GitHubClientSecret = "test-client-secret";

    private readonly string _suffix = Guid.NewGuid().ToString("N")[..12];

    [ModuleInitializer]
    internal static void UseDynamoDbLocal()
    {
        SetDefault("AWS_ENDPOINT_URL_DYNAMODB", "http://localhost:8000");
        SetDefault("AWS_REGION", "eu-north-1");
        SetDefault("AWS_ACCESS_KEY_ID", "local");
        SetDefault("AWS_SECRET_ACCESS_KEY", "local");
    }

    public string AccountTable => "chord-account-" + _suffix;

    public string OpenIddictTable => "chord-openiddict-" + _suffix;

    public string KeyRingTable => "chord-key-ring-" + _suffix;

    /// <summary>The GitHub App's client secret, or null while the secret has no value.</summary>
    public string? ClientSecret { get; init; } = GitHubClientSecret;

    internal FakeGitHub GitHub { get; } = new();

    /// <summary>A KMS that holds the signing key, or null to sign with a key in memory.</summary>
    public IAmazonKeyManagementService? Kms { get; init; }

    /// <summary>The clock the issuer reads, or null for the system clock.</summary>
    public TimeProvider? Time { get; init; }

    public IAmazonDynamoDB DynamoDb { get; } = new AmazonDynamoDBClient();

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await CreateAsync(new CreateTableRequest
        {
            TableName = AccountTable,
            BillingMode = BillingMode.PAY_PER_REQUEST,
            AttributeDefinitions = [new("pk", ScalarAttributeType.S), new("sk", ScalarAttributeType.S)],
            KeySchema = [new("pk", KeyType.HASH), new("sk", KeyType.RANGE)],
        }, cancellationToken);
        await CreateAsync(new CreateTableRequest
        {
            TableName = KeyRingTable,
            BillingMode = BillingMode.PAY_PER_REQUEST,
            AttributeDefinitions = [new("id", ScalarAttributeType.S)],
            KeySchema = [new("id", KeyType.HASH)],
        }, cancellationToken);
        await DynamoDbTableSetup.EnsureInitializedAsync(
            new OpenIddictDynamoDbOptions { DefaultTableName = OpenIddictTable, Database = DynamoDb },
            DynamoDb,
            cancellationToken);
    }

    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync();
        foreach (var table in new[] { AccountTable, KeyRingTable, OpenIddictTable })
        {
            try
            {
                _ = await DynamoDb.DeleteTableAsync(table);
            }
            catch (ResourceNotFoundException)
            {
            }
        }

        DynamoDb.Dispose();
    }

    /// <summary>
    /// A browser: cookies kept, redirects not followed, and every request arriving as it does in AWS. CloudFront
    /// sends it to the HTTP API's own host with the origin secret, the viewer's headers but not its host, and the
    /// headers CloudFront and API Gateway add.
    /// </summary>
    public HttpClient Browser(bool handleCookies = true)
    {
        var client = CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(ApiGatewayAddress),
            AllowAutoRedirect = false,
            HandleCookies = handleCookies,
        });
        client.DefaultRequestHeaders.Add(OriginSecret.HeaderName, OriginSecretValue);
        client.DefaultRequestHeaders.Add("Via", "2.0 0123456789abcdef0123456789abcdef.cloudfront.net (CloudFront)");
        client.DefaultRequestHeaders.Add("X-Amz-Cf-Id", "q0aYvRJ6Yzv2N9cYxNUhpw1Jt0JZp2xH0Vd1oQ0b3s9m2V5l3nKqWA==");
        client.DefaultRequestHeaders.Add("X-Forwarded-For", "203.0.113.7, 130.176.0.1");
        client.DefaultRequestHeaders.Add("X-Forwarded-Proto", "https");
        client.DefaultRequestHeaders.Add("X-Forwarded-Port", "443");
        return client;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        _ = builder
            .UseSetting("CHORD_ISSUER", Issuer)
            .UseSetting("CHORD_ORIGIN_SECRET", OriginSecretValue)
            .UseSetting("CHORD_ACCOUNT_TABLE", AccountTable)
            .UseSetting("CHORD_OPENIDDICT_TABLE", OpenIddictTable)
            .UseSetting("CHORD_KEY_RING_TABLE", KeyRingTable)
            .UseSetting("CHORD_KEY_RING_KEY_ARN", "arn:aws:kms:eu-north-1:000000000000:key/key-ring")
            .UseSetting("CHORD_SIGNING_KEY_ARN", "arn:aws:kms:eu-north-1:000000000000:key/signing")
            .UseSetting("CHORD_GITHUB_CLIENT_ID", GitHubClientId)
            .UseSetting("CHORD_GITHUB_CLIENT_SECRET_ARN", "arn:aws:secretsmanager:eu-north-1:000000000000:secret:client")
            .UseSetting("CHORD_GITHUB_HASH_KEY_ARN", "arn:aws:secretsmanager:eu-north-1:000000000000:secret:hash");

        _ = builder.ConfigureTestServices(services =>
        {
            if (Kms is null)
            {
                _ = services.AddSingleton<IRsaSigner, LocalRsaSigner>();
            }
            else
            {
                _ = services.AddSingleton(new Lazy<IAmazonKeyManagementService>(Kms));
            }

            if (Time is not null)
            {
                _ = services.AddSingleton(Time);
            }

            _ = services.AddSingleton<IKeyRingWrapper, LocalKeyRingWrapper>();
            _ = services.AddSingleton<IIssuerSecrets>(new FakeSecrets(ClientSecret));
            _ = services.AddSingleton(DynamoDb);
            _ = services.AddHttpClient(global::Chord.Account.Issuer.GitHub.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => GitHub);
        });
    }

    private async Task CreateAsync(CreateTableRequest request, CancellationToken cancellationToken)
    {
        _ = await DynamoDb.CreateTableAsync(request, cancellationToken);
    }

    private static void SetDefault(string name, string value)
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable(name)))
        {
            Environment.SetEnvironmentVariable(name, value);
        }
    }
}

/// <summary>The secrets as Secrets Manager would hold them. A client secret without a value fails as an empty secret does.</summary>
internal sealed class FakeSecrets(string? clientSecret) : IIssuerSecrets
{
    private static readonly byte[] HashKey = "0123456789abcdefghijABCDEFGHIJ01"u8.ToArray();

    public Task<string> GitHubClientSecretAsync(CancellationToken cancellationToken) =>
        clientSecret is null ? throw new InvalidOperationException("The secret has no string value.") : Task.FromResult(clientSecret);

    public Task<byte[]> GitHubHashKeyAsync(CancellationToken cancellationToken) => Task.FromResult(HashKey);
}

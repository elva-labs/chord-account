using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Chord.Account.Issuer.Tests;

/// <summary>Instances that start on an empty key ring at once end up with one first key, and read each other's payloads.</summary>
public sealed class KeyRingTests : IAsyncLifetime
{
    private readonly IssuerFactory _factory = new();

    public ValueTask InitializeAsync() => _factory.InitializeAsync();

    public ValueTask DisposeAsync() => _factory.DisposeAsync();

    [Fact]
    public async Task Two_instances_on_an_empty_ring_share_the_first_key()
    {
        var wrapper = new LocalKeyRingWrapper();
        using var first = Instance(wrapper, new AmazonDynamoDBClient());

        // The second instance reads the empty ring, and the first instance makes its key before the second stores one.
        using var second = Instance(wrapper, new BeforeFirstPut(() => _ = Protector(first).Protect("from the first")));
        var fromSecond = Protector(second).Protect("from the second");
        var fromFirst = Protector(first).Protect("from the first");

        Assert.Equal("from the second", Protector(first).Unprotect(fromSecond));
        Assert.Equal("from the first", Protector(second).Unprotect(fromFirst));
        var items = await _factory.DynamoDb.ScanAsync(new ScanRequest { TableName = _factory.KeyRingTable, ConsistentRead = true }, TestContext.Current.CancellationToken);
        Assert.Equal(DynamoDbXmlRepository.FirstKeyId, Assert.Single(items.Items)["id"].S);
    }

    private ServiceProvider Instance(IKeyRingWrapper wrapper, IAmazonDynamoDB client)
    {
        var services = new ServiceCollection();
        _ = services.AddSingleton(IssuerSettings.From(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["CHORD_ISSUER"] = IssuerFactory.Issuer,
            ["CHORD_KEY_RING_TABLE"] = _factory.KeyRingTable,
        }).Build()));
        _ = services.AddSingleton(client);
        _ = services.AddSingleton(wrapper);
        _ = services.AddDataProtection().SetApplicationName("chord-account-issuer");
        _ = services.AddSingleton<DynamoDbXmlRepository>();
        _ = services.AddSingleton<IConfigureOptions<KeyManagementOptions>, ConfigureKeyRing>();
        return services.BuildServiceProvider();
    }

    private static IDataProtector Protector(IServiceProvider services) => services.GetRequiredService<IDataProtectionProvider>().CreateProtector("test");

    /// <summary>DynamoDB with an action run once, just before the first <c>PutItem</c>.</summary>
    private sealed class BeforeFirstPut(Action before) : AmazonDynamoDBClient
    {
        private Action? _before = before;

        public override Task<PutItemResponse> PutItemAsync(PutItemRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Exchange(ref _before, null)?.Invoke();
            return base.PutItemAsync(request, cancellationToken);
        }
    }
}

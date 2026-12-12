using Amazon.DynamoDBv2;
using Amazon.Lambda.Core;
using Amazon.Lambda.RuntimeSupport;
using OpenIddict.AmazonDynamoDB;

namespace Chord.Account.Issuer;

/// <summary>
/// The issuer's scheduled task: it deletes the entries of approved device codes whose time has passed and that no
/// machine redeemed. It runs as its own function from the issuer's binary, and serves no request.
/// </summary>
internal static class DeviceCodePrune
{
    /// <summary>The environment variable that makes the binary this task, and its value.</summary>
    public const string TaskVariable = "CHORD_ISSUER_TASK";
    public const string TaskName = "prune-device-codes";

    public static bool IsTask => Environment.GetEnvironmentVariable(TaskVariable) == TaskName;

    public static async Task RunAsync()
    {
        var configuration = new ConfigurationBuilder().AddEnvironmentVariables().Build();
        var services = new ServiceCollection()
            .AddSingleton<IConfiguration>(configuration)
            .AddSingleton(_ => IssuerSettings.From(configuration))
            .AddSingleton(TimeProvider.System)
            .AddSingleton<IAmazonDynamoDB>(_ => new AmazonDynamoDBClient())
            .AddScoped<DeviceCodes>()
            .AddLogging();
        _ = services.AddOpenIddict().AddCore(options => options.UseDynamoDb());
        _ = services.AddOptions<OpenIddictDynamoDbOptions>()
            .Configure<IssuerSettings>((options, settings) => options.DefaultTableName = settings.OpenIddictTable);

        await using var provider = services.BuildServiceProvider();
        await LambdaBootstrapBuilder.Create(async (ILambdaContext _) =>
        {
            await using var scope = provider.CreateAsyncScope();
            var pruned = await scope.ServiceProvider.GetRequiredService<DeviceCodes>().PruneAsync(CancellationToken.None);
            Console.WriteLine($"pruned {pruned} approved device codes");
        }).Build().RunAsync();
    }
}

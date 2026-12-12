using Amazon.Lambda.Serialization.SystemTextJson;
using Chord.Account.Issuer;

if (DeviceCodePrune.IsTask)
{
    await DeviceCodePrune.RunAsync();
    return;
}

var builder = WebApplication.CreateSlimBuilder(args);

// In Lambda, API Gateway HTTP API (payload 2.0) events replace Kestrel, read and written by the generated
// serializer; elsewhere this does nothing.
builder.Services.AddAWSLambdaHosting(LambdaEventSource.HttpApi, new SourceGeneratorLambdaJsonSerializer<LambdaJsonContext>());

// Framework loggers would print paths and queries, which can carry codes and tokens.
builder.Logging.ClearProviders();

IssuerApp.AddServices(builder);

var app = builder.Build();
IssuerApp.Configure(app);
await app.RunAsync();

/// <summary>The entry point, public for WebApplicationFactory.</summary>
public partial class Program;

using System.Text.Json.Serialization;
using Amazon.Lambda.APIGatewayEvents;

namespace Chord.Account.Issuer;

/// <summary>The health route's body.</summary>
public sealed record HealthResponse(string Status);

/// <summary>The bodies the issuer writes itself. A body type missing here fails in tests as it would under Native AOT.</summary>
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(HealthResponse))]
public sealed partial class IssuerJsonContext : JsonSerializerContext;

/// <summary>The API Gateway HTTP API events the Lambda hosting reads and writes.</summary>
[JsonSerializable(typeof(APIGatewayHttpApiV2ProxyRequest))]
[JsonSerializable(typeof(APIGatewayHttpApiV2ProxyResponse))]
public sealed partial class LambdaJsonContext : JsonSerializerContext;

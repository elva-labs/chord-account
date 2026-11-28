namespace Chord.Account.Issuer;

/// <summary>The issuer's routes.</summary>
public static class IssuerApp
{
    /// <summary>The health route. It reads no secret and no table.</summary>
    public const string HealthPath = "/auth/health";

    /// <summary>Maps the routes onto the application.</summary>
    public static void Configure(WebApplication app)
    {
        _ = app.MapGet(HealthPath, () => TypedResults.Json(new HealthResponse("ok"), IssuerJsonContext.Default.HealthResponse));
    }
}

namespace Chord.Account.Issuer;

/// <summary>The issuer's routes.</summary>
public static class IssuerApp
{
    /// <summary>The health route. It reads no secret and no table.</summary>
    public const string HealthPath = "/auth/health";

    /// <summary>Adds the issuer's services.</summary>
    public static void AddServices(WebApplicationBuilder builder) => _ = builder.Services.AddIssuer();

    /// <summary>
    /// Maps the routes onto the application, behind the origin-secret check. OpenIddict answers its endpoints in the
    /// authentication middleware, so the check comes before it.
    /// </summary>
    public static void Configure(WebApplication app)
    {
        _ = app.UseMiddleware<OriginSecret>();
        _ = app.UseAuthentication();
        _ = app.MapGet(HealthPath, () => TypedResults.Json(new HealthResponse("ok"), IssuerJsonContext.Default.HealthResponse));
        SignInEndpoints.Map(app);
        Authorization.Map(app);
    }
}

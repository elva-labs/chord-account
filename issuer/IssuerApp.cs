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

        // A request reaches the issuer at its HTTP API's own host, which answers only a request that carries the
        // origin secret. Every address built from the request, such as those OpenIddict writes into discovery, is
        // built on the issuer's URL instead.
        var issuer = app.Services.GetRequiredService<IssuerSettings>().Issuer;
        _ = app.Use((context, next) =>
        {
            context.Request.Scheme = issuer.Scheme;
            context.Request.Host = new HostString(issuer.Authority);
            return next(context);
        });

        _ = app.UseAuthentication();
        _ = app.MapGet(HealthPath, () => TypedResults.Json(new HealthResponse("ok"), IssuerJsonContext.Default.HealthResponse));
        SignInEndpoints.Map(app);
        Authorization.Map(app);
        MachineSignIn.Map(app);
    }
}

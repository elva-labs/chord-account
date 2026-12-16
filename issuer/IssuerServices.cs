using System.Security.Cryptography;
using Amazon.DynamoDBv2;
using Amazon.KeyManagementService;
using Amazon.SecretsManager;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.AmazonDynamoDB;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Chord.Account.Issuer;

/// <summary>The issuer's services: its stores, its keys and the OpenID Connect server.</summary>
internal static class IssuerServices
{
    public const string TokenPath = "/connect/token";

    public static IServiceCollection AddIssuer(this IServiceCollection services)
    {
        _ = services.AddSingleton(provider => IssuerSettings.From(provider.GetRequiredService<IConfiguration>()));
        _ = services.AddSingleton(TimeProvider.System);

        // The clients read the region and credentials from the function's environment. KMS is reached at start
        // for the signing key's public half, and otherwise, like Secrets Manager, only when a key or a secret is
        // first used, so discovery is served before the GitHub App's client secret has a value.
        _ = services.AddSingleton<IAmazonDynamoDB>(_ => new AmazonDynamoDBClient());
        _ = services.AddSingleton(_ => new Lazy<IAmazonKeyManagementService>(() => new AmazonKeyManagementServiceClient()));
        _ = services.AddSingleton(_ => new Lazy<IAmazonSecretsManager>(() => new AmazonSecretsManagerClient()));

        _ = services.AddSingleton<IIssuerSecrets, SecretsManagerSecrets>();
        _ = services.AddSingleton<IRsaSigner, KmsRsaSigner>();
        _ = services.AddSingleton<IKeyRingWrapper, KmsKeyRingWrapper>();
        _ = services.AddSingleton<AccountStore>();
        _ = services.AddSingleton<GitHub>();
        _ = services.AddSingleton<Cookies>();
        _ = services.AddSingleton<DeviceHints>();
        _ = services.AddScoped<DeviceCodes>();

        _ = services.AddHttpClient(GitHub.HttpClientName, client =>
        {
            client.DefaultRequestHeaders.UserAgent.ParseAdd("chord-account-issuer");
            client.Timeout = TimeSpan.FromSeconds(10);
        });

        _ = services.AddDataProtection().SetApplicationName("chord-account-issuer");
        _ = services.AddSingleton<DynamoDbXmlRepository>();
        _ = services.AddSingleton<IConfigureOptions<KeyManagementOptions>, ConfigureKeyRing>();

        _ = services.AddOpenIddict()
            .AddCore(options => options.UseDynamoDb())
            .AddServer(ConfigureServer);

        _ = services.AddOptions<OpenIddictDynamoDbOptions>()
            .Configure<IssuerSettings>((options, settings) => options.DefaultTableName = settings.OpenIddictTable);

        // The signing key's public half has been read by SigningKeyLoader before the server's options are built.
        _ = services.AddOptions<OpenIddictServerOptions>()
            .Configure<IssuerSettings, IRsaSigner>((options, settings, signer) =>
            {
                options.Issuer = settings.Issuer;
                options.SigningCredentials.Add(SignerCredentials.Create(signer));
            });

        _ = services.AddHostedService<SigningKeyLoader>();
        _ = services.AddHostedService<ClientRegistration>();
        return services;
    }

    private static void ConfigureServer(OpenIddictServerBuilder options)
    {
        _ = options
            .SetConfigurationEndpointUris("/.well-known/openid-configuration")
            .SetJsonWebKeySetEndpointUris("/.well-known/jwks")
            .SetPushedAuthorizationEndpointUris("/connect/par")
            .SetAuthorizationEndpointUris(Design.AuthorizePath)
            .SetTokenEndpointUris(TokenPath)
            .SetRevocationEndpointUris("/connect/revoke")
            .SetDeviceAuthorizationEndpointUris(Design.DevicePath)
            .SetEndUserVerificationEndpointUris(Design.VerifyPath)
            .AllowAuthorizationCodeFlow()
            .AllowDeviceAuthorizationFlow()
            .AllowRefreshTokenFlow()
            .RequirePushedAuthorizationRequests()
            .RequireProofKeyForCodeExchange()
            .SetAccessTokenLifetime(TimeSpan.FromMinutes(15))
            .SetRefreshTokenLifetime(TimeSpan.FromDays(30))
            .SetRefreshTokenReuseLeeway(TimeSpan.FromSeconds(60))
            .SetDeviceCodeLifetime(Design.DeviceCodeLifetime)
            .SetUserCodeLifetime(Design.DeviceCodeLifetime)
            .SetUserCodeCharset([.. Design.UserCodeCharset.Select(character => character.ToString())])
            .SetUserCodeLength(Design.UserCodeLength)
            .SetUserCodeDisplayFormat("{0}{1}{2}{3}-{4}{5}{6}{7}")
            .RegisterScopes(Scopes.OpenId, Scopes.OfflineAccess, Scopes.Profile, Design.SyncScope)
            .RegisterClaims(Claims.Subject, Claims.AuthenticationTime, Claims.PreferredUsername, Claims.Picture)
            .DisableAccessTokenEncryption();

        // Codes, refresh tokens and request tokens are Data Protection tokens, protected with the shared key ring.
        // The server still needs an encryption key to start, and none of the issuer's tokens is encrypted with it.
        _ = options.AddEncryptionKey(new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(32)));

        _ = options.Configure(server =>
        {
            _ = server.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain);
            server.RequestTokenLifetime = TimeSpan.FromMinutes(10);
        });

        _ = options.UseAspNetCore()
            .EnableAuthorizationEndpointPassthrough()
            .EnableEndUserVerificationEndpointPassthrough()
            .EnableTokenEndpointPassthrough();

        _ = options.UseDataProtection().PreferDefaultAccessTokenFormat();

        // A device_token hint that is not a current access token of this issuer is dropped before the request is
        // stored, and the device signs in as a new one.
        _ = options.AddEventHandler<ValidatePushedAuthorizationRequestContext>(handler => handler
            .UseInlineHandler(async context =>
            {
                if (context.Request.GetParameter(Design.DeviceTokenParameter) is not { } hint)
                {
                    return;
                }

                var hints = Services(context.Transaction).GetRequiredService<DeviceHints>();
                if (!await hints.IsCurrentAsync(hint.ToString()))
                {
                    _ = context.Request.RemoveParameter(Design.DeviceTokenParameter);
                }
            })
            .SetOrder(int.MaxValue - 100_000)
            .SetType(OpenIddictServerHandlerType.Custom));

        // An authorization code carries the claims of the ID token. Its token entry keeps it single use, and its
        // payload stays with the client, so that no login or picture is written to the OpenIddict table.
        _ = options.AddEventHandler<GenerateTokenContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (context.TokenType == TokenTypeIdentifiers.Private.AuthorizationCode)
                {
                    context.IsReferenceToken = false;
                    context.PersistTokenPayload = false;
                }

                return ValueTask.CompletedTask;
            })
            .SetOrder(int.MinValue + 50_000)
            .SetType(OpenIddictServerHandlerType.Custom));

        // The store marks the tokens of an authorization it revokes as inactive, which OpenIddict answers with
        // authorization_pending. For a refresh token the token endpoint answers invalid_grant instead; for a device
        // code, authorization_pending is the answer the machine waits on.
        _ = options.AddEventHandler<ApplyTokenResponseContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (context.Error == Errors.AuthorizationPending && context.Request?.IsRefreshTokenGrantType() == true)
                {
                    context.Response.Error = Errors.InvalidGrant;
                    context.Response.ErrorDescription = "The token is no longer valid.";
                    context.Response.ErrorUri = null;
                }

                return ValueTask.CompletedTask;
            })
            .SetOrder(int.MinValue + 50_000)
            .SetType(OpenIddictServerHandlerType.Custom));

        // An authorization request that cannot be answered at Chord's loopback, such as a request URI that is
        // used or past its time, sends the browser to the expired page.
        _ = options.AddEventHandler<ApplyAuthorizationResponseContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (!string.IsNullOrEmpty(context.Error) && string.IsNullOrEmpty(context.RedirectUri)
                    && context.Transaction.GetHttpRequest() is { } request)
                {
                    request.HttpContext.Response.Redirect(Design.ExpiredPage);
                    context.HandleRequest();
                }

                return ValueTask.CompletedTask;
            })
            .SetOrder(OpenIddictServerAspNetCoreHandlers.ProcessLocalErrorResponse<ApplyAuthorizationResponseContext>.Descriptor.Order - 1)
            .SetType(OpenIddictServerHandlerType.Custom));

        MachineSignIn.Configure(options);
        DeviceTickets.Configure(options);
    }

    private static IServiceProvider Services(OpenIddictServerTransaction transaction) =>
        transaction.GetHttpRequest()?.HttpContext.RequestServices
        ?? throw new InvalidOperationException("The request is not an ASP.NET Core request.");
}

/// <summary>Registers Chord's three clients as the design describes them, and corrects each when it differs.</summary>
internal sealed class ClientRegistration(IServiceScopeFactory scopes) : IHostedService
{
    public static OpenIddictApplicationDescriptor[] Descriptors() => [Desktop(), Remote(), Phone()];

    /// <summary>
    /// <c>chord-remote</c>: the device code grant and the refresh token grant that goes on from it, with no
    /// redirect, so no authorization code flow.
    /// </summary>
    public static OpenIddictApplicationDescriptor Remote()
    {
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = Design.RemoteClientId,
            ClientType = ClientTypes.Public,
            ApplicationType = ApplicationTypes.Native,
            ConsentType = ConsentTypes.Implicit,
            DisplayName = "Chord remote",
        };
        descriptor.Permissions.UnionWith(
        [
            Permissions.Endpoints.DeviceAuthorization,
            Permissions.Endpoints.Token,
            Permissions.Endpoints.Revocation,
            Permissions.GrantTypes.DeviceCode,
            Permissions.GrantTypes.RefreshToken,
            Permissions.Prefixes.Scope + Scopes.Profile,
            Permissions.Prefixes.Scope + Design.SyncScope,
        ]);
        return descriptor;
    }

    /// <summary>
    /// <c>chord-phone</c>: the device ticket grant alone, at the token endpoint, with no redirect.
    /// </summary>
    public static OpenIddictApplicationDescriptor Phone()
    {
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = Design.PhoneClientId,
            ClientType = ClientTypes.Public,
            ApplicationType = ApplicationTypes.Native,
            ConsentType = ConsentTypes.Implicit,
            DisplayName = "Chord phone",
        };
        descriptor.Permissions.UnionWith(
        [
            Permissions.Endpoints.Token,
            Permissions.Prefixes.GrantType + Design.DeviceTicketGrant,
            Permissions.Prefixes.Scope + Design.SyncScope,
        ]);
        return descriptor;
    }

    public static OpenIddictApplicationDescriptor Desktop()
    {
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = Design.ClientId,
            ClientType = ClientTypes.Public,
            ApplicationType = ApplicationTypes.Native,
            ConsentType = ConsentTypes.Implicit,
            DisplayName = "Chord",
        };
        descriptor.RedirectUris.Add(new Uri(Design.RedirectUri));
        descriptor.Permissions.UnionWith(
        [
            Permissions.Endpoints.Authorization,
            Permissions.Endpoints.PushedAuthorization,
            Permissions.Endpoints.Token,
            Permissions.Endpoints.Revocation,
            Permissions.GrantTypes.AuthorizationCode,
            Permissions.GrantTypes.RefreshToken,
            Permissions.ResponseTypes.Code,
            Permissions.Prefixes.Scope + Scopes.Profile,
            Permissions.Prefixes.Scope + Design.SyncScope,
        ]);
        descriptor.Requirements.UnionWith(
        [
            Requirements.Features.ProofKeyForCodeExchange,
            Requirements.Features.PushedAuthorizationRequests,
        ]);
        return descriptor;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        foreach (var expected in Descriptors())
        {
            await RegisterAsync(manager, expected, cancellationToken);
        }
    }

    private static async Task RegisterAsync(IOpenIddictApplicationManager manager, OpenIddictApplicationDescriptor expected, CancellationToken cancellationToken)
    {
        var application = await manager.FindByClientIdAsync(expected.ClientId!, cancellationToken);
        if (application is null)
        {
            try
            {
                _ = await manager.CreateAsync(expected, cancellationToken);
            }
            catch (OpenIddictExceptions.ValidationException)
            {
                // Another instance registered it first.
            }

            return;
        }

        var current = new OpenIddictApplicationDescriptor();
        await manager.PopulateAsync(current, application, cancellationToken);
        if (Same(current, expected))
        {
            return;
        }

        try
        {
            await manager.UpdateAsync(application, expected, cancellationToken);
        }
        catch (OpenIddictExceptions.ConcurrencyException)
        {
            // Another instance corrected it first.
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private static bool Same(OpenIddictApplicationDescriptor current, OpenIddictApplicationDescriptor expected) =>
        current.ClientType == expected.ClientType
        && current.ApplicationType == expected.ApplicationType
        && current.ConsentType == expected.ConsentType
        && current.DisplayName == expected.DisplayName
        && current.RedirectUris.SetEquals(expected.RedirectUris)
        && current.PostLogoutRedirectUris.Count == 0
        && current.Permissions.SetEquals(expected.Permissions)
        && current.Requirements.SetEquals(expected.Requirements);
}

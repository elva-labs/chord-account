using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Amazon.DynamoDBv2.Model;

namespace Chord.Account.Issuer.Tests;

/// <summary>A phone redeems the single-use ticket the API gave it for an access token.</summary>
public sealed class DeviceTicketTests : IAsyncLifetime
{
    private const string Grant = "urn:chord:params:oauth:grant-type:device-ticket";

    private readonly TestClock _clock = new(DateTimeOffset.UtcNow);
    private readonly IssuerFactory _factory;

    public DeviceTicketTests() => _factory = new IssuerFactory { Time = _clock };

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    private long Now => _clock.GetUtcNow().ToUnixTimeSeconds();

    public async ValueTask InitializeAsync() => await _factory.InitializeAsync();

    public async ValueTask DisposeAsync() => await _factory.DisposeAsync();

    [Fact]
    public async Task A_ticket_is_redeemed_for_an_access_token_alone()
    {
        var account = await AccountAsync();
        var created = Now;
        var ticket = await TicketAsync(account, "phone-device-id-000000");
        _clock.Advance(TimeSpan.FromSeconds(59));

        var (status, body) = await RedeemAsync(ticket);

        Assert.True(status == HttpStatusCode.OK, body.ToString());
        Assert.False(body.TryGetProperty("refresh_token", out _));
        Assert.False(body.TryGetProperty("id_token", out _));
        Assert.Equal(900, body.GetProperty("expires_in").GetInt64());
        var access = Payload(body.GetProperty("access_token").GetString()!);
        Assert.Equal(account, access.GetProperty("sub").GetString());
        Assert.Equal("phone-device-id-000000", access.GetProperty("did").GetString());
        Assert.Equal("chord-phone", access.GetProperty("client_id").GetString());
        Assert.Equal("chord.sync", access.GetProperty("scope").GetString());
        Assert.Equal("chord-account-api", access.GetProperty("aud").GetString());
        Assert.Equal(created, access.GetProperty("auth_time").GetInt64());
    }

    [Fact]
    public async Task A_ticket_works_once()
    {
        var ticket = await TicketAsync(await AccountAsync(), "phone");

        var answers = await Task.WhenAll(RedeemAsync(ticket), RedeemAsync(ticket));

        Assert.Single(answers, answer => answer.Status == HttpStatusCode.OK);
        AssertRefused("invalid_grant", answers.Single(answer => answer.Status != HttpStatusCode.OK));
        AssertRefused("invalid_grant", await RedeemAsync(ticket));
    }

    [Fact]
    public async Task A_ticket_past_its_time_is_refused()
    {
        var ticket = await TicketAsync(await AccountAsync(), "phone");
        _clock.Advance(TimeSpan.FromSeconds(60));

        AssertRefused("invalid_grant", await RedeemAsync(ticket));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task A_ticket_the_API_did_not_give_is_refused(string? ticket) =>
        AssertRefused("invalid_grant", await RedeemAsync(ticket));

    [Fact]
    public async Task A_removed_device_is_refused_while_its_mark_lasts()
    {
        var account = await AccountAsync();
        await PutAsync("ACCOUNT#" + account, "REVOKED#phone", ("ttl", Num(Now + 3600)));

        AssertRefused("invalid_grant", await RedeemAsync(await TicketAsync(account, "phone")));
    }

    [Fact]
    public async Task A_ticket_of_an_account_that_is_gone_is_refused() =>
        AssertRefused("invalid_grant", await RedeemAsync(await TicketAsync("no-such-account", "phone")));

    [Fact]
    public async Task A_ticket_drawn_before_a_sign_out_everywhere_is_refused()
    {
        var account = await AccountAsync();
        var ticket = await TicketAsync(account, "phone");
        _ = await _factory.DynamoDb.UpdateItemAsync(new UpdateItemRequest
        {
            TableName = _factory.AccountTable,
            Key = Key("ACCOUNT#" + account, "META"),
            UpdateExpression = "SET signed_out_at = :at",
            ExpressionAttributeValues = new() { [":at"] = Num(Now + 1) },
        }, Cancel);

        AssertRefused("invalid_grant", await RedeemAsync(ticket));
    }

    [Theory]
    [InlineData("chord-desktop")]
    [InlineData("chord-remote")]
    public async Task No_other_client_may_redeem_a_ticket_and_the_ticket_is_left(string client)
    {
        var ticket = await TicketAsync(await AccountAsync(), "phone");

        AssertRefused("unauthorized_client", await RedeemAsync(ticket, client));

        var (status, body) = await RedeemAsync(ticket);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
    }

    [Theory]
    [InlineData("openid", "invalid_scope")]
    [InlineData("chord.sync openid", "invalid_scope")]
    [InlineData("offline_access", "invalid_request")]
    [InlineData("profile", "invalid_request")]
    public async Task No_other_scope_is_given_and_the_ticket_is_left(string scope, string error)
    {
        var ticket = await TicketAsync(await AccountAsync(), "phone");

        AssertRefused(error, await RedeemAsync(ticket, scope: scope));

        var (status, body) = await RedeemAsync(ticket, scope: "chord.sync");
        Assert.True(status == HttpStatusCode.OK, body.ToString());
    }

    [Theory]
    [InlineData("/connect/device", "scope=chord.sync&platform=linux&chord_version=1.2.3")]
    [InlineData("/connect/par", "response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%2Fcallback&scope=chord.sync&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")]
    public async Task The_phone_may_not_ask_for_a_device_code_or_push_a_request(string path, string form)
    {
        using var client = _factory.Browser(handleCookies: false);
        using var content = new StringContent("client_id=chord-phone&" + form, System.Text.Encoding.ASCII, "application/x-www-form-urlencoded");

        using var response = await client.PostAsync(path, content, Cancel);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancel));
        Assert.Contains(json.RootElement.GetProperty("error").GetString(), new[] { "unauthorized_client", "invalid_request" });
    }

    [Fact]
    public void The_phone_is_permitted_the_ticket_grant_at_the_token_endpoint_alone() =>
        Assert.Equal(
            new HashSet<string> { "ept:token", "gt:" + Grant, "scp:chord.sync" },
            ClientRegistration.Phone().Permissions);

    [Fact]
    public async Task The_phone_may_use_no_other_grant()
    {
        using var desktop = new Desktop(_factory);
        var code = await desktop.CodeAsync(4711);
        using var app = new Machine(_factory);

        AssertRefused("unauthorized_client", await app.TokenAsync(("grant_type", "authorization_code"), ("client_id", "chord-phone"), ("code", code), ("redirect_uri", desktop.RedirectUri), ("code_verifier", desktop.Verifier)));
        var (status, body) = await desktop.RedeemAsync(code);
        Assert.True(status == HttpStatusCode.OK, body.ToString());
        AssertRefused("unauthorized_client", await app.TokenAsync(("grant_type", "refresh_token"), ("client_id", "chord-phone"), ("refresh_token", Tokens.From(body).RefreshToken)));
        var (deviceCode, _) = await app.CodeAsync();
        AssertRefused("unauthorized_client", await app.PollAsync(deviceCode, clientId: "chord-phone"));
    }

    [Fact]
    public async Task The_phone_has_no_authorize_endpoint()
    {
        using var browser = _factory.Browser();

        using var response = await browser.GetAsync("/connect/authorize?client_id=chord-phone&response_type=code&scope=chord.sync", Cancel);

        Assert.Equal("/expired", response.Headers.Location!.OriginalString);
    }

    private static void AssertRefused(string error, (HttpStatusCode Status, JsonElement Body) answer)
    {
        Assert.Equal(HttpStatusCode.BadRequest, answer.Status);
        Assert.Equal(error, answer.Body.GetProperty("error").GetString());
    }

    private static JsonElement Payload(string token) =>
        JsonDocument.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(token.Split('.')[1])).RootElement;

    private async Task<(HttpStatusCode Status, JsonElement Body)> RedeemAsync(string? ticket, string client = "chord-phone", string? scope = null)
    {
        var form = new Dictionary<string, string> { ["grant_type"] = Grant, ["client_id"] = client };
        if (ticket is not null)
        {
            form["ticket"] = ticket;
        }

        if (scope is not null)
        {
            form["scope"] = scope;
        }

        using var app = _factory.Browser(handleCookies: false);
        using var content = new FormUrlEncodedContent(form);
        using var response = await app.PostAsync("/connect/token", content, Cancel);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancel));
        return (response.StatusCode, json.RootElement.Clone());
    }

    /// <summary>An account as the issuer reads it: its <c>META</c> item.</summary>
    private async Task<string> AccountAsync()
    {
        var account = Ids.New();
        await PutAsync("ACCOUNT#" + account, "META", ("signed_out_at", Num(0)));
        return account;
    }

    /// <summary>A ticket as the API keeps it, drawn now and good for 60 seconds.</summary>
    private async Task<string> TicketAsync(string account, string device)
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        var hash = System.Buffers.Text.Base64Url.EncodeToString(SHA256.HashData(bytes));
        await PutAsync("TICKET#" + hash, "TICKET",
            ("account_id", new AttributeValue { S = account }),
            ("device_id", new AttributeValue { S = device }),
            ("created", Num(Now)),
            ("ttl", Num(Now + 60)));
        return System.Buffers.Text.Base64Url.EncodeToString(bytes);
    }

    private async Task PutAsync(string pk, string sk, params (string Name, AttributeValue Value)[] attributes)
    {
        var item = Key(pk, sk);
        foreach (var (name, value) in attributes)
        {
            item[name] = value;
        }

        _ = await _factory.DynamoDb.PutItemAsync(new PutItemRequest { TableName = _factory.AccountTable, Item = item }, Cancel);
    }

    private static Dictionary<string, AttributeValue> Key(string pk, string sk) =>
        new() { ["pk"] = new AttributeValue { S = pk }, ["sk"] = new AttributeValue { S = sk } };

    private static AttributeValue Num(long value) => new() { N = value.ToString(System.Globalization.CultureInfo.InvariantCulture) };
}

using System.Net;

namespace Chord.Account.Issuer.Tests;

/// <summary>A refresh token presented again is honoured for 60 seconds after its first use and refused after that.</summary>
public sealed class RefreshReuseTests : IAsyncLifetime
{
    private readonly ClockAt _clock = new(DateTimeOffset.UtcNow);
    private readonly IssuerFactory _factory;

    public RefreshReuseTests() => _factory = new IssuerFactory { Time = _clock };

    public async ValueTask InitializeAsync() => await _factory.InitializeAsync();

    public async ValueTask DisposeAsync() => await _factory.DisposeAsync();

    [Fact]
    public async Task A_refresh_token_used_again_within_60_seconds_gets_a_fresh_pair()
    {
        using var desktop = new Desktop(_factory);
        var tokens = await desktop.TokensAsync(TokenTests.NewGitHubId());

        var (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, status);
        var first = Tokens.From(body);

        _clock.Advance(TimeSpan.FromSeconds(59));
        (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, status);
        var retry = Tokens.From(body);
        Assert.Equal(tokens.DeviceId, retry.DeviceId);
        Assert.NotEqual(tokens.RefreshToken, retry.RefreshToken);

        (status, _) = await desktop.RefreshAsync(retry.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.NotEqual(first.RefreshToken, retry.RefreshToken);
    }

    [Fact]
    public async Task A_refresh_token_used_again_after_60_seconds_is_refused_and_ends_its_successor()
    {
        using var desktop = new Desktop(_factory);
        var tokens = await desktop.TokensAsync(TokenTests.NewGitHubId());

        var (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.OK, status);
        var successor = Tokens.From(body);

        _clock.Advance(TimeSpan.FromSeconds(61));
        (status, body) = await desktop.RefreshAsync(tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());

        (status, body) = await desktop.RefreshAsync(successor.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }

    private sealed class ClockAt(DateTimeOffset start) : TimeProvider
    {
        private long _offsetTicks;

        public void Advance(TimeSpan by) => Interlocked.Add(ref _offsetTicks, by.Ticks);

        public override DateTimeOffset GetUtcNow() => start.AddTicks(Interlocked.Read(ref _offsetTicks));
    }
}

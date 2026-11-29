using System.Text;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;

namespace Chord.Account.Issuer;

/// <summary>The secrets only a sign-in needs. Neither is read until a sign-in asks for it.</summary>
internal interface IIssuerSecrets
{
    /// <summary>The GitHub App's client secret.</summary>
    Task<string> GitHubClientSecretAsync(CancellationToken cancellationToken);

    /// <summary>The key of the GitHub id hash.</summary>
    Task<byte[]> GitHubHashKeyAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Reads the secrets from Secrets Manager the first time they are needed. The hash key is kept for the life of
/// the instance, since it never changes; the client secret is read again after ten minutes, so a new one is
/// picked up without a deployment.
/// </summary>
internal sealed class SecretsManagerSecrets(IssuerSettings settings, Lazy<IAmazonSecretsManager> client, TimeProvider time) : IIssuerSecrets
{
    private static readonly TimeSpan ClientSecretLifetime = TimeSpan.FromMinutes(10);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private byte[]? _hashKey;
    private (string Value, DateTimeOffset ReadAt)? _clientSecret;

    public async Task<string> GitHubClientSecretAsync(CancellationToken cancellationToken)
    {
        if (_clientSecret is { } cached && time.GetUtcNow() - cached.ReadAt < ClientSecretLifetime)
        {
            return cached.Value;
        }

        var value = await ReadAsync(settings.GitHubClientSecretArn, cancellationToken);
        _clientSecret = (value, time.GetUtcNow());
        return value;
    }

    public async Task<byte[]> GitHubHashKeyAsync(CancellationToken cancellationToken)
    {
        if (_hashKey is { } cached)
        {
            return cached;
        }

        // 32 letters and digits, whose ASCII bytes are the key.
        var value = await ReadAsync(settings.GitHubHashKeyArn, cancellationToken);
        if (value.Length != 32 || !value.All(char.IsAsciiLetterOrDigit))
        {
            throw new InvalidOperationException("The GitHub hash key is 32 letters and digits.");
        }

        return _hashKey = Encoding.ASCII.GetBytes(value);
    }

    private async Task<string> ReadAsync(string arn, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var response = await client.Value.GetSecretValueAsync(new GetSecretValueRequest { SecretId = arn }, cancellationToken);
            return string.IsNullOrEmpty(response.SecretString)
                ? throw new InvalidOperationException("The secret has no string value.")
                : response.SecretString;
        }
        finally
        {
            _ = _gate.Release();
        }
    }
}

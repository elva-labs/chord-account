using System.Security.Cryptography;
using System.Text.Json;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;

namespace Chord.Account.Issuer.Tests;

/// <summary>The signing key's public half is read from KMS when the issuer starts, and a failed read is tried again.</summary>
public sealed class SigningKeyTests
{
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_failed_first_read_of_the_signing_key_is_tried_again()
    {
        using var kms = new FakeKms(failures: 1);
        await using var factory = new IssuerFactory { Kms = kms };
        await factory.InitializeAsync();

        using var client = factory.Browser(handleCookies: false);
        using var json = JsonDocument.Parse(await client.GetStringAsync("/.well-known/jwks", Cancel));
        using var desktop = new Desktop(factory);
        var tokens = await desktop.TokensAsync(TokenTests.NewGitHubId());

        var key = Assert.Single(json.RootElement.GetProperty("keys").EnumerateArray());
        Assert.Equal(System.Buffers.Text.Base64Url.EncodeToString(kms.Modulus), key.GetProperty("n").GetString());
        Assert.Equal(2, kms.PublicKeyReads);
        Assert.NotEmpty(tokens.AccessToken);
    }

    [Fact]
    public async Task A_signing_key_that_cannot_be_read_fails_the_start()
    {
        using var kms = new FakeKms(failures: int.MaxValue);
        await using var factory = new IssuerFactory { Kms = kms };
        await factory.InitializeAsync();

        _ = Assert.ThrowsAny<Exception>(() => factory.Browser(handleCookies: false));

        Assert.Equal(3, kms.PublicKeyReads);
    }

    /// <summary>KMS holding an RSA key, whose <c>GetPublicKey</c> fails a given number of times before it answers.</summary>
    private sealed class FakeKms(int failures) : AmazonKeyManagementServiceClient
    {
        private readonly RSA _rsa = RSA.Create(2048);
        private int _reads;

        public int PublicKeyReads => _reads;

        public byte[] Modulus => _rsa.ExportParameters(includePrivateParameters: false).Modulus!;

        public override Task<GetPublicKeyResponse> GetPublicKeyAsync(GetPublicKeyRequest request, CancellationToken cancellationToken = default) =>
            Interlocked.Increment(ref _reads) <= failures
                ? throw new AmazonKeyManagementServiceException("Rate exceeded")
                : Task.FromResult(new GetPublicKeyResponse { PublicKey = new MemoryStream(_rsa.ExportSubjectPublicKeyInfo()) });

        public override Task<SignResponse> SignAsync(SignRequest request, CancellationToken cancellationToken = default) =>
            Task.FromResult(new SignResponse { Signature = new MemoryStream(_rsa.SignHash(request.Message.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)) });

        protected override void Dispose(bool disposing)
        {
            _rsa.Dispose();
            base.Dispose(disposing);
        }
    }
}

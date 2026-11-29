using System.Security.Cryptography;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Microsoft.IdentityModel.Tokens;

namespace Chord.Account.Issuer;

/// <summary>An RSA 2048 key that signs SHA-256 digests with PKCS #1 v1.5 and whose private half the issuer never holds.</summary>
internal interface IRsaSigner
{
    /// <summary>The public half, once <see cref="LoadAsync"/> has completed.</summary>
    RSAParameters PublicKey { get; }

    /// <summary>Reads the public half. The issuer calls it once, when it starts.</summary>
    Task LoadAsync(CancellationToken cancellationToken);

    /// <summary>Signs a SHA-256 digest.</summary>
    byte[] SignDigest(byte[] digest);
}

/// <summary>The signing key in KMS. The public half is read with <c>GetPublicKey</c>, and every signature is one call to <c>Sign</c>.</summary>
internal sealed class KmsRsaSigner(IssuerSettings settings, Lazy<IAmazonKeyManagementService> client) : IRsaSigner
{
    private RSAParameters? _publicKey;

    public RSAParameters PublicKey => _publicKey ?? throw new InvalidOperationException("The signing key's public half is read when the issuer starts.");

    public async Task LoadAsync(CancellationToken cancellationToken)
    {
        var response = await client.Value.GetPublicKeyAsync(new GetPublicKeyRequest { KeyId = settings.SigningKeyArn }, cancellationToken);
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(response.PublicKey.ToArray(), out _);
        _publicKey = rsa.ExportParameters(includePrivateParameters: false);
    }

    public byte[] SignDigest(byte[] digest)
    {
        using var message = new MemoryStream(digest, writable: false);
        var response = client.Value.SignAsync(new SignRequest
        {
            KeyId = settings.SigningKeyArn,
            Message = message,
            MessageType = MessageType.DIGEST,
            SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256,
        }).GetAwaiter().GetResult();
        return response.Signature.ToArray();
    }
}

/// <summary>
/// Reads the signing key's public half before the issuer takes a request. A read that fails is tried twice more;
/// when all three fail the start fails, and Lambda starts a new instance.
/// </summary>
internal sealed class SigningKeyLoader(IRsaSigner signer) : IHostedService
{
    private static readonly TimeSpan[] Delays = [TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(1)];

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                await signer.LoadAsync(cancellationToken);
                return;
            }
            catch (Exception) when (attempt < Delays.Length && !cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(Delays[attempt], cancellationToken);
            }
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

/// <summary>A key held in memory, for tests and for running the issuer on a machine.</summary>
internal sealed class LocalRsaSigner : IRsaSigner, IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);

    public RSAParameters PublicKey => _rsa.ExportParameters(includePrivateParameters: false);

    public Task LoadAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public byte[] SignDigest(byte[] digest) => _rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    public void Dispose() => _rsa.Dispose();
}

/// <summary>Builds the signing credentials: the public half as the key, and a factory whose signature provider asks the signer.</summary>
internal static class SignerCredentials
{
    public static SigningCredentials Create(IRsaSigner signer)
    {
        var key = new RsaSecurityKey(signer.PublicKey);
        key.KeyId = Base64UrlEncoder.Encode(key.ComputeJwkThumbprint());
        var factory = new SignerCryptoProviderFactory(signer);
        key.CryptoProviderFactory = factory;
        return new SigningCredentials(key, SecurityAlgorithms.RsaSha256) { CryptoProviderFactory = factory };
    }
}

/// <summary>Hands out <see cref="SignerSignatureProvider"/> for signing and the default providers for everything else.</summary>
internal sealed class SignerCryptoProviderFactory(IRsaSigner signer) : CryptoProviderFactory
{
    public override SignatureProvider CreateForSigning(SecurityKey key, string algorithm) => CreateForSigning(key, algorithm, cacheProvider: false);

    public override SignatureProvider CreateForSigning(SecurityKey key, string algorithm, bool cacheProvider) =>
        algorithm == SecurityAlgorithms.RsaSha256
            ? new SignerSignatureProvider(key, algorithm, signer)
            : throw new NotSupportedException($"The issuer signs only with {SecurityAlgorithms.RsaSha256}.");

    public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm) => Default.CreateForVerifying(key, algorithm);

    public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm, bool cacheProvider) => Default.CreateForVerifying(key, algorithm, cacheProvider);

    public override bool IsSupportedAlgorithm(string algorithm) => algorithm == SecurityAlgorithms.RsaSha256;

    public override bool IsSupportedAlgorithm(string algorithm, SecurityKey key) => algorithm == SecurityAlgorithms.RsaSha256 && key is RsaSecurityKey;

    public override void ReleaseSignatureProvider(SignatureProvider signatureProvider)
    {
        if (signatureProvider is SignerSignatureProvider)
        {
            signatureProvider.Dispose();
        }
        else
        {
            Default.ReleaseSignatureProvider(signatureProvider);
        }
    }
}

/// <summary>Signs by hashing the input and having the signer sign the digest.</summary>
internal sealed class SignerSignatureProvider(SecurityKey key, string algorithm, IRsaSigner signer) : SignatureProvider(key, algorithm)
{
    public override byte[] Sign(byte[] input) => signer.SignDigest(SHA256.HashData(input));

    public override byte[] Sign(byte[] input, int offset, int count) => signer.SignDigest(SHA256.HashData(input.AsSpan(offset, count)));

    public override bool Sign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        var signature = signer.SignDigest(SHA256.HashData(data));
        if (signature.Length > destination.Length)
        {
            bytesWritten = 0;
            return false;
        }

        signature.CopyTo(destination);
        bytesWritten = signature.Length;
        return true;
    }

    public override bool Verify(byte[] input, byte[] signature)
    {
        using var rsa = RSA.Create(signer.PublicKey);
        return rsa.VerifyData(input, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    public override bool Verify(byte[] input, int inputOffset, int inputLength, byte[] signature, int signatureOffset, int signatureLength)
    {
        using var rsa = RSA.Create(signer.PublicKey);
        return rsa.VerifyData(input.AsSpan(inputOffset, inputLength), signature.AsSpan(signatureOffset, signatureLength), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    protected override void Dispose(bool disposing)
    {
    }
}

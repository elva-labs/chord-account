using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.Options;

namespace Chord.Account.Issuer;

/// <summary>Wraps and unwraps the secret part of each Data Protection key.</summary>
internal interface IKeyRingWrapper
{
    byte[] Wrap(byte[] plaintext);

    byte[] Unwrap(byte[] ciphertext);
}

/// <summary>Wraps with the key ring's KMS key, through <c>Encrypt</c> and <c>Decrypt</c> with a fixed encryption context.</summary>
internal sealed class KmsKeyRingWrapper(IssuerSettings settings, Lazy<IAmazonKeyManagementService> client) : IKeyRingWrapper
{
    private static readonly Dictionary<string, string> Context = new() { ["purpose"] = "chord-issuer-data-protection" };

    public byte[] Wrap(byte[] plaintext)
    {
        using var stream = new MemoryStream(plaintext, writable: false);
        var response = client.Value.EncryptAsync(new EncryptRequest
        {
            KeyId = settings.KeyRingKeyArn,
            Plaintext = stream,
            EncryptionContext = new Dictionary<string, string>(Context),
        }).GetAwaiter().GetResult();
        return response.CiphertextBlob.ToArray();
    }

    public byte[] Unwrap(byte[] ciphertext)
    {
        using var stream = new MemoryStream(ciphertext, writable: false);
        var response = client.Value.DecryptAsync(new DecryptRequest
        {
            KeyId = settings.KeyRingKeyArn,
            CiphertextBlob = stream,
            EncryptionContext = new Dictionary<string, string>(Context),
        }).GetAwaiter().GetResult();
        return response.Plaintext.ToArray();
    }
}

/// <summary>An AES-GCM key in memory, for tests and for running the issuer on a machine.</summary>
internal sealed class LocalKeyRingWrapper : IKeyRingWrapper
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);

    public byte[] Wrap(byte[] plaintext)
    {
        using var aes = new AesGcm(_key, 16);
        var output = new byte[12 + plaintext.Length + 16];
        RandomNumberGenerator.Fill(output.AsSpan(0, 12));
        aes.Encrypt(output.AsSpan(0, 12), plaintext, output.AsSpan(12, plaintext.Length), output.AsSpan(12 + plaintext.Length));
        return output;
    }

    public byte[] Unwrap(byte[] ciphertext)
    {
        using var aes = new AesGcm(_key, 16);
        var plaintext = new byte[ciphertext.Length - 28];
        aes.Decrypt(ciphertext.AsSpan(0, 12), ciphertext.AsSpan(12, plaintext.Length), ciphertext.AsSpan(12 + plaintext.Length), plaintext);
        return plaintext;
    }
}

/// <summary>Encrypts each Data Protection key's secret with <see cref="IKeyRingWrapper"/> before it is stored.</summary>
internal sealed class KeyRingXmlEncryptor(IKeyRingWrapper wrapper) : IXmlEncryptor
{
    public const string ElementName = "wrappedKey";

    [DynamicDependency(DynamicallyAccessedMemberTypes.PublicConstructors, typeof(KeyRingXmlDecryptor))]
    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        var plaintext = Encoding.UTF8.GetBytes(plaintextElement.ToString(SaveOptions.DisableFormatting));
        var wrapped = wrapper.Wrap(plaintext);
        return new EncryptedXmlInfo(new XElement(ElementName, Convert.ToBase64String(wrapped)), typeof(KeyRingXmlDecryptor));
    }
}

/// <summary>Decrypts what <see cref="KeyRingXmlEncryptor"/> wrote. Data Protection creates it by type name.</summary>
internal sealed class KeyRingXmlDecryptor(IServiceProvider services) : IXmlDecryptor
{
    public XElement Decrypt(XElement encryptedElement)
    {
        var wrapper = services.GetRequiredService<IKeyRingWrapper>();
        var plaintext = wrapper.Unwrap(Convert.FromBase64String(encryptedElement.Value));
        return XElement.Parse(Encoding.UTF8.GetString(plaintext));
    }
}

/// <summary>
/// Keeps the key ring in its own table, one item per element: the element's name in <c>id</c> and the element in
/// <c>xml</c>. The issuer reads the whole table with <c>Scan</c> and writes with <c>PutItem</c>.
/// </summary>
internal sealed class DynamoDbXmlRepository(IssuerSettings settings, IAmazonDynamoDB client) : IXmlRepository
{
    public IReadOnlyCollection<XElement> GetAllElements()
    {
        var elements = new List<XElement>();
        Dictionary<string, AttributeValue>? start = null;
        do
        {
            var response = client.ScanAsync(new ScanRequest
            {
                TableName = settings.KeyRingTable,
                ConsistentRead = true,
                ExclusiveStartKey = start,
            }).GetAwaiter().GetResult();

            foreach (var item in response.Items ?? [])
            {
                if (item.TryGetValue("xml", out var xml) && xml.S is { } text)
                {
                    elements.Add(XElement.Parse(text));
                }
            }

            start = response.LastEvaluatedKey is { Count: > 0 } last ? last : null;
        }
        while (start is not null);

        return elements;
    }

    public void StoreElement(XElement element, string friendlyName)
    {
        _ = client.PutItemAsync(new PutItemRequest
        {
            TableName = settings.KeyRingTable,
            Item = new Dictionary<string, AttributeValue>
            {
                ["id"] = new() { S = friendlyName },
                ["xml"] = new() { S = element.ToString(SaveOptions.DisableFormatting) },
            },
        }).GetAwaiter().GetResult();
    }
}

/// <summary>Points Data Protection at the table and the wrapper.</summary>
internal sealed class ConfigureKeyRing(DynamoDbXmlRepository repository, IKeyRingWrapper wrapper) : IConfigureOptions<KeyManagementOptions>
{
    public void Configure(KeyManagementOptions options)
    {
        options.XmlRepository = repository;
        options.XmlEncryptor = new KeyRingXmlEncryptor(wrapper);
    }
}

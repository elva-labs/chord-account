using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using OpenIddict.Abstractions;

namespace Chord.Account.Issuer;

/// <summary>
/// What the issuer keeps about device codes in the account table: the time of each code's last poll, in
/// <c>POLL</c>, and the approved codes that have not been redeemed, in <c>DEVICECODE</c>, so that an approved
/// code's entry, which holds the login and avatar, is deleted once it is redeemed or once it expires.
/// </summary>
internal sealed class DeviceCodes(IssuerSettings settings, IAmazonDynamoDB client, IOpenIddictTokenManager tokens, TimeProvider time)
{
    public const string ApprovedPartition = "DEVICECODE";

    /// <summary>
    /// Records a poll of the device code. Returns false when the code's last poll was less than
    /// <see cref="Design.PollFloor"/> seconds ago. A code the issuer does not know is counted too.
    /// </summary>
    public async Task<bool> PollAsync(string deviceCode, CancellationToken cancellationToken)
    {
        var now = Ids.Seconds(time.GetUtcNow());
        try
        {
            _ = await client.PutItemAsync(new PutItemRequest
            {
                TableName = settings.AccountTable,
                Item = new Dictionary<string, AttributeValue>
                {
                    ["pk"] = Str("POLL#" + PollHash(deviceCode)),
                    ["sk"] = Str("POLL"),
                    ["last"] = Num(now),
                    ["ttl"] = Num(now + (long)Design.DeviceCodeLifetime.TotalSeconds),
                },
                ConditionExpression = "attribute_not_exists(pk) OR #last <= :floor",
                ExpressionAttributeNames = new Dictionary<string, string> { ["#last"] = "last" },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue> { [":floor"] = Num(now - Design.PollFloor) },
            }, cancellationToken);
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    /// <summary>Records an approved code's entry, which <see cref="PruneAsync"/> deletes once it is <paramref name="due"/>.</summary>
    public async Task ApproveAsync(string tokenId, DateTimeOffset due, CancellationToken cancellationToken)
    {
        var dueSeconds = Ids.Seconds(due);
        _ = await client.PutItemAsync(new PutItemRequest
        {
            TableName = settings.AccountTable,
            Item = new Dictionary<string, AttributeValue>
            {
                ["pk"] = Str(ApprovedPartition),
                ["sk"] = Str(tokenId),
                ["due"] = Num(dueSeconds),
                // A day after it is due, in case the prune never comes.
                ["ttl"] = Num(dueSeconds + 86_400),
            },
        }, cancellationToken);
    }

    /// <summary>Deletes an approved code's entry and the record of it.</summary>
    public async Task ForgetAsync(string tokenId, CancellationToken cancellationToken)
    {
        if (await tokens.FindByIdAsync(tokenId, cancellationToken) is { } token)
        {
            try
            {
                await tokens.DeleteAsync(token, cancellationToken);
            }
            catch (OpenIddictExceptions.ConcurrencyException)
            {
                // Another request deleted or changed it first; the next prune finds what is left.
                return;
            }
            catch (TransactionCanceledException)
            {
                return;
            }
        }

        _ = await client.DeleteItemAsync(new DeleteItemRequest
        {
            TableName = settings.AccountTable,
            Key = new Dictionary<string, AttributeValue> { ["pk"] = Str(ApprovedPartition), ["sk"] = Str(tokenId) },
        }, cancellationToken);
    }

    /// <summary>Deletes every approved code whose time has passed. Returns how many were deleted.</summary>
    public async Task<int> PruneAsync(CancellationToken cancellationToken)
    {
        var now = Ids.Seconds(time.GetUtcNow());
        var due = new List<string>();
        Dictionary<string, AttributeValue>? start = null;
        do
        {
            var page = await client.QueryAsync(new QueryRequest
            {
                TableName = settings.AccountTable,
                KeyConditionExpression = "pk = :pk",
                FilterExpression = "#due <= :now",
                ExpressionAttributeNames = new Dictionary<string, string> { ["#due"] = "due" },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":pk"] = Str(ApprovedPartition),
                    [":now"] = Num(now),
                },
                ProjectionExpression = "sk",
                ConsistentRead = true,
                ExclusiveStartKey = start,
            }, cancellationToken);
            due.AddRange(page.Items.Select(item => item["sk"].S));
            start = page.LastEvaluatedKey is { Count: > 0 } last ? last : null;
        }
        while (start is not null);

        foreach (var tokenId in due)
        {
            await ForgetAsync(tokenId, cancellationToken);
        }

        return due.Count;
    }

    /// <summary>The base64url SHA-256 of the device code, which the <c>POLL</c> item is kept under.</summary>
    public static string PollHash(string deviceCode) =>
        System.Buffers.Text.Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(deviceCode)));

    private static AttributeValue Str(string value) => new() { S = value };

    private static AttributeValue Num(long value) => new() { N = value.ToString(CultureInfo.InvariantCulture) };
}

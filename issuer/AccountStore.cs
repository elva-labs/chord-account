using System.Globalization;
using System.Security.Cryptography;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;

namespace Chord.Account.Issuer;

/// <summary>What the issuer reads and writes in the account table: <c>LINK</c>, <c>META</c>, <c>REVOKED</c> and <c>TICKET</c>.</summary>
internal sealed class AccountStore(IssuerSettings settings, IAmazonDynamoDB client, TimeProvider time)
{
    private const int Attempts = 3;

    /// <summary>
    /// Finds the account linked to the GitHub hash, creating it when there is none and <paramref name="create"/> is
    /// set, and records the terms on it. Returns the account id, or null when there is none and none is created.
    /// </summary>
    public async Task<string?> SignInAsync(string githubHash, string termsVersion, bool create, CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var accountId = await FindAsync(githubHash, cancellationToken);
            if (accountId is null && !create)
            {
                return null;
            }

            accountId ??= await CreateAsync(githubHash, cancellationToken);
            if (accountId is not null && await AcceptTermsAsync(accountId, termsVersion, cancellationToken))
            {
                return accountId;
            }
        }

        throw new InvalidOperationException("The account could not be found or created.");
    }

    /// <summary>
    /// Whether tokens issued at <paramref name="authTime"/> for the account and device may still be refreshed: the
    /// account exists, has not been signed out everywhere since, and the device carries no unexpired removal mark.
    /// With <paramref name="needsDevice"/>, the device must also have registered.
    /// </summary>
    public async Task<bool> MayRefreshAsync(string accountId, string deviceId, long authTime, bool needsDevice, CancellationToken cancellationToken)
    {
        var pk = AccountKey(accountId);
        List<TransactGetItem> items =
        [
            new TransactGetItem { Get = new Get { TableName = settings.AccountTable, Key = Key(pk, "META"), ProjectionExpression = "pk, signed_out_at" } },
            new TransactGetItem { Get = new Get { TableName = settings.AccountTable, Key = Key(pk, "REVOKED#" + deviceId), ProjectionExpression = "pk, #ttl", ExpressionAttributeNames = new() { ["#ttl"] = "ttl" } } },
        ];
        if (needsDevice)
        {
            items.Add(new TransactGetItem { Get = new Get { TableName = settings.AccountTable, Key = Key(pk, "DEVICE#" + deviceId), ProjectionExpression = "pk" } });
        }

        var response = await client.TransactGetItemsAsync(new TransactGetItemsRequest { TransactItems = items }, cancellationToken);
        if (needsDevice && response.Responses[2].Item is not { Count: > 0 })
        {
            return false;
        }

        var meta = response.Responses[0].Item;
        if (meta is not { Count: > 0 })
        {
            return false;
        }

        if (Number(meta, "signed_out_at") is { } signedOutAt && authTime < signedOutAt)
        {
            return false;
        }

        var revoked = response.Responses[1].Item;
        return revoked is not { Count: > 0 } || (Number(revoked, "ttl") is { } ttl && ttl <= Ids.Seconds(time.GetUtcNow()));
    }

    /// <summary>
    /// Deletes the ticket's item and returns what it held, so that a ticket is redeemed once. Returns null when there
    /// is no such ticket, or its time has passed.
    /// </summary>
    public async Task<DeviceTicket?> TakeTicketAsync(byte[] ticket, CancellationToken cancellationToken)
    {
        Dictionary<string, AttributeValue> item;
        try
        {
            var response = await client.DeleteItemAsync(new DeleteItemRequest
            {
                TableName = settings.AccountTable,
                Key = Key(TicketKey(ticket), "TICKET"),
                ConditionExpression = "attribute_exists(pk)",
                ReturnValues = ReturnValue.ALL_OLD,
            }, cancellationToken);
            item = response.Attributes;
        }
        catch (ConditionalCheckFailedException)
        {
            return null;
        }

        if (Number(item, "ttl") is not { } expires || expires <= Ids.Seconds(time.GetUtcNow())
            || Number(item, "created") is not { } created
            || !item.TryGetValue("account_id", out var account) || account.S is not { Length: > 0 } accountId
            || !item.TryGetValue("device_id", out var device) || device.S is not { Length: > 0 } deviceId)
        {
            return null;
        }

        return new DeviceTicket(accountId, deviceId, created);
    }

    /// <summary>The partition of a ticket's item: the base64url SHA-256 of the ticket's bytes.</summary>
    public static string TicketKey(byte[] ticket) => "TICKET#" + System.Buffers.Text.Base64Url.EncodeToString(SHA256.HashData(ticket));

    private async Task<string?> FindAsync(string githubHash, CancellationToken cancellationToken)
    {
        var response = await client.GetItemAsync(new GetItemRequest
        {
            TableName = settings.AccountTable,
            Key = Key(LinkKey(githubHash), "LINK"),
            ConsistentRead = true,
        }, cancellationToken);

        return response.Item is { Count: > 0 } item && item.TryGetValue("account_id", out var id) ? id.S : null;
    }

    /// <summary>Creates the link and the account together. Returns null when another sign-in created the link first.</summary>
    private async Task<string?> CreateAsync(string githubHash, CancellationToken cancellationToken)
    {
        var accountId = Ids.New();
        var created = Ids.Seconds(time.GetUtcNow());
        var zero = Num(0);

        try
        {
            _ = await client.TransactWriteItemsAsync(new TransactWriteItemsRequest
            {
                TransactItems =
                [
                    new TransactWriteItem
                    {
                        Put = new Put
                        {
                            TableName = settings.AccountTable,
                            Item = new Dictionary<string, AttributeValue>
                            {
                                ["pk"] = Str(LinkKey(githubHash)),
                                ["sk"] = Str("LINK"),
                                ["account_id"] = Str(accountId),
                                ["created"] = Num(created),
                            },
                            ConditionExpression = "attribute_not_exists(pk)",
                        },
                    },
                    new TransactWriteItem
                    {
                        Put = new Put
                        {
                            TableName = settings.AccountTable,
                            Item = new Dictionary<string, AttributeValue>
                            {
                                ["pk"] = Str(AccountKey(accountId)),
                                ["sk"] = Str("META"),
                                ["created"] = Num(created),
                                ["github_hash"] = Str(githubHash),
                                ["signed_out_at"] = zero,
                                ["feed"] = zero,
                                ["feed_floor"] = zero,
                                ["devices_version"] = zero,
                                ["schemas"] = new() { M = [] },
                                ["records"] = zero,
                                ["record_bytes"] = zero,
                                ["transcript_bytes"] = zero,
                                ["assets"] = zero,
                                ["asset_bytes"] = zero,
                                ["devices"] = zero,
                                ["settings"] = new() { M = [] },
                                ["sweep_pk"] = Str("SWEEP"),
                                ["sweep_due"] = Num(created + 86_400),
                            },
                            ConditionExpression = "attribute_not_exists(pk)",
                        },
                    },
                ],
            }, cancellationToken);
            return accountId;
        }
        catch (TransactionCanceledException)
        {
            return null;
        }
    }

    /// <summary>Records the terms on the account, only while it exists.</summary>
    private async Task<bool> AcceptTermsAsync(string accountId, string termsVersion, CancellationToken cancellationToken)
    {
        try
        {
            _ = await client.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = settings.AccountTable,
                Key = Key(AccountKey(accountId), "META"),
                UpdateExpression = "SET terms_version = :version, terms_at = :at",
                ConditionExpression = "attribute_exists(pk)",
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":version"] = Str(termsVersion),
                    [":at"] = Num(Ids.Seconds(time.GetUtcNow())),
                },
            }, cancellationToken);
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    private static string LinkKey(string githubHash) => "GITHUB#" + githubHash;

    private static string AccountKey(string accountId) => "ACCOUNT#" + accountId;

    private static Dictionary<string, AttributeValue> Key(string pk, string sk) => new() { ["pk"] = Str(pk), ["sk"] = Str(sk) };

    private static AttributeValue Str(string value) => new() { S = value };

    private static AttributeValue Num(long value) => new() { N = value.ToString(CultureInfo.InvariantCulture) };

    private static long? Number(Dictionary<string, AttributeValue> item, string name) =>
        item.TryGetValue(name, out var value) && long.TryParse(value.N, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) ? number : null;
}

/// <summary>A redeemed ticket: whose token it is for, and when the ticket was drawn.</summary>
internal sealed record DeviceTicket(string AccountId, string DeviceId, long Created);

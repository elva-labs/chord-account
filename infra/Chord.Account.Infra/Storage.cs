using Amazon.CDK;
using Amazon.CDK.AWS.DynamoDB;
using Amazon.CDK.AWS.KMS;
using Amazon.CDK.AWS.S3;
using Amazon.CDK.AWS.SecretsManager;
using Constructs;
using Attribute = Amazon.CDK.AWS.DynamoDB.Attribute;

namespace Chord.Account.Infra;

/// <summary>
/// Everything that holds data or keys. All of it outlives the stack but the origin secret, which a new stack
/// generates afresh.
/// </summary>
internal sealed class Storage : Construct
{
    public Storage(Construct scope, string id, Settings settings)
        : base(scope, id)
    {
        // The account table and the bucket are the second of each. The first, which holds accounts in the
        // shape from before wire 0.2.0, is retained outside the stack and read by nothing.
        AccountTable = NewTable("AccountTableV2", "pk", "sk", "ttl", pointInTimeRecovery: true);
        // Keys only: an item's other attributes change on every write, and the sweep reads the item itself.
        AccountTable.AddGlobalSecondaryIndex(new GlobalSecondaryIndexProps
        {
            IndexName = "sweep",
            PartitionKey = Text("sweep_pk"),
            SortKey = new Attribute { Name = "sweep_due", Type = AttributeType.NUMBER },
            ProjectionType = ProjectionType.KEYS_ONLY,
        });

        // Nothing keeps what is deleted from this table: an envelope goes when its event ends.
        NotificationsTable = NewTable("NotificationsTable", "pk", "sk", "ttl");
        // What the inbox worker visits, in the order it comes due. Keys only, so no envelope is copied into it.
        NotificationsTable.AddGlobalSecondaryIndex(new GlobalSecondaryIndexProps
        {
            IndexName = "due",
            PartitionKey = Text("due_pk"),
            SortKey = new Attribute { Name = "due", Type = AttributeType.NUMBER },
            ProjectionType = ProjectionType.KEYS_ONLY,
        });

        // Nothing keeps what is deleted from this table either: an envelope goes when its message ends. It is a table of
        // its own, so that no grant on notifications reaches a message.
        MessagesTable = NewTable("MessagesTable", "pk", "sk", "ttl");
        MessagesTable.AddGlobalSecondaryIndex(new GlobalSecondaryIndexProps
        {
            IndexName = "due",
            PartitionKey = Text("due_pk"),
            SortKey = new Attribute { Name = "due", Type = AttributeType.NUMBER },
            ProjectionType = ProjectionType.KEYS_ONLY,
        });

        // The key schema and indexes of Community.OpenIddict.AmazonDynamoDB 4.
        OpenIddictTable = NewTable("OpenIddictTable", "PartitionKey", "SortKey", "ttl");
        OpenIddictTable.AddGlobalSecondaryIndex(new GlobalSecondaryIndexProps
        {
            IndexName = "ApplicationId-index",
            PartitionKey = Text("ApplicationId"),
            SortKey = Text("SortKey"),
        });
        OpenIddictTable.AddGlobalSecondaryIndex(new GlobalSecondaryIndexProps
        {
            IndexName = "Subject-index",
            PartitionKey = Text("Subject"),
            SortKey = Text("SearchKey"),
        });

        KeyRingTable = NewTable("KeyRingTable", "id");

        Bucket = new Bucket(this, "BucketV2", new BucketProps
        {
            BlockPublicAccess = BlockPublicAccess.BLOCK_ALL,
            Encryption = BucketEncryption.S3_MANAGED,
            EnforceSSL = true,
            RemovalPolicy = RemovalPolicy.RETAIN,
            LifecycleRules = new ILifecycleRule[]
            {
                new LifecycleRule
                {
                    ObjectSizeGreaterThan = 128 * 1024,
                    Transitions = new ITransition[]
                    {
                        new Transition
                        {
                            StorageClass = StorageClass.INFREQUENT_ACCESS,
                            TransitionAfter = Duration.Days(30),
                        },
                    },
                },
                // Behind the inbox worker and the sweep, which delete a message's parts when it ends. A part can be
                // needed for three days from when the message was written, and is put within them.
                new LifecycleRule
                {
                    Prefix = "m/",
                    Expiration = Duration.Days(7),
                },
            },
        });
        // CloudFormation types this property as a string.
        ((CfnBucket)Bucket.Node.DefaultChild!).AddPropertyOverride(
            "LifecycleConfiguration.Rules.0.ObjectSizeGreaterThan", "131072");

        SigningKey = new Key(this, "SigningKey", new KeyProps
        {
            Description = "Chord account: signs the issuer's tokens",
            KeySpec = KeySpec.RSA_2048,
            KeyUsage = KeyUsage.SIGN_VERIFY,
            RemovalPolicy = RemovalPolicy.RETAIN,
        });

        KeyRingKey = new Key(this, "KeyRingKey", new KeyProps
        {
            Description = "Chord account: wraps the issuer's Data Protection key ring",
            EnableKeyRotation = true,
            RemovalPolicy = RemovalPolicy.RETAIN,
        });

        // Every account's GitHub link depends on this value. CloudFormation generates a new one when these
        // settings or the logical id change, so neither may.
        GitHubHashKey = new Secret(this, "GitHubHashKey", new SecretProps
        {
            Description = "Chord account: the key of the GitHub id hash",
            GenerateSecretString = new SecretStringGenerator { PasswordLength = 32, ExcludePunctuation = true },
            RemovalPolicy = RemovalPolicy.RETAIN,
        });

        // Created without a value: the Deploy workflow writes it.
        GitHubClientSecret = new CfnSecret(this, "GitHubClientSecret", new CfnSecretProps
        {
            Name = settings.GitHubClientSecretName,
            Description = "Chord account: the GitHub App's client secret",
        });
        GitHubClientSecret.ApplyRemovalPolicy(RemovalPolicy.RETAIN_ON_UPDATE_OR_DELETE);

        OriginSecret = new Secret(this, "OriginSecret", new SecretProps
        {
            Description = "Chord account: the header CloudFront proves itself to the functions with",
            GenerateSecretString = new SecretStringGenerator { PasswordLength = 64, ExcludePunctuation = true },
        });
    }

    public Table AccountTable { get; }

    public Table NotificationsTable { get; }

    public Table MessagesTable { get; }

    public Table OpenIddictTable { get; }

    public Table KeyRingTable { get; }

    public Bucket Bucket { get; }

    public Key SigningKey { get; }

    public Key KeyRingKey { get; }

    public Secret GitHubHashKey { get; }

    public CfnSecret GitHubClientSecret { get; }

    public Secret OriginSecret { get; }

    private static Attribute Text(string name) => new() { Name = name, Type = AttributeType.STRING };

    private Table NewTable(
        string id, string partitionKey, string? sortKey = null, string? ttl = null,
        bool pointInTimeRecovery = false) =>
        new(this, id, new TableProps
        {
            PartitionKey = Text(partitionKey),
            SortKey = sortKey is null ? null : Text(sortKey),
            TimeToLiveAttribute = ttl,
            BillingMode = BillingMode.PAY_PER_REQUEST,
            DeletionProtection = true,
            PointInTimeRecoverySpecification = pointInTimeRecovery
                ? new PointInTimeRecoverySpecification { PointInTimeRecoveryEnabled = true }
                : null,
            RemovalPolicy = RemovalPolicy.RETAIN,
        });
}

using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Amazon.CDK.CXAPI;

namespace Chord.Account.Infra;

/// <summary>
/// What the synthesized templates have to hold. Every synth runs these, and one that fails stops it.
/// </summary>
internal static partial class Checks
{
    private static readonly string[] IssuerGrants = Grants(
        ("logs:CreateLogStream logs:PutLogEvents", "IssuerLogs"),
        ("dynamodb:GetItem dynamodb:PutItem dynamodb:UpdateItem", "StorageAccountTableV2"),
        ("dynamodb:DeleteItem", "StorageAccountTableV2"),
        ("dynamodb:BatchGetItem dynamodb:BatchWriteItem dynamodb:DeleteItem dynamodb:GetItem dynamodb:PutItem "
            + "dynamodb:Query dynamodb:UpdateItem", "StorageOpenIddictTable"),
        ("dynamodb:Query", "StorageOpenIddictTable/index/ApplicationId-index"),
        ("dynamodb:Query", "StorageOpenIddictTable/index/Subject-index"),
        ("dynamodb:PutItem dynamodb:Scan", "StorageKeyRingTable"),
        ("kms:GetPublicKey kms:Sign", "StorageSigningKey"),
        ("kms:Decrypt kms:Encrypt", "StorageKeyRingKey"),
        ("secretsmanager:GetSecretValue", "StorageGitHubHashKey"),
        ("secretsmanager:GetSecretValue", "StorageGitHubClientSecret"));

    private static readonly string[] DeviceCodePruneGrants = Grants(
        ("logs:CreateLogStream logs:PutLogEvents", "DeviceCodePruneLogs"),
        ("dynamodb:DeleteItem dynamodb:Query", "StorageAccountTableV2"),
        ("dynamodb:DeleteItem dynamodb:GetItem dynamodb:Query dynamodb:UpdateItem", "StorageOpenIddictTable"));

    private static readonly string[] ApiGrants = Grants(
        ("logs:CreateLogStream logs:PutLogEvents", "ApiLogs"),
        ("dynamodb:BatchGetItem dynamodb:BatchWriteItem dynamodb:ConditionCheckItem dynamodb:DeleteItem "
            + "dynamodb:GetItem dynamodb:PutItem dynamodb:Query dynamodb:UpdateItem", "StorageAccountTableV2"),
        ("dynamodb:Query", "StorageAccountTableV2/index/sweep"),
        ("dynamodb:BatchGetItem dynamodb:PutItem dynamodb:Query dynamodb:UpdateItem", "StorageNotificationsTable"),
        ("dynamodb:BatchGetItem dynamodb:DeleteItem dynamodb:PutItem dynamodb:Query dynamodb:UpdateItem", "StorageMessagesTable"),
        ("s3:GetObject s3:PutObject", "StorageBucketV2/a/*"),
        ("s3:GetObject s3:PutObject", "StorageBucketV2/m/*"),
        ("s3:GetObject s3:PutObject", "StorageBucketV2/t/*"),
        ("iot:DeleteConnection", IotClients),
        ("iot:Publish", IotHints));

    /// <summary>Every client of IoT in the stack's account and region, as <see cref="Render"/> writes it.</summary>
    private const string IotClients = "arn:AWS::Partition:iot:AWS::Region:AWS::AccountId:client/*";

    /// <summary>The topics of the service's own frames to one device each, likewise.</summary>
    private const string IotHints = "arn:AWS::Partition:iot:AWS::Region:AWS::AccountId:topic/chord/v1/*/*/server";

    private static readonly string[] AuthorizerGrants = Grants(
        ("logs:CreateLogStream logs:PutLogEvents", "RelayAuthorizerLogs"),
        ("dynamodb:GetItem", "StorageAccountTableV2"));

    private static readonly string[] PushProofGrants = Grants(
        ("logs:CreateLogStream logs:PutLogEvents", "PushProofSenderLogs"));

    private static readonly string[] SweeperGrants = Grants(
        ("logs:CreateLogStream logs:PutLogEvents", "SweeperLogs"),
        ("dynamodb:BatchGetItem dynamodb:BatchWriteItem dynamodb:ConditionCheckItem dynamodb:DeleteItem "
            + "dynamodb:GetItem dynamodb:PutItem dynamodb:Query dynamodb:UpdateItem", "StorageAccountTableV2"),
        ("dynamodb:Query", "StorageAccountTableV2/index/sweep"),
        ("dynamodb:BatchWriteItem dynamodb:Query", "StorageNotificationsTable"),
        ("dynamodb:BatchGetItem dynamodb:BatchWriteItem dynamodb:Query", "StorageMessagesTable"),
        ("s3:DeleteObject", "StorageBucketV2/a/*"),
        ("s3:DeleteObject", "StorageBucketV2/m/*"),
        ("s3:DeleteObject", "StorageBucketV2/t/*"),
        ("s3:ListBucket", "StorageBucketV2"));

    private static readonly string[] InboxWorkerGrants = Grants(
        ("logs:CreateLogStream logs:PutLogEvents", "InboxWorkerLogs"),
        ("dynamodb:BatchGetItem dynamodb:DeleteItem", "StorageNotificationsTable"),
        ("dynamodb:Query", "StorageNotificationsTable/index/due"),
        ("dynamodb:BatchGetItem dynamodb:DeleteItem dynamodb:PutItem dynamodb:UpdateItem", "StorageMessagesTable"),
        ("dynamodb:Query", "StorageMessagesTable/index/due"),
        ("s3:DeleteObject s3:GetObject", "StorageBucketV2/m/*"),
        ("dynamodb:BatchGetItem dynamodb:Query", "StorageAccountTableV2"));

    /// <summary>What a function that hands messages to the queue is given on a stage with a sender.</summary>
    private static readonly string[] QueueingGrants = Grants(("sqs:SendMessage", "NotificationsQueue"));

    /// <summary>The sender's grants. Its role is shared with the push proof's function, which adds its own log.</summary>
    private static readonly string[] SenderGrants = Grants(
        ("logs:CreateLogStream logs:PutLogEvents", "NotificationsSenderLogs"),
        ("dynamodb:BatchGetItem dynamodb:UpdateItem", "StorageAccountTableV2"),
        ("dynamodb:BatchGetItem", "StorageNotificationsTable"),
        ("sqs:ChangeMessageVisibility sqs:DeleteMessage sqs:GetQueueAttributes sqs:GetQueueUrl sqs:ReceiveMessage",
            "NotificationsQueue"));

    public static void Run(CloudAssembly assembly, Settings settings)
    {
        var stacks = assembly.Stacks.ToDictionary(stack => stack.StackName);
        JsonNode Json(string file) => JsonNode.Parse(File.ReadAllText(Path.Combine(assembly.Directory, file)))!;
        var artifacts = Json("manifest.json")["artifacts"]!;
        bool In(string stack, string region) =>
            Text(artifacts[stack]!["environment"]).EndsWith($"/{region}", StringComparison.Ordinal);
        Require(
            stacks.Keys.Order().SequenceEqual(new[] { settings.MainStackName, settings.EdgeStackName }.Order()),
            $"the stacks are {settings.MainStackName} and {settings.EdgeStackName}");
        Require(In(settings.EdgeStackName, "us-east-1"), "the edge stack is in us-east-1");
        Require(In(settings.MainStackName, "eu-north-1"), "the main stack is in eu-north-1");

        Template Read(string name) => new(Json(stacks[name].TemplateFile)["Resources"]!.AsObject());
        var edge = Read(settings.EdgeStackName);
        var main = Read(settings.MainStackName);

        var outputs = Json(stacks[settings.MainStackName].TemplateFile)["Outputs"]!;
        var loadEnabled = settings.OwnRelay && settings.Stage == "dev";
        var commit = System.Environment.GetEnvironmentVariable("GITHUB_SHA") ?? "unverified";
        Require(outputs["RelayLoadCommit"]?["Value"]?.ToString() == (loadEnabled ? commit : null),
            "only the dev load stack reports the deployment commit");
        Require(main.OfType("AWS::CodeBuild::Project").Count() == (loadEnabled ? 1 : 0)
            && main.OfType("AWS::IAM::Role").Count(role => Short(role.Id) is "LoadRunner" or "LoadWorker") == (loadEnabled ? 2 : 0),
            "only the dev relay has a load project and its two roles");
        if (loadEnabled)
        {
            var load = main.Single("AWS::CodeBuild::Project");
            Require(Text(load["ConcurrentBuildLimit"]) == "1"
                && Text(load["TimeoutInMinutes"]) == "1620" && Text(load["Source"]!["Type"]) == "NO_SOURCE"
                && Text(load["LogsConfig"]!["CloudWatchLogs"]!["Status"]) == "DISABLED",
                "one fixed dev worker holds the connections without build logs");
            var mode = settings.RelayAccounts != "*" ? "listed" : settings.RelayTickets ? "tickets" : "access";
            var loadVariables = load["Environment"]!["EnvironmentVariables"]!.AsArray();
            Require(Text(outputs["RelayLoadMode"]!["Value"]) == mode
                && Text(loadVariables.Single(v => Text(v!["Name"]) == "LOAD_MODE")!["Value"]) == mode,
                "the runner and worker check the deployed enrolment and ticket mode");
        }

        if (settings.OwnRelay)
        {
            var url = main.OfType("AWS::Lambda::Url").Single().Id;
            Require(!outputs.ToJsonString().Contains(url, StringComparison.Ordinal), "no stack output exposes the check URL");
        }
        Edge(edge, settings);
        AlarmMail(main, edge, settings);
        Require(!main.OfType("AWS::WAFv2::LoggingConfiguration").Any(), "no web ACL log is kept");
        Tables(main);
        Buckets(main, settings);
        Keys(main, settings);
        Functions(main, settings);
        Apis(main, $"https://{settings.Domain}/");
        Distribution(main);
        Records(main, settings);
        RelayParts(main, settings, Render(outputs["CentralTopic"]!["Value"]));
        Push(main, settings);
        Notifications(main, settings, DeployedPage(assembly, settings, main, "privacy.html"));
    }

    private static void AlarmMail(Template main, Template edge, Settings settings)
    {
        var inputs = edge.OfType("AWS::SNS::Subscription").Concat(main.OfType("AWS::SNS::Subscription"))
            .Select(s => s.Resource["Properties"]!).ToList();
        var addresses = inputs.Where(p => Text(p["Protocol"]) == "email").ToList();
        Require(addresses.Count == (settings.AlarmEmail != null ? 1 : 0)
            && addresses.All(p => Render(p["TopicArn"]) == "BudgetTopic"), "only the stage budget topic sends email");
        Require(inputs.Where(p => Text(p["Protocol"]) == "lambda").Select(p => Render(p["TopicArn"])).Order()
            .SequenceEqual(new[] { "IssuerAlarms", "NotificationAlarms", "RelayAlarms", "NotificationBudgetTopic",
                "RelayBudgetInput" }.Order()),
            "five distinct inputs reach the stage forwarder");
        Require(inputs.Where(p => Text(p["Protocol"]) == "lambda").All(p =>
                Render(p["Endpoint"]) is "MailForwarder" ||
                Render(p["Endpoint"]) == $"arn:AWS::Partition:lambda:us-east-1:AWS::AccountId:function:{AlarmDelivery.Name(settings)}"),
            "every input invokes the stage forwarder");
        Require(edge.Named("MailForwarder")["Properties"]!["DeadLetterConfig"] != null
            && Text(edge.Named("MailForwarder")["Properties"]!["Timeout"]) == "60"
            && Text(edge.Named("MailForwarderEventInvokeConfig")["Properties"]!["MaximumRetryAttempts"]) == "2",
            "mail retries and has a dead-letter queue");
        Require(edge.Resources["BudgetTopic70908724"]?["Type"]?.ToString() == "AWS::SNS::Topic"
            && edge.Named("MailTrouble")["Properties"]!["Metrics"]!.AsArray()
                .Any(metric => metric?["MetricStat"]?["Metric"]?["MetricName"]?.ToString() == "NumberOfMessagesSent")
            && Render(edge.Named("MailTrouble")["Properties"]!["AlarmActions"]!.AsArray().Single()) == "BudgetTopic",
            "the stage delivery alarm bypasses the forwarder on the existing topic");
        var topicPolicy = Statements(edge.Named("BudgetTopicPolicy")["Properties"]!).ToList();
        Require(topicPolicy.Count == 2 && topicPolicy.Any(statement => Text(statement["Effect"]) == "Deny"
                && Text(statement["Condition"]!["Bool"]!["aws:SecureTransport"]) == "false")
            && topicPolicy.Any(statement => Text(statement["Effect"]) == "Allow"
                && Text(statement["Principal"]!["Service"]) == "cloudwatch.amazonaws.com"
                && Text(statement["Action"]) == "sns:Publish"
                && Render(statement["Condition"]!["ArnEquals"]!["aws:SourceArn"]) ==
                    $"arn:AWS::Partition:cloudwatch:AWS::Region:AWS::AccountId:alarm:{AlarmDelivery.Name(settings)}"),
            "only the local delivery alarm has a publish grant in the TLS topic policy");
        var grants = Statements(edge.Named("MailPublisherDefaultPolicy")["Properties"]!).ToList();
        Require(Render(grants.Single(statement => Text(statement["Action"]) == "sns:Publish")["Resource"]) == "BudgetTopic",
            "the forwarder publishes only to the local central topic");
        const string profile = "arn:AWS::Partition:bedrock:eu-north-1:AWS::AccountId:inference-profile/" + AlarmDelivery.Profile;
        Require(Text(edge.Named("MailForwarder")["Properties"]!["Environment"]!["Variables"]!["MAIL_PROFILE"])
            == AlarmDelivery.Profile, "the mail function uses the authorised profile");
        var bedrock = grants.Where(statement => Many(statement["Action"])
            .Any(action => Text(action).StartsWith("bedrock:", StringComparison.Ordinal))).ToList();
        Require(bedrock.Count == 2 && bedrock.All(statement => Text(statement["Action"]) == "bedrock:InvokeModel")
            && bedrock.Any(statement => Render(statement["Resource"]) == profile)
            && bedrock.Any(statement => Render(statement["Condition"]?["StringEquals"]?["bedrock:InferenceProfileArn"]) == profile
                && Many(statement["Resource"]).Select(Render).Order().SequenceEqual(
                    new[] { "", "eu-north-1" }
                        .Select(region => $"arn:AWS::Partition:bedrock:{region}::foundation-model/{AlarmDelivery.Model}"))),
            "only the mail model via the Stockholm global profile can be invoked");
    }

    /// <summary>
    /// The text of a page as the stack deploys it: the file in the asset the pages bucket is filled from, or null
    /// when that asset has no such file.
    /// </summary>
    private static string? DeployedPage(CloudAssembly assembly, Settings settings, Template main, string page)
    {
        var keys = main.Single("Custom::CDKBucketDeployment")["SourceObjectKeys"]!.AsArray();
        Require(keys.Count == 1, "the pages bucket is filled from one asset");
        var hash = Text(keys[0]).EndsWith(".zip", StringComparison.Ordinal) ? Text(keys[0])[..^4] : Text(keys[0]);
        var manifest = JsonNode.Parse(File.ReadAllText(
            Path.Combine(assembly.Directory, $"{settings.MainStackName}.assets.json")))!;
        var source = manifest["files"]?[hash]?["source"];
        Require(source is not null && Text(source["packaging"]) == "zip",
            "the pages bucket's asset is a directory in the cloud assembly");
        var file = Path.Combine(assembly.Directory, Text(source!["path"]), page);
        return File.Exists(file) ? File.ReadAllText(file) : null;
    }

    /// <summary>Whether the privacy page has its entry for a provider, and the entry names it.</summary>
    private static bool NamesProvider(string? privacy, string name)
    {
        var entry = $"<li id=\"recipient-{name.ToLowerInvariant()}\">";
        if (privacy is null)
        {
            return false;
        }

        var start = privacy.IndexOf(entry, StringComparison.Ordinal);
        if (start < 0 || privacy.IndexOf(entry, start + 1, StringComparison.Ordinal) >= 0)
        {
            return false;
        }

        var end = privacy.IndexOf("</li>", start, StringComparison.Ordinal);
        return end > start && privacy[start..end].Contains(name, StringComparison.Ordinal);
    }

    /// <summary>
    /// Notifications are on for an account only on a stage with a sender, and only once the privacy page the stage
    /// serves names each provider among its recipients. The queues, the sender and the inbox worker are as the design gives
    /// them, and share the notifications' cost tag with their table.
    /// </summary>
    private static void Notifications(Template main, Settings settings, string? privacy)
    {
        if (settings.NotificationAccounts.Length > 0)
        {
            Require(settings.HasSender,
                "notifications are turned on only on a stage with a Firebase project or an APNs key");
            foreach (var provider in new[] { "Google", "Apple" })
            {
                var configured = provider == "Google" ? settings.Firebase is not null : settings.Apple.Length > 0;
                Require(!configured || NamesProvider(privacy, provider),
                    $"notifications are turned on only once the privacy page the stack deploys has one entry for {provider}");
            }
        }

        var queues = main.OfType("AWS::SQS::Queue").ToList();
        var mappings = main.OfType("AWS::Lambda::EventSourceMapping").Select(mapping => mapping.Resource["Properties"]!).ToList();
        if (!settings.HasSender)
        {
            Require(queues.Count == 0 && mappings.Count == 0
                    && !main.Resources.Any(resource => Short(resource.Key).StartsWith("NotificationsSender", StringComparison.Ordinal)),
                "a stage without a provider has no queue and no sender");
        }
        else
        {
            Require(queues.Count == 2, "there are two queues, the notifications' and its dead-letter queue");
            var queue = main.Named("NotificationsQueue")["Properties"]!;
            var deadLetters = main.Named("NotificationsDeadLetters")["Properties"]!;
            Require(
                queue["SqsManagedSseEnabled"]?.GetValue<bool>() == true
                    && deadLetters["SqsManagedSseEnabled"]?.GetValue<bool>() == true
                    && queue["KmsMasterKeyId"] is null && deadLetters["KmsMasterKeyId"] is null,
                "both queues are encrypted with SQS's own keys");
            Require(
                Render(queue["RedrivePolicy"]!["deadLetterTargetArn"]) == "NotificationsDeadLetters"
                    && queue["RedrivePolicy"]!["maxReceiveCount"]!.GetValue<int>() == Infra.Notifications.Tries
                    && deadLetters["MessageRetentionPeriod"]!.GetValue<int>() == 86_400
                    && queue["MessageRetentionPeriod"]!.GetValue<int>() == 900,
                "a message is tried five times and then kept a day in the dead-letter queue");
            var mapping = mappings.Single();
            Require(
                Render(mapping["FunctionName"]) == "NotificationsSenderFunction"
                    && Render(mapping["EventSourceArn"]) == "NotificationsQueue"
                    && mapping["BatchSize"]!.GetValue<int>() == 1
                    && mapping["ScalingConfig"]!["MaximumConcurrency"]!.GetValue<int>() == 5
                    && mapping["FunctionResponseTypes"]!.ToJsonString() == """["ReportBatchItemFailures"]""",
                "the sender takes the queue's messages one at a time, five at most at once for the service");

            var variables = main.Named("NotificationsSenderFunction")["Properties"]!["Environment"]!["Variables"]!.AsObject();
            var names = new List<string>
            {
                "CHORD_ACCOUNT_TABLE", "CHORD_NOTIFICATIONS_QUEUE", "CHORD_NOTIFICATIONS_TABLE", "RUST_LOG",
            };
            if (settings.Firebase is { } firebase)
            {
                names.AddRange(["CHORD_NOTIFICATIONS_ENVIRONMENT", "CHORD_PUSH_PROJECT", "CHORD_PUSH_AUDIENCE", "CHORD_PUSH_SERVICE_ACCOUNT"]);
                Require(Text(variables["CHORD_PUSH_PROJECT"]) == firebase.Project
                        && Text(variables["CHORD_PUSH_AUDIENCE"]) == firebase.Audience
                        && Text(variables["CHORD_PUSH_SERVICE_ACCOUNT"]) == firebase.ServiceAccount
                        && Text(variables["CHORD_NOTIFICATIONS_ENVIRONMENT"]) == firebase.Environment,
                    "the sender uses the stage's Firebase project");
            }

            foreach (var apple in settings.Apple)
            {
                names.AddRange([apple.SecretVariable, apple.TopicVariable]);
                Require(Text(variables[apple.SecretVariable]) == apple.SecretArn
                        && Text(variables[apple.TopicVariable]) == apple.Topic,
                    "the sender has a separate secret reference and topic for each APNs environment");
            }

            Require(variables.Select(variable => variable.Key).Order().SequenceEqual(names.Order())
                    && Render(variables["CHORD_NOTIFICATIONS_QUEUE"]) == "NotificationsQueue"
                    && main.Named("NotificationsSenderFunction")["Properties"]!["Code"]!.ToJsonString()
                        == main.Named("ApiFunction")["Properties"]!["Code"]!.ToJsonString(),
                "the sender is the API's program, given its tables, its queue and the stage's providers");
            var role = main.Named("PushProofSenderRole")["Properties"]!;
            var trust = role["AssumeRolePolicyDocument"]!["Statement"]!.AsArray().Single()!;
            Require(
                Text(role["RoleName"]) == settings.SenderRoleName
                    && trust["Principal"]!.ToJsonString() == """{"Service":"lambda.amazonaws.com"}"""
                    && Render(main.Named("NotificationsSenderFunction")["Properties"]!["Role"]) == "PushProofSenderRole",
                "the sender runs as the role with the name Google trusts, which is for Lambda alone");
            var refused = main.Named("NotificationsSenderRefused")["Properties"]!;
            Require(
                Render(refused["LogGroupName"]) == "NotificationsSenderLogs"
                    && Text(refused["FilterPattern"]) == "?\"chord_push_refused\" ?\"chord_push_credentials\""
                        + (settings.Apple.Length == 0 ? "" : " ?\"chord_push_apns_server_error\""),
                "the sender's log is watched for provider refusals and for credentials it could not show");
        }

        var tagged = main.Resources
            .Where(resource => resource.Value!["Properties"]?["Tags"] is JsonArray tags
                && tags.Any(tag => Text(tag!["Key"]) == Infra.Notifications.CostTagKey
                    && Text(tag["Value"]) == Infra.Notifications.CostTagValue))
            .Where(resource => Text(resource.Value!["Type"]) is not ("AWS::IAM::Role" or "AWS::Lambda::EventSourceMapping"))
            .Select(resource => Short(resource.Key))
            .Order(StringComparer.Ordinal);
        var expected = new[] { "StorageNotificationsTable", "InboxWorkerFunction", "InboxWorkerLogs" }
            .Concat(!settings.HasSender
                ? Array.Empty<string>()
                : new[] { "NotificationsQueue", "NotificationsDeadLetters", "NotificationsSenderFunction", "NotificationsSenderLogs" })
            .Order(StringComparer.Ordinal);
        Require(tagged.SequenceEqual(expected),
            $"the notifications' table, queues and functions carry its cost tag, and has: {string.Join(", ", tagged)}");
    }

    private static void Push(Template main, Settings settings)
    {
        // The sender's role keeps the logical id it had as the proof's own role, so it is not one of the proof's parts.
        var there = main.Resources.Any(resource => Short(resource.Key).StartsWith("PushProof", StringComparison.Ordinal)
            && Short(resource.Key) != "PushProofSenderRole");
        Require(there == settings.PushProof && !(there && settings.IsProduction),
            "the push proof is there only where it is asked for, and never in production");
        if (!there)
        {
            return;
        }

        Require(
            Render(main.Named("PushProofSenderFunction")["Properties"]!["Role"]) == "PushProofSenderRole",
            "the push proof runs as the sender's role, which Google trusts by its name");
        Require(
            Text(main.Named("PushProofSenderFunction")["Properties"]!["FunctionName"]) == $"chord-account-push-proof-sender-{settings.Stage}",
            "the push proof's function has the fixed name the Push proof workflow invokes");
        // Spelled out here, so that a change to what Google is asked with is made twice.
        var variables = main.Named("PushProofSenderFunction")["Properties"]!["Environment"]!["Variables"]!.AsObject();
        Require(
            variables.Select(variable => $"{variable.Key}={variable.Value!.ToJsonString()}").Order(StringComparer.Ordinal)
                .SequenceEqual(new[]
                {
                    "CHORD_PUSH_AUDIENCE=\"//iam.googleapis.com/projects/93345804309/locations/global/"
                        + "workloadIdentityPools/chord-account/providers/aws-lambda\"",
                    "CHORD_PUSH_PROJECT=\"chord-dev-30fd8\"",
                    "CHORD_PUSH_SERVICE_ACCOUNT=\"fcm-sender@chord-dev-30fd8.iam.gserviceaccount.com\"",
                    "RUST_LOG=\"warn\"",
                }),
            "the push proof is given the dev stage's Firebase project, provider and service account, and nothing else");
        Require(
            main.OfType("AWS::Lambda::Url").All(url =>
                    IsFunctionOtherThan(main, "PushProofSenderFunction", url.Resource["Properties"]!["TargetFunctionArn"]))
                && main.OfType("AWS::Lambda::EventSourceMapping").All(mapping =>
                    Render(mapping.Resource["Properties"]!["FunctionName"]) == "NotificationsSenderFunction")
                && main.OfType("AWS::Lambda::Permission").All(permission =>
                    IsFunctionOtherThan(main, "PushProofSenderFunction", permission.Resource["Properties"]!["FunctionName"])),
            "no resource-based permission lets anything invoke the push proof, and every permission refers to the function it is for");
        // Who may invoke it: the Push proof workflow's role, through one statement, alongside the dev relay functions.
        var invokers = main.OfType("AWS::IAM::Policy")
            .SelectMany(policy => Statements(policy.Resource["Properties"]!)
                .Where(statement => Many(statement["Action"]).Any(action => Text(action).StartsWith("lambda:", StringComparison.Ordinal)))
                .SelectMany(statement =>
                    from role in policy.Resource["Properties"]!["Roles"]!.AsArray()
                    from action in Many(statement["Action"])
                    from resource in Many(statement["Resource"])
                    select $"{Render(role)} {Render(action)} {Render(resource)} {statement["Condition"]?.ToJsonString() ?? ""}".TrimEnd()))
            .ToArray();
        Require(
            invokers.Order().SequenceEqual(new[]
                {
                    "PushProofRunnerRole lambda:InvokeFunction PushProofSenderFunction",
                    $"AlarmMail lambda:GetPolicy arn:AWS::Partition:lambda:us-east-1:AWS::AccountId:function:{AlarmDelivery.Name(settings)}",
                }
                .Concat(settings.OwnRelay ? new[]
                {
                    "OwnRelease lambda:GetFunctionUrlConfig RelayCheckFunction",
                    "WatchOperator lambda:InvokeFunction WatchProbe",
                    "WatchProbeRole lambda:InvokeFunction WatchDrain",
                    "WatchProbeRole lambda:InvokeFunction WatchWriter",
                } : Array.Empty<string>()).Order()),
            $"only the Push proof workflow's role may invoke the push proof, and the remaining invocations stay within the relay: {string.Join(", ", invokers)}");
    }

    private static void Edge(Template edge, Settings settings)
    {
        var acl = edge.Single("AWS::WAFv2::WebACL");
        Require(Text(acl["Scope"]) == "CLOUDFRONT", "the web ACL is for CloudFront");
        var limits = acl["Rules"]!.AsArray().Select(rule =>
        {
            var rate = rule!["Statement"]!["RateBasedStatement"]!;
            return $"{Text(rule["Name"])} {rate["Limit"]} {rate["EvaluationWindowSec"]} {Text(rate["AggregateKeyType"])}";
        });
        Require(limits.SequenceEqual(new[] { "machine 10 300 IP", "sign-in 100 300 IP", "phone 600 300 IP", "api 1500 300 IP" }), "the rate limits hold");
        var matches = Descendants(acl).OfType<JsonObject>()
            .Where(node => node.ContainsKey("PositionalConstraint") || node.ContainsKey("RegexString"))
            .ToList();
        // The expression is held to the routes that take no token, and leaves the desktop's side of a phone pairing.
        var phone = new Regex(Text(matches.Single(node => node.ContainsKey("RegexString"))["RegexString"]));
        Require(
            MainStack.OpenRoutes.All(route => phone.IsMatch(route.Path))
                && new[]
                {
                    "/v1/phone-pairings", "/v1/phone-pairings/{id}", "/v1/phone-pairings/{id}/reveal",
                    "/v1/phone-pairings/{id}/answer", "/v1/phone-pairings/{id}/cancel", "/v1/pairings/{id}/finish",
                    "/v1/messages/{id}/claim", "/v1/messages/{id}/refuse",
                }.All(path => !phone.IsMatch(path)),
            "the phone limit is on the paths of the routes that take no token alone");
        Require(
            matches.Count == 6 && matches.All(node => node["TextTransformations"]!.ToJsonString()
                == """[{"Priority":0,"Type":"URL_DECODE"},{"Priority":1,"Type":"NORMALIZE_PATH"},{"Priority":2,"Type":"LOWERCASE"}]"""),
            "every limit matches its paths decoded, normalized and in any case");
        var sampled = Descendants(acl).OfType<JsonObject>()
            .Where(node => node.ContainsKey("SampledRequestsEnabled"))
            .ToList();
        Require(
            sampled.Count == 5 && sampled.All(node => !node["SampledRequestsEnabled"]!.GetValue<bool>()),
            "no request is sampled");
        Require(!edge.OfType("AWS::WAFv2::LoggingConfiguration").Any(), "no web ACL log is kept");
        Require(edge.OfType("AWS::CertificateManager::Certificate").Count() == 1, "there is one certificate");

        Require(edge.OfType("AWS::Budgets::Budget").Count() == 2, "there are two budgets, the relay's and the notifications'");
        void Budget(string name, string amount, string filters, string topic, string what)
        {
            var budget = edge.Named(name)["Properties"]!;
            var combined = settings.OwnRelay && name == "RelayBudget";
            var data = budget["Budget"]!;
            var notifications = budget["NotificationsWithSubscribers"]!.AsArray()
                .Select(notification => $"{Text(notification!["Notification"]!["NotificationType"])} "
                    + $"{Text(notification["Notification"]!["Threshold"])} "
                    + Render(notification["Subscribers"]!.AsArray().Single()!["Address"]))
                .Order();
            Require(
                Text(budget["Budget"]!["BudgetType"]) == "COST"
                    && Text(budget["Budget"]!["TimeUnit"]) == "MONTHLY"
                    && Text(budget["Budget"]!["BudgetLimit"]!["Amount"]) == amount
                    && (combined
                        ? data["CostFilters"] is null && data["Metrics"]?.ToJsonString() == """["UnblendedCost"]"""
                            && JsonNode.DeepEquals(data["FilterExpression"], JsonNode.Parse(
                                """{"Or":[{"Dimensions":{"Key":"SERVICE","Values":["AWS IoT","Amazon Lightsail"]}},{"Tags":{"Key":"chord-cost","Values":["relay-check"]}}]}"""))
                        : data["CostFilters"]!.ToJsonString() == filters && data["FilterExpression"] is null)
                    && notifications.SequenceEqual(new[] { $"ACTUAL 80 {topic}", $"FORECASTED 100 {topic}" }),
                $"the budget of ${amount} a month for {what} notifies at 80% spent and at all of it forecast");
        }

        var relayBudgetName = Text(edge.Named("RelayBudget")["Properties"]!["Budget"]!["BudgetName"]);
        Require(relayBudgetName == settings.Staged("chord-relay-mail") && relayBudgetName != settings.Staged("chord-relay"),
            "the replacement relay budget has a different name from the deployed budget");
        Budget("RelayBudget", settings.RelayBudget.ToString(System.Globalization.CultureInfo.InvariantCulture),
            """{"Service":["AWS IoT"]}""", "RelayBudgetInput", "IoT");
        Budget("NotificationBudget", "50",
            $$"""{"TagKeyValue":["user:{{Infra.Notifications.CostTagKey}}${{Infra.Notifications.CostTagValue}}"]}""",
            "NotificationBudgetTopic", "what the notifications' cost tag covers");
    }

    private static void Tables(Template main)
    {
        var tables = main.OfType("AWS::DynamoDB::Table").ToList();
        Require(tables.Count == 5, "there are five tables");
        foreach (var (id, resource) in tables)
        {
            var table = resource["Properties"]!;
            Require(
                Text(resource["DeletionPolicy"]) == "Retain"
                    && table["DeletionProtectionEnabled"]!.GetValue<bool>()
                    && Text(table["BillingMode"]) == "PAY_PER_REQUEST",
                $"{id} is kept, protected and billed by request");
        }

        var recovered = tables.Where(table =>
            table.Resource["Properties"]!["PointInTimeRecoverySpecification"]?["PointInTimeRecoveryEnabled"]
                ?.GetValue<bool>() == true);
        Require(recovered.Select(table => Short(table.Id)).SequenceEqual(new[] { "StorageAccountTableV2" }),
            "the account table, and it alone, can be restored to a point in time");

        void Table(string name, string keys, string timeToLive, params string[] indexes)
        {
            var table = main.Named(name)["Properties"]!;
            Require(Schema(table, table["KeySchema"]!) == keys, $"{name} has the keys {keys}");
            Require(
                Text(table["TimeToLiveSpecification"]?["AttributeName"]) == timeToLive,
                $"{name} expires items by '{timeToLive}'");
            var found = (table["GlobalSecondaryIndexes"]?.AsArray() ?? new JsonArray()).Select(index =>
                $"{Text(index!["IndexName"])} {Schema(table, index["KeySchema"]!)} "
                + Text(index["Projection"]!["ProjectionType"]));
            Require(found.Order().SequenceEqual(indexes.Order()), $"{name} has its indexes");
        }

        Table("StorageAccountTableV2", "pk:S sk:S", "ttl", "sweep sweep_pk:S sweep_due:N KEYS_ONLY");
        Table("StorageNotificationsTable", "pk:S sk:S", "ttl", "due due_pk:S due:N KEYS_ONLY");
        Table("StorageMessagesTable", "pk:S sk:S", "ttl", "due due_pk:S due:N KEYS_ONLY");
        Require(
            new[] { "StorageNotificationsTable", "StorageMessagesTable" }
                .All(name => main.Named(name)["Properties"]!["StreamSpecification"] is null),
            "neither the notifications table nor the messages table has a stream");
        Table(
            "StorageOpenIddictTable", "PartitionKey:S SortKey:S", "ttl",
            "ApplicationId-index ApplicationId:S SortKey:S ALL", "Subject-index Subject:S SearchKey:S ALL");
        Table("StorageKeyRingTable", "id:S", "");
    }

    private static void Buckets(Template main, Settings settings)
    {
        var policies = main.OfType("AWS::S3::BucketPolicy").ToList();
        var buckets = main.OfType("AWS::S3::Bucket").ToList();
        var state = buckets.Where(bucket => Short(bucket.Id).StartsWith("TofuState", StringComparison.Ordinal)).ToList();
        Require(buckets.Count == 3, "there are three buckets");
        TofuState(main, settings, state);
        foreach (var (id, resource) in buckets)
        {
            var block = resource["Properties"]!["PublicAccessBlockConfiguration"]?.AsObject();
            Require(block?.Count == 4 && block.All(setting => setting.Value!.GetValue<bool>()),
                $"{id} blocks all public access");
            Require(
                policies.Where(policy => Render(policy.Resource["Properties"]!["Bucket"]) == Short(id))
                    .SelectMany(policy => Statements(policy.Resource["Properties"]!))
                    .Any(statement => Text(statement["Effect"]) == "Deny"
                        && Text(statement["Condition"]?["Bool"]?["aws:SecureTransport"]) == "false"),
                $"{id} refuses plain HTTP");
        }

        // The pages bucket is deleted with the stack, which needs it empty.
        Require(
            Text(main.Named("WebPages")["DeletionPolicy"]) == "Delete"
                && DependsOn(main, main.OfType("Custom::CDKBucketDeployment").Single().Id)
                    .Contains("WebPagesAutoDeleteObjectsCustomResource"),
            "the pages bucket is filled only once the resource that empties it exists");

        var rules = main.Named("StorageBucketV2")["Properties"]!["LifecycleConfiguration"]!["Rules"]!.AsArray();
        Require(rules.Count == 2, "the bucket has two lifecycle rules");
        var rule = rules.Single(rule => rule!["Transitions"] is not null)!;
        var transition = rule["Transitions"]!.AsArray().Single()!;
        Require(
            Text(rule["Status"]) == "Enabled"
                && rule["ObjectSizeGreaterThan"]!.ToJsonString() == "\"131072\""
                && Text(transition["StorageClass"]) == "STANDARD_IA"
                && transition["TransitionInDays"]!.ToString() == "30",
            "objects over 128 KiB move to Infrequent Access after 30 days");
        var parts = rules.Single(rule => rule!["Transitions"] is null)!;
        Require(
            Text(parts["Status"]) == "Enabled"
                && Text(parts["Prefix"]) == "m/"
                && parts["ExpirationInDays"]!.ToString() == "7",
            "the parts of messages are deleted after seven days, and nothing else is");
    }

    /// <summary>
    /// The bucket for the OpenTofu state is on every stage, whatever the push proof is set to, and
    /// nothing in the stack is granted access to it.
    /// </summary>
    private static void TofuState(Template main, Settings settings, List<(string Id, JsonNode Resource)> state)
    {
        Require(state.Count == 1, "there is one bucket for OpenTofu state");
        var (id, bucket) = state.Single();
        var properties = bucket["Properties"]!;
        Require(
            Text(properties["BucketName"]) == $"chord-account-{settings.Stage}-tofu-state"
                && Text(bucket["DeletionPolicy"]) == "Retain"
                && Text(bucket["UpdateReplacePolicy"]) == "Retain",
            "the state bucket is named for the stage and kept when the stack or the bucket goes");
        Require(
            Text(properties["VersioningConfiguration"]?["Status"]) == "Enabled",
            "the state bucket is versioned");
        var encryption = properties["BucketEncryption"]!["ServerSideEncryptionConfiguration"]!.AsArray().Single()!;
        Require(
            Text(encryption["ServerSideEncryptionByDefault"]!["SSEAlgorithm"]) == "AES256",
            "the state bucket is encrypted with S3's own keys");
        var rule = properties["LifecycleConfiguration"]!["Rules"]!.AsArray().Single()!;
        Require(
            Text(rule["Status"]) == "Enabled"
                && rule["NoncurrentVersionExpiration"]!["NoncurrentDays"]!.ToString() == "90"
                && rule["ExpirationInDays"] is null
                && rule["Transitions"] is null,
            "old versions of the state expire after 90 days and the current one never does");
        // Public access and plain HTTP are held for every bucket by Buckets. What refers to this one is its own policy,
        // which holds the deny for plain HTTP and, when the app is given the deploy role, that role's access to the
        // state object and its lock file.
        var others = main.Resources.Where(resource => resource.Key != id
            && !(Text(resource.Value!["Type"]) == "AWS::S3::BucketPolicy"
                && Render(resource.Value["Properties"]!["Bucket"]) == Short(id)));
        Require(
            !others.Any(resource => resource.Value!.ToJsonString().Contains(Short(id), StringComparison.Ordinal)
                || resource.Value.ToJsonString().Contains("tofu-state", StringComparison.Ordinal)),
            "nothing in the stack but the bucket's own policy refers to the state bucket");
        var statements = main.OfType("AWS::S3::BucketPolicy")
            .Where(policy => Render(policy.Resource["Properties"]!["Bucket"]) == Short(id))
            .SelectMany(policy => Statements(policy.Resource["Properties"]!))
            .ToList();
        var denied = statements.Where(statement => Text(statement["Effect"]) == "Deny").ToList();
        Require(
            denied.Count == 1 && Text(denied[0]["Condition"]?["Bool"]?["aws:SecureTransport"]) == "false",
            "the state bucket's policy denies plain HTTP and nothing else");
        var granted = statements.Where(statement => Text(statement["Effect"]) == "Allow").ToList();
        Require(
            granted.All(statement => statement["NotAction"] is null && statement["NotResource"] is null
                && statement["Condition"] is null
                && statement["Principal"]!.ToJsonString() == $$"""{"AWS":"{{settings.DeployRole}}"}""")
                && granted.SelectMany(statement =>
                    from action in Many(statement["Action"])
                    from resource in Many(statement["Resource"])
                    select $"{Render(action)} {Render(resource)}").Order(StringComparer.Ordinal)
                    .SequenceEqual(settings.DeployRole is null
                        ? Array.Empty<string>()
                        : new[]
                        {
                            "s3:DeleteObject TofuState/google/push.tfstate.tflock",
                            "s3:GetObject TofuState/google/push.tfstate",
                            "s3:GetObject TofuState/google/push.tfstate.tflock",
                            "s3:ListBucket TofuState",
                            "s3:PutObject TofuState/google/push.tfstate",
                            "s3:PutObject TofuState/google/push.tfstate.tflock",
                        }.Order(StringComparer.Ordinal)),
            "the state bucket's policy allows the deploy role, when it is given, the state object, its lock file and the listing, and nobody else anything");
    }

    private static void Keys(Template main, Settings settings)
    {
        // A replaced hash key loses every link between a GitHub account and its account here, so neither the
        // secret's logical ID nor how it is generated may change.
        var hash = main.Resources["StorageGitHubHashKey0924C9AE"];
        Require(
            hash is not null
                && Text(hash["DeletionPolicy"]) == "Retain"
                && Text(hash["UpdateReplacePolicy"]) == "Retain"
                && hash["Properties"]!["GenerateSecretString"]!.ToJsonString()
                    == """{"ExcludePunctuation":true,"PasswordLength":32}""",
            "the GitHub hash key is generated once and retained");
        var client = main.Named("StorageGitHubClientSecret");
        Require(
            Text(client["DeletionPolicy"]) == "RetainExceptOnCreate" && Text(client["UpdateReplacePolicy"]) == "Retain",
            "the GitHub App's client secret is retained once the stack that made it stands");
        // The Deploy workflow writes the value into the secret by this name.
        Require(
            Text(client["Properties"]!["Name"]) == settings.GitHubClientSecretName,
            $"the GitHub App's client secret is named {settings.GitHubClientSecretName}");
        Require(
            Text(main.Named("StorageSigningKey")["Properties"]!["KeySpec"]) == "RSA_2048"
                && Text(main.Named("StorageSigningKey")["Properties"]!["KeyUsage"]) == "SIGN_VERIFY",
            "the signing key is RSA 2048");
        foreach (var (id, key) in main.OfType("AWS::KMS::Key"))
        {
            Require(Text(key["DeletionPolicy"]) == "Retain", $"{id} is kept");
            var statement = key["Properties"]!["KeyPolicy"]!["Statement"]!.AsArray().Single()!;
            Require(
                Text(statement["Effect"]) == "Allow"
                    && Text(statement["Action"]) == "kms:*"
                    && IsOwnAccountRoot(statement["Principal"], settings)
                    && statement["Condition"] is null,
                $"{id} is governed by IAM alone");
        }
    }

    private static void Functions(Template main, Settings settings)
    {
        var sender = settings.HasSender;
        var queueing = sender ? QueueingGrants : Array.Empty<string>();
        // The sender's role, which the push proof shares, holds what both are given.
        var senderGrants = SenderGrants.Concat(settings.PushProof ? PushProofGrants : Array.Empty<string>())
            .Concat(settings.Apple.Select(apple => $"secretsmanager:GetSecretValue {apple.SecretArn}")).ToArray();
        var apiGrants = ApiGrants.Concat(queueing).Concat(CommandGrants(settings))
            .Concat(settings.Apple.Select(apple => $"secretsmanager:DescribeSecret {apple.SecretArn}")).ToArray();
        var expected = new (string Name, string[] Grants, int Timeout, int? Reserved, string Role)[]
        {
            ("Issuer", IssuerGrants, 29, 20, "IssuerRole"), ("Api", apiGrants, 29, 50, "ApiRole"),
            ("Sweeper", SweeperGrants, 300, 1, "SweeperRole"),
            ("RelayAuthorizer", AuthorizerGrants, 5, 10, "RelayAuthorizerRole"),
            ("DeviceCodePrune", DeviceCodePruneGrants, 60, null, "DeviceCodePruneRole"),
            ("InboxWorker", InboxWorkerGrants.Concat(queueing).ToArray(), 60, null, "InboxWorkerRole"),
        };
        Require(main.OfType("AWS::Lambda::Url").Count() == (settings.OwnRelay ? 1 : 0),
            "only the relay check has a function URL");
        if (settings.OwnRelay)
        {
            foreach (var resource in new[] { "RelayCheckFunction", "RelayCheckLogs", "WatchProbe", "WatchProbeLogs",
                "WatchGuard", "WatchGuardLogs", "WatchWriter", "WatchWriterLogs", "WatchDrain", "WatchDrainLogs" })
            {
                Require(main.Named(resource)["Properties"]!["Tags"]!.AsArray()
                    .Any(tag => Text(tag!["Key"]) == "chord-cost" && Text(tag["Value"]) == "relay-check"),
                    "the check, monitor functions and logs count towards the relay budget");
            }
            var parameter = $"/chord-account/{settings.Stage}/relay/check";
            var grants = Grants(
                ("logs:CreateLogStream logs:PutLogEvents", "RelayCheckLogs"),
                ("dynamodb:GetItem", "StorageAccountTableV2"),
                ("ssm:GetParameter", $"arn:AWS::Partition:ssm:AWS::Region:AWS::AccountId:parameter{parameter}"));
            expected = expected.Append(("RelayCheck", grants, 4, 10, "RelayCheckRole")).ToArray();
            var url = main.Single("AWS::Lambda::Url");
            Require(Render(url["TargetFunctionArn"]) == "RelayCheckFunction" && Text(url["AuthType"]) == "NONE"
                    && Text(Variables("RelayCheck")["CHORD_RELAY_CHECK_PARAMETER"]) == parameter,
                "the relay check authenticates calls to its URL with the stage parameter");
        }
        if (sender)
        {
            expected = expected.Append(("NotificationsSender", senderGrants, 30, null, "PushProofSenderRole")).ToArray();
        }

        if (settings.PushProof)
        {
            expected = expected.Append(("PushProofSender", senderGrants, 30, null, "PushProofSenderRole")).ToArray();
        }

        Require(main.Resources.Count(resource => Short(resource.Key).EndsWith("Function", StringComparison.Ordinal)
            && Text(resource.Value!["Type"]) == "AWS::Lambda::Function") == expected.Length, $"there are {expected.Length} functions");
        foreach (var (name, grants, timeout, reserved, roleName) in expected)
        {
            var function = main.Named($"{name}Function")["Properties"]!;
            var concurrency = (name == "RelayCheck" ? settings.ReserveRelayCheck : settings.ReserveConcurrency) ? reserved : null;
            Require(
                Text(function["Runtime"]) == "provided.al2023"
                    && function["Architectures"]!.ToJsonString() == """["arm64"]"""
                    && function["ReservedConcurrentExecutions"]?.GetValue<int>() == concurrency,
                $"{name} runs on provided.al2023 and arm64 "
                    + (concurrency is null ? "with no reserved concurrency" : $"with {concurrency} reserved"));
            Require(function["Timeout"]!.GetValue<int>() == timeout, $"{name} times out after {timeout} seconds");

            var role = main.Named(roleName)["Properties"]!;
            Require(role["ManagedPolicyArns"] is null && role["Policies"] is null
                    && Render(function["Role"]) == roleName,
                $"{name} runs as {roleName}, which has only its default policy");
            var statements = main.OfType("AWS::IAM::Policy")
                .Where(policy => policy.Resource["Properties"]!["Roles"]!.AsArray()
                    .Any(attached => Render(attached) == roleName))
                .SelectMany(policy => Statements(policy.Resource["Properties"]!))
                .ToList();
            Require(statements.All(statement =>
                    Text(statement["Effect"]) == "Allow" && statement["NotAction"] is null
                    && statement["NotResource"] is null),
                $"{name}'s statements only allow what they name");
            if (settings.OwnRelay && name is "Api" or "RelayAuthorizer" or "RelayCheck")
            {
                var condition = Quoted("{'ForAllValues:StringLike':{'dynamodb:LeadingKeys':['RELAY']},"
                    + "'ForAllValues:StringEquals':{'dynamodb:Attributes':['pk','sk','destination','revision','enrolment']},"
                    + "'Null':{'dynamodb:LeadingKeys':'false','dynamodb:Attributes':'false'}}");
                var read = statements.Single(statement => statement["Condition"]?.ToJsonString() == condition);
                Require(Text(read["Action"]) == "dynamodb:GetItem" && Render(read["Resource"]) == "StorageAccountTableV2",
                    $"{name} can only get the relay switch");
                statements.Remove(read);
                Require(Variables(name)["CHORD_RELAY_FIRST_TICKET_VERSION"]?.ToString()
                        == (settings.IsProduction ? settings.FirstTicketVersion : null),
                    "production readers enforce the first ticket release");
                if (name == "RelayAuthorizer")
                {
                    var grantsOnly = AccountAttributes("'pk','sk','ownerHash','ttl'")
                        .Replace("ACCOUNT#*", "IOT#*", StringComparison.Ordinal);
                    var write = statements.Single(statement => statement["Condition"]?.ToJsonString() == grantsOnly);
                    Require(Text(write["Action"]) == "dynamodb:PutItem" && Render(write["Resource"]) == "StorageAccountTableV2",
                        "the IoT authorizer writes only temporary grants");
                    statements.Remove(write);
                }
            }
            if (name is "Api" or "Sweeper")
            {
                var outsideRelay = Quoted("{'ForAllValues:StringNotEquals':{'dynamodb:LeadingKeys':['RELAY']},"
                    + "'Null':{'dynamodb:LeadingKeys':'false'}}");
                Require(statements.Where(statement => Many(statement["Resource"]).Any(r => Render(r) == "StorageAccountTableV2"))
                        .All(statement => statement["Condition"]?.ToJsonString() == (settings.OwnRelay ? outsideRelay : null)),
                    "the general account table grant excludes RELAY only when the switch is enabled");
            }
            var found = statements.SelectMany(statement =>
                from action in Many(statement["Action"])
                from resource in Many(statement["Resource"])
                select $"{Render(action)} {Render(resource)}");
            Require(Variables(name)["CHORD_ROTATION_DEVICE_PROOF"]?.ToString()
                    == (name == "Api" && settings.RotationDeviceProof ? "true" : null),
                $"{name} advertises rotation device proofs only on the API when enabled for the stage");
            // The expected grants name every wildcard there is: the two object prefixes.
            var ticketReader = settings.RelayTickets && name is "Api" or "RelayAuthorizer" or "RelayCheck";
            var ticketParameter = $"/chord-account/{settings.Stage}/relay/ticket";
            var expectedGrants = ticketReader
                ? grants.Append($"ssm:GetParameter arn:AWS::Partition:ssm:AWS::Region:AWS::AccountId:parameter{ticketParameter}")
                : grants;
            Require(Variables(name)["CHORD_RELAY_TICKET_PARAMETER"]?.ToString() == (ticketReader ? ticketParameter : null)
                    && Variables(name)["CHORD_RELAY_REQUIRE_TICKETS"]?.ToString()
                        == (ticketReader ? (settings.RequireRelayTickets ? "true" : "false") : null),
                $"{name} has the stage ticket settings only when it reads the ticket key");
            Require(found.Distinct().Order().SequenceEqual(expectedGrants.Order()),
                $"{name} has exactly its grants, and has: {string.Join(", ", found)}");

            string Condition(string action, string resource) => statements
                .Single(statement => Many(statement["Action"]).Any(a => Render(a) == action)
                    && Many(statement["Resource"]).Any(r => Render(r) == resource))["Condition"]
                ?.ToJsonString() ?? "";
            if (name == "Issuer")
            {
                Require(Condition("kms:Sign", "StorageSigningKey").Contains("RSASSA_PKCS1_V1_5_SHA_256"),
                    "signing is RS256 only");
                Require(
                    Condition("dynamodb:UpdateItem", "StorageAccountTableV2")
                        == """{"ForAllValues:StringLike":{"dynamodb:LeadingKeys":["ACCOUNT#*","GITHUB#*","POLL#*","DEVICECODE"]}"""
                        + ""","Null":{"dynamodb:LeadingKeys":"false"}}""",
                    "the issuer reaches every item in the account, link and poll partitions and the approved device codes, whatever the sort key");
                var deletes = statements
                    .Where(statement => Many(statement["Action"]).Any(a => Render(a) == "dynamodb:DeleteItem")
                        && Many(statement["Resource"]).Any(r => Render(r) == "StorageAccountTableV2"))
                    .Select(statement => statement["Condition"]?.ToJsonString() ?? "")
                    .Order(StringComparer.Ordinal);
                Require(
                    deletes.SequenceEqual(new[]
                    {
                        """{"ForAllValues:StringEquals":{"dynamodb:LeadingKeys":["DEVICECODE"]},"Null":{"dynamodb:LeadingKeys":"false"}}""",
                        """{"ForAllValues:StringLike":{"dynamodb:LeadingKeys":["TICKET#*"]},"Null":{"dynamodb:LeadingKeys":"false"}}""",
                    }),
                    "the issuer deletes only the records of approved device codes and device tickets in the account table");
            }
            else if (name == "DeviceCodePrune")
            {
                Require(
                    Condition("dynamodb:Query", "StorageAccountTableV2")
                        == """{"ForAllValues:StringEquals":{"dynamodb:LeadingKeys":["DEVICECODE"]},"Null":{"dynamodb:LeadingKeys":"false"}}""",
                    "the prune reaches only the approved device codes in the account table");
            }
            else if (name == "Api")
            {
                Require(Condition("dynamodb:PutItem", "StorageNotificationsTable") == AccountPartitions
                        && Condition("dynamodb:UpdateItem", "StorageNotificationsTable") == AccountPartitions,
                    "the API writes only the accounts' partitions of the notifications table, and not the stop switch");
                Require(new[] { "BatchGetItem", "DeleteItem", "PutItem", "Query", "UpdateItem" }
                        .All(action => Condition($"dynamodb:{action}", "StorageMessagesTable") == AccountPartitions),
                    "the API reaches only the accounts' partitions of the messages table");
            }
            else if (name == "InboxWorker")
            {
                Require(Condition("dynamodb:DeleteItem", "StorageNotificationsTable") == AccountPartitions,
                    "the inbox worker deletes only in the accounts' partitions of the notifications table");
                Require(new[] { "BatchGetItem", "DeleteItem", "PutItem", "UpdateItem" }
                        .All(action => Condition($"dynamodb:{action}", "StorageMessagesTable") == AccountPartitions),
                    "the inbox worker reaches only the accounts' partitions of the messages table");
                Require(
                    Condition("dynamodb:BatchGetItem", "StorageAccountTableV2") == AccountAttributes("'pk','sk','generation'"),
                    "the inbox worker reads only the keys and the generation to find whether a message is still held");
                Require(Condition("dynamodb:Query", "StorageAccountTableV2") == AccountAttributes("'pk','sk','push'"),
                    "the inbox worker reads only the keys of the account partitions, and whether an item holds a registration");
            }
            else if (name == "NotificationsSender")
            {
                foreach (var apple in settings.Apple)
                {
                    var condition = JsonNode.Parse(Condition("secretsmanager:GetSecretValue", apple.SecretArn));
                    var source = condition?["ArnEquals"]?["lambda:SourceFunctionArn"]?["Fn::GetAtt"]?.AsArray();
                    Require(source is { Count: 2 } && Short(Text(source[0])) == "NotificationsSenderFunction"
                            && Text(source[1]) == "Arn",
                        "only the sender function can read the APNs key, even when the proof shares its role");
                }

                Require(
                    Condition("dynamodb:BatchGetItem", "StorageAccountTableV2")
                        == AccountAttributes("'pk','sk','generation','push','ttl'")
                        && Condition("dynamodb:UpdateItem", "StorageAccountTableV2") == AccountAttributes("'pk','sk','push'"),
                    "the sender reads only what it checks of the account partitions, and writes only a registration");
                Require(
                    Condition("dynamodb:BatchGetItem", "StorageNotificationsTable")
                        == Quoted("{'ForAllValues:StringLike':{'dynamodb:LeadingKeys':['ACCOUNT#*','SENDER']},"
                            + "'ForAllValues:StringEquals':{'dynamodb:Attributes':"
                            + "['pk','sk','stopped','host','state','created','expires','gen']},"
                            + "'Null':{'dynamodb:LeadingKeys':'false','dynamodb:Attributes':'false'}}"),
                    "the sender reads the stop switch and an event without its envelope");
            }
            else if (name == "Sweeper")
            {
                Require(Condition("dynamodb:BatchWriteItem", "StorageNotificationsTable") == AccountPartitions,
                    "the sweep writes only the accounts' partitions of the notifications table");
                Require(new[] { "BatchGetItem", "BatchWriteItem", "Query" }
                        .All(action => Condition($"dynamodb:{action}", "StorageMessagesTable") == AccountPartitions),
                    "the sweep reaches only the accounts' partitions of the messages table");
                Require(Condition("s3:ListBucket", "StorageBucketV2") == """{"StringLike":{"s3:prefix":["a/*","m/*","t/*"]}}""",
                    "listing is held to the account prefixes");
            }
            else if (name is "RelayAuthorizer" or "RelayCheck")
            {
                Require(
                    Condition("dynamodb:GetItem", "StorageAccountTableV2")
                        == Quoted("{'ForAllValues:StringLike':{'dynamodb:LeadingKeys':['ACCOUNT#*']},"
                            + "'ForAllValues:StringEquals':{'dynamodb:Attributes':['pk','sk','relay_blocked','signed_out_at','ttl']},"
                            + "'Null':{'dynamodb:LeadingKeys':'false','dynamodb:Attributes':'false'}}"),
                    "the authorizer reads only the account partitions, and of them only what it checks");
            }
        }

        // The authorizer applies the relay's settings as GET /v1/relay does.
        JsonObject Variables(string name) =>
            main.Named($"{name}Function")["Properties"]!["Environment"]!["Variables"]!.AsObject();
        var api = Variables("Api");

        Require(api["CHORD_RELAY_COMMAND_HOST"]?.ToString() == (settings.OwnRelay ? $"link-1.{settings.Domain}" : null)
                && api["CHORD_RELAY_COMMAND_PARAMETER"]?.ToString() == (settings.OwnRelay ? $"/chord-account/{settings.Stage}/relay/command" : null),
            "only stages with their own relay send commands");
        var shared = api.DeepClone().AsObject();
        shared.Remove("CHORD_ROTATION_DEVICE_PROOF");
        shared.Remove("CHORD_RELAY_OWN_HOST");
        shared.Remove("CHORD_RELAY_FIRST_TICKET_VERSION");
        shared.Remove("CHORD_RELAY_TICKET_PARAMETER");
        shared.Remove("CHORD_RELAY_REQUIRE_TICKETS");
        shared.Remove("CHORD_RELAY_COMMAND_HOST");
        shared.Remove("CHORD_RELAY_COMMAND_PARAMETER");
        foreach (var apple in settings.Apple)
        {
            Require(Text(api[apple.SecretVariable]) == apple.SecretArn && api[apple.TopicVariable] is null,
                "the API can check for a current APNs secret without sending");
            shared.Remove(apple.SecretVariable);
        }

        Require(JsonNode.DeepEquals(shared, Variables("Sweeper")), "the sweep shares the API settings except rotation proof advertising, APNs, the relay switch, relay tickets and relay commands");
        Require(
            api["CHORD_NOTIFICATIONS_ACCOUNTS"]?.ToString() == (settings.NotificationAccounts.Length > 0 ? settings.NotificationAccounts : null)
                && api["CHORD_NOTIFICATIONS_ENVIRONMENT"]?.ToString() == settings.Firebase?.Environment
                && (sender ? Render(api["CHORD_NOTIFICATIONS_QUEUE"]) == "NotificationsQueue" : api["CHORD_NOTIFICATIONS_QUEUE"] is null),
            "the API is given the notifications' accounts, the stage's Firebase project and its queue, where there are");
        Require(
            api["CHORD_MESSAGES_ACCOUNTS"]?.ToString() == (settings.MessageAccounts.Length > 0 ? settings.MessageAccounts : null),
            "the API is given the accounts the mailbox is on for, and none when none are listed");
        var authorizer = Variables("RelayAuthorizer");
        if (settings.OwnRelay)
        {
            var check = Variables("RelayCheck");
            Require(authorizer.Where(pair => pair.Key is not ("RUST_LOG" or "CHORD_RELAY_IOT_ARN"))
                    .All(pair => JsonNode.DeepEquals(pair.Value, check[pair.Key]))
                    && check.Count == authorizer.Count && Text(check["RUST_LOG"]) == "off,chord_account_api=warn",
                "the check shares the authorizer's relay settings and logs no request data");
        }
        var relayAccounts = settings.RelayAccounts.Length > 0 ? settings.RelayAccounts : null;
        Require(api["CHORD_RELAY_OWN_HOST"]?.ToString() == (settings.OwnRelay ? $"link-1.{settings.Domain}" : null)
                && Text(api["CHORD_RELAY_HOST"]) == settings.RelayDomain
                && Text(api["CHORD_RELAY_MIN_VERSION"]) == settings.MinRelayChordVersion
                && api["CHORD_RELAY_ACCOUNTS"]?.ToString() == relayAccounts
                && api["CHORD_RELAY_AUTHORIZER"] is null
                && Render(api["CHORD_RELAY_DATA_ENDPOINT"]) == "RelayEndpoint",
            $"the API names {settings.RelayDomain}, the relay's minimum, its accounts and the data endpoint");
        Require(
            new[] { "CHORD_RELAY_HOST", "CHORD_RELAY_OWN_HOST", "CHORD_RELAY_MIN_VERSION", "CHORD_RELAY_ACCOUNTS", "CHORD_ACCOUNT_TABLE" }
                .All(variable => api[variable]?.ToJsonString() == authorizer[variable]?.ToJsonString()),
            "the authorizer is given the relay settings and the table the API is given");
        Require(
            authorizer.Select(variable => variable.Key).Order().SequenceEqual(new[]
            {
                "CHORD_ACCOUNT_TABLE", "CHORD_ISSUER", "CHORD_RELAY_HOST", "CHORD_RELAY_IOT_ARN",
                "CHORD_RELAY_MIN_VERSION", "RUST_LOG",
            }.Concat(settings.OwnRelay ? new[] { "CHORD_RELAY_OWN_HOST" } : Array.Empty<string>())
                .Concat(settings.OwnRelay && settings.IsProduction ? new[] { "CHORD_RELAY_FIRST_TICKET_VERSION" } : Array.Empty<string>())
                .Concat(settings.RelayTickets ? new[] { "CHORD_RELAY_TICKET_PARAMETER", "CHORD_RELAY_REQUIRE_TICKETS" } : Array.Empty<string>())
                .Concat(relayAccounts is null ? Array.Empty<string>() : new[] { "CHORD_RELAY_ACCOUNTS" }).Order())
                && Text(authorizer["CHORD_ISSUER"]) == $"https://{settings.Domain}/",
            "the authorizer is given what it checks with and nothing else");

        var rules = main.OfType("AWS::Events::Rule").Select(rule => rule.Resource["Properties"]!).ToList();
        JsonNode Target(JsonNode rule) => rule["Targets"]!.AsArray().Single()!;
        Require(rules.Count == (settings.OwnRelay ? 4 : 3), "only the relay adds the monitor and firewall schedules");
        if (settings.OwnRelay)
        {
            var watch = rules.Single(rule => rule["Targets"]!.AsArray().Select(t => Render(t!["Arn"])).Order()
                .SequenceEqual(new[] { "WatchGuard", "WatchProbe" }));
            rules.Remove(watch);
            Require(Text(watch["ScheduleExpression"]) == "rate(1 minute)", "the probe runs every minute");
        }
        var sweep = rules.Single(rule => Render(Target(rule)["Arn"]) == "SweeperFunction");
        Require(
            Text(sweep["ScheduleExpression"]) == "rate(1 hour)"
                && Text(Target(sweep)["Input"]) == """{"source":"chord.sweep"}""",
            "the sweep is hourly");
        var prune = rules.Single(rule => Render(Target(rule)["Arn"]) == "DeviceCodePruneFunction");
        Require(Text(prune["ScheduleExpression"]) == "rate(5 minutes)", "approved device codes are pruned every five minutes");
        var pruneVariables = Variables("DeviceCodePrune");
        Require(
            pruneVariables.Select(variable => variable.Key).Order().SequenceEqual(new[]
            {
                "CHORD_ACCOUNT_TABLE", "CHORD_ISSUER", "CHORD_ISSUER_TASK", "CHORD_OPENIDDICT_TABLE",
            })
                && Text(pruneVariables["CHORD_ISSUER_TASK"]) == "prune-device-codes"
                && main.Named("DeviceCodePruneFunction")["Properties"]!["Code"]!.ToJsonString()
                    == main.Named("IssuerFunction")["Properties"]!["Code"]!.ToJsonString(),
            "the prune is the issuer's binary, given its task and its tables and nothing else");

        var work = rules.Single(rule => Render(Target(rule)["Arn"]) == "InboxWorkerFunction");
        Require(
            Text(work["ScheduleExpression"]) == "rate(1 minute)"
                && Text(Target(work)["Input"]) == """{"source":"chord.inbox"}""",
            "the inbox worker runs every minute");
        var inbox = Variables("InboxWorker");
        Require(
            inbox.Select(variable => variable.Key).Order().SequenceEqual(new[]
            {
                "CHORD_ACCOUNT_TABLE", "CHORD_BUCKET", "CHORD_MESSAGES_TABLE", "CHORD_NOTIFICATIONS_TABLE", "RUST_LOG",
            }.Concat(sender ? new[] { "CHORD_NOTIFICATIONS_QUEUE" } : Array.Empty<string>()).Order())
                && (!sender || Render(inbox["CHORD_NOTIFICATIONS_QUEUE"]) == "NotificationsQueue")
                && Render(api["CHORD_NOTIFICATIONS_TABLE"]) == "StorageNotificationsTable"
                && Render(inbox["CHORD_NOTIFICATIONS_TABLE"]) == "StorageNotificationsTable"
                && Render(api["CHORD_MESSAGES_TABLE"]) == "StorageMessagesTable"
                && Render(inbox["CHORD_MESSAGES_TABLE"]) == "StorageMessagesTable"
                && Render(api["CHORD_BUCKET"]) == "StorageBucketV2"
                && Render(inbox["CHORD_BUCKET"]) == "StorageBucketV2"
                && main.Named("InboxWorkerFunction")["Properties"]!["Code"]!.ToJsonString()
                    == main.Named("ApiFunction")["Properties"]!["Code"]!.ToJsonString(),
            "the inbox worker is the API's program, given its tables, the bucket and its queue and nothing else");
        var behind = main.Named("InboxBehind")["Properties"]!;
        Require(
            Render(behind["LogGroupName"]) == "InboxWorkerLogs"
                && Text(behind["FilterPattern"]) == "?\"chord_inbox_long_due\" ?\"chord_inbox_unreadable\" ?\"chord_inbox_failed\"",
            "the inbox worker's log is watched for items long due, for an index it cannot read and for messages it could not queue");

        var served = main.OfType("AWS::ApiGatewayV2::Integration")
            .Select(integration => Render(integration.Resource["Properties"]!["IntegrationUri"]));
        Require(served.Order().SequenceEqual(new[] { "ApiFunction", "IssuerFunction" }),
            "the HTTP APIs reach the issuer and the API alone");
    }

    private static void Apis(Template main, string issuer)
    {
        var authorizer = main.Single("AWS::ApiGatewayV2::Authorizer");
        Require(
            Text(authorizer["AuthorizerType"]) == "JWT"
                && Text(authorizer["JwtConfiguration"]!["Issuer"]) == issuer
                && authorizer["JwtConfiguration"]!["Audience"]!.ToJsonString() == $"""["{MainStack.Audience}"]""",
            "the authorizer takes the issuer's tokens for this API");

        // A dependency orders creation and nothing more: the distribution and the records can exist before the
        // domain answers. The check waits until the issuer answers there, and the authorizer waits for the check.
        var (authorizerId, _) = main.OfType("AWS::ApiGatewayV2::Authorizer").Single();
        var ready = main.OfType("Custom::IssuerReady").ToList();
        Require(
            ready.Count == 1
                && Text(ready[0].Resource["Properties"]!["Issuer"]) == issuer
                && Render(ready[0].Resource["Properties"]!["Distribution"]) == "WebDistribution",
            "one check waits for the issuer at its domain and asks again when the distribution changes");
        Require(DependsOn(main, authorizerId).Contains(Short(ready[0].Id)),
            "the authorizer is created once the issuer answers at its domain");
        Require(
            new[] { "WebDistribution", "WebAddress", "WebAddress6", "IssuerHttpApiStage" }
                .All(DependsOn(main, ready[0].Id).Contains),
            "the check follows the distribution, the records and the issuer's API");

        var routes = main.OfType("AWS::ApiGatewayV2::Route").Select(route => route.Resource["Properties"]!).ToList();
        var sync = routes.Where(route => Render(route["ApiId"]) == "SyncHttpApi").ToList();
        var open = sync.Where(route => Text(route["AuthorizationType"]) != "JWT").ToList();
        // Spelled out here, so that a route is opened twice.
        Require(
            open.Select(route => Text(route["RouteKey"])).Order(StringComparer.Ordinal).SequenceEqual(new[]
            {
                "GET /v1/phone-pairings/{id}/offer", "POST /v1/device-tickets", "POST /v1/messages",
                "POST /v1/messages/{id}/take-back", "POST /v1/phone-pairings/{id}/finish",
                "POST /v1/phone-pairings/{id}/join", "POST /v1/phone-pairings/{id}/poll",
            })
                && open.All(route => Text(route["AuthorizationType"]) == "NONE" && route["AuthorizerId"] is null),
            "only the phone's side of a phone pairing, the device ticket and a phone's deposit and take-back take no token");
        Require(
            sync.Except(open).Select(route => Text(route["RouteKey"])).SequenceEqual(new[] { "ANY /v1/{proxy+}" })
                && sync.Except(open).All(route =>
                    route["AuthorizationScopes"]?.ToJsonString() == $"""["{MainStack.Scope}"]"""),
            "every other sync route is under /v1/ and needs a token with the scope");
        // API Gateway may call the function only for the routes a permission names.
        var permitted = main.OfType("AWS::Lambda::Permission")
            .Select(permission => permission.Resource["Properties"]!)
            .Where(permission => Render(permission["FunctionName"]) == "ApiFunction")
            .Select(permission => Render(permission["SourceArn"]))
            .ToList();
        Require(
            sync.All(route => permitted.Any(arn =>
                arn.EndsWith($"/*/*{Text(route["RouteKey"]).Split(' ')[1]}", StringComparison.Ordinal))),
            $"API Gateway may call the API on every route, and may on: {string.Join(", ", permitted)}");
        Require(
            routes.Except(sync).All(route => !Text(route["RouteKey"]).Contains(" /v1")),
            "no other API routes /v1");

        var stages = main.OfType("AWS::ApiGatewayV2::Stage").Select(stage => stage.Resource["Properties"]!).ToList();
        Require(
            stages.Count == 2 && stages.All(stage =>
                Text(stage["DefaultRouteSettings"]?["ThrottlingRateLimit"]) == "1000"
                && Text(stage["DefaultRouteSettings"]?["ThrottlingBurstLimit"]) == "2000"
                && stage["AccessLogSettings"] is null),
            "both stages are throttled at 1,000 a second with a burst of 2,000 and keep no access log");
    }

    private static void Distribution(Template main)
    {
        var config = main.Single("AWS::CloudFront::Distribution")["DistributionConfig"]!;
        Require(config["Logging"] is null, "the distribution keeps no access log");
        Require(config["CustomErrorResponses"] is null, "no error response is replaced");
        Require(config["WebACLId"] is not null, "the distribution is behind the web ACL");

        var origins = config["Origins"]!.AsArray().ToDictionary(origin => Text(origin!["Id"]), origin => origin!);
        JsonNode Origin(JsonNode behaviour) => origins[Text(behaviour["TargetOriginId"])];

        var behaviours = config["CacheBehaviors"]!.AsArray()
            .ToDictionary(behaviour => Text(behaviour!["PathPattern"]), behaviour => behaviour!);
        var apis = new[] { "/connect/*", "/.well-known/*", "/auth/*", "/v1/*" };
        Require(behaviours.Keys.Order().SequenceEqual(apis.Append("/icon.svg").Order()), "the paths are routed");
        foreach (var path in apis)
        {
            var origin = Origin(behaviours[path]);
            var api = path == "/v1/*" ? "SyncHttpApi" : "IssuerHttpApi";
            var header = origin["OriginCustomHeaders"]!.AsArray().Single()!;
            Require(
                Render(origin["DomainName"]).StartsWith($"{api}.execute-api.", StringComparison.Ordinal)
                    && Text(header["HeaderName"]) == MainStack.OriginSecretHeader
                    && Render(header["HeaderValue"]).StartsWith("{{resolve:secretsmanager:", StringComparison.Ordinal),
                $"{path} goes to {api} with the origin secret");
            // The managed policies CachingDisabled and AllViewerExceptHostHeader.
            Require(
                Text(behaviours[path]["CachePolicyId"]) == "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
                    && Text(behaviours[path]["OriginRequestPolicyId"]) == "b689b0a8-53d0-40ab-baf2-68738e2966ac",
                $"{path} is not cached and is forwarded whole but for the host");
            Require(
                behaviours[path]["FunctionAssociations"] is null && !behaviours[path]["Compress"]!.GetValue<bool>(),
                $"{path} answers as its API does");
        }

        var pages = config["DefaultCacheBehavior"]!;
        Require(Origin(pages)["OriginAccessControlId"] is not null, "the pages come from their bucket");
        var functions = pages["FunctionAssociations"]!.AsArray()
            .Select(function => $"{Text(function!["EventType"])} {Render(function["FunctionARN"])}");
        Require(
            functions.Order().SequenceEqual(
                new[] { "viewer-request WebPageRequest", "viewer-response WebPageResponse" }),
            "the pages have their functions");
        Require(behaviours["/icon.svg"]["FunctionAssociations"] is null, "the icon is served as it is");

        void ContentSecurityPolicy(JsonNode behaviour, string name, string expected)
        {
            var policy = main.Named(name)["Properties"]!["ResponseHeadersPolicyConfig"]!["SecurityHeadersConfig"]!;
            Require(
                Render(behaviour["ResponseHeadersPolicyId"]) == name
                    && Text(policy["ContentSecurityPolicy"]!["ContentSecurityPolicy"]) == expected,
                $"{name} sends the content security policy {expected}");
        }

        // Spelled out here, so that a change to a policy is made twice.
        ContentSecurityPolicy(pages, "WebPagesHeaders",
            "default-src 'none'; style-src 'self'; img-src 'self'; "
            + "form-action 'self' https://github.com http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'");
        ContentSecurityPolicy(behaviours["/icon.svg"], "WebIconHeaders",
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'");
    }

    private static void Records(Template main, Settings settings)
    {
        var records = main.OfType("AWS::Route53::RecordSet").Select(record => record.Resource["Properties"]!).ToList();
        Require(main.OfType("AWS::Lightsail::Instance").Count() == (settings.OwnRelay ? 1 : 0)
            && main.OfType("AWS::Lightsail::StaticIp").Count() == (settings.OwnRelay ? 1 : 0),
            "only the own relay has a machine and an address");
        if (settings.OwnRelay)
        {
            var cert = main.Named("OwnCertificate")["Properties"]!;
            Require(Text(cert["CertificateExport"]) == "ENABLED" && Text(cert["ValidationMethod"]) == "DNS"
                && Text(cert["DomainName"]) == $"link-1.{settings.Domain}", "the host can install its DNS validated certificate");
            foreach (var (name, metric) in new[] { ("WatchCheckErrors", "Errors"), ("WatchCheckUnavailable", "Url5xxCount") })
            {
                var alarm = main.Named(name)["Properties"]!;
                Require(Text(alarm["MetricName"]) == metric && Text(alarm["Namespace"]) == "AWS/Lambda"
                    && Render(alarm["Dimensions"]!.AsArray().Single()!["Value"]) == "RelayCheckFunction"
                    && Render(alarm["AlarmActions"]!.AsArray().Single()) == "RelayAlarms",
                    "check failures and HTTP server errors notify the relay alarm topic");
            }
            var link = records.Single(r => Text(r["Name"]) == $"link-1.{settings.Domain}.");
            var machine = main.Single("AWS::Lightsail::Instance");
            Require(Text(link["Type"]) == "A" && Render(link["ResourceRecords"]![0]) == "OwnAddress"
                && Render(main.Single("AWS::Lightsail::StaticIp")["AttachedTo"]) == "OwnServer"
                && Text(machine["BundleId"]) == "micro_3_0" && Text(machine["BlueprintId"]) == "ubuntu_24_04"
                && machine["Networking"]!["Ports"]!.AsArray().Select(p =>
                    $"{p!["Protocol"]}/{p["FromPort"]}/{p["ToPort"]}/{p["Cidrs"]![0]}")
                    .SequenceEqual(new[] { "tcp/443/443/0.0.0.0/0", "tcp/8443/8443/0.0.0.0/0" }),
                "the address serves only the two TLS ports");
            records.Remove(link);
        }
        var web = records.Where(record => Text(record["Type"]) != "CNAME").ToList();
        Require(
            web.Select(record => Text(record["Type"])).Order().SequenceEqual(new[] { "A", "AAAA" })
                && web.All(record =>
                    Text(record["Name"]) == $"{settings.Domain}."
                    && Render(record["AliasTarget"]?["DNSName"]) == "WebDistribution"),
            "the domain has an A and an AAAA record for the distribution");
        var relay = records.Single(record => Text(record["Type"]) == "CNAME");
        Require(
            Text(relay["Name"]) == $"{settings.RelayDomain}."
                && Render(relay["ResourceRecords"]!.AsArray().Single()) == "RelayEndpoint",
            $"{settings.RelayDomain} is a CNAME for the AWS account's IoT data endpoint");
    }

    private static void RelayParts(Template main, Settings settings, string centralTopic)
    {
        // IoT's logging setting is one for the AWS account and region, and its logs carry client addresses.
        var iot = main.Resources.Select(resource => Text(resource.Value!["Type"]))
            .Where(type => type.StartsWith("AWS::IoT::", StringComparison.Ordinal));
        Require(iot.Order().SequenceEqual(new[] { "AWS::IoT::Authorizer", "AWS::IoT::DomainConfiguration" }),
            "the relay is an authorizer and a domain configuration, and IoT's logging is not set");

        var authorizer = main.Single("AWS::IoT::Authorizer");
        Require(
            Text(authorizer["AuthorizerName"]) == settings.RelayName
                && authorizer["SigningDisabled"]!.GetValue<bool>()
                && Text(authorizer["Status"]) == "ACTIVE"
                && Render(authorizer["AuthorizerFunctionArn"]) == "RelayAuthorizerFunction",
            "IoT's authorizer calls the relay's function, which verifies the token itself");
        var permissions = main.OfType("AWS::Lambda::Permission")
            .Select(permission => permission.Resource["Properties"]!)
            .Where(permission => Render(permission["FunctionName"]) == "RelayAuthorizerFunction")
            .ToList();
        Require(
            permissions.Count == 1
                && Text(permissions[0]["Principal"]) == "iot.amazonaws.com"
                && Render(permissions[0]["SourceArn"]) == "RelayIotAuthorizer",
            "only the relay's authorizer may invoke its function");

        var domain = main.Single("AWS::IoT::DomainConfiguration");
        Require(
            Text(domain["DomainName"]) == settings.RelayDomain
                && Text(domain["ServiceType"]) == "DATA"
                && Text(domain["AuthorizerConfig"]!["DefaultAuthorizerName"]) == settings.RelayName
                && !domain["AuthorizerConfig"]!["AllowAuthorizerOverride"]!.GetValue<bool>()
                && Text(domain["TlsConfig"]!["SecurityPolicy"]) == "IoTSecurityPolicy_TLS13_1_3_2022_10"
                && Render(domain["ServerCertificateArns"]!.AsArray().Single()) == "RelayCertificate",
            $"{settings.RelayDomain} takes TLS 1.3 and the relay's authorizer, which a device cannot override");
        Require(
            Text(main.Named("RelayCertificate")["Properties"]!["DomainName"]) == settings.RelayDomain,
            $"the relay's certificate is for {settings.RelayDomain}");

        var optionalTickets = settings.RelayTickets && !settings.RequireRelayTickets;
        if (optionalTickets)
        {
            var fallback = main.Named("RelayTicketFallback")["Properties"]!;
            Require(Render(fallback["LogGroupName"]) == "ApiLogs"
                    && Text(fallback["FilterPattern"]).Contains("chord_relay_ticket_fallback"),
                "the API log reports optional relay ticket failures");
        }
        Require(main.OfType("AWS::CloudWatch::Alarm").All(a =>
                Text(a.Resource["Properties"]!["TreatMissingData"]) is "breaching" or "notBreaching"),
            "missing samples cannot put a firing alarm into INSUFFICIENT_DATA before recovery");
        var alarms = main.OfType("AWS::CloudWatch::Alarm").Select(alarm => alarm.Resource["Properties"]!)
            .Select(alarm => $"{Text(alarm["Threshold"])} {Text(alarm["ComparisonOperator"])} "
                + string.Join(' ', Many(alarm["AlarmActions"]).Select(Render)))
            .Order();
        Require(
            alarms.SequenceEqual(new[]
            {
                $"{Infra.Relay.ConnectQuota * 30} GreaterThanThreshold RelayAlarms",
                $"{Infra.Relay.PublishQuota * 30} GreaterThanThreshold RelayAlarms",
                $"{Infra.Relay.PublishQuota * 30} GreaterThanThreshold RelayAlarms",
                "1000 GreaterThanThreshold IssuerAlarms",
                "0 GreaterThanThreshold NotificationAlarms",
                "0 GreaterThanThreshold NotificationAlarms",
                "1 LessThanThreshold NotificationAlarms",
            }.Concat(optionalTickets ? new[] { "0 GreaterThanThreshold RelayAlarms" } : Array.Empty<string>())
            .Concat(!settings.HasSender ? Array.Empty<string>() : new[]
            {
                "0 GreaterThanThreshold NotificationAlarms",
                "0 GreaterThanThreshold NotificationAlarms",
                "0 GreaterThanThreshold NotificationAlarms",
            }).Concat(settings.OwnRelay ? new[]
            {
                "1 LessThanThreshold RelayAlarms", "1 LessThanThreshold RelayAlarms",
            }.Concat(Enumerable.Repeat("1 GreaterThanOrEqualToThreshold RelayAlarms", 6)) : Array.Empty<string>()).Order()),
            "three alarms at half of each quota, one on codes the issuer does not know, three on the inbox worker, "
                + "and where there is a sender one on its failures, one on provider refusals and one on the dead-letter "
                + "queue, notify the operators");

        // The roles GitHub's workflows assume: the block's always, the probe's only where it is asked for.
        var subject = $"{settings.GitHubSubject}:environment:{settings.GitHubEnvironment}";
        string[] RoleGrants(string role) => main.OfType("AWS::IAM::Policy")
            .Where(policy => policy.Resource["Properties"]!["Roles"]!.AsArray()
                .Any(attached => Render(attached) == role))
            .SelectMany(policy => Statements(policy.Resource["Properties"]!))
            .SelectMany(statement =>
                from action in Many(statement["Action"])
                from resource in Many(statement["Resource"])
                select $"{Render(action)} {Render(resource)} {statement["Condition"]?.ToJsonString() ?? ""}".TrimEnd())
            .Order()
            .ToArray();
        void GitHubRole(string role, string name, string[] grants)
        {
            var properties = main.Named(role)["Properties"]!;
            var trust = properties["AssumeRolePolicyDocument"]!["Statement"]!.AsArray().Single()!;
            Require(
                Text(properties["RoleName"]) == name
                    && Text(trust["Action"]) == "sts:AssumeRoleWithWebIdentity"
                    && Flatten(trust["Principal"]!["Federated"])
                        == "arn:{AWS::Partition}:iam::{AWS::AccountId}:oidc-provider/token.actions.githubusercontent.com"
                    && trust["Condition"]!.ToJsonString()
                        == Quoted("{'StringEquals':{'token.actions.githubusercontent.com:aud':'sts.amazonaws.com',"
                            + $"'token.actions.githubusercontent.com:sub':'{subject}'}}}}")
                    && properties["ManagedPolicyArns"] is null && properties["Policies"] is null,
                $"{name} is for the {settings.GitHubEnvironment} environment's workflows alone");
            Require(RoleGrants(role).SequenceEqual(grants.Order()),
                $"{name} has exactly its grants");
        }

        var stack = $"arn:AWS::Partition:cloudformation:AWS::Region:AWS::AccountId:stack/{settings.MainStackName}/*";
        var topics = new[] { "IssuerAlarms", "NotificationAlarms", "RelayAlarms" };
        var mailGrants = topics.Select(topic => $"sns:ListSubscriptionsByTopic {topic}").ToList();
        var edgeArn = "arn:AWS::Partition:sns:us-east-1:AWS::AccountId:" + settings.EdgeStackName + "-";
        mailGrants.AddRange(new[]
        {
            $"cloudformation:DescribeStacks {stack}",
            $"cloudformation:DescribeStacks arn:AWS::Partition:cloudformation:us-east-1:AWS::AccountId:stack/{settings.EdgeStackName}/*",
            $"sns:ListSubscriptionsByTopic {edgeArn}NotificationBudgetTopic*",
            $"sns:ListSubscriptionsByTopic {edgeArn}RelayBudgetInput*",
            "sns:Publish RelayAlarms",
            $"lambda:GetPolicy arn:AWS::Partition:lambda:us-east-1:AWS::AccountId:function:{AlarmDelivery.Name(settings)}",
        });
        var endpoint = System.Text.Json.JsonSerializer.Serialize(settings.AlarmEmail ?? "fixture");
        mailGrants.Add($"sns:ListSubscriptionsByTopic {centralTopic}");
        mailGrants.Add($"sns:Subscribe {centralTopic} "
            + Quoted("{'StringEquals':{'sns:Protocol':'email','sns:Endpoint':") + endpoint + "}}");
        GitHubRole("AlarmMail", settings.Staged("chord-account-alarm-mail"), mailGrants.ToArray());
        string Attributes(string attributes) => Quoted(
            "{'ForAllValues:StringLike':{'dynamodb:LeadingKeys':['ACCOUNT#*']},"
            + $"'ForAllValues:StringEquals':{{'dynamodb:Attributes':[{attributes}]}},"
            + "'Null':{'dynamodb:LeadingKeys':'false','dynamodb:Attributes':'false'}}");
        if (settings.OwnRelay)
        {
            var parameter = $"arn:AWS::Partition:ssm:AWS::Region:AWS::AccountId:parameter/chord-account/{settings.Stage}/relay";
            if (settings.Stage == "dev")
            {
                var control = Quoted("{'ForAllValues:StringLike':{'dynamodb:LeadingKeys':'RELAY_LOAD'},"
                    + "'Null':{'dynamodb:LeadingKeys':'false'}}");
                var readSwitch = AccountAttributes("'pk','sk','destination','revision','enrolment'")
                    .Replace("ACCOUNT#*", "RELAY", StringComparison.Ordinal);
                GitHubRole("LoadRunner", "chord-account-relay-load-dev", new[]
                {
                    $"cloudformation:DescribeStacks {stack}",
                    "codebuild:BatchGetBuilds LoadProject",
                    "codebuild:StartBuild LoadProject " + Quoted("{'Null':{'codebuild:source.buildspec':'true',"
                        + "'codebuild:source.location':'true','codebuild:environment.image':'true',"
                        + "'codebuild:environment.environmentVariables.name':'true'}}"),
                    $"dynamodb:GetItem StorageAccountTableV2 {readSwitch}",
                    $"dynamodb:GetItem StorageAccountTableV2 {control}",
                    $"dynamodb:UpdateItem StorageAccountTableV2 {control}",
                    $"dynamodb:PutItem StorageAccountTableV2 {control}",
                    $"dynamodb:DeleteItem StorageAccountTableV2 {control}",
                });
                var worker = RoleGrants("LoadWorker");
                Require(worker.Length == 9 && worker.Contains($"ssm:GetParameter {parameter}/stats")
                    && worker.Contains($"dynamodb:GetItem StorageAccountTableV2 {readSwitch}")
                    && worker.Contains($"dynamodb:UpdateItem StorageAccountTableV2 {control}")
                    && worker.Where(g => g.StartsWith("dynamodb:PutItem ", StringComparison.Ordinal)
                        || g.StartsWith("dynamodb:DeleteItem ", StringComparison.Ordinal))
                        .All(g => g.Contains("????", StringComparison.Ordinal)),
                    "the load worker can write only synthetic accounts and the load control row");
            }

            GitHubRole("OwnRelease", settings.Staged("chord-account-relay-release"), new[]
            {
                "acm:ExportCertificate OwnCertificate", "lambda:GetFunctionUrlConfig RelayCheckFunction",
                "lightsail:GetInstanceAccessDetails OwnServer", "lightsail:PutInstancePublicPorts OwnServer",
                "lightsail:GetInstance *", "lightsail:GetInstancePortStates *",
                $"cloudformation:DescribeStacks arn:AWS::Partition:cloudformation:AWS::Region:AWS::AccountId:stack/{settings.MainStackName}/*",
                $"ssm:GetParameter {parameter}/check", $"ssm:GetParameter {parameter}/command",
                $"ssm:PutParameter {parameter}/check", $"ssm:PutParameter {parameter}/command",
                $"ssm:PutParameter {parameter}/ssh-until", $"ssm:PutParameter {parameter}/restart",
                "sns:ListSubscriptionsByTopic RelayAlarms",
                $"ssm:GetParameter {parameter}/ticket", $"ssm:PutParameter {parameter}/ticket",
                $"sns:ListSubscriptionsByTopic {centralTopic}",
            }
            .Concat(settings.Stage == "dev" ? new[] { $"ssm:GetParameter {parameter}/stats", $"ssm:PutParameter {parameter}/stats" }
                : Array.Empty<string>()).ToArray());
            GitHubRole("WatchOperator", settings.Staged("chord-account-relay-switch"),
                new[] { "lambda:InvokeFunction WatchProbe" });
            var writes = RoleGrants("WatchWriterRole").Where(g => !g.StartsWith("logs:", StringComparison.Ordinal));
            var attributes = AccountAttributes("'pk','sk','destination','revision','monitor','serialNo','enrolment'")
                .Replace("ACCOUNT#*", "RELAY", StringComparison.Ordinal);
            Require(writes.SequenceEqual(new[] { $"dynamodb:UpdateItem StorageAccountTableV2 {attributes}", $"ssm:PutParameter {parameter}/served" }),
                "the writer updates only the switch partition and its attributes");
            var grantsOnly = AccountAttributes("'pk','sk','ownerHash','ttl'")
                .Replace("ACCOUNT#*", "IOT#*", StringComparison.Ordinal);
            Require(RoleGrants("WatchDrainRole").Where(g => g.StartsWith("dynamodb:", StringComparison.Ordinal))
                .SequenceEqual(new[] { $"dynamodb:GetItem StorageAccountTableV2 {attributes}",
                    $"dynamodb:Query StorageAccountTableV2 {grantsOnly}" }),
                "the drain reads only the switch and recent IoT grants");
            foreach (var gate in new[] { "WatchWriter", "WatchProbe" })
            {
                var env = main.Named(gate)["Properties"]!["Environment"]!["Variables"]!;
                Require(Text(env["STAGE"]) == settings.Stage && Text(env["MIN_VERSION"]) == settings.MinRelayChordVersion
                        && Text(env["FIRST_TICKET_VERSION"]) == settings.FirstTicketVersion
                        && Text(env["REQUIRE_TICKETS"]) == (settings.RequireRelayTickets ? "true" : "false"),
                    "the writer and monitor enforce the stage ticket settings");
            }
            var probeGrants = RoleGrants("WatchProbeRole");
            Require(probeGrants.Where(g => g.StartsWith("ssm:", StringComparison.Ordinal))
                .SequenceEqual(new[] { $"ssm:GetParameter {parameter}/restart", $"ssm:GetParameter {parameter}/served" }),
                "the monitor reads only the stage restart and first use markers");
            Require(probeGrants.Contains("sns:ListSubscriptionsByTopic RelayAlarms")
                && probeGrants.Contains($"sns:ListSubscriptionsByTopic {centralTopic}")
                && !probeGrants.Any(g => g.StartsWith("cloudwatch:PutMetricData", StringComparison.Ordinal)),
                "the monitor checks the subscription and writes no custom metrics");
            Require(probeGrants.Where(g => g.StartsWith("dynamodb:", StringComparison.Ordinal))
                .SequenceEqual(new[] { $"dynamodb:GetItem StorageAccountTableV2 {attributes}" })
                && probeGrants.Where(g => g.StartsWith("lambda:", StringComparison.Ordinal))
                .SequenceEqual(new[] { "lambda:InvokeFunction WatchDrain", "lambda:InvokeFunction WatchWriter" }),
                "the probe reads the switch and invokes only its writer and drain");
        }
        GitHubRole("RelayBlockRole", settings.Staged("chord-account-relay-block"), new[]
        {
            $"cloudformation:DescribeStacks {stack}",
            $"dynamodb:UpdateItem StorageAccountTableV2 {Attributes("'pk','sk','relay_blocked'")}",
            $"dynamodb:Query StorageAccountTableV2 {Attributes("'pk','sk'")}",
            $"iot:DeleteConnection {IotClients}",
        }.Concat(CommandGrants(settings)).ToArray());

        GitHubRole("NotificationsStopRole", settings.Staged("chord-account-push-stop"), new[]
        {
            $"cloudformation:DescribeStacks {stack}",
            $"dynamodb:DeleteItem StorageNotificationsTable {StopSwitch}",
            $"dynamodb:PutItem StorageNotificationsTable {StopSwitch}",
        });

        var probe = main.Resources.Any(resource => Short(resource.Key) == "RelayProbeRole");
        Require(probe == (settings.RelayProbe || settings.IsProduction && settings.OwnRelay),
            "only the dev probe and the production relay need a probe role");
        if (probe && settings.IsProduction)
        {
            GitHubRole("RelayProbeRole", settings.Staged("chord-account-relay-probe"),
                new[] { $"cloudformation:DescribeStacks {stack}" });
        }
        else if (probe)
        {
            var probeKeys = Quoted("{'ForAllValues:StringEquals':{'dynamodb:LeadingKeys':"
                + $"['ACCOUNT#{Settings.RelayProbeAccount}','ACCOUNT#{Settings.RelayProbeOffAccount}']}},"
                + "'Null':{'dynamodb:LeadingKeys':'false'}}");
            GitHubRole("RelayProbeRole", settings.Staged("chord-account-relay-probe"), new[]
            {
                $"cloudformation:DescribeStacks {stack}",
                "kms:Sign StorageSigningKey " + Quoted("{'StringEquals':{'kms:SigningAlgorithm':'RSASSA_PKCS1_V1_5_SHA_256'}}"),
                $"dynamodb:DeleteItem StorageAccountTableV2 {probeKeys}",
                $"dynamodb:PutItem StorageAccountTableV2 {probeKeys}",
                $"dynamodb:UpdateItem StorageAccountTableV2 {probeKeys}",
            }.Concat(settings.OwnRelay ? new[]
            {
                "dynamodb:GetItem StorageAccountTableV2 " + AccountAttributes("'pk','sk','destination','enrolment'")
                    .Replace("ACCOUNT#*", "RELAY", StringComparison.Ordinal),
            } : Array.Empty<string>()).ToArray());
        }

        // The Push proof workflow's role, where the push proof is: it invokes the proof's function and does nothing else.
        var runner = main.Resources.Any(resource => Short(resource.Key) == "PushProofRunnerRole");
        Require(runner == settings.PushProof && !(runner && settings.IsProduction),
            "the Push proof workflow's role is there only where the push proof is, and never in production");
        if (runner)
        {
            GitHubRole("PushProofRunnerRole", settings.Staged("chord-account-push-proof"), new[]
            {
                "lambda:InvokeFunction PushProofSenderFunction",
            });
        }
    }

    private static void Require(bool holds, string what)
    {
        if (!holds)
        {
            throw new InvalidOperationException($"Check failed: {what}.");
        }
    }

    private static string[] CommandGrants(Settings settings) => settings.OwnRelay
        ? new[] { $"ssm:GetParameter arn:AWS::Partition:ssm:AWS::Region:AWS::AccountId:parameter/chord-account/{settings.Stage}/relay/command" }
        : Array.Empty<string>();

    private static string[] Grants(params (string Actions, string Resource)[] grants) =>
        grants.SelectMany(grant => grant.Actions.Split(' ').Select(action => $"{action} {grant.Resource}")).ToArray();

    private static string Text(JsonNode? node) => node?.ToString() ?? "";

    /// <summary>The condition that a request names keys of the accounts' partitions and no others.</summary>
    private const string AccountPartitions =
        """{"ForAllValues:StringLike":{"dynamodb:LeadingKeys":["ACCOUNT#*"]},"Null":{"dynamodb:LeadingKeys":"false"}}""";

    /// <summary>The condition that a request names only the stop switch's partition, and only the switch's attributes.</summary>
    private static readonly string StopSwitch = Quoted(
        "{'ForAllValues:StringEquals':{'dynamodb:LeadingKeys':['SENDER'],'dynamodb:Attributes':['pk','sk','stopped']},"
        + "'Null':{'dynamodb:LeadingKeys':'false'}}");

    /// <summary>The condition that a request names keys of the accounts' partitions and only the attributes given.</summary>
    private static string AccountAttributes(string attributes) => Quoted(
        "{'ForAllValues:StringLike':{'dynamodb:LeadingKeys':['ACCOUNT#*']},"
        + $"'ForAllValues:StringEquals':{{'dynamodb:Attributes':[{attributes}]}},"
        + "'Null':{'dynamodb:LeadingKeys':'false','dynamodb:Attributes':'false'}}");

    /// <summary>JSON written with single quotes, as the template writes it with double ones.</summary>
    private static string Quoted(string json) => json.Replace('\'', '"');

    /// <summary>A value with each reference replaced by the logical ID it names, without CDK's hash.</summary>
    private static string Render(JsonNode? node) => node switch
    {
        JsonObject o when o["Ref"] is { } name => Short(Text(name)),
        JsonObject o when o["Fn::GetAtt"] is JsonArray attribute => Short(Text(attribute[0])),
        JsonObject o when o["Fn::Join"] is JsonArray join =>
            string.Join(Text(join[0]), join[1]!.AsArray().Select(Render)),
        _ => Text(node),
    };

    /// <summary>
    /// Whether a value is a plain reference to a function of the template that is not the one named. A name or an ARN
    /// written out or joined, an alias and a version are not, since which function they stand for is not certain.
    /// </summary>
    private static bool IsFunctionOtherThan(Template template, string name, JsonNode? node)
    {
        var id = node switch
        {
            JsonObject { Count: 1 } o when o["Ref"] is { } reference => Text(reference),
            JsonObject { Count: 1 } o when o["Fn::GetAtt"] is JsonArray { Count: 2 } attribute
                && Text(attribute[1]) == "Arn" => Text(attribute[0]),
            _ => "",
        };
        return Text(template.Resources[id]?["Type"]) == "AWS::Lambda::Function" && Short(id) != name;
    }

    /// <summary>
    /// Whether a principal is exactly the root of the stack's own account: a bare string, written either as a literal
    /// ARN of the account the stack is given or, when it has none, with the account and partition left to the
    /// template's pseudo parameters.
    /// </summary>
    private static bool IsOwnAccountRoot(JsonNode? principal, Settings settings)
    {
        if (principal is not JsonObject { Count: 1 } only || only["AWS"] is not { } aws)
        {
            return false;
        }

        var account = settings.Account ?? "";
        var written = Flatten(aws);
        return written == "arn:aws:iam::{AWS::AccountId}:root"
            || written == "arn:{AWS::Partition}:iam::{AWS::AccountId}:root"
            || (account.Length > 0
                && (written == $"arn:aws:iam::{account}:root" || written == $"arn:{{AWS::Partition}}:iam::{account}:root"));
    }

    /// <summary>A value as one string, with each pseudo parameter reference as <c>{name}</c> and any other as <c>{?}</c>.</summary>
    private static string Flatten(JsonNode? node) => node switch
    {
        JsonObject o when o["Ref"] is { } name && Text(name).StartsWith("AWS::", StringComparison.Ordinal) =>
            $"{{{Text(name)}}}",
        JsonObject o when o["Fn::Join"] is JsonArray join =>
            string.Join(Text(join[0]), join[1]!.AsArray().Select(Flatten)),
        JsonObject => "{?}",
        _ => Text(node),
    };

    private static string Short(string logicalId) => Hash().Replace(logicalId, "");

    private static string Schema(JsonNode table, JsonNode keys) => string.Join(' ', keys.AsArray().Select(key =>
    {
        var name = Text(key!["AttributeName"]);
        var type = table["AttributeDefinitions"]!.AsArray()
            .Single(attribute => Text(attribute!["AttributeName"]) == name)!["AttributeType"];
        return $"{name}:{Text(type)}";
    }));

    private static IEnumerable<JsonNode> Statements(JsonNode properties) =>
        properties["PolicyDocument"]!["Statement"]!.AsArray().Select(statement => statement!);

    /// <summary>The logical IDs, without CDK's hash, that a resource names in its <c>DependsOn</c>.</summary>
    private static string[] DependsOn(Template template, string logicalId) =>
        Many(template.Resources[logicalId]!["DependsOn"]).OfType<JsonNode>().Select(id => Short(Text(id))).ToArray();

    private static IEnumerable<JsonNode?> Many(JsonNode? node) => node is JsonArray many ? many : new[] { node };

    private static IEnumerable<JsonNode> Descendants(JsonNode node)
    {
        var children = node switch
        {
            JsonObject o => o.Select(child => child.Value),
            JsonArray a => a,
            _ => Enumerable.Empty<JsonNode?>(),
        };
        return children.OfType<JsonNode>().SelectMany(Descendants).Prepend(node);
    }

    [GeneratedRegex("[0-9A-F]{8}$")]
    private static partial Regex Hash();

    private sealed record Template(JsonObject Resources)
    {
        public IEnumerable<(string Id, JsonNode Resource)> OfType(string type) => Resources
            .Where(resource => Text(resource.Value!["Type"]) == type)
            .Select(resource => (resource.Key, resource.Value!));

        public JsonNode Single(string type) => OfType(type).Single().Resource["Properties"]!;

        public JsonNode Named(string name) =>
            Resources.Single(resource => Short(resource.Key) == name).Value!;
    }
}

"""Verify alarm subscriptions without logging AWS responses or errors."""
import fnmatch
import json
import os
import subprocess
import sys
import tempfile


def aws(region, service, operation, **request):
    with tempfile.NamedTemporaryFile(mode="w") as data:
        json.dump(request, data)
        data.flush()
        result = subprocess.run(
            ["aws", service, operation, "--region", region, "--output", "json",
             "--cli-input-json", "file://" + data.name],
            capture_output=True, check=True, timeout=30)
    return json.loads(result.stdout)


def outputs(stage, edge=False):
    stack = "ChordAccount" + ("Edge" if edge else "") + ("-dev" if stage == "dev" else "")
    result = aws("us-east-1" if edge else "eu-north-1", "cloudformation", "describe-stacks", StackName=stack)
    return {item["OutputKey"]: item["OutputValue"] for item in result["Stacks"][0]["Outputs"]}


def subscribed(topic, protocol, endpoint):
    subscriptions = aws(topic.split(":")[3], "sns", "list-subscriptions-by-topic", TopicArn=topic)["Subscriptions"]
    emails = [s for s in subscriptions if s["Protocol"] in ("email", "email-json")]
    if emails and (protocol != "email" or len(emails) > 1 or emails[0]["Protocol"] != "email"
                   or emails[0]["Endpoint"] != endpoint):
        print("::warning::Unexpected email subscription on a stage topic. Check SNS for duplicate mail.")
    return any(s["Protocol"] == protocol and s["Endpoint"] == endpoint
               and s["SubscriptionArn"].startswith(topic + ":") for s in subscriptions)


def check(stage, action):
    if stage not in ("prod", "dev") or action not in ("check", "test", "renew"):
        raise ValueError()
    edge = outputs(stage, True)
    central = edge["CentralTopic"]
    address = os.environ["ALARM_EMAIL"]
    if not address:
        raise ValueError()
    confirmed = subscribed(central, "email", address)
    if not confirmed and action == "renew":
        aws("us-east-1", "sns", "subscribe", TopicArn=central, Protocol="email", Endpoint=address)
        print("Confirm the stage subscription and rerun the check.")
        return
    main = outputs(stage)["AlarmTopics"].split(",")
    budgets = edge["BudgetInputs"].split(",")
    topics = main + budgets
    if len(main) != 3 or len(budgets) != 2 or len(set(topics)) != 5:
        raise ValueError()
    account = os.environ["AWS_ACCOUNT_ID"]
    worker = f"arn:aws:lambda:us-east-1:{account}:function:chord-account-forward" + ("-dev" if stage == "dev" else "")
    # Inspect every input for duplicate mail even while confirmation is pending.
    subscriptions = [subscribed(topic, "lambda", worker) for topic in topics]
    if not confirmed:
        sys.exit("::error::Confirm the stage alarm email. Only manual renewal requests a new confirmation.")
    if not all(subscriptions):
        sys.exit("::error::Missing stage forwarder subscription. Check both stage stacks.")
    policy = json.loads(aws("us-east-1", "lambda", "get-policy", FunctionName=worker)["Policy"])
    sources = []
    for statement in policy["Statement"]:
        if (statement.get("Effect") == "Allow" and statement.get("Action") == "lambda:InvokeFunction"
                and statement.get("Principal") == {"Service": "sns.amazonaws.com"}):
            condition = statement.get("Condition", {})
            if condition.get("StringEquals", {}).get("AWS:SourceAccount", account) == account:
                sources.append(condition.get("ArnLike", {}).get("AWS:SourceArn", ""))
    for topic in topics:
        if not any(fnmatch.fnmatchcase(topic, source) for source in sources):
            sys.exit("::error::Missing invoke permission for a stage alarm topic.")
    if action == "test":
        aws("eu-north-1", "sns", "publish", TopicArn=main[-1], Message="CHORD_ALARM_MAIL_TEST")


if __name__ == "__main__":
    try:
        check(os.environ["STAGE"], os.environ["ACTION"])
    except Exception:
        sys.exit("::error::Alarm path unavailable. Verify the stage stacks, permissions and ALARM_EMAIL.")

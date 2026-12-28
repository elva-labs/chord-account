"""Verify alarm subscriptions without logging AWS responses or errors."""
import fnmatch
import json
import os
import subprocess
import re
import sys
import tempfile
import time
from datetime import datetime, timezone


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
    return any(s["Protocol"] == protocol and s["Endpoint"] == endpoint
               and s["SubscriptionArn"].startswith(topic + ":") for s in subscriptions)


def dev_grant(statement, topic, account):
    def one(value):
        return value[0] if isinstance(value, list) and len(value) == 1 else value

    conditions = statement.get("Condition", {})
    principal = statement.get("Principal")
    return (statement.get("Effect") == "Allow" and one(statement.get("Action")) == "sns:Publish"
            and one(statement.get("Resource")) == topic and isinstance(principal, dict)
            and one(principal.get("AWS")) in (account, f"arn:aws:iam::{account}:root")
            and one(conditions.get("ArnEquals", {}).get("aws:PrincipalArn")) ==
            f"arn:aws:iam::{account}:role/chord-account-forward-dev"
            and one(conditions.get("Bool", {}).get("aws:SecureTransport")) in ("true", True))


def central(action):
    topic = os.environ["ALARM_TOPIC_ARN"]
    address = os.environ["ALARM_EMAIL"]
    account = os.environ["DEV_ACCOUNT_ID"]
    if not address or not re.fullmatch(r"[0-9]{12}", account):
        raise ValueError()
    if action == "before-production":
        owner = os.environ["AWS_ACCOUNT_ID"]
        if owner == account or not topic.startswith(f"arn:aws:sns:us-east-1:{owner}:ChordAccountEdge-BudgetTopic"):
            raise ValueError()
        policy = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudformation:DescribeStackResource",
             "Resource": f"arn:aws:cloudformation:us-east-1:{owner}:stack/ChordAccountEdge/*"},
            {"Effect": "Allow", "Action": "sns:ListSubscriptionsByTopic", "Resource": topic}]}
        role = f"arn:aws:iam::{owner}:role/cdk-hnb659fds-lookup-role-{owner}-us-east-1"
        creds = aws("us-east-1", "sts", "assume-role", RoleArn=role, RoleSessionName="mail-check",
                    Policy=json.dumps(policy))["Credentials"]
        os.environ.update(AWS_ACCESS_KEY_ID=creds["AccessKeyId"], AWS_SECRET_ACCESS_KEY=creds["SecretAccessKey"],
                          AWS_SESSION_TOKEN=creds["SessionToken"])
        # Match the existing physical topic and address before CDK can replace a subscription.
        resource = aws("us-east-1", "cloudformation", "describe-stack-resource",
                       StackName="ChordAccountEdge", LogicalResourceId="BudgetTopic70908724")
        if resource["StackResourceDetail"]["PhysicalResourceId"] != topic:
            raise ValueError()
    elif outputs("prod", True)["CentralTopic"] != topic:
        raise ValueError()
    if action == "report" and not subscribed(topic, "email", address):
        sys.exit("::error::Delivery trouble and no confirmed production address.")
    if action == "report":
        aws("us-east-1", "sns", "publish", TopicArn=topic, Subject="[dev] Alarm mail: delivery trouble",
            Message="Check the dev forwarder alarm in us-east-1, Lambda errors, throttles and the dead-letter queue. "
                    "Mail may be missing. Check the dev publish grant and run Check alarm mail.")
        return
    if not subscribed(topic, "email", address):
        if action == "renew":
            aws("us-east-1", "sns", "subscribe", TopicArn=topic, Protocol="email", Endpoint=address)
            print("Confirm the production subscription and rerun the check.")
            return
        sys.exit("::error::Central email unconfirmed. Verify ALARM_EMAIL and use Check alarm mail manually to renew.")
    if action == "before-production":
        return
    attrs = aws("us-east-1", "sns", "get-topic-attributes", TopicArn=topic)["Attributes"]
    statements = json.loads(attrs["Policy"])["Statement"]
    if not any(dev_grant(statement, topic, account) for statement in statements):
        sys.exit("::error::Missing dev publish grant. Deploy production first.")
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print(f"checked={int(time.time())}", file=out)


def check(stage, action):
    main = outputs(stage)["AlarmTopics"].split(",")
    budgets = outputs(stage, True)["BudgetInputs"].split(",")
    topics = main + budgets
    if len(main) != 3 or len(budgets) != 2 or len(set(topics)) != 5:
        raise ValueError()
    account = os.environ["AWS_ACCOUNT_ID"]
    worker = f"arn:aws:lambda:us-east-1:{account}:function:chord-account-forward" + ("-dev" if stage == "dev" else "")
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
        if not subscribed(topic, "lambda", worker):
            sys.exit("::error::Missing stage forwarder subscription. Check both stage stacks.")
    if action == "test":
        aws("eu-north-1", "sns", "publish", TopicArn=main[-1], Message="CHORD_ALARM_MAIL_TEST")


def trouble():
    # Read through a fixed boundary so the next run sees any later transitions.
    path = "repos/{owner}/{repo}/actions/workflows/mail-watch.yml/runs"
    reply = subprocess.run(["gh", "api", path + "?status=success&event=schedule&per_page=1"],
                           capture_output=True, check=True, timeout=30)
    runs = json.loads(reply.stdout)["workflow_runs"]
    run = subprocess.run(["gh", "api", "repos/{owner}/{repo}/actions/runs/" + os.environ["GITHUB_RUN_ID"]],
                         capture_output=True, check=True, timeout=30)
    end = json.loads(run.stdout)["run_started_at"]
    start = runs[0]["run_started_at"] if runs else datetime.fromtimestamp(time.time() - 1200, timezone.utc).isoformat()
    result = aws("us-east-1", "cloudwatch", "describe-alarm-history", AlarmName="chord-account-forward-dev",
                 HistoryItemType="StateUpdate", StartDate=start, EndDate=end)
    if any(json.loads(item["HistoryData"])["newState"]["stateValue"] == "ALARM"
           for item in result["AlarmHistoryItems"]):
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("report=true", file=out)


if __name__ == "__main__":
    try:
        action = os.environ["ACTION"]
        if action == "trouble":
            trouble()
        elif action in ("central", "renew", "report", "before-production"):
            central(action)
        else:
            check(os.environ["STAGE"], action)
    except Exception:
        sys.exit("::error::Alarm path unavailable. Verify the existing production BudgetTopic, permissions and secrets. Deploy production before dev.")

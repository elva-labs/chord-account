"""Renew missing SNS confirmations without logging AWS responses or errors."""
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


def check(stage, email, strict):
    if not email or stage not in ("prod", "dev"):
        raise ValueError()
    stack = "ChordAccount" if stage == "prod" else "ChordAccount-dev"
    response = aws("eu-north-1", "cloudformation", "describe-stacks", StackName=stack)
    outputs = response["Stacks"][0]["Outputs"]
    topics = next(o["OutputValue"] for o in outputs if o["OutputKey"] == "AlarmTopics").split(",")
    if len(set(topics)) != 3:
        raise ValueError()
    missing = errors = 0
    for topic in topics:
        try:
            region = topic.split(":")[3]
            attrs = aws(region, "sns", "get-topic-attributes", TopicArn=topic)["Attributes"]
            if int(attrs["SubscriptionsConfirmed"]) == 0:
                missing += 1
                aws(region, "sns", "subscribe", TopicArn=topic, Protocol="email", Endpoint=email)
        except Exception:
            errors += 1
    if missing:
        print(f"::warning::{stage} has {missing} unconfirmed alarm topics. Confirm each SNS email within 48 hours.")
    if errors:
        print(f"::warning::{stage} could not check or renew {errors} alarm topics.")
    return int(bool(errors or (strict and missing)))


if __name__ == "__main__":
    try:
        sys.exit(check(os.environ["STAGE"], os.environ["ALARM_EMAIL"], os.environ["STRICT"] == "true"))
    except Exception:
        sys.exit("::warning::Could not check alarm mail. Verify stage settings and stack outputs.")

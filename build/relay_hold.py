"""Check the live switch before a deploy changes the relay machine."""
import json
import os
import subprocess
import sys


def aws(*args, env=None):
    reply = subprocess.run(["aws", *args, "--output", "json"], env=env,
                           capture_output=True, check=True, timeout=60)
    # The CLI prints nothing for a reply without fields, such as a missing item.
    return json.loads(reply.stdout or "{}")


def held(stage, enabled, rebuild):
    stack = {"prod": "ChordAccount", "dev": "ChordAccount-dev"}[stage]
    account = os.environ["AWS_ACCOUNT_ID"]
    region = os.environ["AWS_REGION"]
    # The bootstrap lookup role is also used during synthesis. Limit this session to
    # describing the stage stack and reading the switch partition.
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "cloudformation:DescribeStacks",
         "Resource": f"arn:aws:cloudformation:{region}:{account}:stack/{stack}/*"},
        {"Effect": "Allow", "Action": "dynamodb:GetItem",
         "Resource": f"arn:aws:dynamodb:{region}:{account}:table/*",
         "Condition": {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["RELAY"]}}},
    ]}
    role = f"arn:aws:iam::{account}:role/cdk-hnb659fds-lookup-role-{account}-{region}"
    credentials = aws("sts", "assume-role", "--role-arn", role, "--role-session-name", "relay-hold",
                      "--policy", json.dumps(policy))["Credentials"]
    env = dict(os.environ, AWS_ACCESS_KEY_ID=credentials["AccessKeyId"],
               AWS_SECRET_ACCESS_KEY=credentials["SecretAccessKey"], AWS_SESSION_TOKEN=credentials["SessionToken"])
    try:
        live = aws("cloudformation", "describe-stacks", "--stack-name", stack, env=env)
    except subprocess.CalledProcessError as error:
        # A first deployment has neither a table nor a switch.
        if b"(ValidationError)" in error.stderr and f"Stack with id {stack} does not exist".encode() in error.stderr:
            return True
        raise
    outputs = {o["OutputKey"]: o["OutputValue"] for o in live["Stacks"][0]["Outputs"]}
    if not rebuild and enabled == ("RelayInstance" in outputs):
        return True

    reply = aws("dynamodb", "get-item", "--table-name", outputs["AccountTable"], "--consistent-read",
                "--key", json.dumps({"pk": {"S": "RELAY"}, "sk": {"S": "SWITCH"}}),
                "--projection-expression", "pk, #to, #state",
                "--expression-attribute-names", json.dumps({"#to": "destination", "#state": "monitor"}), env=env)
    if "Item" not in reply:
        return True  # An absent switch means IoT Core with no automatic return.
    item = reply["Item"]
    monitor = json.loads(item.get("monitor", {"S": "{}"})["S"])
    return item["destination"]["S"] == "iot" and monitor.get("automatic", False) is False


if __name__ == "__main__":
    try:
        ready = held(sys.argv[1], os.environ["OWN_RELAY"].lower() == "true", sys.argv[2] == "true")
    except Exception:
        sys.exit("Could not verify the relay hold. Check the stage stack and switch before deploying.")
    if not ready:
        sys.exit("Select iot in Relay switch before installing, removing or rebuilding the relay.")

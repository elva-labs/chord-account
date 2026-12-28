"""One SNS delivery per invocation. Never log the event or an SDK response."""
import json
import os
import re
import time
from datetime import datetime, timezone


def plain(value):
    # Break addresses, URL schemes, domain names, markup and header lines.
    text = "".join(c if c.isalnum() or c in " ,()_$%+'=-." else " " for c in str(value))
    # Preserve decimal amounts, but never a host or an IPv4 literal.
    text = re.sub(r"[\w.]+", lambda m: m[0] if re.fullmatch(r"[0-9]+\.[0-9]+", m[0])
                  else m[0].replace(".", " "), text)
    return " ".join(text.split())[:6000]


def cause(area, alarm):
    for fragment, label in (("Inbox", "inbox worker"), ("Sender", "phone delivery"),
                            ("DeadLetters", "phone delivery"), ("Guard", "firewall guard"),
                            ("TicketFallback", "relay tickets"), ("Check", "connection checks"),
                            ("Watch", "relay monitor"), ("Relay", "IoT traffic")):
        if fragment in alarm:
            return label
    return {"Sign-in": "unknown codes", "Notifications": "phone delivery"}.get(area, "service")


def stamp(value, fallback):
    try:
        when = datetime.fromisoformat(value)
        if when.tzinfo:
            return when.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError):
        pass
    return fallback


def render(record):
    name = record["TopicArn"].split(":")[-1]
    area = next((label for key, label in [
        ("IssuerAlarms", "Sign-in"), ("NotificationAlarms", "Notifications"),
        ("RelayAlarms", "Relay"), ("NotificationBudget", "Notifications budget"),
        ("Budget", "Relay budget")] if key in name), "Account")
    raw = record["Message"]
    when = stamp(record.get("Timestamp"), "time unknown")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        data = {}
    if raw == "CHORD_ALARM_MAIL_TEST":
        return "TEST: alarm mail", f"Test sent at {when} through {area}. No action needed.", None
    state = data.get("NewStateValue")
    if state in ("ALARM", "OK") and isinstance(data.get("AlarmName"), str):
        alarm = plain(data["AlarmName"])
        since = stamp(data.get("StateChangeTime"), when)
        label = cause(area, alarm)
        group = area + label + state
        if state == "OK":
            return f"{area}: {label} recovered", f"{alarm} cleared at {since}. No action needed.", group
        detail = plain(data.get("AlarmDescription") or alarm)
        reason = plain(data.get("NewStateReason", ""))
        advice = {"Sign-in": "Check for repeated attempts to guess sign-in codes.",
                  "Notifications": "Check for delayed phone alerts and failed deliveries.",
                  "Relay": "Check relay health, connection failures and service quotas."}
        return (f"{area}: {label} alarm", f"{detail}\nSince {since}. {reason}\n\n"
                f"{advice.get(area, 'Investigate the affected service.')} "
                f"See CloudWatch alarms in eu-north-1, including {alarm}. "
                "Check related alarms there during the next five minutes.", group)
    if area == "Relay" and record.get("Subject") in ("Chord relay prod", "Chord relay dev"):
        for token, move in ((" moved to IoT Core ", "iot"), (" returned to Chord", "own"),
                            (" on IoT Core for ", "daily"), (" relay warning:", "warning")):
            if token in raw:
                data = {"move": move, "detail": raw}
                break
    if area == "Relay" and data.get("move") in ("iot", "own", "daily", "warning"):
        title, action = {
            "iot": ("failed over to IoT Core", "Check the relay monitor in CloudWatch and restore service."),
            "own": ("back on Chord", "No action needed."),
            "daily": ("still on IoT Core", "Check the relay switch and ongoing message charges."),
            "warning": ("warning", "Check the relay monitor in CloudWatch and Lightsail capacity."),
        }[data["move"]]
        since = stamp(data.get("since"), when)
        detail = plain(data.get("detail") or raw)
        return f"Relay: {title}", f"{detail}\nSince {since}. {action}", None
    if area.endswith("budget"):
        forecast = "forecast" in (str(record.get("Subject", "")) + raw).lower()
        kind = "forecast above monthly limit" if forecast else "80% of monthly budget spent"
        return (f"{area}: {kind}", f"Budget threshold reported at {when}. Services keep running. "
                f"Review spending in AWS Budgets.\n\n{plain(raw)}", None)
    return (f"{area}: notice", f"Received at {when}. Review the original event in {area}.\n\n"
            f"{plain(record.get('Subject', ''))}\n{plain(raw) or 'No printable text'}", None)


def deliver(record, db, sns, now):
    title, body, group = render(record)
    stage = "production" if os.environ["STAGE"] == "prod" else os.environ["STAGE"]
    if group:
        # Keep the winning delivery eligible for retries until SNS accepts it.
        key = dict(TableName=os.environ["TABLE"], Key={"category": {"S": group}})
        values = {":id": {"S": record["MessageId"]}, ":now": {"N": str(now)},
                  ":end": {"N": str(now + 300)}}
        try:
            db.update_item(**key, ConditionExpression="attribute_not_exists(untilTime) OR untilTime <= :now OR delivery = :id",
                           UpdateExpression="SET untilTime = :end, delivery = :id",
                           ExpressionAttributeValues=values)
        except db.exceptions.ConditionalCheckFailedException:
            return
    sns.publish(TopicArn=os.environ["CENTRAL"], Subject=f"[{stage}] {title}", Message=body)
    if group:
        db.update_item(**key, ConditionExpression="delivery = :id", UpdateExpression="REMOVE delivery",
                       ExpressionAttributeValues={":id": values[":id"]})


def handler(event, context):
    import boto3
    try:
        for record in event["Records"]:
            deliver(record["Sns"], boto3.client("dynamodb"), boto3.client("sns"), int(time.time()))
    except Exception:
        raise RuntimeError("Alarm delivery failed") from None

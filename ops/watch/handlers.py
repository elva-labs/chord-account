"""Lambda entry points. Never include a request or an SDK exception in a log."""
import base64
import http.client
import json
import os
import re
import socket
import ssl
import time
from datetime import datetime, timezone

import boto3
from botocore.config import Config

from policy import decide, drain, message, observe, warnings

ENV = os.environ
KEY = {"pk": {"S": "RELAY"}, "sk": {"S": "SWITCH"}}


def client(name, **options):
    return boto3.client(name, config=Config(connect_timeout=2, read_timeout=10 if name == "lambda" else 4,
                        retries={"total_max_attempts": 1}), **options)


def binary(value):
    # A damaged DynamoDB attribute can contain binary values. Lambda uses JSON.
    return {"_bytes": base64.b64encode(value).decode("ascii")}


def restore(value):
    if list(value) == ["_bytes"] and isinstance(value["_bytes"], str):
        return base64.b64decode(value["_bytes"], validate=True)
    return value


def permitted():
    if ENV.get("STAGE") == "dev":
        return True
    first = ENV.get("FIRST_TICKET_VERSION", "")
    if (ENV.get("STAGE") != "prod" or ENV.get("REQUIRE_TICKETS") != "true"
            or first != ENV.get("MIN_VERSION")):
        return False
    # Match the release forms accepted by synthesis. Beta 42 still sends access tokens.
    release = re.fullmatch(r"[1-9][0-9]{0,8}\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})(?:-beta\.[1-9][0-9]{0,8})?", first)
    return bool(release) and (not first.startswith("1.0.0-beta.") or int(first.rsplit(".", 1)[1]) > 42)


def valid_list(value):
    return isinstance(value, str) and (value == "*" or
        bool(re.fullmatch(r"[a-f0-9]{64}(,[a-f0-9]{64}){0,31}", value)))


def read(db):
    item = db.get_item(TableName=ENV["TABLE"], Key=KEY, ConsistentRead=True,
                       ProjectionExpression="pk, #to, #rev, #state, serialNo, enrolment",
                       ExpressionAttributeNames={"#to":"destination", "#rev":"revision", "#state":"monitor"}).get("Item")
    if not item:
        return dict(destination="iot", revision=0, sequence=0)
    try:
        state = json.loads(item.get("monitor", {"S": "{}"})["S"])
        if ("serialNo" in item and int(item["serialNo"]["N"]) <= 0
                or "repair" in state or not isinstance(state.get("mail", []), list)
                or not isinstance(state.get("automatic", False), bool)):
            raise ValueError()
        state.pop("enrolment", None)
        if "enrolment" in item:
            state["enrolment"] = item["enrolment"]["S"]
            if not valid_list(state["enrolment"]):
                raise ValueError()
        state.update(destination=item["destination"]["S"], revision=int(item["revision"]["N"]),
                     sequence=int(item.get("serialNo", {"N": "0"})["N"]))
        if (state["destination"] not in ("iot", "own") or state["sequence"] < 0
                or not 0 <= state["revision"] < 2**53):
            raise ValueError()
    except (ValueError, KeyError, TypeError, AttributeError):
        # Only the operator can repair this. Compare the observed fields again in the writer.
        raw = item.get("revision", {}).get("N", "")
        return dict(destination="invalid", revision=int(raw) if raw.isdecimal() and int(raw) < 2**53 else 0,
                    sequence=0, repair=json.dumps(item, default=binary))
    return state


def writer(event, context):
    # The caller cannot supply a key, table, expression or attribute name.
    db = client("dynamodb")
    state = event["state"].copy()
    enrolment = state.pop("enrolment", None)
    old = event["revision"]
    sequence = state.pop("sequence")
    destination = state.pop("destination")
    revision = state.pop("revision")
    repair = state.pop("repair", None)
    if (destination not in ("iot", "own") or revision < old
            or repair and (destination != "iot" or revision == old)
            or old and not repair and revision > old + 1):
        raise ValueError()
    if destination == "own" and (not permitted() or not valid_list(enrolment)):
        return False
    names = {"#rev": "revision", "#state": "monitor"}
    condition = "#rev = :old AND serialNo = :seq"
    if not sequence:
        condition = "#rev = :old AND attribute_not_exists(serialNo)"
        if not old:
            condition = f"attribute_not_exists(pk) OR ({condition})"
    values = {":old": {"N": str(old)}, ":next": {"N": str(sequence + 1)},
              ":state": {"S": json.dumps(state)}}
    if sequence:
        values[":seq"] = {"N": str(sequence)}
    update = "SET #state = :state, serialNo = :next"
    if revision != old:
        names["#to"] = "destination"
        update += ", #to = :to, #rev = :new"
        values.update({":to": {"S": destination}, ":new": {"N": str(revision)}})
    elif not sequence and not old:
        condition = "#rev = :old AND attribute_not_exists(serialNo)"
    if repair:
        repair = json.loads(repair, object_hook=restore)
        clauses = ["attribute_exists(pk)"]
        for field in ("destination", "revision", "monitor", "serialNo", "enrolment"):
            name = "#was" + field
            names[name] = field
            if field in repair:
                token = ":was" + field
                values[token] = repair[field]
                clauses.append(f"{name} = {token}")
            else:
                clauses.append(f"attribute_not_exists({name})")
        condition = " AND ".join(clauses)
        del values[":old"]
        update += " REMOVE enrolment"
    if destination == "own" and revision != old:
        update += ", enrolment = :list"
        values[":list"] = {"S": enrolment}
        # Production starts with a single account. A wider move needs a previous selection.
        if ENV["STAGE"] == "prod" and (enrolment == "*" or "," in enrolment):
            condition = f"({condition}) AND attribute_exists(enrolment)"
        # Keep evidence outside the switch even if someone removes the item.
        client("ssm").put_parameter(Name=ENV["SERVED"], Type="String", Value="1", Overwrite=True)
    try:
        db.update_item(TableName=ENV["TABLE"], Key=KEY, UpdateExpression=update,
                       ConditionExpression=condition, ExpressionAttributeNames=names, ExpressionAttributeValues=values)
        return True
    except db.exceptions.ConditionalCheckFailedException:
        return False


def health(host, metrics):
    conn = http.client.HTTPSConnection(host, timeout=3, context=ssl.create_default_context())
    try:
        conn.connect()
        expires = ssl.cert_time_to_seconds(conn.sock.getpeercert()["notAfter"])
        metrics["CertificateDays"] = (expires - time.time()) / 86400
        conn.request("GET", "/health")
        response = conn.getresponse()
        if response.status == 507:
            metrics["MemoryLimit"] = 1
        if response.status == 200:
            metrics["Filling"] = int(response.getheader("X-Relay-Filling") == "1")
        return {200: "", 504: "check function", 503: "router", 507: "memory"}.get(
            response.status, "health status")
    except socket.gaierror:
        return "DNS"
    except ssl.SSLError:
        return "TLS certificate or handshake"
    except (OSError, http.client.HTTPException):
        return "connection or health timeout"
    finally:
        conn.close()


def cost(start, end):
    # IoT counts accepted publishes in and delivered publishes out, before 5 KiB rounding.
    total = 0
    try:
        cw = client("cloudwatch")
        for metric, protocol in [("PublishIn.Success", "MQTT"), ("PublishIn.Success", "HTTP"),
                                 ("PublishOut.Success", "MQTT")]:
            result = cw.get_metric_statistics(
                Namespace="AWS/IoT", MetricName=metric, Statistics=["Sum"],
                Dimensions=[dict(Name="Protocol", Value=protocol)], StartTime=start, EndTime=end,
                Period=3600 * max(1, (end - start) // (3600 * 1400) + 1))
            total += sum(d["Sum"] for d in result["Datapoints"])
        return f"USD {total * 1.20 / 1e6:.2f} before 5 KiB rounding"
    except Exception:
        return "unavailable"


def monitor(event, context):
    try:
        samples = {}
        result = run(event, samples)
        # A committed operator move succeeded even when the next minute must retry mail.
        if not event.get("destination") and samples.get("MailPending"):
            raise RuntimeError()
        return result
    except Exception:
        raise RuntimeError("relay monitor failed") from None


def served():
    api = client("ssm")
    try:
        api.get_parameter(Name=ENV["SERVED"])
        return True
    except api.exceptions.ParameterNotFound:
        return False


def subscribed(api, topic, protocol, endpoint=None):
    return any(item["Protocol"] == protocol and item["SubscriptionArn"].startswith("arn:")
               and (endpoint is None or item["Endpoint"] == endpoint)
               for item in api.list_subscriptions_by_topic(TopicArn=topic)["Subscriptions"])


def forwarding():
    return subscribed(client("sns"), ENV["TOPIC"], "lambda", ENV["FORWARDER"])


def confirmed():
    return forwarding() and subscribed(client("sns", region_name="us-east-1"), ENV["CENTRAL"], "email")


def run(event, metrics):
    db = client("dynamodb")
    executor = client("lambda")
    original = read(db)
    manual = event.get("destination")
    if event.get("action") == "read":
        day = int(time.time()) // 86400
        return dict(destination=original["destination"], revision=original["revision"],
                    automatic=original.get("automatic", False),
                    returned=original.get("returned") == day,
                    canDrill=day not in (original.get("outage"), original.get("returned")))
    if manual and (manual not in ("iot", "own") or event["revision"] != original["revision"]):
        return False
    if "repair" in original and manual != "iot":
        raise RuntimeError()
    if manual == "own" and (not permitted() or not valid_list(event.get("enrolment"))):
        return False
    reason = "operator"
    if not manual and (original["destination"] == "own" or original.get("automatic")):
        if not permitted():
            manual, reason = "iot", "relay ticket requirements not met"
        elif ENV["STAGE"] == "prod" and not original.get("enrolment"):
            manual, reason = "iot", "missing relay enrolment"
    failure, clean = ("", False) if manual == "iot" else observe(
        lambda: health(ENV["HOST"], metrics), time.sleep)
    if manual == "own" and failure:
        return False
    now = int(time.time())
    state = decide(original, now, failure, clean, manual, reason)

    if manual == "own":
        state["enrolment"] = event["enrolment"]
    if state["destination"] == "own" and (manual or original["destination"] != "own") and not confirmed():
        if manual:
            return False
        state = decide(original, now, failure, False)
    absent = not original["revision"] and not original["sequence"] and "repair" not in original
    if not manual:
        metrics["InstanceDown"] = int(bool(failure))
        # A slow Lightsail control plane must not delay the move or its mail.
        if not (failure and original["destination"] == "own"):
            try:
                telemetry(metrics, state)
            except Exception:
                metrics["TelemetryFailed"] = 1
        if metrics["InstanceDown"] or metrics.get("FailedMinutes"):
            if original["destination"] == "iot" and planned_restart(metrics, now):
                del metrics["InstanceDown"]
            else:
                metrics["InstanceDown"] = 1
        warnings(state, now, metrics, original["destination"] == "own" and bool(failure))
        if absent and served():
            state.setdefault("mail", []).append(["iot", now, "switch missing"])
            state.update(since=now, reminded=now)
    if (absent and state != original) or "repair" in original:
        state["revision"] = max(original["revision"] + 1, time.time_ns() // 1000)

    def save(revision):
        # On dev, absent enrolment means everyone. Only supply the default to the writer.
        if ENV["STAGE"] == "dev" and state["destination"] == "own":
            state.setdefault("enrolment", "*")
        try:
            response = executor.invoke(FunctionName=ENV["WRITER"],
                Payload=json.dumps(dict(revision=revision, state=state)).encode())
            if response.get("FunctionError"):
                raise RuntimeError()
            if not json.load(response["Payload"]):
                return False
            state.pop("repair", None)
            state["sequence"] += 1
            return True
        except Exception:
            metrics["WriteFailed"] = 1
            raise

    # Persist a claim in the same conditional write as a move. A lost
    # acknowledgement cannot cause a publish on every subsequent run.
    mail = state.get("mail", [])
    due = [entry for entry in mail if len(entry) == 3 or now - entry[3] >= 900]
    for entry in due:
        entry[3:] = [now]
    if state != original and not save(original["revision"]):
        return False

    changed = False
    if due:
        # A failed lookup must not prevent a publish. Only returns require central confirmation.
        try:
            ready = forwarding()
        except Exception:
            ready = True
        for entry in due:
            if not ready:
                del entry[3:]
                changed = True
                continue
            try:
                since = entry[2] if entry[0] == "daily" else entry[1]
                detail = message(ENV["STAGE"], entry[:3], cost).split(" ", 2)[2]
                client("sns").publish(TopicArn=ENV["TOPIC"], Message=json.dumps(dict(
                    move=entry[0], detail=detail, since=datetime.fromtimestamp(since, timezone.utc).isoformat())))
                mail.remove(entry)
                changed = True
            except Exception:
                pass
    if mail:
        metrics["MailPending"] = 1
    if state.get("drain"):
        executor.invoke(FunctionName=ENV["DRAIN"], InvocationType="Event",
                        Payload=json.dumps({"revision": state["revision"]}).encode())
        state["drain"] = False
        changed = True
    if changed:
        save(state["revision"])
    return True


def planned_restart(metrics, now):
    try:
        marker = json.loads(client("ssm").get_parameter(Name=ENV["RESTART"])["Parameter"]["Value"])
        start, end = marker["start"], marker["end"]
        if marker["instance"] != ENV["INSTANCE"] or not 0 <= end - start <= 540:
            return False
        if metrics["InstanceDown"] and not start <= now < end:
            return False
        # Lightsail reports the last five minutes, including minutes during the reboot.
        return all(start < stamp + 60 and stamp < end for stamp in metrics.get("FailedMinutes", []))
    except Exception:
        return False


def telemetry(metrics, state):
    api = client("lightsail")
    now = datetime.now(timezone.utc)
    instance = ENV["INSTANCE"]
    info = api.get_instance_state(instanceName=instance)
    if info["state"]["name"] != "running":
        metrics["InstanceDown"] = 1
    status = api.get_instance_metric_data(instanceName=instance, metricName="StatusCheckFailed",
        startTime=int(now.timestamp()) - 300, endTime=now, period=60, unit="Count", statistics=["Maximum"])
    metrics["FailedMinutes"] = [p["timestamp"].timestamp() for p in status["metricData"] if p["maximum"]]
    if now.minute % 5 == 0:
        start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        total = 0
        for direction in ("NetworkIn", "NetworkOut"):
            points = api.get_instance_metric_data(instanceName=instance, metricName=direction,
                startTime=start, endTime=now, period=3600, unit="Bytes", statistics=["Sum"])
            total += sum(p["sum"] for p in points["metricData"])
        month = now.strftime("%Y-%m")
        previous = state.get("transfer", {})
        carried = 0
        if previous.get("month") == month:
            carried = previous["carried"] if previous["instance"] == instance else previous["total"]
            total = max(total + carried, previous["total"])
        state["transfer"] = dict(month=month, instance=instance, carried=carried, total=total)
        metrics["TransferPercent"] = total * 100 / 2_000_000_000_000
        # An hour outlasts a short peak, which burst capacity covers.
        points = api.get_instance_metric_data(instanceName=instance, metricName="CPUUtilization",
            startTime=int(now.timestamp()) - 3600, endTime=now, period=300, unit="Percent", statistics=["Average"])["metricData"]
        if len(points) >= 10:
            metrics["ProcessorPercent"] = sum(p["average"] for p in points) / len(points)
        return True
    return False


def grants(db, selected, now):
    # The latest grant owns an IoT client id. Ignore the previous hour's older copy.
    seen = set()
    owners = set(selected.split(","))
    for hour in (now // 3600, now // 3600 - 1):
        for page in db.get_paginator("query").paginate(TableName=ENV["TABLE"], ConsistentRead=True,
                KeyConditionExpression="pk = :hour", ExpressionAttributeValues={":hour": {"S": f"IOT#{hour}"}},
                ProjectionExpression="sk, ownerHash, #expires", ExpressionAttributeNames={"#expires": "ttl"}):
            devices = []
            for item in page["Items"]:
                device = item["sk"]["S"]
                if device not in seen and int(item["ttl"]["N"]) > now and (
                        selected == "*" or item["ownerHash"]["S"] in owners):
                    devices.append(device)
                seen.add(device)
            yield devices


def disconnect(event, context):
    db = client("dynamodb")
    iot = client("iot-data", endpoint_url="https://" + ENV["ENDPOINT"])

    def current():
        state = read(db)
        return state["revision"] if state["destination"] == "own" else None

    def pages():
        state = read(db)
        if state["revision"] != event["revision"] or state["destination"] != "own":
            return
        selected = state.get("enrolment", "*" if ENV["STAGE"] == "dev" else "")
        yield from grants(db, selected, int(time.time()))

    def delete(device):
        try:
            iot.delete_connection(clientId=device)
        except iot.exceptions.ResourceNotFoundException:
            pass

    try:
        drain(event["revision"], current, pages, delete, time.sleep)
    except Exception:
        raise RuntimeError("relay drain failed") from None


def guard(event, context):
    """Close SSH even if a runner disappears between opening it and cleanup."""
    api = client("lightsail")
    name = ENV["INSTANCE"]
    ports = api.get_instance_port_states(instanceName=name)["portStates"]
    if not any(p["state"] == "open" and p["fromPort"] <= 22 <= p["toPort"] for p in ports):
        return
    try:
        until = int(client("ssm").get_parameter(Name=ENV["LEASE"])["Parameter"]["Value"])
        if 0 < until - time.time() <= 600:
            return
    except Exception:
        pass
    api.put_instance_public_ports(instanceName=name, portInfos=[
        dict(protocol="tcp", fromPort=p, toPort=p, cidrs=["0.0.0.0/0"], ipv6Cidrs=[])
        for p in (443, 8443)])

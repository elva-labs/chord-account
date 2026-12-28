"""Run inside the dev project. Nothing from a provider or client is sent to a log."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import threading
import time
import urllib.request

from limits import CONTROL, PROJECT, Stop, costs, lease, pressure, sample, steady, validate, read

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from relay_auth import RelayAuth, b64url

ENV = os.environ


def number(n):
    return {"N": str(int(n))}


def pair(i):
    return (b64url(b"chord-load-dev" + (i // 2).to_bytes(2, "big")),
            b64url(b"load-device-v1" + i.to_bytes(2, "big")))


def fixtures(peers, version):
    now = number(time.time())
    meta = {k: number(0) for k in ("feed", "feed_floor", "generation", "devices_version", "records",
                                   "record_bytes", "transcript_bytes", "assets", "asset_bytes", "signed_out_at")}
    meta.update(created=now, devices=number(2))
    device = {k: now for k in ("created", "registered", "last_seen")}
    device.update(platform={"S": "macos"}, chord_version={"S": version},
                  dsk={"B": bytes(32)}, dsk_ml_dsa={"B": bytes(1952)}, dxk={"B": bytes(1216)},
                  signature={"B": bytes(64)}, signature_ml_dsa={"B": bytes(3309)})
    for i, (account, client) in enumerate(peers):
        pk = {"S": "ACCOUNT#" + account}
        if i % 2 == 0:
            yield dict(pk=pk, sk={"S": "META"}), meta
        yield dict(pk=pk, sk={"S": "DEVICE#" + client}), device


class Accounts(RelayAuth):
    def __init__(self, db, owner, peers):
        self.db, self.owner, self.peers = db, owner, peers
        self.written = []
        self.table = ENV["TABLE"]
        self.domain = ENV["DOMAIN"]
        self.issuer = "https://" + self.domain + "/"
        self.host = "link-1." + self.domain
        self.signing_key = ENV["SIGNING"]
        with urllib.request.urlopen(self.issuer + ".well-known/jwks", timeout=10) as response:
            self.kid = json.load(response)["keys"][0]["kid"]

    def create(self):
        for key, fields in fixtures(self.peers, ENV["VERSION"]):
            if len(self.written) % 50 == 0:
                lease(self.db, self.table, self.owner)
            # Even a timed-out put can have committed. Deletion requires our marker.
            self.written.append(key)
            self.db.put_item(TableName=self.table, ConditionExpression="attribute_not_exists(pk)",
                Item=dict(key, **fields, syntheticRelayLoad=self.owner, ttl=number(time.time() + 100800)))

    def clean(self):
        failed = False
        for key in reversed(self.written):
            try:
                self.db.delete_item(TableName=self.table, Key=key,
                    ConditionExpression="syntheticRelayLoad=:run", ExpressionAttributeValues={":run": self.owner})
            except self.db.exceptions.ConditionalCheckFailedException:
                continue
            except Exception:
                failed = True
        if failed:
            raise Stop("cleanup")

    def credential(self, i):
        issued = int(time.time())
        token = self.token(*self.peers[i], client_id="relay-load")
        password = self.discover(token, ENV["VERSION"], ENV["TICKETS"] == "yes")
        return dict(index=i, password=password, issued=issued)


def supply(accounts, pipe, stop):
    # Repeat the same offsets every twelve minutes, leaving a minute for jitter.
    while True:
        start = time.monotonic()
        for i in range(len(accounts.peers)):
            at = min(i, 60) + min(max(i - 60, 0), 60) * .5 + max(i - 120, 0) * .32
            if stop.wait(max(0, start + at - time.monotonic())):
                return
            if time.monotonic() - start - at > 20:
                raise Stop("discovery")
            print(json.dumps(accounts.credential(i)), file=pipe, flush=True)
        if stop.wait(max(0, start + 720 - time.monotonic())):
            return


def metric(cw, name, begin, end, function=None, stat="Sum", period=60):
    namespace, dimension = "AWS/Lambda", "FunctionName"
    if name == "IncomingBytes":
        namespace, dimension = "AWS/Logs", "LogGroupName"
    points = cw.get_metric_statistics(Namespace=namespace, MetricName=name, StartTime=begin, EndTime=end,
        Period=period, Statistics=[stat], Dimensions=[dict(Name=dimension, Value=function)] if function else [])
    return {int(p["Timestamp"].timestamp()): p[stat] for p in points["Datapoints"]}


def watch(cw, report, end):
    start = end - 600
    throttles = metric(cw, "Throttles", start, end)
    monitor = metric(cw, "Invocations", start, end, ENV["MONITOR"])
    peak = metric(cw, "ConcurrentExecutions", start, end, stat="Maximum")
    if not peak:
        raise Stop("coverage")
    report["peak_concurrent"] = max(report.get("peak_concurrent", 0), *peak.values())
    pressure(throttles, monitor, range(start, end - 120, 60))


def snapshot(host, secret):
    conn = http.client.HTTPSConnection(host, 8443, timeout=4)
    try:
        conn.request("GET", "/stats", headers={"X-Relay-Secret": secret})
        response = conn.getresponse()
        if response.status != 200:
            raise Stop("telemetry")
        data = json.loads(response.read(4096))
        return {k: int(data[k]) for k in ("in", "out", "uptime_ms", "open", "queue", "memory",
                                         "rechecks", "recheck_ms", "entries")}
    finally:
        conn.close()


def measure(accounts, cw, secret, plan, report):
    events = queue.Queue()
    stop = threading.Event()
    first = last = snapshot(accounts.host, secret)
    rows = []
    begin = None
    started = time.monotonic()
    with subprocess.Popen(["target/release/examples/load"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, env={}) as client, ThreadPoolExecutor(2) as pool:
        try:
            print(json.dumps(dict(plan, stage="dev", peers=accounts.peers, version=ENV["VERSION"], host=accounts.host)),
                  file=client.stdin, flush=True)
            supply_task = pool.submit(supply, accounts, client.stdin, stop)
            pool.submit(lambda: events.put(client.stdout.readline()))
            checked = 0
            next_sample = 0
            while True:
                now = time.time()
                if now >= next_sample:
                    lease(accounts.db, accounts.table, accounts.owner)
                    minute = int(now // 60) * 60
                    if minute > checked:
                        watch(cw, report, minute)
                        checked = minute
                    current = snapshot(accounts.host, secret)
                    sample(first, last, current)
                    last = current
                    report.update(in_bytes=last["in"] - first["in"], out_bytes=last["out"] - first["out"],
                        peak_memory_bytes=max(report.get("peak_memory_bytes", 0), last["memory"]),
                        peak_queue_bytes=max(report.get("peak_queue_bytes", 0), last["queue"]))
                    if begin and now < begin + plan["seconds"]:
                        if last["open"] != plan["connections"]:
                            raise Stop("occupancy")
                        rows.append(last)
                    next_sample = now + 20
                try:
                    line = events.get(timeout=1)
                except queue.Empty:
                    if supply_task.done():
                        supply_task.result()
                        raise Stop("credentials")
                    if not begin and time.monotonic() - started > 780:
                        raise Stop("ramp")
                    if begin and time.time() > begin + plan["seconds"] + 30:
                        raise Stop("duration")
                    continue
                if line.strip() == "ready":
                    begin = int(time.time())
                    next_sample = 0
                    pool.submit(lambda: events.put(client.stdout.readline()))
                    continue
                if not line:
                    raise Stop("client")
                report.update(json.loads(line))
                if report["result"] != "pass":
                    raise Stop(report["result"])
                if client.wait(timeout=5) or not begin or time.time() - begin < plan["seconds"]:
                    raise Stop("duration")
                break
        finally:
            stop.set()
            if client.poll() is None:
                client.kill()
    report["steady_seconds"] = (rows[-1]["uptime_ms"] - rows[0]["uptime_ms"]) / 1000
    for name in ("in", "out"):
        report[f"steady_{name}_bytes"] = rows[-1][name] - rows[0][name]
    for name in ("rechecks", "entries", "recheck_ms"):
        report[name] = rows[-1][name] - rows[0][name]
    if not report["rechecks"] or not report["entries"] or not report["steady_in_bytes"] or not report["steady_out_bytes"]:
        raise Stop("coverage")
    return begin, rows


def finish(cw, lightsail, plan, report, begin, rows):
    end = begin + plan["seconds"]
    # Whole minutes fit the 1,440 point limit even for the full day.
    start, stop = (begin + 59) // 60 * 60, end // 60 * 60
    report["check_seconds"] = stop - start
    watch(cw, report, stop + 180)
    for name, key in (("Invocations", "check_calls"), ("Duration", "check_ms"), ("IncomingBytes", "log_bytes")):
        values = metric(cw, name, start, stop, ENV["CHECK_LOGS" if key == "log_bytes" else "CHECK"])
        if not values or (name != "IncomingBytes" and len(values) != (stop - start) // 60):
            raise Stop("coverage")
        report[key] = sum(values.values())

    def host(name):
        points = lightsail.get_instance_metric_data(instanceName=ENV["INSTANCE"], metricName=name,
            startTime=start, endTime=stop, period=300, unit="Percent", statistics=["Average"])
        return {int(p["timestamp"].timestamp()): p["average"] for p in points["metricData"]
                if start <= p["timestamp"].timestamp() <= stop - 300}

    usage, burst = host("CPUUtilization"), host("BurstCapacityPercentage")
    times = sorted(usage)
    if not burst or len(times) < max(2, plan["seconds"] // 300 - 2) or times[-1] <= stop - 600:
        raise Stop("coverage")
    cpu = [usage[t] for t in times]
    depleted = [usage[t] for t in times if burst.get(t) == 0]
    if depleted:
        report["depleted_cpu_percent"] = sum(depleted) / len(depleted)
    report.update(min_burst_percent=min(burst.values()), cpu_samples=len(cpu), tail_cpu_percent=sum(cpu[-2:]) / 2)
    costs(plan, report)
    steady(rows, cpu, plan["seconds"], report)


def run():
    import boto3
    from botocore.config import Config
    if ENV["AWS_REGION"] != "eu-north-1" or not ENV["CODEBUILD_BUILD_ID"].startswith(PROJECT + ":"):
        raise Stop("stage")

    def service(name):
        return boto3.client(name, config=Config(connect_timeout=3, read_timeout=4, retries={"total_max_attempts": 3}))

    db, cw = service("dynamodb"), service("cloudwatch")
    table = ENV["TABLE"]
    row = read(db, table)
    if row["workerBuild"]["S"] != ENV["CODEBUILD_BUILD_ID"] or row["commit"]["S"] != subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True).strip():
        raise Stop("source")
    owner, plan = row["owner"], json.loads(row["plan"]["S"])
    report = {}
    try:
        validate(plan)
        lease(db, table, owner)
        watch(cw, report, int(time.time() // 60) * 60)
        secret = json.loads(service("ssm").get_parameter(Name="/chord-account/dev/relay/stats",
                            WithDecryption=True)["Parameter"]["Value"])["current"]
        accounts = Accounts(db, owner, [pair(i) for i in range(plan["connections"])])
        accounts.kms = service("kms")
        try:
            accounts.create()
            begin, rows = measure(accounts, cw, secret, plan, report)
        finally:
            accounts.clean()
        while time.time() < begin + plan["seconds"] + 300:
            lease(db, table, owner)
            time.sleep(20)
        lease(db, table, owner)
        finish(cw, service("lightsail"), plan, report, begin, rows)
        report["result"] = "pass"
    except Exception as error:
        report["result"] = str(error) if isinstance(error, Stop) else "operation"
    db.update_item(TableName=table, Key=CONTROL, UpdateExpression="SET #r=:r",
        ConditionExpression="#o=:o", ExpressionAttributeNames={"#r": "report", "#o": "owner"},
        ExpressionAttributeValues={":o": owner, ":r": {"S": json.dumps(report)}})
    return report["result"] == "pass"


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    try:
        sys.exit(0 if run() else 1)
    except Exception:
        sys.exit(1)

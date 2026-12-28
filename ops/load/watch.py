"""Each GitHub job renews the same lease. Only the worker touches accounts."""
import json
import os
import sys
import time

from limits import CONTROL, PROJECT, Stop, read, switch, validate

ENV = os.environ


def inputs():
    echo = int(ENV.get("IOT_ECHO") or 0)
    setup = int(ENV.get("IOT_SETUP") or 0)
    if echo < 0 or setup < 0 or bool(echo) != bool(setup):
        raise Stop("baseline")
    return dict(connections=int(ENV["CONNECTIONS"]), streams=int(ENV["STREAMS"]),
                seconds=60 * int(ENV["MINUTES"]), echo_limit=echo + 10 if echo else 100,
                setup_limit=setup + 10 if setup else 1000, matched=bool(echo))


def public(report):
    # Never render an SDK response, a free-form reason or an unexpected field.
    fields = """sent received loss sent_bytes received_bytes renewals refused peak_concurrent in_bytes out_bytes
        peak_memory_bytes peak_queue_bytes steady_in_bytes steady_out_bytes rechecks entries recheck_ms
        check_calls check_ms log_bytes min_burst_percent depleted_cpu_percent cpu_samples tail_cpu_percent steady_cpu_percent
        memory_growth_bytes queue_growth_bytes monthly_gb_1 monthly_usd_1 monthly_gb_100 monthly_usd_100
        steady_seconds check_seconds""".split()
    reasons = """pass throttles monitor restart transfer memory coverage cpu growth queue cancelled switch
        cleanup discovery telemetry occupancy ramp credentials client duration operation incomplete
        loss rate echo setup takeover carrier subscribe publish isolation closed backpressure corruption
        frame qos will slow credential disconnect expiry scheduler lost""".split()
    result = report.get("result")
    safe = {"result": result if result in reasons else "operation"}
    safe.update({k: report[k] for k in fields if type(report.get(k)) in (int, float)})
    for name in ("connect", "delivery", "echo", "reasons"):
        if name in report:
            keys = ("samples", "p50_ms", "p95_ms", "p99_ms", "max_ms") if name != "reasons" else map(str, range(257))
            safe[name] = {k: report[name][k] for k in keys if type(report[name].get(k)) is int}
    return safe


def summary(plan, status, report):
    with open(ENV["GITHUB_STEP_SUMMARY"], "a") as out:
        print(f"## Dev relay {status}\n", file=out)
        print(f"{plan['connections']} connections, {plan['streams']} streams, {plan['seconds']} seconds. "
              f"Echo and setup p95 limits are {plan['echo_limit']} and {plan['setup_limit']} ms.", file=out)
        if not plan["matched"]:
            print("Provisional delay limits. A matched IoT comparison is still required.", file=out)
        print("\n```json", file=out)
        print(json.dumps(public(report), indent=2, sort_keys=True), file=out)
        print("```", file=out)


def main():
    import boto3
    if (ENV["GITHUB_REPOSITORY"] != "elva-labs/chord-account" or ENV["GITHUB_REF"] != "refs/heads/main"
            or ENV["GITHUB_EVENT_NAME"] != "workflow_dispatch" or ENV["AWS_REGION"] != "eu-north-1"):
        raise Stop("stage")
    outputs = boto3.client("cloudformation").describe_stacks(StackName="ChordAccount-dev")["Stacks"][0]["Outputs"]
    table = next(x["OutputValue"] for x in outputs if x["OutputKey"] == "AccountTable")
    db, builds = boto3.client("dynamodb"), boto3.client("codebuild")
    owner = {"S": ENV["GITHUB_RUN_ID"] + "-" + ENV["GITHUB_RUN_ATTEMPT"]}
    guard = dict(TableName=table, Key=CONTROL, ConditionExpression="#o=:o",
                 ExpressionAttributeNames={"#o": "owner"}, ExpressionAttributeValues={":o": owner})
    row = read(db, table)
    if sys.argv[1] == "finish":
        if row.get("owner") != owner:
            raise Stop("missing")
        db.delete_item(**guard)
        plan = json.loads(row["plan"]["S"])
        validate(plan)
        if "report" not in row:
            summary(plan, "failed", {"result": "incomplete"})
            raise Stop("incomplete")
        report = json.loads(row["report"]["S"])
        passed = report["result"] == "pass"
        summary(plan, "passed" if passed else "failed", report)
        if not passed:
            raise SystemExit(1)
        return
    if row.get("owner") != owner:
        plan = inputs()
        estimate = validate(plan)
        revision = switch(db, table)
        print("Estimated USD and transfer before starting (excess assumes no allowance left)", flush=True)
        print(json.dumps(estimate), flush=True)
        now = int(time.time())
        db.put_item(TableName=table, Item=dict(CONTROL, owner=owner, revision=revision,
                    plan={"S": json.dumps(plan)}, commit={"S": ENV["GITHUB_SHA"]},
                    leaseUntil={"N": str(now + 300)}, ttl={"N": str(now + 100800)}),
                    ConditionExpression="attribute_not_exists(pk) OR #t < :now",
                    ExpressionAttributeNames={"#t": "leaseUntil"}, ExpressionAttributeValues={":now": {"N": str(now)}})
        build = builds.start_build(projectName=PROJECT)["build"]["id"]
        guard["ExpressionAttributeValues"][":b"] = {"S": build}
        db.update_item(**guard, UpdateExpression="SET workerBuild=:b")
        del guard["ExpressionAttributeValues"][":b"]
    else:
        build = row["workerBuild"]["S"]
    end = time.monotonic() + 330 * 60
    while time.monotonic() < end:
        state = builds.batch_get_builds(ids=[build])["builds"][0]["buildStatus"]
        if state != "IN_PROGRESS":
            if state != "SUCCEEDED":
                raise Stop("worker")
            return
        guard["ExpressionAttributeValues"][":u"] = {"N": str(int(time.time()) + 300)}
        db.update_item(**guard, UpdateExpression="SET leaseUntil=:u")
        time.sleep(30)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        reason = str(error) if isinstance(error, Stop) else "operation"
        sys.exit(f"Dev relay load failed ({reason}).")

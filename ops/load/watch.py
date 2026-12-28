"""Manage the single dev run. Only the worker touches accounts."""
import json
import os
import re
import sys
import time

from limits import CONTROL, PROJECT, Stop, read, switch, tickets, validate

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
        peak_memory_bytes peak_queue_bytes steady_in_bytes steady_out_bytes rechecks entries recheck_ms failed_rechecks
        check_calls check_ms log_bytes min_burst_percent depleted_cpu_percent cpu_samples tail_cpu_percent steady_cpu_percent
        memory_growth_bytes queue_growth_bytes monthly_gb_1 monthly_usd_1 monthly_gb_100 monthly_usd_100
        steady_seconds check_seconds exit lowest_open highest_open""".split()
    reasons = """pass source tickets enrolment recheck throttles monitor restart transfer memory coverage cpu growth queue cancelled switch
        cleanup discovery telemetry occupancy ramp credentials client duration operation incomplete
        loss rate echo setup takeover carrier subscribe publish isolation closed backpressure corruption
        socket frame qos will slow credential disconnect expiry scheduler lost""".split()
    result = report.get("result")
    safe = {"result": result if result in reasons else "operation"}
    safe.update({k: report[k] for k in fields if type(report.get(k)) in (int, float)})
    if re.fullmatch(r"[\w./-]{1,200}:[0-9]{1,6}", str(report.get("at"))):
        safe["at"] = report["at"]
    for name in ("connect", "delivery", "echo", "reasons"):
        if name in report:
            keys = ("samples", "p50_ms", "p95_ms", "p99_ms", "max_ms",
                    "worst_window", "worst_window_p95_ms", "worst_stream_p95_ms") if name != "reasons" else map(str, range(257))
            safe[name] = {k: report[name][k] for k in keys if type(report[name].get(k)) is int}
    return safe


def summary(row, status, report):
    plan = json.loads(row["plan"]["S"])
    validate(plan)
    commit = row["commit"]["S"]
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise Stop("source")
    installed = report.get("installed", "")
    if not isinstance(installed, str) or not re.fullmatch("[0-9a-f]{40}", installed):
        installed = "unverified"
    with open(ENV["GITHUB_STEP_SUMMARY"], "a") as out:
        print(f"## Dev relay {status}\n", file=out)
        print(f"{plan['connections']} connections, {plan['streams']} streams, {plan['seconds']} seconds. "
              f"Echo and setup p95 limits are {plan['echo_limit']} and {plan['setup_limit']} ms.", file=out)
        print(f"Dispatched commit `{commit}`. Installed relay `{installed}`.", file=out)
        if plan["tickets"]:
            print("Relay tickets required.", file=out)
        else:
            print("Access tokens only. This diagnostic run does not count for production.", file=out)
        if not plan["matched"]:
            print("Provisional delay limits. A matched IoT comparison is still required.", file=out)
        result = json.dumps(public(report), indent=2, sort_keys=True)
        print("\n```json", file=out)
        print(result, file=out)
        print("```", file=out)
    # The API serves the log but not the summary page.
    print(result, flush=True)


def pending(message):
    with open(ENV["GITHUB_STEP_SUMMARY"], "a") as out:
        print(f"**No result yet.** {message}", file=out)


def guard(table, owner):
    return dict(TableName=table, Key=CONTROL, ConditionExpression="#o=:o",
                ExpressionAttributeNames={"#o": "owner"}, ExpressionAttributeValues={":o": owner})


def start(db, builds, table, owner, mode):
    plan = inputs()
    estimate = validate(plan)
    plan["tickets"] = tickets(mode, ENV.get("ALLOW_WITHOUT_TICKETS") == "true")
    revision = switch(db, table)
    print("Estimated USD and transfer before starting (excess assumes no allowance left)", flush=True)
    print(json.dumps(estimate), flush=True)
    end = int(time.time()) + estimate["minutes"] * 60
    db.put_item(TableName=table, Item=dict(CONTROL, owner=owner, revision=revision,
                plan={"S": json.dumps(plan)}, commit={"S": ENV["GITHUB_SHA"]},
                endsAt={"N": str(end)}, ttl={"N": str(end + 7 * 86400)}),
                ConditionExpression="attribute_not_exists(pk)")
    try:
        build = builds.start_build(projectName=PROJECT)["build"]["id"]
        update = guard(table, owner)
        update["ExpressionAttributeValues"][":b"] = {"S": build}
        db.update_item(**update, UpdateExpression="SET workerBuild=:b")
    except Exception:
        db.delete_item(**guard(table, owner))
        raise
    return plan["seconds"] > 4 * 3600


def phases(build):
    names = "SUBMITTED QUEUED PROVISIONING DOWNLOAD_SOURCE INSTALL PRE_BUILD BUILD POST_BUILD UPLOAD_ARTIFACTS FINALIZING COMPLETED"
    states = "SUCCEEDED FAILED FAULT TIMED_OUT IN_PROGRESS STOPPED"
    for phase in build.get("phases", []):
        name, status = phase.get("phaseType"), phase.get("phaseStatus")
        if name in names.split() and status in states.split():
            print(name, status)


def main():
    import boto3
    if (ENV["GITHUB_REPOSITORY"] != "elva-labs/chord-account" or ENV["GITHUB_REF"] != "refs/heads/main"
            or ENV["GITHUB_EVENT_NAME"] != "workflow_dispatch" or ENV["AWS_REGION"] != "eu-north-1"):
        raise Stop("stage")
    outputs = boto3.client("cloudformation").describe_stacks(StackName="ChordAccount-dev")["Stacks"][0]["Outputs"]
    settings = {x["OutputKey"]: x["OutputValue"] for x in outputs}
    table = settings["AccountTable"]
    db, builds = boto3.client("dynamodb"), boto3.client("codebuild")
    owner = {"S": ENV["GITHUB_RUN_ID"] + "-" + ENV["GITHUB_RUN_ATTEMPT"]}
    action = sys.argv[1]
    row = read(db, table)
    if action in ("cancel", "stop"):
        if action == "cancel" and row.get("owner") != owner:
            return
        if row and "report" not in row:
            delete = guard(table, row["owner"])
            delete["ConditionExpression"] += " AND attribute_not_exists(#r)"
            delete["ExpressionAttributeNames"]["#r"] = "report"
            db.delete_item(**delete)
            print("Stop requested. Allow the worker to finish cleanup.")
        else:
            print("No active run. Use report for a completed run.")
        return
    if action == "run":
        if row:
            raise Stop("pending")
        if settings.get("RelayLoadCommit") != ENV["GITHUB_SHA"]:
            raise Stop("source")
        detach = start(db, builds, table, owner, settings.get("RelayLoadMode"))
    elif action == "report" and row:
        owner = row["owner"]
        detach = False
    else:
        raise Stop("missing")
    while True:
        row = read(db, table)
        if row.get("owner") != owner:
            raise Stop("cancelled")
        if "workerBuild" not in row:
            raise Stop("starting")
        build = builds.batch_get_builds(ids=[row["workerBuild"]["S"]])["builds"][0]
        if build["buildStatus"] != "IN_PROGRESS":
            break
        if action == "report":
            pending("Still running. Use report again after cleanup.")
            return
        if detach and "ready" in row:
            pending("Full load reached. Use report after the run.")
            return
        time.sleep(20)
    # A worker can finish between the control read and the build status call.
    row = read(db, table)
    if row.get("owner") != owner:
        raise Stop("cancelled")
    if build["buildStatus"] != "SUCCEEDED":
        phases(build)
    report = json.loads(row["report"]["S"]) if "report" in row else {"result": "incomplete"}
    if report["result"] == "pass" and report.get("installed") != row["commit"]["S"]:
        report["result"] = "source"
    passed = report["result"] == "pass" and build["buildStatus"] == "SUCCEEDED"
    summary(row, "passed" if passed else "failed", report)
    db.delete_item(**guard(table, owner))
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        reason = str(error) if isinstance(error, Stop) else "operation"
        sys.exit(f"Dev relay load failed ({reason}).")

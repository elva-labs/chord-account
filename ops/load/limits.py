"""Limits and prices for the dev stage. All durations here are in seconds."""
import math
import statistics
import time

CONTROL = {"pk": {"S": "RELAY_LOAD"}, "sk": {"S": "RUN"}}
CAP = 200_000_000_000
MIB = 1 << 20
# This many streams at once is a peak, which may draw on burst capacity.
PEAK = 95
PROJECT = "chord-relay-load-dev"


class Stop(Exception):
    """Only fixed failure names may become a public result."""


def validate(plan):
    count, streams, seconds = (plan[k] for k in ("connections", "streams", "seconds"))
    # The relay admits 2,000. The larger steps leave room for the stage's own devices.
    if (count, streams) not in ((500, 25), (1900, 40), (1900, PEAK)) or not 900 <= seconds <= 86400:
        raise Stop("inputs")
    if streams == PEAK and seconds > 3600:
        raise Stop("inputs")
    if not (0 < plan["echo_limit"] <= 2000 and 0 < plan["setup_limit"] <= 30000):
        raise Stop("baseline")
    minutes = math.ceil(seconds / 60) + 60
    admissions = count * math.ceil(minutes / 12)
    # Both network directions, including the return echo and a handshake allowance.
    gb = (streams * seconds * 40 * 500 + admissions * 30000) / 1e9
    if gb * 1e9 >= CAP:
        raise Stop("transfer")
    return dict(minutes=minutes, gb=round(gb, 2), build_usd=round(minutes * .005, 2),
                services_usd=round(admissions * .000012 + count * minutes * 4 * .1345 / 1e6, 2),
                excess_usd=round(gb * .09, 2))


def switch(db, table):
    row = db.get_item(TableName=table, ConsistentRead=True,
        Key={"pk": {"S": "RELAY"}, "sk": {"S": "SWITCH"}},
        ProjectionExpression="#d, #r, enrolment", ExpressionAttributeNames={"#d": "destination", "#r": "revision"}).get("Item", {})
    if row.get("destination") != {"S": "own"} or int(row["revision"]["N"]) <= 0:
        raise Stop("switch")
    # A dev switch written without enrolment covers every eligible account.
    if row.get("enrolment", {"S": "*"}) != {"S": "*"}:
        raise Stop("enrolment")
    return row["revision"]


def read(db, table):
    return db.get_item(TableName=table, ConsistentRead=True, Key=CONTROL).get("Item", {})


def active(db, table, owner):
    row = read(db, table)
    if row.get("owner") != owner or int(row["endsAt"]["N"]) <= time.time():
        raise Stop("cancelled")
    if switch(db, table) != row["revision"]:
        raise Stop("switch")
    return row


def tickets(mode, allow):
    if mode == "tickets":
        return True
    if mode != "access":
        raise Stop("enrolment")
    if not allow:
        raise Stop("tickets")
    return False


def pressure(throttles, minutes, expected):
    if any(throttles.values()):
        raise Stop("throttles")
    if any(t not in throttles for t in expected):
        raise Stop("coverage")
    if any(minutes.get(t, 0) < 1 for t in expected):
        raise Stop("monitor")


def sample(first, last, current):
    if current["uptime_ms"] <= last["uptime_ms"] or any(current[k] < last[k] for k in ("in", "out")):
        raise Stop("restart")
    if current["uptime_ms"] - last["uptime_ms"] > 60000:
        raise Stop("coverage")
    if current["failed_rechecks"] != first["failed_rechecks"]:
        raise Stop("recheck")
    if sum(current[k] - first[k] for k in ("in", "out")) >= CAP - 1_000_000_000:
        raise Stop("transfer")
    if current["memory"] >= 600 * MIB:
        raise Stop("memory")


def occupancy(count, opened, report):
    # A test device or two may be on the stage. The client itself reports any
    # connection of the run that closes.
    report["lowest_open"] = min(report.get("lowest_open", opened), opened)
    report["highest_open"] = max(report.get("highest_open", opened), opened)
    if not count <= opened <= count + 10:
        raise Stop("occupancy")


def rechecks(count, report):
    expected = count * report["steady_seconds"] / 60
    # The first recheck cycle can still be working through a ramp snapshot.
    if (abs(report["entries"] - expected) > count + 100
            or report["rechecks"] * 100 < report["entries"]):
        raise Stop("coverage")


def steady(rows, cpu, plan, report):
    seconds = plan["seconds"]
    if len(rows) < seconds / 40 or len(cpu) < 2:
        raise Stop("coverage")
    width = min(120, len(rows) // 3)
    for name in ("memory", "queue"):
        def median(values):
            return statistics.median(v[name] for v in values)
        report[name + "_growth_bytes"] = median(rows[-width:]) - median(rows[:width])
    report["steady_cpu_percent"] = round(statistics.mean(cpu), 3)
    if plan["streams"] == PEAK:
        if "depleted_cpu_percent" in report:
            raise Stop("cpu")
    elif max(statistics.mean(cpu), statistics.mean(cpu[-2:]), report.get("depleted_cpu_percent", 0)) >= 10:
        raise Stop("cpu")
    if seconds >= 7200 and report["memory_growth_bytes"] > 8 * MIB:
        raise Stop("growth")
    if report["queue_growth_bytes"] > MIB:
        raise Stop("queue")


def costs(plan, report):
    # Normalize a quiet dev interval to the Developer profile in the cost model.
    devices = 396 * 3600 / (report["check_seconds"] * plan["connections"])
    active = 15 * 3600 / (report["steady_seconds"] * plan["streams"])
    checks = report["check_calls"] * devices
    reads = 4 * (396 * 60 + 1980) + checks
    cost = checks * .20 / 1e6 + reads * .1345 / 1e6
    cost += devices * (report["check_ms"] / 1000 * .25 * .0000133334 + report["log_bytes"] / 1e9 * .568)
    gb = (report["steady_in_bytes"] + report["steady_out_bytes"]) * active / 1e9
    for users in (1, 100):
        report[f"monthly_gb_{users}"] = round(gb * users, 3)
        report[f"monthly_usd_{users}"] = round(8.32 + users * (cost + 1980 * .000004), 3)

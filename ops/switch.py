"""Invoke the stage monitor without putting account data in arguments or output."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def enrolment(value):
    if value == "*":
        return value
    listed = value.split(",")
    if len(listed) > 32:
        raise ValueError()
    digests = set()
    for entry in listed:
        raw = base64.urlsafe_b64decode(entry + "==")
        if len(raw) != 16 or base64.urlsafe_b64encode(raw).decode().rstrip("=") != entry:
            raise ValueError()
        digests.add(hashlib.sha256(entry.encode()).hexdigest())
    return ",".join(sorted(digests))


def invoke(request):
    stage = os.environ["STAGE"]
    if stage not in ("prod", "dev"):
        raise ValueError()
    function = "chord-relay-monitor" + ("-dev" if stage == "dev" else "")
    with tempfile.TemporaryDirectory() as folder:
        source, reply = Path(folder, "request"), Path(folder, "reply")
        source.write_text(json.dumps(request))
        result = subprocess.run(["aws", "lambda", "invoke", "--function-name", function,
            "--payload", "fileb://" + str(source), "--output", "json", str(reply)],
            capture_output=True, check=True, timeout=70)
        if "FunctionError" in json.loads(result.stdout):
            raise RuntimeError()
        return json.loads(reply.read_text())


def main(action):
    if action == "candidate":
        if invoke({"action": "read"})["ready"]:
            with open(os.environ["GITHUB_OUTPUT"], "a") as out:
                print("ready=true", file=out)
        return
    if action == "automatic":
        invoke({"centralChecked": int(os.environ["CENTRAL_CHECKED"])})
        return
    if action == "observe":
        # The drill never writes a destination or releases a manual hold.
        fallback = None
        # Dev waits for a scheduled production confirmation after the healthy interval.
        limit = 288 if os.getenv("STAGE") == "dev" else 228
        for destination, attempts in (("iot", 36), ("own", limit)):
            for _ in range(attempts):
                state = invoke({"action": "read"})
                if state["destination"] == destination:
                    if destination == "iot":
                        if not state["automatic"]:
                            raise RuntimeError()
                        fallback = state["revision"]
                    elif not state["returned"] or state["revision"] != fallback + 1:
                        raise RuntimeError()
                    print("Observed automatic move to " + destination, flush=True)
                    break
                time.sleep(10)
            else:
                raise RuntimeError()
        return
    selected = os.environ.pop("OWN_RELAY_ACCOUNTS", "")
    state = invoke({"action": "read"})
    if action == "ready":
        if state["destination"] != "own" or not state["canDrill"]:
            raise RuntimeError()
        return
    request = dict(destination=action, revision=state["revision"])
    if action == "own":
        request["enrolment"] = enrolment(selected)
        if os.environ["STAGE"] == "dev":
            request["centralChecked"] = int(os.environ["CENTRAL_CHECKED"])
    if action not in ("own", "iot") or invoke(request) is not True:
        raise RuntimeError()


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception:
        sys.exit("Relay operation failed. Check stage, enrolment, ticket settings, health, mail and switch state.")

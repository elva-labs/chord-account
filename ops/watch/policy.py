"""The switch revision belongs to a destination. Only the monitor uses sequence."""
import copy
import time
from datetime import datetime, timezone


def stamp(now):
    return datetime.fromtimestamp(now, timezone.utc).isoformat()


def observe(check, sleep, clock=time.monotonic):
    for attempt in range(3):
        if attempt:
            sleep(max(0, deadline - clock()))
        deadline = clock() + 10
        failure = check()
        if not failure:
            return "", attempt == 0
    return failure, False


def decide(original, now, failure, clean, manual=None, manual_reason="operator"):
    state = copy.deepcopy(original)
    day = now // 86400
    minute = now // 60
    own = state["destination"] == "own"
    target = manual
    if not manual:
        if own and failure:
            target = "iot"
            if state.get("outage") == day:
                state["hold"] = day
            state["outage"] = day
        if not own and state.get("automatic"):
            if not clean:
                state.pop("start", None)
            else:
                if state.get("minute") not in (minute - 1, minute):
                    state["start"] = now
                state["minute"] = minute
                if now - state.setdefault("start", now) >= 1800 and day not in (state.get("returned"), state.get("hold")):
                    target = "own"
                    state["returned"] = day
    if target:
        state.update(destination=target, revision=state["revision"] + 1,
                     automatic=target == "iot" and not manual, since=now, reminded=now, drain=target == "own")
        state.pop("start", None)
        reason = manual_reason if manual else failure or "30 healthy minutes"
        state.setdefault("mail", []).append([target, now, reason])
    elif not own and "since" in state and now - state.get("reminded", state["since"]) >= 86400:
        state["reminded"] = now
        state.setdefault("mail", []).append(["daily", now, state["since"]])
    return state


def message(stage, event, cost):
    target, now, reason = event
    prefix = f"{stage} {stamp(now)}"
    if target == "warning":
        return f"{prefix} relay warning: {reason}."
    if target == "own":
        return f"{prefix} returned to Chord's relay ({reason})."
    if target == "daily":
        return (f"{prefix} on IoT Core for {(now-reason)/3600:.1f} hours. "
                f"Estimated message cost {cost(reason, now)}.")
    return f"{prefix} moved to IoT Core ({reason}). IoT Core now charges per message."


def drain(revision, current, pages, delete, sleep):
    for index in range(2):
        if index:
            sleep(10)
        for devices in pages():
            if current() != revision:
                return
            for device in devices:
                if current() != revision:
                    return
                delete(device)
                sleep(0.021)


def warnings(state, now, samples, failed_over):
    active = set(state.get("warnings", []))
    last = state.get("warned", {})
    readings = {
        "instance telemetry unavailable": samples.get("TelemetryFailed", 0),
        "memory limit reached": samples.get("MemoryLimit", 0),
    }
    if "InstanceDown" in samples:
        readings["instance or public health check down"] = samples["InstanceDown"]
    if "CertificateDays" in samples:
        readings["certificate expires in under 30 days"] = samples["CertificateDays"] < 30
    if "TransferPercent" in samples:
        for threshold in (50, 80):
            readings[f"monthly transfer reached {threshold}% of 2 TB"] = samples["TransferPercent"] >= threshold
    if "Filling" in samples:
        readings["70% of the server's 2,000 connections are in use"] = samples["Filling"]
    if "ProcessorPercent" in samples:
        # The server sustains 10% across its two processors.
        readings["processor load averaged 70% of what the server can sustain for an hour"] = samples["ProcessorPercent"] >= 7
    new = []
    for condition, triggered in readings.items():
        if not triggered:
            active.discard(condition)
        elif condition not in active:
            active.add(condition)
            if now - last.get(condition, -3600) >= 3600:
                last[condition] = now
                new.append(condition)
    if last:
        state["warned"] = last
    if active or "warnings" in state:
        state["warnings"] = sorted(active)
    if new:
        if failed_over:
            state["mail"][-1][2] += ", " + ", ".join(new)
        else:
            state.setdefault("mail", []).append(["warning", now, ", ".join(new)])

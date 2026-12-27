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


def decide(original, now, failure, clean, manual=None):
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
        if not own and "since" in state:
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
                     since=now, reminded=now, drain=target == "own")
        state.pop("start", None)
        reason = "operator" if manual else failure or "30 healthy minutes"
        state.setdefault("mail", []).append([target, now, reason])
    elif not own and "since" in state and now - state.get("reminded", state["since"]) >= 86400:
        state["reminded"] = now
        state.setdefault("mail", []).append(["daily", now, state["since"]])
    return state


def message(stage, event, cost):
    target, now, reason = event
    prefix = f"{stage} {stamp(now)}"
    if target == "own":
        return f"{prefix} returned to Chord's relay ({reason})."
    if target == "daily":
        return (f"{prefix} on IoT Core for {(now-reason)/3600:.1f} hours. "
                f"Estimated message cost {cost(reason, now)}.")
    return f"{prefix} moved to IoT Core ({reason}). IoT Core now charges per message."


def notify(state, send):
    while state.get("mail"):
        if not send(state["mail"][0]):
            return
        state["mail"].pop(0)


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

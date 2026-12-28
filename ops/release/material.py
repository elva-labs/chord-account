"""CI owns both directions. No secret goes through argv or the environment."""
import base64
import json
import os
import secrets
import sys
import subprocess
import time


def stage():
    name = os.environ["STAGE"]
    if name not in ("prod", "dev"):
        raise ValueError()
    return name


def parameter(name):
    return f"/chord-account/{stage()}/relay/{name}"


def certificate(acm, arn):
    password = secrets.token_hex(32).encode()
    exported = acm.export_certificate(CertificateArn=arn, Passphrase=password)
    key = subprocess.run(
        ["openssl", "pkey", "-passin", "stdin"],
        input=password + b"\n" + exported["PrivateKey"].encode(),
        capture_output=True, check=True,
    ).stdout
    chain = exported["Certificate"].strip() + "\n" + exported["CertificateChain"]
    return {"cert": chain.encode(), "key": key}


def put(ssm, name, current, previous=None, overwrite=True):
    value = {"current": current}
    if previous:
        value["previous"] = previous
    ssm.put_parameter(Name=parameter(name), Type="SecureString",
                      Value=json.dumps(value), Overwrite=overwrite)


def read(ssm, name):
    try:
        p = ssm.get_parameter(Name=parameter(name), WithDecryption=True)["Parameter"]
    except ssm.exceptions.ParameterNotFound:
        key = ticket_key() if name == "ticket" else secrets.token_hex(32)
        put(ssm, name, key, overwrite=False)
        return {"current": key}
    if p["Type"] != "SecureString":
        raise ValueError()
    return json.loads(p["Value"])


def provision(ssm, install, rotate=False):
    check = read(ssm, "check")
    command = read(ssm, "command")["current"]
    # A retry finishes any interrupted overlap before starting another.
    rotating = rotate or "previous" in check
    if rotating:
        if "previous" not in check:
            check = {"current": secrets.token_hex(32), "previous": check["current"]}
            put(ssm, "check", **check)
        time.sleep(65)  # let every check cache accept both
        new = secrets.token_hex(32)
        install(check["current"], [new, command])
        put(ssm, "command", new)
        time.sleep(65)  # old senders have expired
        command = new
    install(check["current"], [command])
    if rotating:
        put(ssm, "check", check["current"])


def ticket_key():
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def replace_ticket(ssm):
    put(ssm, "ticket", ticket_key())


def ticket(ssm, rotate=False):
    keys = read(ssm, "ticket")
    if not rotate:
        return
    old = keys["current"]
    if "previous" in keys:
        # Either phase could have been interrupted. Retire the other key safely first.
        time.sleep(30 * 60)
        put(ssm, "ticket", old)
        sys.exit("Overlap cleared. Request rotation again.")
    new = ticket_key()
    put(ssm, "ticket", old, new)
    time.sleep(15 * 60)
    put(ssm, "ticket", new, old)
    time.sleep(30 * 60)
    put(ssm, "ticket", new)

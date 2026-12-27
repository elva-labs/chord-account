"""CI owns both directions. No secret goes through argv or the environment."""
import json
import secrets
import subprocess
import time

PREFIX = "/chord-account/dev/relay/"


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
    ssm.put_parameter(Name=PREFIX + name, Type="SecureString",
                      Value=json.dumps(value), Overwrite=overwrite)


def read(ssm, name):
    try:
        p = ssm.get_parameter(Name=PREFIX + name, WithDecryption=True)["Parameter"]
    except ssm.exceptions.ParameterNotFound:
        key = secrets.token_hex(32)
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

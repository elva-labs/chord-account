"""Run only on the ephemeral release runner. Never print provider or SSH diagnostics."""
import base64
from contextlib import contextmanager
import hmac
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from urllib.parse import urlsplit

import material


def step(name):
    print("Relay step: " + name, flush=True)


def retry(action, attempts, delay=3):
    for attempt in range(attempts):
        try:
            return action()
        except Exception:
            if attempt + 1 == attempts:
                raise
            time.sleep(delay)


def firewall(api, name, runner=None):
    ports = [dict(protocol="tcp", fromPort=p, toPort=p, cidrs=["0.0.0.0/0"], ipv6Cidrs=[])
             for p in (443, 8443)]
    if runner:
        ports.append(dict(protocol="tcp", fromPort=22, toPort=22,
                          cidrs=[f"{ipaddress.IPv4Address(runner)}/32"], ipv6Cidrs=[]))
    api.put_instance_public_ports(instanceName=name, portInfos=ports)

    def verify():
        opened = api.get_instance_port_states(instanceName=name)["portStates"]
        def shape(p):
            return (p["protocol"], p["fromPort"], p["toPort"], tuple(p.get("cidrs", [])),
                    tuple(p.get("ipv6Cidrs", [])), tuple(p.get("cidrListAliases", [])))
        if sorted(map(shape, ports)) != sorted(shape(p) for p in opened if p["state"] == "open"):
            raise RuntimeError()
    retry(verify, 10, 2)


def carries(certificate, instance):
    """Whether the certificate shown to an unproven server holds the instance id in some form."""
    blob = base64.b64decode(certificate.split()[1], validate=True)
    parts = [blob]
    for run in re.findall(rb"[A-Za-z0-9+/]{11,}={0,2}", blob):
        run = run.rstrip(b"=")
        parts.append(base64.b64decode(run[:len(run) - (len(run) % 4 == 1)] + b"=" * (-len(run) % 4)))
    digits = instance.removeprefix("i-")[-16:]
    raw = bytes.fromhex(digits)
    forms = [digits.encode(), digits.upper().encode(), raw, raw[::-1]]
    for order in ("big", "little"):
        for signed in (False, True):
            forms.append(str(int.from_bytes(raw, order, signed=signed)).encode())
    return any(form in part for form in forms for part in parts)


def ssh(api, name, directory):
    """Connect to the server and make it prove which server it is.

    Lightsail records host keys only from its own client, which the closed port 22 keeps out.
    So a server without recorded keys is asked for its instance id before anything else is sent.
    An impostor does not know the id, and cannot pass the question on: the runner's SSH signature
    is bound to the impostor's own connection. A proven host key holds for the whole release, also
    across a reboot.
    """
    expected = api.get_instance(instanceName=name)["instance"]["supportCode"].rpartition("/")[2]
    if not re.fullmatch(r"i-[0-9a-f]{17}", expected):
        raise RuntimeError()
    access = api.get_instance_access_details(instanceName=name, protocol="ssh")["accessDetails"]
    address = str(ipaddress.IPv4Address(access["ipAddress"]))
    pins = []
    recorded = access.get("hostKeys") or []
    for key in recorded:
        algorithm = key["algorithm"]
        if algorithm in ("ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"):
            pins.append(f"{address} {algorithm} {key['publicKey']}")
    if access["username"] != "ubuntu" or (recorded and not pins):
        raise RuntimeError()
    key = directory / "key"
    known = directory / "hosts"
    key.write_text(access["privateKey"].strip() + "\n")
    key.chmod(0o600)
    (directory / "key-cert.pub").write_text(access["certKey"].strip() + "\n")
    proven = known.exists()
    if not proven:
        if carries(access["certKey"], expected):
            raise RuntimeError()
        known.write_text("".join(pin + "\n" for pin in pins))
    checking = "yes" if proven or pins else "accept-new"

    def remote(command, data=b"", timeout=45):
        return subprocess.run(["ssh", "-F", "/dev/null", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oConnectTimeout=6", f"-oStrictHostKeyChecking={checking}", "-oGlobalKnownHostsFile=/dev/null",
            f"-oUserKnownHostsFile={known}", "-i", str(key), f"ubuntu@{address}", "sudo -n " + command],
            input=data, capture_output=True, timeout=timeout, check=True).stdout.strip()
    try:
        answer = remote("cat /var/lib/cloud/data/instance-id")
        if not hmac.compare_digest(answer, expected.encode()):
            raise RuntimeError()
    except Exception:
        if not proven:
            known.unlink(missing_ok=True)
        raise
    checking = "yes"
    remote("test -f /etc/chord/ready")
    return remote


@contextmanager
def restarting(ssm, instance):
    # The install step has nine minutes. Keep the actual end for delayed status samples.
    start = int(time.time())

    def mark(end):
        try:
            ssm.put_parameter(Name=material.parameter("restart"), Type="String", Overwrite=True,
                              Value=json.dumps(dict(instance=instance, start=start, end=end)))
            return True
        except Exception:
            print("Could not write the relay restart marker.", flush=True)
            return False

    marked = mark(start + 540)
    try:
        yield
    finally:
        if marked:
            mark(int(time.time()))


def patch_system(remote):
    step("OS security updates")
    remote("bash -ec 'test -f /etc/chord/patched || { "
           "apt-get -o DPkg::Lock::Timeout=300 update && "
           "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -y install unattended-upgrades && "
           "systemctl enable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades && "
           "unattended-upgrade && touch /etc/chord/patched; }'", timeout=360)


def reboot(remote, connect):
    if os.getenv("GITHUB_EVENT_NAME") != "schedule":
        return remote
    boot = "cat /proc/sys/kernel/random/boot_id"
    before = remote(boot)
    if remote("bash -c 'if test -f /var/run/reboot-required; then echo yes; fi'") != b"yes":
        return remote
    step("planned reboot and pinned SSH reconnect")
    remote("systemd-run --on-active=3s systemctl reboot")

    def reconnect():
        fresh = connect()
        if fresh(boot) == before:
            raise RuntimeError()
        return fresh
    return retry(reconnect, 30, 5)


def carriers():
    for transport in ("tcp", "websockets"):
        step("MQTT refusal over " + transport)
        carrier("link-1." + os.environ["ACCOUNT_DOMAIN"], transport)


def carrier(host, transport):
    # A real authorization refusal tests both transports even when IoT owns the stage.
    import paho.mqtt.client as mqtt
    device = secrets.token_urlsafe(16)
    account = secrets.token_urlsafe(16)
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=device,
                         protocol=mqtt.MQTTv5, transport=transport, reconnect_on_failure=False)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if transport == "tcp":
        context.set_alpn_protocols(["mqtt"])
    else:
        client.ws_set_options(path="/mqtt")
    client.tls_set_context(context)
    minimum = os.getenv("MIN_RELAY_CHORD_VERSION") or "0.0.0"
    client.username_pw_set("?v=" + (minimum if minimum != "0.0.0" else "1.0.0"), "invalid")
    client.will_set(f"chord/v1/{account}/all/{device}", b"\x01\x06" + bytes(23) + b"\x01", qos=1)
    props = mqtt.Properties(mqtt.PacketTypes.CONNECT)
    props.MaximumPacketSize = 245760
    props.SessionExpiryInterval = 0
    refused = threading.Event()

    def answer(client, userdata, flags, reason, properties):
        if reason.value == 0x87:
            refused.set()
    client.on_connect = answer
    client.connect_timeout = 5
    client.connect(host, 443, 60, clean_start=True, properties=props)
    client.loop_start()
    try:
        if not refused.wait(7):
            raise RuntimeError()
    finally:
        client.disconnect()
        client.loop_stop()


def status(host, port, path, command=None):
    connection = http.client.HTTPSConnection(host, port, timeout=5)
    try:
        if command:
            body = json.dumps(dict(op="end", account=secrets.token_urlsafe(16), devices=[]))
            connection.request("POST", path, body, {"X-Relay-Secret": command})
        else:
            connection.request("GET", path)
        if connection.getresponse().status != 200:
            raise RuntimeError()
    finally:
        connection.close()


def archive(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.mode = 0o600
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


def release(remote, outputs, tls, ssm, rotate):
    host = "link-1." + os.environ["ACCOUNT_DOMAIN"]
    url = outputs["RelayCheckUrl"]
    files = dict(tls, environment=f"RELAY_HOST={host}\nCHECK_URL={url}\n".encode(),
                 signers=b"ci " + Path("out/signing-key.pub").read_bytes(),
                 installer=Path("ops/host/install.sh").read_bytes())
    if material.stage() == "dev":
        files["stats"] = material.read(ssm, "stats")["current"].encode()
    installer = "bash /etc/chord/installer "
    first = True

    def install(check, commands):
        nonlocal first
        data = archive(dict(files, check=check.encode(), command="\n".join(commands).encode()))
        step("install configuration and package")
        remote("tar -xf - -C /etc/chord --no-same-owner", data)
        try:
            if first:
                remote(installer + "install", Path("out/relay.tar").read_bytes())
                first = False
            else:
                remote("systemctl restart relay")
            step("public DNS, certificate and health")
            retry(lambda: status(host, 443, "/health"), 12, 4)
            step("command port")
            for key in commands:
                status(host, 8443, "/command", key)
            carriers()
        except BaseException:
            print("Install or verification failed. Attempting package rollback.", flush=True)
            remote(installer + "rollback")
            retry(lambda: status(host, 443, "/health"), 6)
            print("Previous package healthy.", flush=True)
            raise
    material.provision(ssm, install, rotate)
    step("mark verified package")
    remote(installer + "prune")


def check_url(api, name):
    url = api.get_function_url_config(FunctionName=name)["FunctionUrl"]
    if not url.startswith("https://") or not url.isascii() or any(c.isspace() for c in url):
        raise ValueError()
    host = urlsplit(url).hostname
    if not host or not host.endswith(".lambda-url.eu-north-1.on.aws") or url != f"https://{host}/":
        raise ValueError()
    # GitHub consumes these workflow commands before it logs any later output.
    print(f"::add-mask::{url}", flush=True)
    print(f"::add-mask::{host}", flush=True)
    return url


def main(action):
    if action == "carriers":
        return carriers()
    import boto3
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("AWS_REGION") != "eu-north-1":
        raise RuntimeError()
    if action == "replace-ticket":
        step("replace compromised ticket key without overlap")
        return material.replace_ticket(boto3.client("ssm"))
    step("read stack outputs")
    stack = boto3.client("cloudformation").describe_stacks(StackName="ChordAccount" if material.stage() == "prod" else "ChordAccount-dev")["Stacks"][0]
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    name = outputs["RelayInstance"]
    api = boto3.client("lightsail")
    if action == "close":
        firewall(api, name)
        return
    if action == "subscription":
        local = boto3.client("sns").list_subscriptions_by_topic(TopicArn=outputs["RelayAlarmTopic"])
        path = any(s["Protocol"] == "lambda" and s["Endpoint"] == outputs["MailForwarder"]
                   and s["SubscriptionArn"].startswith("arn:") for s in local["Subscriptions"])
        central = boto3.client("sns", region_name="us-east-1").list_subscriptions_by_topic(
            TopicArn=outputs["CentralTopic"])
        path = path and any(s["Protocol"] == "email" and s["SubscriptionArn"].startswith("arn:")
                            for s in central["Subscriptions"])
        if not path:
            with open(os.environ["GITHUB_OUTPUT"], "a") as output:
                print("unconfirmed=true", file=output)
        return
    ssm = boto3.client("ssm")
    if action == "rotate-ticket":
        step("rotate ticket key or clear interrupted overlap")
        return material.ticket(ssm, True)
    if action.startswith("drill-"):
        return with_host(api, name, ssm, lambda remote, _: drill(remote, action))
    step("provision ticket key")
    material.ticket(ssm)
    step("read check endpoint and export certificate")
    outputs["RelayCheckUrl"] = check_url(boto3.client("lambda"), outputs["RelayCheckName"])
    tls = material.certificate(boto3.client("acm"), outputs["RelayCertificateArn"])
    def install(remote, connect):
        patch_system(remote)
        with restarting(ssm, name):
            remote = reboot(remote, connect)
            release(remote, outputs, tls, ssm, action == "rotate")
    with_host(api, name, ssm, install)


def drill(remote, action):
    # Arm recovery on the host first. It survives the loss of SSH or the workflow.
    remote("systemctl is-active --quiet relay")
    if action == "drill-server":
        remote("systemd-run --on-active=150s --timer-property=AccuracySec=1s systemctl start relay")
        remote("systemctl stop relay")
    elif action == "drill-check":
        # Only outbound HTTPS from the service user. The client and SSH listeners stay up.
        # The check function answers over IPv4 and IPv6, and either keeps the relay healthy.
        remote("""bash -eu -c '
          rule=(OUTPUT -p tcp --dport 443 -m owner --uid-owner "$(id -u relay)" -j REJECT)
          for tables in iptables ip6tables; do
            systemd-run --on-active=240s --timer-property=AccuracySec=1s /usr/sbin/$tables -w -D "${rule[@]}"
          done
          for tables in iptables ip6tables; do
            /usr/sbin/$tables -w -I "${rule[@]}"
          done
        '""")
    else:
        raise ValueError()


def with_host(api, name, ssm, action):
    ip = subprocess.run(["curl", "-q", "-4fsS", "--max-time", "10", "https://checkip.amazonaws.com"],
                        check=True, capture_output=True).stdout.decode().strip()
    step("lease SSH to runner")
    ssm.put_parameter(Name=material.parameter("ssh-until"), Type="String",
                      Value=str(int(time.time()) + 600), Overwrite=True)
    try:
        firewall(api, name, ip)
        with tempfile.TemporaryDirectory() as directory:
            step("verify SSH and instance readiness")
            def connect():
                return ssh(api, name, Path(directory))
            action(retry(connect, 60, 5), connect)
    finally:
        firewall(api, name)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    try:
        main(sys.argv[1])
    except Exception as error:
        # The kind of error and an exit status say where to look and carry nothing private.
        print(f"Kind: {type(error).__name__} {getattr(error, 'returncode', '')}".rstrip(), flush=True)
        sys.exit("Relay operation failed at the last named step.")

"""Production checks health and invalid credentials without signing or account access.

On dev the probe connects to the selected relay as devices of two accounts it makes
for itself, and checks that the authorizer allows and refuses what the design says it does, that the broker holds a
device to its own topics, and that blocking an account with ops/relay-block.sh ends its connection.

It signs access tokens with the stage's own signing key through the chord-account-relay-probe role, whose
credentials are in the environment, and blocks with the credentials of the chord-account-relay-block role, given in
BLOCK_AWS_ACCESS_KEY_ID, BLOCK_AWS_SECRET_ACCESS_KEY and BLOCK_AWS_SESSION_TOKEN. It removes what it wrote when it ends.

RELAY_ACCOUNTS in the environment is what the stage is configured with. When it is `*` the relay is on for every
account, no account exists that it is off for, and the check of one is skipped with a line saying so.

    python3 ops/relay-probe.py <domain> <main stack>
"""

import base64
import hashlib
import http.client
import json
import os
import secrets
import ssl
import subprocess
import sys
import threading
import time
import urllib.request

import boto3
import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

# The accounts the CDK app names for the probe: the relay is on for the first and off for the second.
ACCOUNT = "cHJvYmUtcmVsYXktb24hIQ"
OFF_ACCOUNT = "cHJvYmUtcmVsYXktb2ZmIQ"
MINIMUM = os.environ.get("MIN_RELAY_CHORD_VERSION", "0.0.0")
VERSION = "?v=" + (MINIMUM if MINIMUM != "0.0.0" else "1.0.0")
WAIT = 15
OFF_CHECK = "an account the relay is off for"


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def new_id():
    return b64url(secrets.token_bytes(16))


class Probe:
    def __init__(self, domain, stack):
        self.domain = domain
        self.issuer = f"https://{domain}/"
        self.host = f"relay.{domain}"
        self.stack = stack
        outputs = boto3.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]["Outputs"]
        outputs = {output["OutputKey"]: output["OutputValue"] for output in outputs}
        self.table = outputs["AccountTable"]
        self.signing_key = outputs["SigningKey"]
        self.db = boto3.client("dynamodb")
        self.own = False
        if "RelayCommandParameter" in outputs:
            item = self.db.get_item(TableName=self.table, ConsistentRead=True,
                Key={"pk":{"S":"RELAY"}, "sk":{"S":"SWITCH"}},
                ProjectionExpression="#to, enrolment", ExpressionAttributeNames={"#to":"destination"}).get("Item")
            listed = (item or {}).get("enrolment", {"S":"*"})["S"]
            if item and item["destination"]["S"] == "own" and (
                    listed == "*" or hashlib.sha256(ACCOUNT.encode()).hexdigest() in listed.split(",")):
                self.host = f"link-1.{domain}"
                self.own = True
        self.kms = boto3.client("kms")
        with urllib.request.urlopen(f"{self.issuer}.well-known/jwks", timeout=10) as response:
            self.kid = json.load(response)["keys"][0]["kid"]
        self.every_account = os.environ.get("RELAY_ACCOUNTS", "").strip() == "*"
        self.written = []
        self.failures = []

    # The table.

    def put(self, account, sk, **attributes):
        item = {"pk": {"S": f"ACCOUNT#{account}"}, "sk": {"S": sk}, **attributes}
        self.db.put_item(TableName=self.table, Item=item)
        self.written.append((account, sk))

    def set_meta(self, expression, values=None):
        arguments = dict(
            TableName=self.table,
            Key={"pk": {"S": f"ACCOUNT#{ACCOUNT}"}, "sk": {"S": "META"}},
            UpdateExpression=expression,
        )
        if values:
            arguments["ExpressionAttributeValues"] = values
        self.db.update_item(**arguments)

    def clean(self):
        for account, sk in self.written:
            self.db.delete_item(
                TableName=self.table, Key={"pk": {"S": f"ACCOUNT#{account}"}, "sk": {"S": sk}}
            )

    # Tokens, signed as the issuer signs them.

    def token(self, account, device, **changes):
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": "chord-account-api",
            "sub": account,
            "did": device,
            "scope": "openid offline_access chord.sync",
            "client_id": "relay-probe",
            "iat": now,
            "nbf": now,
            "exp": now + 900,
            "auth_time": now - 60,
            "jti": new_id(),
        }
        for name, value in changes.items():
            if value is None:
                claims.pop(name, None)
            else:
                claims[name] = value
        header = {"alg": "RS256", "kid": self.kid, "typ": "at+jwt"}
        signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(claims).encode())}"
        signature = self.kms.sign(
            KeyId=self.signing_key,
            Message=hashlib.sha256(signing_input.encode()).digest(),
            MessageType="DIGEST",
            SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256",
        )["Signature"]
        return f"{signing_input}.{b64url(signature)}"

    def ticket(self, access):
        # A redirect must never forward the access token.
        connection = http.client.HTTPSConnection(self.domain, timeout=WAIT)
        try:
            connection.request("GET", "/v1/relay", headers={
                "Authorization": f"Bearer {access}", "Chord-Version": VERSION.removeprefix("?v="),
            })
            response = connection.getresponse()
            if response.status != 200 or "no-store" not in response.getheader("Cache-Control", ""):
                raise RuntimeError(f"relay discovery failed or was cacheable (HTTP {response.status})")
            answer = json.load(response)
            if answer["state"] != "on" or answer["host"] != self.host or not answer.get("ticket"):
                raise RuntimeError("expected a ticket for the selected relay")
            return answer["ticket"]
        finally:
            connection.close()

    # Connections.

    def connect(self, client_id, token, username=VERSION, websockets=False):
        """A connection, and the reason the broker gave for its CONNACK."""
        if self.own:
            time.sleep(0.35)
        connection = Connection(client_id, websockets)
        if self.own:
            connection.client.will_set(f"chord/v1/{ACCOUNT}/all/{client_id}", b"\x01\x06" + bytes(23) + b"\x01", qos=1)
        reason = connection.open(self.host, username, token)
        return connection, reason

    def expect(self, what, reason, allowed):
        got = "allowed" if reason == "Success" else f"refused ({reason})"
        ok = (reason == "Success") == allowed
        print(f"{'ok  ' if ok else 'FAIL'} {what}: {got}")
        if not ok:
            self.failures.append(what)

    def check(self, what, holds, detail=""):
        print(f"{'ok  ' if holds else 'FAIL'} {what}{f': {detail}' if detail else ''}")
        if not holds:
            self.failures.append(what)

    def block(self, action):
        env = dict(os.environ)
        for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            env[name] = os.environ[f"BLOCK_{name}"]
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "relay-block.sh")
        result = subprocess.run([script, self.stack, ACCOUNT, action], env=env, capture_output=True, text=True)
        return result.returncode == 0

    def before_revocation(self, device_id, attributes, **claims):
        self.put(ACCOUNT, f"DEVICE#{device_id}", **attributes)
        password = self.ticket(self.token(ACCOUNT, device_id, **claims))
        connection, reason = self.connect(device_id, password)
        connection.close()
        self.expect("ticket accepted before revocation", reason, True)
        return password

    def run(self):
        d1, d2, removed, unregistered, off = new_id(), new_id(), new_id(), new_id(), new_id()
        now = int(time.time())
        tickets = os.environ.get("RELAY_TICKETS", "").lower() == "true"
        required = os.environ.get("REQUIRE_RELAY_TICKETS", "").lower() == "true"
        meta, device = {}, {}
        if tickets:
            # Discovery reads full account and device records. The probe never opens a session.
            meta = {field: {"N": "0"} for field in (
                "feed", "feed_floor", "generation", "devices_version", "records", "record_bytes",
                "transcript_bytes", "assets", "asset_bytes",
            )}
            meta.update(created={"N": str(now)}, devices={"N": "2"})
            device = {field: {"N": str(now)} for field in ("created", "registered", "last_seen")}
            device.update(
                platform={"S": "macos"}, chord_version={"S": VERSION.removeprefix("?v=")},
                dsk={"B": bytes(32)}, dsk_ml_dsa={"B": bytes(1952)}, dxk={"B": bytes(1216)},
                signature={"B": bytes(64)}, signature_ml_dsa={"B": bytes(3309)},
            )
        self.put(ACCOUNT, "META", signed_out_at={"N": str(now - 3600)}, **meta)
        self.put(ACCOUNT, f"DEVICE#{d1}", **device)
        self.put(ACCOUNT, f"DEVICE#{d2}", **device)
        if tickets:
            signed_out = new_id()
            old_password = self.before_revocation(signed_out, device, auth_time=now - 600)
            removed_password = self.before_revocation(removed, device)
            unregistered_password = self.before_revocation(unregistered, device)
            self.set_meta("SET signed_out_at = :v", {":v": {"N": str(now - 300)}})
            # Exercise the registration and revocation checks independently.
            self.db.delete_item(TableName=self.table, Key={
                "pk": {"S": f"ACCOUNT#{ACCOUNT}"}, "sk": {"S": f"DEVICE#{unregistered}"},
            })
        else:
            signed_out = d2
            old_password = self.token(ACCOUNT, d2, auth_time=now - 7200)
            removed_password = self.token(ACCOUNT, removed)
            unregistered_password = self.token(ACCOUNT, unregistered)
        self.put(ACCOUNT, f"REVOKED#{removed}", ttl={"N": str(now + 3600)})
        self.put(OFF_ACCOUNT, "META", signed_out_at={"N": "0"})
        self.put(OFF_ACCOUNT, f"DEVICE#{off}")

        t1, t2 = self.token(ACCOUNT, d1), self.token(ACCOUNT, d2)

        if tickets:
            access = t2
            t1, t2 = self.ticket(t1), self.ticket(t2)

        # Allowed, over MQTT with ALPN and over WebSockets, and held to its own topics.
        c1, reason = self.connect(d1, t1)
        self.expect("a registered device of a listed account", reason, True)
        c2, reason = self.connect(d2, t2, websockets=True)
        self.expect("the same over WebSockets", reason, True)
        self.check("subscribing to its own topics", c1.subscribe(f"chord/v1/{ACCOUNT}/{d1}/+") == "Granted QoS 1")
        self.check(
            "publishing to another device of the account",
            c2.publish(f"chord/v1/{ACCOUNT}/{d1}/{d2}", b"\x01\x01" + bytes(24) + b"probe") == "Success",
        )
        self.check("the other device receiving it", c1.received(f"chord/v1/{ACCOUNT}/{d1}/{d2}"))
        self.check(
            "publishing as another device refused",
            c2.publish(f"chord/v1/{ACCOUNT}/{d1}/{d1}", b"forged") == "Not authorized",
        )
        self.check(
            "publishing as the API refused",
            c2.publish(f"chord/v1/{ACCOUNT}/all/server", b"nudge") == "Not authorized",
        )
        self.check(
            "subscribing to another device's topics refused",
            c2.subscribe(f"chord/v1/{ACCOUNT}/{d1}/+") == "Not authorized",
        )
        self.check(
            "subscribing to the whole account refused",
            c2.subscribe(f"chord/v1/{ACCOUNT}/#") == "Not authorized",
        )
        self.check(
            "publishing to another account refused",
            c2.publish(f"chord/v1/{OFF_ACCOUNT}/{off}/{d2}", b"elsewhere") == "Not authorized",
        )
        self.check(
            "subscribing to another account refused",
            c2.subscribe(f"chord/v1/{OFF_ACCOUNT}/#") == "Not authorized",
        )
        c2.close()

        # Refused.
        refused = [
            ("no token", d2, "", VERSION),
            ("a token that is not one", d2, "not.a.token", VERSION),
            ("a broken signature", d2, t2[:-6] + ("AAAAAA" if not t2.endswith("AAAAAA") else "BBBBBB"), VERSION),
            ("another device's token", d2, t1, VERSION),
            ("no Chord version", d2, t2, ""),
            ("a Chord version that is not one", d2, t2, "?v=soon"),
            ("an expired token", d2, self.token(ACCOUNT, d2, exp=now - 1), VERSION),
            ("a token without the scope", d2, self.token(ACCOUNT, d2, scope="openid"), VERSION),
            ("a token of another issuer", d2, self.token(ACCOUNT, d2, iss="https://elsewhere.invalid/"), VERSION),
            ("a token for another audience", d2, self.token(ACCOUNT, d2, aud="elsewhere"), VERSION),
            ("a sign-in before a sign-out everywhere", signed_out, old_password, VERSION),
            ("a removed device", removed, removed_password, VERSION),
            ("a device that has not registered", unregistered, unregistered_password, VERSION),
            (OFF_CHECK, off, self.token(OFF_ACCOUNT, off), VERSION),
            ("an account that does not exist", d2, self.token(new_id(), d2), VERSION),
        ]
        if tickets:
            time.sleep(1)  # IoT allows one CONNECT per client id per second.
            connection, reason = self.connect(d2, access)
            connection.close()
            self.expect("access token under the stage ticket policy", reason, not required)
            time.sleep(1)
        if self.every_account:
            refused = [case for case in refused if case[0] != OFF_CHECK]
            print(f"skip {OFF_CHECK}: RELAY_ACCOUNTS is *, so the relay is on for every account and none is off")
        for what, client_id, token, username in refused:
            connection, reason = self.connect(client_id, token, username)
            connection.close()
            self.expect(what, reason, False)

        # A block ends the connection and refuses the next; clearing it lets the device back.
        self.check("blocking the account", self.block("block"))
        self.check("the block ending the connection", c1.closed.wait(WAIT), c1.close_reason)
        connection, reason = self.connect(d1, t1)
        connection.close()
        self.expect("a blocked account", reason, False)
        self.check("clearing the block", self.block("clear"))
        if self.own:
            time.sleep(1)
        connection, reason = self.connect(d1, t1)
        connection.close()
        self.expect("the account once cleared", reason, True)

        # A relay_blocked that does not read counts as a block.
        self.set_meta("SET relay_blocked = :v", {":v": {"S": "yes"}})
        connection, reason = self.connect(d1, t1)
        connection.close()
        self.expect("a malformed relay_blocked", reason, False)
        self.set_meta("REMOVE relay_blocked")
        if self.own:
            time.sleep(1)
        connection, reason = self.connect(d1, t1)
        connection.close()
        self.expect("the malformed block removed", reason, True)


class Connection:
    def __init__(self, client_id, websockets):
        self.client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=client_id,
            protocol=mqtt.MQTTv5,
            transport="websockets" if websockets else "tcp",
            reconnect_on_failure=False,
        )
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        if websockets:
            self.client.ws_set_options(path="/mqtt")
        else:
            context.set_alpn_protocols(["mqtt"])
        self.client.tls_set_context(context)
        self.connected = threading.Event()
        self.closed = threading.Event()
        self.close_reason = ""
        self.reason = "no answer"
        self.acks = {}
        self.ack = threading.Condition()
        self.messages = []
        self.client.on_connect = self.on_connect
        self.client.on_disconnect = self.on_disconnect
        self.client.on_subscribe = self.on_subscribe
        self.client.on_publish = self.on_publish
        self.client.on_message = self.on_message

    def open(self, host, username, token):
        self.client.username_pw_set(username, token or None)
        properties = Properties(PacketTypes.CONNECT)
        properties.SessionExpiryInterval = 0
        properties.MaximumPacketSize = 245760
        try:
            self.client.connect(host, 443, keepalive=60, clean_start=True, properties=properties)
        except OSError:
            return "no connection"
        self.client.loop_start()
        if not self.connected.wait(WAIT):
            # A refusal can close the connection without a CONNACK.
            return self.close_reason or "no answer"
        return self.reason

    def on_connect(self, client, userdata, flags, reason, properties):
        self.reason = str(reason)
        self.connected.set()

    def on_disconnect(self, client, userdata, flags, reason, properties):
        self.close_reason = str(reason)
        self.closed.set()
        self.connected.set()

    def on_subscribe(self, client, userdata, mid, reasons, properties):
        with self.ack:
            self.acks[mid] = str(reasons[0])
            self.ack.notify_all()

    def on_publish(self, client, userdata, mid, reason, properties):
        with self.ack:
            self.acks[mid] = str(reason)
            self.ack.notify_all()

    def on_message(self, client, userdata, message):
        with self.ack:
            self.messages.append(message.topic)
            self.ack.notify_all()

    def wait(self, mid):
        with self.ack:
            self.ack.wait_for(lambda: mid in self.acks, WAIT)
            return self.acks.get(mid, "no answer")

    def subscribe(self, topic):
        _, mid = self.client.subscribe(topic, qos=1)
        return self.wait(mid)

    def publish(self, topic, payload):
        return self.wait(self.client.publish(topic, payload, qos=1).mid)

    def received(self, topic):
        with self.ack:
            return self.ack.wait_for(lambda: topic in self.messages, WAIT)

    def close(self):
        self.client.disconnect()
        self.client.loop_stop()


def main():
    domain, stack = sys.argv[1:3]
    if os.environ["STAGE"] == "prod":
        if stack != "ChordAccount":
            raise ValueError()
        # Production never signs test tokens. Exercise both public listeners with invalid credentials.
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "release"))
        import deploy
        outputs = boto3.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]["Outputs"]
        if not any(o["OutputKey"] == "RelayInstance" for o in outputs):
            raise RuntimeError()
        deploy.status("link-1." + domain, 443, "/health")
        deploy.carriers()
        for transport in ("tcp", "websockets"):
            deploy.carrier("relay." + domain, transport)
        print("Health and authorization refusals passed on both carriers.")
        return
    if os.environ["STAGE"] != "dev" or stack != "ChordAccount-dev":
        raise ValueError()
    probe = Probe(domain, stack)
    try:
        probe.run()
    finally:
        probe.clean()
    if probe.failures:
        sys.exit(f"{len(probe.failures)} checks failed: {', '.join(probe.failures)}")
    print("Every check held.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Relay probe failed.")

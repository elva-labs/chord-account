"""Sign synthetic dev credentials and discover the selected broker without redirects."""
import base64
import hashlib
import http.client
import json
import secrets
import time

WAIT = 15


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def new_id():
    return b64url(secrets.token_bytes(16))


class RelayAuth:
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

    def discover(self, access, version, required, *, timeout=WAIT):
        # A redirect must never forward the access token.
        connection = http.client.HTTPSConnection(self.domain, timeout=timeout)
        try:
            connection.request("GET", "/v1/relay", headers={
                "Authorization": f"Bearer {access}", "Chord-Version": version,
            })
            response = connection.getresponse()
            if response.status >= 500:
                raise http.client.HTTPException("relay discovery unavailable")
            if response.status != 200 or "no-store" not in response.getheader("Cache-Control", ""):
                raise RuntimeError(f"relay discovery failed or was cacheable (HTTP {response.status})")
            answer = json.load(response)
            if answer["state"] != "on" or answer["host"] != self.host or (required and not answer.get("ticket")):
                raise RuntimeError("unexpected relay discovery")
            return answer.get("ticket", access)
        finally:
            connection.close()

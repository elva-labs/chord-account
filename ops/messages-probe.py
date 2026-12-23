"""The messages probe: checks from outside that a stage takes the listing of messages only with a token.

`GET /v1/messages` shares its path with `POST /v1/messages`, the deposit, which API Gateway passes on without a token.
A request without a good token tells the two routes apart by who answers it: API Gateway's own check answers 401 with
`message` alone, and the API's function answers every error with `error` beside it.

It sends no token that works and no message, so it needs no credentials and writes nothing.

    python3 ops/messages-probe.py https://<domain>
"""

import json
import sys
import urllib.error
import urllib.request

GATEWAY = "API Gateway's token check"
FUNCTION = "the function"
# Who answers each request, by its method, path, token and body.
EXPECTED = [
    ("a listing without a token", "GET", "/v1/messages", None, None, GATEWAY),
    ("a listing with a token that is not one", "GET", "/v1/messages", "not.a.token", None, GATEWAY),
    ("a listing by id without a token", "GET", "/v1/messages?ids=AAAAAAAAAAAAAAAAAAAAAA", None, None, GATEWAY),
    ("the device list without a token, to compare", "GET", "/v1/devices", None, None, GATEWAY),
    ("a deposit that is empty, without a token", "POST", "/v1/messages", None, b"{}", FUNCTION),
]


def answer(url, method, token, body):
    """The status and the JSON body of the answer, None for a body that is not JSON."""
    headers = {"Chord-Version": "1.0.0", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status, text = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, text = error.code, error.read()
    try:
        return status, json.loads(text)
    except ValueError:
        return status, None


def answered_by(status, body):
    if isinstance(body, dict) and "error" in body:
        return FUNCTION
    if status == 401 and isinstance(body, dict) and "message" in body:
        return GATEWAY
    return "neither"


def main():
    if len(sys.argv) != 2 or not sys.argv[1].startswith(("https://", "http://127.0.0.1:")):
        sys.exit("usage: python3 ops/messages-probe.py https://<domain>")
    base = sys.argv[1].rstrip("/")
    failures = 0
    for what, method, path, token, sent, expected in EXPECTED:
        status, body = answer(base + path, method, token, sent)
        got = answered_by(status, body)
        ok = got == expected
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {what}: {status}, answered by {got}{'' if ok else f', not {expected}'}")
    if failures:
        sys.exit(f"{failures} checks failed.")
    print("Every check held.")


if __name__ == "__main__":
    main()

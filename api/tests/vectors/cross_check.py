"""Checks hybrid.json with implementations other than the crates the API uses.

ML-DSA-65 and ML-KEM-768 through the OpenSSL command line (3.5 or newer),
Ed25519 and X25519 through Python's `cryptography` package. Prints one line
per check and exits non-zero on any mismatch.

Usage: python3 -I cross_check.py hybrid.json
The OPENSSL environment variable names the openssl binary; `openssl` when unset.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OPENSSL = os.environ.get("OPENSSL", "openssl")
vectors = json.load(open(sys.argv[1]))
work = tempfile.mkdtemp()
ok = True


def path(name):
    return os.path.join(work, name)


def b64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def openssl(*args):
    return subprocess.run([OPENSSL, *args], capture_output=True)


def check(label, passed):
    global ok
    print(("ok      " if passed else "MISMATCH"), label)
    ok &= passed


def public_der(pem):
    return openssl("pkey", "-in", pem, "-pubout", "-outform", "DER").stdout


# ML-DSA-65 keys from their seeds ξ.
for name in ("ask", "new_ask"):
    pem = path(f"{name}.pem")
    openssl("genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt",
            f"hexseed:{vectors[name]['ml_dsa_seed']}", "-out", pem)
    check(f"{name}: ML-DSA-65 public key from its seed",
          public_der(pem)[-1952:] == b64(vectors[name]["public"]["ml_dsa_65"]))
openssl("pkey", "-in", path("ask.pem"), "-pubout", "-out", path("ask.pub.pem"))

# ML-DSA-65 signatures under the ASK: OpenSSL verifies each pinned one, and
# signing again with the pinned rnd gives the same bytes. OpenSSL signs with
# the empty context by default, as the API verifies.
ed25519 = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["ask"]["ed25519_seed"]))
signed = [(f"certificate {i}", c["signing_bytes"], c["ml_dsa_rnd"], c["certificate"]["signature"])
          for i, c in enumerate(vectors["certificates"])]
rotation = vectors["rotation"]
signed.append(("statement", rotation["signing_bytes"], rotation["ml_dsa_rnd"],
               rotation["statement"]["signature"]))
for label, message_hex, rnd_hex, signature in signed:
    message = bytes.fromhex(message_hex)
    open(path("m.bin"), "wb").write(message)
    open(path("s.bin"), "wb").write(b64(signature["ml_dsa_65"]))
    verified = openssl("pkeyutl", "-verify", "-pubin", "-inkey", path("ask.pub.pem"), "-rawin",
                       "-in", path("m.bin"), "-sigfile", path("s.bin"))
    check(f"{label}: OpenSSL verifies the ML-DSA-65 signature", verified.returncode == 0)
    again = openssl("pkeyutl", "-sign", "-inkey", path("ask.pem"), "-rawin", "-in", path("m.bin"),
                    "-pkeyopt", f"hextest-entropy:{rnd_hex}", "-out", path("o.bin"))
    check(f"{label}: OpenSSL signs the same ML-DSA-65 bytes with the pinned rnd",
          again.returncode == 0 and open(path("o.bin"), "rb").read() == b64(signature["ml_dsa_65"]))
    check(f"{label}: the same Ed25519 signature", ed25519.sign(message) == b64(signature["ed25519"]))

# X-Wing public keys from their 32-byte seeds: SHAKE256 to 96 bytes, the
# first 64 the ML-KEM-768 seed (d, z) and the last 32 the X25519 secret.
for i, c in enumerate(vectors["certificates"]):
    expanded = hashlib.shake_256(bytes.fromhex(c["dxk_seed"])).digest(96)
    pem = path("kem.pem")
    openssl("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt",
            f"hexseed:{expanded[:64].hex()}", "-out", pem)
    x25519 = X25519PrivateKey.from_private_bytes(expanded[64:]).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)
    check(f"certificate {i}: X-Wing public key from its seed",
          public_der(pem)[-1184:] + x25519 == b64(c["certificate"]["dxk"]))

sys.exit(0 if ok else 1)

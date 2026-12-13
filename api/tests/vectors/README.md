# Test vectors

- `hybrid.json`: hybrid certificates, a rotation statement and a removal log of two statements made from fixed seeds with the crates the API uses (`ed25519-dalek` and `ml-dsa`, through `tests/support`). `tests/signing.rs` reads them, and its test `the_vectors_are_what_the_inputs_give` makes them again from their inputs.
- `relay/`: an RSA 2048 key made for these tests alone with `openssl genrsa`, in PKCS #1 DER, and the key set that publishes its public half under the `kid` `test-key`. The relay authorizer's tests sign access tokens with it. Nothing outside the tests trusts it.
- `acvp/`: a subset of NIST's ACVP vectors for ML-DSA-65, read by `tests/acvp.rs`. Its README says where they come from and how to select them again.

## Checking hybrid.json with other implementations

`cross_check.py` checks every value in `hybrid.json` that a key or signature algorithm produces with implementations other than the API's crates: the OpenSSL command line for ML-DSA-65 and ML-KEM-768, and Python's `cryptography` package for Ed25519 and X25519. It derives each ML-DSA-65 public key from its seed, verifies each ML-DSA-65 signature and signs its bytes again with the pinned `rnd` to get the same signature, signs again with Ed25519 to get the same signature, derives each X-Wing public key from its seed, and checks the SHA-256 that chains each removal statement to the one before it. It needs OpenSSL 3.5 or newer.

```
OPENSSL=/path/to/openssl python3 -I cross_check.py hybrid.json
```

It prints one line per check and exits non-zero on a mismatch. It passed on 2026-12-12 with OpenSSL 4.1.1 and `cryptography` 51.0.1. Run it again whenever `hybrid.json` changes.

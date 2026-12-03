# Token signing

The issuer signs tokens with an RSA 2048 key in KMS, as [the design](design.md#tokens) describes, and stays on it for now. The intended post-quantum replacement is option (b) below, an ML-DSA key used by an isolated signer function, to be built later.

Waiting is acceptable for these reasons:

- Tokens are not exposed to harvest-now-decrypt-later. A forger needs the private key at the time of forging, so nothing recorded today becomes a forgery later. A forged access token reaches ciphertext and metadata and can delete or reset an account, but gets no key that opens what is stored.
- Chord treats tokens as opaque, so moving is a server-only deploy of the issuer, the infrastructure and the token check, with no Chord release.
- `MLDsa` is marked experimental in .NET 10, and OpenIddict supports ML-DSA only in a preview (8.0.0-preview.2), not in the latest stable release (7.10.0).

## Options

Monthly cost of token signing and checking in USD, by number of users:

| Option | 1k | 10k | 100k | Main strength | Main weakness |
|---|---:|---:|---:|---|---|
| (a) ML-DSA-65 key in KMS | 22.3 | 213 | 2,127 | The private key never leaves KMS, and the signing code barely changes | Five times the price per signature of RSA 2048 |
| (b) ML-DSA key in Secrets Manager, signer function | 1.9 | 6.0 | 46 | Post-quantum at the lowest cost | The key exists outside a hardware module and can be stolen |
| (c) RSA 2048 key in KMS (current) | 5.36 | 44.65 | 437 | API Gateway's authorizer works, and the key never leaves KMS | Not post-quantum |

The figures assume 2 machines per user, active 8 hours a day on 22 days a month, a token every 15 minutes while active and an API request every 5 minutes, at eu-north-1 prices on 2026-12-03 without free tiers. (a) and (b) check tokens in the API function. API Gateway's request price is left out. The larger ML-DSA tokens (about 5 KB instead of 0.9 KB) may add roughly $0.35, $3.50 and $35 a month to (a) and (b), an estimate not checked against CloudFront's origin transfer price.

## The design of (b)

- **Signer:** a Rust Lambda function using `ml-dsa`, invocable only by the issuer. It signs a 64-byte digest (FIPS 204 external μ), so it sees no account ids, and a later move to (a) stays small.
- **Access:** the key seeds sit in a secret under its own KMS key. IAM, the secret's policy and the key policy let only the signer and a rotator read it, and only the rotator write it.
- **Rotation:** every 30 days. Each public key is published a period before it signs and stays a period after. An emergency rotation runs twice in a row from CI.
- **Alerts:** the owner is mailed when another principal reads or changes the secret or changes the KMS key, when someone other than the deploy role changes the signer, and when the signer reads the secret unusually often.
- **Token check:** API Gateway's JWT authorizer accepts only RSA, so the API function checks tokens. Invalid requests then reach it, bounded by the stage throttle and the web ACL.
- **Weaker than KMS:** the key is plaintext in function memory. Anyone who can change the signer's code (the deploy role included), edit the key or secret policy, or use the signer's role can potentially take it, and then forge tokens until it is rotated out. Alerts come after the fact. The code is our own and `ml-dsa` is unaudited.

## Before building (b)

Prove that OpenIddict 7 can publish an ML-DSA (`AKP`) key in its JWKS from a custom security key, and that the issuer can verify its own tokens for the device hint, through the signer or with `MLDsa`. The latter needs OpenSSL 3.5 on the `provided.al2023` image and `MLDsa` under Native AOT, neither confirmed. Check also whether .NET 11 and a stable OpenIddict release support ML-DSA without an experimental mark.

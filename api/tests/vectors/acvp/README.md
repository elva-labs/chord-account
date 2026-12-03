# ACVP ML-DSA-65 vectors

A subset of NIST's Automated Cryptographic Validation Protocol vectors for ML-DSA (FIPS 204), used by `api/tests/acvp.rs`.

Source: https://github.com/usnistgov/ACVP-Server, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (master at the time), fetched on 2026-12-03.

Files used, under `gen-val/json-files/`:

- `ML-DSA-keyGen-FIPS204/internalProjection.json`
- `ML-DSA-sigVer-FIPS204/internalProjection.json`

The internal projection holds each case's inputs and expected results together. The files are not vendored whole; `ml-dsa-65.json` holds the selection below, with the source's field names and `tcId` values.

Selection:

- keyGen: the first four cases of the ML-DSA-65 group (`tcId` 26 to 29), each with `seed`, `pk` and `sk`.
- sigVer: from the group with `parameterSet` ML-DSA-65, `signatureInterface` external and `preHash` pure, the three passing cases with the shortest messages, and the failing case with the shortest message for each failure reason (modified message, modified signature z, commitment and hint). That is `tcId` 32, 33, 37, 38, 40, 43 and 44: three that verify and four that do not. The group has a single case with an empty `context` (`tcId` 40, a modified hint, which must fail); the others carry contexts of 5 to 247 bytes.

To regenerate, from this directory:

```
S=c719d09ba78c58c8a2083f0967c23fafb2e088bc
D=$(mktemp -d)
for m in keyGen sigVer; do
  mkdir -p "$D/ML-DSA-$m-FIPS204"
  curl -sfL "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$S/gen-val/json-files/ML-DSA-$m-FIPS204/internalProjection.json" -o "$D/ML-DSA-$m-FIPS204/internalProjection.json"
done
python3 -I select.py "$D" ml-dsa-65.json
```

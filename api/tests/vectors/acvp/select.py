"""Selects the ML-DSA-65 subset of the ACVP keyGen and sigVer vectors.

Usage: python3 -I select.py <dir holding the two downloaded vector dirs> <output.json>
"""
import json
import sys

src, out = sys.argv[1], sys.argv[2]


def load(mode):
    with open(f"{src}/ML-DSA-{mode}-FIPS204/internalProjection.json") as f:
        return json.load(f)


KEYGEN_CASES = 4
SIGVER_PASSES = 3
SIGVER_FAILS_PER_REASON = 1

keygen = load("keyGen")
group = next(g for g in keygen["testGroups"] if g["parameterSet"] == "ML-DSA-65")
keygen_cases = [
    {"tcId": t["tcId"], "seed": t["seed"], "pk": t["pk"], "sk": t["sk"]}
    for t in group["tests"][:KEYGEN_CASES]
]

sigver = load("sigVer")
group = next(
    g
    for g in sigver["testGroups"]
    if g["parameterSet"] == "ML-DSA-65"
    and g["signatureInterface"] == "external"
    and g["preHash"] == "pure"
)
tests = sorted(group["tests"], key=lambda t: (len(t["message"]), t["tcId"]))
chosen = [t for t in tests if t["testPassed"]][:SIGVER_PASSES]
seen = {}
for t in tests:
    if not t["testPassed"] and seen.get(t["reason"], 0) < SIGVER_FAILS_PER_REASON:
        seen[t["reason"]] = seen.get(t["reason"], 0) + 1
        chosen.append(t)
if not any(t["context"] == "" for t in chosen):
    chosen += [t for t in tests if t["context"] == ""][:1]
chosen.sort(key=lambda t: t["tcId"])
sigver_cases = [
    {
        "tcId": t["tcId"],
        "testPassed": t["testPassed"],
        "reason": t["reason"],
        "pk": t["pk"],
        "message": t["message"],
        "context": t["context"],
        "signature": t["signature"],
    }
    for t in chosen
]

with open(out, "w") as f:
    json.dump(
        {
            "keyGen": {"parameterSet": "ML-DSA-65", "tests": keygen_cases},
            "sigVer": {
                "parameterSet": "ML-DSA-65",
                "signatureInterface": "external",
                "preHash": "pure",
                "tests": sigver_cases,
            },
        },
        f,
        indent=1,
    )
    f.write("\n")

"""Surface template checks and classified stack failures without echoing provider data."""
import re
import subprocess
import sys


def diagnostic(line):
    if "System.InvalidOperationException: " in line:
        reason = line.split("System.InvalidOperationException: ", 1)[1]
        # Context validation can quote the offending input.
        reason = re.sub(r"'[^']*'|\S*[@/=]\S*|\S+:\S+|[A-Za-z0-9_-]{20,}|\d{6,}", "[redacted]", reason)
        return reason[:300]
    if "_FAILED" not in line and "ROLLBACK" not in line and "Error:" not in line:
        return None
    resource = re.search(r"AWS::[A-Za-z]+::[A-Za-z0-9]+", line)
    name = resource.group() if resource else "CloudFormation"
    if resource:
        # CDK renders a construct path followed by (logical ID), or the ID alone.
        column = line[resource.end():].split("|", 2)
        if len(column) > 1:
            label = column[1].strip()
            logical = re.match(r"[A-Za-z0-9_./-]+ \(([A-Za-z][A-Za-z0-9]{0,254})\)", label)
            if logical:
                name += " " + logical[1]
            elif len(column) == 3 and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,254}", label):
                name += " " + label
    for pattern, reason in [
        ("accessdenied|not authorized|permission", "permission denied"),
        ("quota|limitexceeded|limit exceeded|unreservedconcurrent", "service quota exceeded"),
        ("already exists|alreadyexists", "resource already exists"),
        ("not found|notfound|does not exist", "resource missing"),
        ("validation|invalid|malformed", "invalid configuration"),
        ("throttl|rate exceeded", "request throttled"),
        ("timed out|timeout|stabiliz", "operation timed out"),
        ("cancelled|canceled", "operation cancelled"),
        ("rollback", "stack rollback"),
    ]:
        if re.search(pattern, line, re.I):
            return f"{name} {reason}"
    return f"{name} operation failed"


def main(args):
    result = subprocess.run(["npx", "cdk", *args], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors="replace")
    if result.returncode:
        reasons = dict.fromkeys(filter(None, map(diagnostic, result.stdout.splitlines())))
        for reason in reasons:
            print("::error::" + reason.replace("%", "%25"))
        if args[0] == "synth":
            sys.exit("CDK synthesis failed before deployment. Check the stage settings and template checks.")
        sys.exit("CDK " + args[0] + " failed. Inspect private stack events for provider details.")


if __name__ == "__main__":
    main(sys.argv[1:])

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path("build").resolve()))
import relay_hold


class RelayHold(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, AWS_ACCOUNT_ID="fixture", AWS_REGION="region")
        env.start()
        self.addCleanup(env.stop)
        self.installed = True
        self.switch = {}
        self.reads = []

    def run_cli(self, command, **options):
        self.assertTrue(options["capture_output"] and options["check"])
        service, operation = command[1:3]
        self.reads.append(operation)
        if service == "sts":
            policy = json.loads(command[command.index("--policy") + 1])
            self.assertEqual(policy["Statement"][1]["Condition"]["ForAllValues:StringEquals"],
                             {"dynamodb:LeadingKeys": ["RELAY"]})
            result = {"Credentials": dict(AccessKeyId="fixture", SecretAccessKey="fixture", SessionToken="fixture")}
        elif service == "cloudformation":
            self.assertEqual(command[command.index("--stack-name") + 1], self.stack)
            if isinstance(self.installed, Exception):
                raise self.installed
            outputs = [dict(OutputKey="AccountTable", OutputValue="table")]
            if self.installed:
                outputs.append(dict(OutputKey="RelayInstance", OutputValue="instance"))
            result = {"Stacks": [{"Outputs": outputs}]}
        else:
            self.assertEqual((service, operation), ("dynamodb", "get-item"))
            self.assertIn("--consistent-read", command)
            self.assertEqual(command[command.index("--table-name") + 1], "table")
            self.assertEqual(json.loads(command[command.index("--key") + 1]),
                             {"pk": {"S": "RELAY"}, "sk": {"S": "SWITCH"}})
            result = self.switch
        # The CLI prints nothing for a reply without fields.
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(result).encode() if result else b"")

    def check(self, stage, enabled, rebuild=False):
        self.stack = "ChordAccount-dev" if stage == "dev" else "ChordAccount"
        self.reads.clear()
        with patch.object(relay_hold.subprocess, "run", side_effect=self.run_cli):
            return relay_hold.held(stage, enabled, rebuild)

    def test_only_a_manual_hold_or_an_absent_switch_allows_a_machine_change(self):
        for stage in ("dev", "prod"):
            for installed, enabled, rebuild in ((True, False, False), (False, True, False), (True, True, True)):
                self.installed = installed
                with self.subTest(stage=stage, installed=installed, enabled=enabled, rebuild=rebuild):
                    self.switch = {}
                    self.assertTrue(self.check(stage, enabled, rebuild))
                    for destination, automatic, safe in (
                        ("own", False, False), ("iot", True, False), ("iot", False, True),
                        ("invalid", False, False), ("iot", "false", False),
                    ):
                        self.switch = {"Item": {"destination": {"S": destination},
                                                "monitor": {"S": json.dumps({"automatic": automatic})}}}
                        self.assertEqual(self.check(stage, enabled, rebuild), safe)
                        self.assertEqual(self.reads, ["assume-role", "describe-stacks", "get-item"])

    def test_ordinary_deploys_do_not_read_the_table(self):
        for enabled in (False, True):
            self.installed = enabled
            self.assertTrue(self.check("prod", enabled))
            self.assertEqual(self.reads, ["assume-role", "describe-stacks"])

    def test_only_a_missing_stack_counts_as_a_first_deploy(self):
        self.installed = subprocess.CalledProcessError(1, [], stderr=b"(ValidationError) Stack with id ChordAccount does not exist")
        self.assertTrue(self.check("prod", True))
        self.installed = subprocess.CalledProcessError(1, [], stderr=b"(AccessDenied)")
        with self.assertRaises(subprocess.CalledProcessError):
            self.check("prod", False)

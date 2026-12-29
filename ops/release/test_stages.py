"""Public workflows must pick exactly one environment and never echo provider data."""
import base64
import contextlib
import hashlib
import io
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import deploy
import material

sys.path.insert(0, str(Path("ops").resolve()))
import switch


class Stages(unittest.TestCase):
    def test_isolated_names_and_private_selection(self):
        for stage, suffix in (("dev", "-dev"), ("prod", "")):
            with self.subTest(stage=stage), patch.dict(os.environ, STAGE=stage):
                self.assertEqual(material.parameter("ticket"), f"/chord-account/{stage}/relay/ticket")
                self.assertEqual(material.parameter("ssh-until"), f"/chord-account/{stage}/relay/ssh-until")
                account = base64.urlsafe_b64encode(os.urandom(16)).decode().rstrip("=")
                replies = iter([dict(revision=7), True])

                def run(cmd, **kwargs):
                    self.assertTrue(kwargs["capture_output"])
                    self.assertNotIn(account, str(cmd))
                    self.assertNotIn("OWN_RELAY_ACCOUNTS", os.environ)
                    self.assertIn("chord-relay-monitor" + suffix, cmd)
                    source = cmd[cmd.index("--payload")+1].removeprefix("fileb://")
                    payload = Path(source).read_text()
                    self.assertNotIn(account, payload)
                    if "destination" in payload:
                        self.assertTrue(json.loads(payload) == dict(destination="own", revision=7,
                            enrolment=hashlib.sha256(account.encode()).hexdigest()))
                    Path(cmd[-1]).write_text(json.dumps(next(replies)))
                    return Mock(stdout=b'{}')

                log = io.StringIO()
                with patch.dict(os.environ, OWN_RELAY_ACCOUNTS=account), patch("switch.subprocess.run", side_effect=run), \
                     contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
                    switch.main("own")
                self.assertEqual(log.getvalue(), "")
                self.assertIsNone(next(replies, None))

    def test_no_default_stage_or_implicit_wildcard(self):
        with patch.dict(os.environ, STAGE="other"), self.assertRaises(ValueError):
            material.parameter("check")
        with patch.dict(os.environ, STAGE="other"), self.assertRaises(ValueError):
            switch.invoke({})
        for invalid in ("", " ", ",", "x", "*,*", "A"*21+"B", ",".join(["A"*22]*33)):
            with self.assertRaises(ValueError):
                switch.enrolment(invalid)
        self.assertEqual(switch.enrolment("*"), "*")
        with patch.dict(os.environ, OWN_RELAY_ACCOUNTS=""), \
             patch.object(switch, "invoke", side_effect=[dict(revision=5), True]) as call:
            switch.main("iot")
            call.assert_called_with(dict(destination="iot", revision=5))

    def test_drill_arms_recovery_first(self):
        remote = Mock()
        deploy.drill(remote, "drill-server")
        commands = [c.args[0] for c in remote.call_args_list]
        self.assertIn("--on-active=150s", commands[-2])
        self.assertIn("start relay", commands[-2])
        self.assertIn("stop relay", commands[-1])
        deploy.drill(remote, "drill-check")
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "log"
            for name in ("systemd-run", "iptables", "ip6tables", "id"):
                stub = Path(directory) / name
                stub.write_text("#!/bin/sh\n" + ("echo 999" if name == "id" else f'echo "{name} $*" >> "{log}"') + "\n")
                stub.chmod(0o755)
            command = remote.call_args.args[0].replace("/usr/sbin/", f"{directory}/")
            subprocess.run(["bash", "-c", command], check=True, env={"PATH": f"{directory}:/usr/bin:/bin"})
            ran = log.read_text().replace(f"{directory}/", "").splitlines()
        rule = "OUTPUT -p tcp --dport 443 -m owner --uid-owner 999 -j REJECT"
        timer = "systemd-run --on-active=240s --timer-property=AccuracySec=1s"
        self.assertEqual(ran, [f"{timer} {t} -w -D {rule}" for t in ("iptables", "ip6tables")]
                         + [f"{t} -w -I {rule}" for t in ("iptables", "ip6tables")])
        for state in (dict(destination="iot", canDrill=True), dict(destination="own", canDrill=False)):
            with patch.object(switch, "invoke", return_value=state), self.assertRaises(RuntimeError):
                switch.main("ready")

    def test_observer_rejects_a_manual_move_or_an_intervening_revision(self):
        for automatic, returned, revision in ((False, True, 2), (True, False, 2), (True, True, 3)):
            states = [dict(destination="iot", automatic=automatic, revision=1),
                      dict(destination="own", returned=returned, revision=revision)]
            with patch.object(switch, "invoke", side_effect=states), self.assertRaises(RuntimeError):
                switch.main("observe")

    def test_every_local_workflow_call_passes_its_declared_secrets(self):
        def block(text, heading):
            indent = len(heading) - len(heading.lstrip()) + 1
            match = re.search(r"^" + heading + r":\n((?: {%d}.*\n|\n)*)" % indent, text, re.M)
            self.assertIsNotNone(match, heading)
            return match[1]

        for caller in Path(".github/workflows").glob("*.yml"):
            jobs = re.split(r"^  [\w-]+:\s*$", block(caller.read_text(), "jobs"), flags=re.M)
            for job in jobs:
                call = re.search(r"^    uses: \./(\.github/workflows/\S+)", job, re.M)
                if not call:
                    continue
                with self.subTest(caller=caller.name, called=call[1]):
                    called = Path(call[1]).read_text()
                    used = set(re.findall(r"\bsecrets\.(\w+)", called))
                    declarations = block(block(called, "  workflow_call"), "    secrets")
                    declared = set(re.findall(r"^      (\w+):", declarations, re.M))
                    self.assertEqual(declared, used)
                    passed = block(job, "    secrets")
                    for name in declared:
                        self.assertIn(f"      {name}: ${{{{ secrets.{name} }}}}", passed.splitlines())
                    if "AWS_ACCOUNT_ID" in declared:
                        self.assertIn("AWS_ACCOUNT_ID:\n        required: true", declarations)
                    if "RELAY_ACCOUNTS" in declared:
                        self.assertIn("RELAY_ACCOUNTS:\n        required: false", declarations)

    def test_stage_workflow_boundaries(self):
        for name in ("probe", "release", "drill", "switch"):
            text = Path(f".github/workflows/relay-{name}.yml").read_text()
            self.assertEqual(text.count("github.ref == 'refs/heads/main'"), 2 if name == "switch" else 1)
            self.assertIn("options: [dev, prod]", text)
            self.assertIn("environment: ${{ ", text)
            self.assertNotIn("environment: dev", text)
            self.assertNotIn("environment: prod", text)
            self.assertNotIn("secrets: inherit", text)
            roles = [line for line in text.splitlines() if "role-to-assume:" in line]
            self.assertTrue(roles)
            self.assertEqual(text.count("mask-aws-account-id: true"), len(roles))
            for role in roles:
                self.assertIn("secrets.AWS_ACCOUNT_ID", role)
                self.assertIn("stage == 'dev' && '-dev' || ''", role)
        switch_workflow = Path(".github/workflows/relay-switch.yml").read_text()
        self.assertIn("group: relay-switch-${{ inputs.stage }}", switch_workflow)
        release = Path(".github/workflows/relay-release.yml").read_text()
        preparation, install = release.split("  install:\n")
        self.assertIn("RELAY_STAGE: ${{ needs.settings.outputs.stage }}", preparation)
        self.assertIn("STAGE: ${{ needs.settings.outputs.stage }}", install)
        self.assertNotIn("concurrency:", preparation)
        self.assertIn("concurrency:", install)
        self.assertIn("needs.settings.outputs.enabled == 'true'", install)
        self.assertIn("needs.settings.outputs.stage == 'prod' && 'deploy' || 'deploy-dev'", install)
        self.assertIn("cron: '17 4 * * 2'", release)
        self.assertIn("cron: '17 4 * * 4'", release)
        self.assertIn("github.event.schedule == '17 4 * * 4' && 'prod' || 'dev'", release)
        for suffix, stage in (("", "prod"), ("-dev", "dev")):
            text = Path(f".github/workflows/deploy{suffix}.yml").read_text()
            for name in ("release", "probe"):
                self.assertIn(f"relay-{name}.yml\n    with:\n      stage: {stage}", text)
            self.assertIn("--require-approval never", text)
            self.assertIn(f"group: relay-switch-{stage}", text)
            deploy_step = text.split("- name: Deploy both stacks")[1].split("- name:")[0]
            check = 'python3 ../build/relay_hold.py ' + stage + ' "${{ inputs.rebuild }}"'
            self.assertLess(deploy_step.index(check), deploy_step.index("python3 ../build/cdk.py deploy"))
            if stage == "prod":
                self.assertIn("if: needs.deploy.outputs.own == 'true'", text)
                self.assertIn('ownRelay=$OWN_RELAY', text)
                self.assertIn('firstTicketChordVersion=$FIRST_TICKET_CHORD_VERSION', text)

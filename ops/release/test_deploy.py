import base64
import contextlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import deploy
from test_material import Store


@patch.dict("os.environ", STAGE="dev")
class Deployment(unittest.TestCase):
    def test_check_url_is_masked_immediately(self):
        api = Mock()
        url = "https://fixture.lambda-url.eu-north-1.on.aws/"
        api.get_function_url_config.return_value = {"FunctionUrl": url}
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            self.assertEqual(deploy.check_url(api, "check"), url)
            api.get_function_url_config.return_value = {"FunctionUrl": url + "\nseparate line"}
            with self.assertRaises(ValueError):
                deploy.check_url(api, "check")
        self.assertEqual(log.getvalue().splitlines(), [
            "::add-mask::" + url, "::add-mask::fixture.lambda-url.eu-north-1.on.aws"])

    def test_only_one_runner_and_both_public_tls_ports(self):
        api = Mock()
        opened = []

        def replace(instanceName, portInfos):
            opened[:] = [dict(p, state="open") for p in portInfos]

        api.put_instance_public_ports.side_effect = replace
        api.get_instance_port_states.return_value = {"portStates": opened}
        deploy.firewall(api, "dev", "192.0.2.6")
        self.assertEqual(opened[-1]["cidrs"], ["192.0.2.6/32"])
        deploy.firewall(api, "dev")
        self.assertEqual([p["fromPort"] for p in opened], [443, 8443])
        self.assertFalse(any(p["ipv6Cidrs"] for p in opened))

    @patch("deploy.subprocess.run")
    def test_the_server_proves_itself_before_anything_is_sent(self, run):
        api = Mock()
        own = "i-" + "0a" * 8 + "0"
        api.get_instance.return_value = {"instance": {"supportCode": "000000000000/" + own}}
        details = dict(privateKey="hidden", certKey="ssh-ed25519-cert-v01@openssh.com " + base64.b64encode(b"public").decode(), username="ubuntu",
                       ipAddress="192.0.2.7", hostKeys=[])
        api.get_instance_access_details.return_value = {"accessDetails": details}
        with tempfile.TemporaryDirectory() as directory:
            known = Path(directory) / "hosts"

            def connect():
                run.reset_mock()
                return deploy.ssh(api, "dev", Path(directory))

            def checks():
                return [option for call in run.call_args_list for option in call.args[0]
                        if "StrictHostKeyChecking" in option]

            for impostor in (b"", b"i-" + b"0b" * 8 + b"0", own.encode() + b"0"):
                run.return_value.stdout = impostor
                with self.assertRaises(RuntimeError):
                    connect()
                run.assert_called_once()
                self.assertEqual(run.call_args.kwargs["input"], b"")
                self.assertFalse(known.exists())

            run.return_value.stdout = own.encode() + b"\n"
            remote = connect()
            remote("install", b"payload")
            self.assertEqual(checks(), ["-oStrictHostKeyChecking=accept-new"]
                             + ["-oStrictHostKeyChecking=yes"] * 2)

            # A proven key outlives a reboot and a failed reconnect.
            known.write_text("proven")
            connect()
            self.assertEqual(set(checks()), {"-oStrictHostKeyChecking=yes"})
            run.side_effect = OSError()
            with self.assertRaises(OSError):
                connect()
            run.side_effect = None
            self.assertEqual(known.read_text(), "proven")
            known.unlink()

            api.get_instance.return_value["instance"]["supportCode"] = "000000000000/"
            with self.assertRaises(RuntimeError):
                connect()
            run.assert_not_called()
            api.get_instance.return_value["instance"]["supportCode"] = "000000000000/" + own

            del details["hostKeys"]
            connect()
            known.unlink()
            details["hostKeys"] = [dict(algorithm="unknown", publicKey="pin")]
            with self.assertRaises(RuntimeError):
                connect()
            run.assert_not_called()
            details["hostKeys"].append(dict(algorithm="ssh-ed25519", publicKey="pin"))
            connect()
            self.assertEqual(set(checks()), {"-oStrictHostKeyChecking=yes"})
            self.assertNotIn("hidden", str(run.call_args.args))
            self.assertEqual((Path(directory) / "hosts").read_text(), "192.0.2.7 ssh-ed25519 pin\n")

    def test_a_certificate_that_carries_the_instance_id_is_refused(self):
        instance = "i-0f1e2d3c4b5a69788"
        raw = bytes.fromhex(instance[3:])
        number = int.from_bytes(raw, "big")

        def certificate(key_id):
            blob = b"\x00\x00\x00\x20" + key_id + b"\x00\x00\x00\x07ubuntu"
            return "ssh-ed25519-cert-v01@openssh.com " + base64.b64encode(blob).decode()

        self.assertFalse(deploy.carries(certificate(b"-4333058308885166638:zzQigty8PIQHoRN+NLnPHA=="), instance))
        for form in (instance.encode(), raw, raw[::-1], str(number).encode(), str(number - 2**64).encode(),
                     b"7:" + base64.b64encode(raw + b"01234567"), b"7:" + base64.b64encode(b"01234567" + raw)):
            self.assertTrue(deploy.carries(certificate(form), instance), form)

    @patch.dict(deploy.os.environ, ACCOUNT_DOMAIN="example.invalid")
    @patch("deploy.Path.read_bytes", return_value=b"fixture")
    @patch("deploy.status")
    @patch("deploy.carrier")
    def test_new_machine_and_failed_carrier(self, carrier, status, files):
        remote = Mock()
        store = Store()
        output = {"RelayCheckUrl": "https://example.invalid"}
        deploy.release(remote, output, {}, store, False)
        def includes_stats():
            config = next(call.args[1] for call in remote.call_args_list if call.args[0].startswith("tar "))
            with tarfile.open(fileobj=io.BytesIO(config)) as bundle:
                return "stats" in bundle.getnames()

        self.assertTrue(deploy.material.parameter("stats") in store.items)
        self.assertTrue(includes_stats())
        self.assertEqual(carrier.call_count, 2)
        with patch.dict(deploy.os.environ, STAGE="prod"):
            remote.reset_mock()
            other = Store()
            deploy.release(remote, output, {}, other, False)
            self.assertFalse(any(name.endswith("/stats") for name in other.items))
            self.assertFalse(includes_stats())
        self.assertEqual(remote.call_args.args[0], "bash /etc/chord/installer prune")
        carrier.side_effect = ValueError("192.0.2.3 planted-secret")
        log = io.StringIO()
        with contextlib.redirect_stdout(log), self.assertRaises(ValueError):
            deploy.release(remote, output, {}, store, False)
        remote.assert_called_with("bash /etc/chord/installer rollback")
        self.assertNotIn("192.0.2.3", log.getvalue())
        self.assertNotIn("planted-secret", log.getvalue())

    @patch.dict(deploy.os.environ, GITHUB_ACTIONS="true", AWS_REGION="eu-north-1")
    def test_release_marks_the_reboot_and_install(self):
        sdk = Mock()
        sdk.describe_stacks.return_value = {"Stacks": [{"Outputs": [
            dict(OutputKey="RelayInstance", OutputValue="relay-1"),
            dict(OutputKey="RelayCheckName", OutputValue="check"),
            dict(OutputKey="RelayCertificateArn", OutputValue="cert")]}]}
        events = []
        def mark(Name, Value, **kwargs):
            events.append((Name, json.loads(Value)))
        sdk.put_parameter.side_effect = mark
        with patch.dict("sys.modules", boto3=Mock(client=Mock(return_value=sdk))), \
             patch.object(deploy.material, "ticket"), patch.object(deploy.material, "certificate"), \
             patch.object(deploy, "check_url"), patch.object(deploy.time, "time", side_effect=[100, 160]), \
             patch.object(deploy, "with_host", side_effect=lambda *args: args[-1](Mock(), Mock())), \
             patch.object(deploy, "reboot", side_effect=lambda *args: events.append("reboot")), \
             patch.object(deploy, "release", side_effect=lambda *args: events.append("install")):
            deploy.main("install")
        name = "/chord-account/dev/relay/restart"
        self.assertEqual(events, [(name, dict(instance="relay-1", start=100, end=640)),
                                  "reboot", "install", (name, dict(instance="relay-1", start=100, end=160))])

    def test_restart_marker_failure_does_not_change_the_install_result(self):
        for first in (True, False):
            for failed in (True, False):
                with self.subTest(first=first, failed=failed):
                    ssm, install = Mock(), Mock()
                    denied = PermissionError("private response")
                    ssm.put_parameter.side_effect = [denied] if first else [None, denied]
                    if failed:
                        install.side_effect = ValueError("install failed")
                    result = self.assertRaisesRegex(ValueError, "install failed") if failed else contextlib.nullcontext()
                    with contextlib.redirect_stdout(io.StringIO()) as log, result:
                        with deploy.restarting(ssm, "relay-1"):
                            install()
                    install.assert_called_once()
                    self.assertEqual(ssm.put_parameter.call_count, 1 if first else 2)
                    self.assertEqual(log.getvalue(), "Could not write the relay restart marker.\n")

    def test_restart_is_bounded_and_ends_even_on_failure(self):
        store = Store()
        def marker():
            return json.loads(store.items["/chord-account/dev/relay/restart"]["Value"])
        with patch("deploy.time.time", side_effect=[100, 160]), self.assertRaises(RuntimeError):
            with deploy.restarting(store, "relay-1"):
                self.assertEqual(marker(), dict(instance="relay-1", start=100, end=640))
                raise RuntimeError()
        self.assertEqual(marker()["end"], 160)

    @patch.dict(deploy.os.environ, GITHUB_EVENT_NAME="schedule")
    @patch("deploy.time.sleep")
    def test_reboot_waits_for_new_boot(self, sleep):
        old = Mock(side_effect=[None, b"before", b"yes", None])
        fresh = Mock(side_effect=[b"before", b"after"])
        connect = Mock(return_value=fresh)
        deploy.patch_system(old)
        self.assertIs(deploy.reboot(old, connect), fresh)
        self.assertEqual(connect.call_count, 2)
        sleep.assert_called_once()

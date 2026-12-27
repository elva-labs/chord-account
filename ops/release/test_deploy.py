import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import deploy
from test_material import Store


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
    def test_ssh_pins_only_the_control_plane_keys(self, run):
        api = Mock()
        details = dict(privateKey="hidden", certKey="temporary", username="ubuntu",
                       ipAddress="192.0.2.7", hostKeys=[])
        api.get_instance_access_details.return_value = {"accessDetails": details}
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuntimeError):
                deploy.ssh(api, "dev", Path(directory))
            run.assert_not_called()
            details["hostKeys"].append(dict(algorithm="ssh-ed25519", publicKey="pin"))
            deploy.ssh(api, "dev", Path(directory))
            self.assertIn("-oStrictHostKeyChecking=yes", run.call_args.args[0])
            self.assertNotIn("hidden", str(run.call_args.args))
            self.assertEqual((Path(directory) / "hosts").read_text(), "192.0.2.7 ssh-ed25519 pin\n")

    @patch.dict(deploy.os.environ, ACCOUNT_DOMAIN="example.invalid")
    @patch("deploy.Path.read_bytes", return_value=b"fixture")
    @patch("deploy.status")
    @patch("deploy.carrier")
    def test_new_machine_and_failed_carrier(self, carrier, status, files):
        remote = Mock()
        store = Store()
        output = {"RelayCheckUrl": "https://example.invalid"}
        deploy.release(remote, output, {}, store, False)
        self.assertEqual(carrier.call_count, 2)
        self.assertEqual(remote.call_args.args[0], "bash /etc/chord/installer prune")
        carrier.side_effect = ValueError("192.0.2.3 planted-secret")
        log = io.StringIO()
        with contextlib.redirect_stdout(log), self.assertRaises(ValueError):
            deploy.release(remote, output, {}, store, False)
        remote.assert_called_with("bash /etc/chord/installer rollback")
        self.assertNotIn("192.0.2.3", log.getvalue())
        self.assertNotIn("planted-secret", log.getvalue())

    @patch.dict(deploy.os.environ, GITHUB_EVENT_NAME="schedule")
    @patch("deploy.time.sleep")
    def test_reboot_waits_for_new_boot(self, sleep):
        old = Mock(side_effect=[None, b"before", b"yes", None])
        fresh = Mock(side_effect=[b"before", b"after"])
        connect = Mock(return_value=fresh)
        self.assertIs(deploy.maintenance(old, connect), fresh)
        self.assertEqual(connect.call_count, 2)
        sleep.assert_called_once()

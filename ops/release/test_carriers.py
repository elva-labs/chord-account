"""Both carriers must reach a CONNACK even when no real device may sign in."""
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

import deploy


class Carriers(unittest.TestCase):
    def test_release_and_probe_use_the_same_version_and_connect_settings(self):
        for enabled, required, version in (("false", "false", "0.0.0"),
                                           ("true", "false", "1.0.0"),
                                           ("true", "true", "2.3.4")):
            mqtt = Mock()
            modules = {name: Mock() for name in ("boto3", "paho", "paho.mqtt",
                       "paho.mqtt.packettypes", "paho.mqtt.properties")}
            modules["paho"].mqtt.client = mqtt
            modules["paho.mqtt.client"] = mqtt
            modules["paho.mqtt.properties"].Properties = mqtt.Properties
            with self.subTest(enabled=enabled, required=required), patch.dict(sys.modules, modules), \
                 patch.dict(os.environ, ACCOUNT_DOMAIN="example.invalid", RELAY_TICKETS=enabled,
                            REQUIRE_RELAY_TICKETS=required, MIN_RELAY_CHORD_VERSION=version), \
                 patch.object(sys, "path", [str(Path("ops").resolve()), *sys.path]), patch("time.sleep"):
                spec = importlib.util.spec_from_file_location("probe", Path("ops/relay-probe.py"))
                probe = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(probe)
                client = mqtt.Client.return_value
                client.loop_start.side_effect = lambda: client.on_connect(None, None, None, Mock(value=0x87), None)
                deploy.carriers()
                self.assertEqual([c.kwargs["transport"] for c in mqtt.Client.call_args_list],
                                 ["tcp", "websockets"])
                client.username_pw_set.assert_called_with(probe.VERSION, "invalid")
                self.assertEqual(mqtt.Properties.return_value.MaximumPacketSize, 245760)
                api = modules["boto3"].client.return_value
                outputs = [dict(OutputKey=k, OutputValue="fixture")
                           for k in ("AccountTable", "SigningKey", "RelayCommandParameter")]
                api.describe_stacks.return_value = dict(Stacks=[dict(Outputs=outputs)])
                for account, own in ((probe.OFF_ACCOUNT, False), (probe.ACCOUNT, True)):
                    selected = hashlib.sha256(account.encode()).hexdigest()
                    api.get_item.return_value = dict(Item=dict(destination={"S": "own"}, enrolment={"S": selected}))
                    with patch("urllib.request.urlopen", return_value=io.BytesIO(b'{"keys":[{"kid":"test"}]}')):
                        device = probe.Probe("example.invalid", "ChordAccount-dev")
                    self.assertEqual(device.own, own)
                password = "access" if enabled == "false" else "ticket"
                for ws in (False, True):
                    device.connect(probe.new_id(), password, websockets=ws)
                    client.username_pw_set.assert_called_with(probe.VERSION, password)
                self.assertEqual(client.will_set.call_count, 4)

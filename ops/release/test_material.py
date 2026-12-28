import json
import subprocess
import unittest
from unittest.mock import patch

import material


class Store:
    class exceptions:
        ParameterNotFound = KeyError

    def __init__(self):
        self.items = {}

    def get_parameter(self, Name, WithDecryption):
        return {"Parameter": self.items[Name]}

    def put_parameter(self, Name, Value, Type, Overwrite):
        assert Overwrite or Name not in self.items
        self.items[Name] = {"Value": Value, "Type": Type}


@patch.dict("os.environ", STAGE="dev")
class TestMaterial(unittest.TestCase):
    @patch("material.time.sleep")
    def test_overlap(self, sleep):
        store = Store()
        calls = []

        def install(check, commands):
            self.assertIn(check, material.read(store, "check").values())
            self.assertIn(material.read(store, "command")["current"], commands)
            calls.append((check, commands))

        material.provision(store, install)
        material.provision(store, install, True)
        (old, first), (new, both), (final, last) = calls
        self.assertEqual(len({old, new, *both}), 4)
        self.assertEqual(final, new)
        self.assertEqual(both, last + first)
        self.assertEqual(sleep.call_count, 2)
        for item in store.items.values():
            self.assertEqual(item["Type"], "SecureString")
            self.assertEqual(list(json.loads(item["Value"])), ["current"])

    def test_export(self):
        class ACM:
            def export_certificate(self, CertificateArn, Passphrase):
                encrypted = subprocess.run(
                    ["openssl", "genpkey", "-algorithm", "ed25519", "-aes-256-cbc",
                     "-pass", "stdin"], input=Passphrase + b"\n",
                    check=True, capture_output=True)
                return dict(PrivateKey=encrypted.stdout.decode(), Certificate="leaf",
                            CertificateChain="issuer")
        result = material.certificate(ACM(), "test")
        self.assertTrue(result["key"].startswith(b"-----BEGIN PRIVATE KEY-----"))
        self.assertEqual(result["cert"], b"leaf\nissuer")

    @patch("material.time.sleep")
    def test_ticket_only_waits_for_explicit_rotation(self, sleep):
        import base64

        store = Store()
        material.ticket(store)
        old = material.read(store, "ticket")["current"]
        self.assertEqual(len(base64.b64decode(old, validate=True)), 32)
        material.ticket(store)
        sleep.assert_not_called()
        overlaps = []
        sleep.side_effect = lambda seconds: overlaps.append((seconds, material.read(store, "ticket")))
        material.ticket(store, True)
        new = material.read(store, "ticket")["current"]
        self.assertNotEqual(old, new)
        self.assertEqual(overlaps, [(900, dict(current=old, previous=new)),
                                    (1800, dict(current=new, previous=old))])
        self.assertEqual(material.read(store, "ticket"), {"current": new})

    @patch("material.time.sleep")
    def test_replace_now_discards_both_keys_without_waiting(self, sleep):
        store = Store()
        material.put(store, "ticket", "compromised", "also compromised")
        material.replace_ticket(store)
        keys = material.read(store, "ticket")
        self.assertEqual(list(keys), ["current"])
        self.assertEqual(len(material.base64.b64decode(keys["current"], validate=True)), 32)
        sleep.assert_not_called()

    @patch("material.time.sleep")
    def test_interrupted_rotation_explains_next_step(self, sleep):
        store = Store()
        material.put(store, "ticket", "one", "two")
        with self.assertRaisesRegex(SystemExit, "Request rotation again"):
            material.ticket(store, True)
        sleep.assert_called_once_with(1800)
        self.assertEqual(material.read(store, "ticket"), {"current":"one"})

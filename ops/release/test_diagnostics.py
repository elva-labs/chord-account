import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path("build").resolve()))
from cdk import diagnostic


class Diagnostics(unittest.TestCase):
    def test_only_safe_reasons(self):
        self.assertEqual(diagnostic("System.InvalidOperationException: Check failed: the probe runs every minute."),
                         "Check failed: the probe runs every minute.")
        self.assertEqual(diagnostic("CREATE_FAILED | AWS::Lambda::Function | private-name | quota exceeded 123456789012"),
                         "AWS::Lambda::Function service quota exceeded")
        for label in ("WatchWriter1234ABCD", "Watch/Writer (WatchWriter1234ABCD)"):
            self.assertEqual(diagnostic(f"CREATE_FAILED | AWS::Lambda::Function | {label} | quota exceeded"),
                             "AWS::Lambda::Function WatchWriter1234ABCD service quota exceeded")
        self.assertIsNone(diagnostic("Stack.Output = private-value"))
        for value in ("person@example.invalid", "https://private.invalid/", "123456789012", "opaque_value_123456789"):
            self.assertNotIn(value, diagnostic("System.InvalidOperationException: invalid " + value))

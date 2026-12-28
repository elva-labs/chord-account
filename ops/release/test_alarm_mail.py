import contextlib
import json
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path("ops").resolve()))
import alarm_mail
import deploy


@patch.dict("os.environ", STAGE="dev")
class AlarmMail(unittest.TestCase):
    def run_check(self, counts, strict=False, fail=False):
        topics = [f"arn:aws:sns:eu-north-1:123456789012:private{i}" for i in range(len(counts))]
        requested = []
        address = "private@example.invalid"

        def aws(region, service, operation, **args):
            self.assertEqual(region, "eu-north-1")
            if operation == "describe-stacks":
                self.assertEqual(args["StackName"], "ChordAccount-dev")
                output = dict(OutputKey="AlarmTopics", OutputValue=",".join(topics))
                return {"Stacks": [{"Outputs": [output]}]}
            topic = args["TopicArn"]
            if operation == "get-topic-attributes":
                return {"Attributes": {"SubscriptionsConfirmed": str(counts[topics.index(topic)]),
                                       "SubscriptionsPending": str(int(topic == topics[0]))}}
            self.assertEqual(operation, "subscribe")
            self.assertEqual(args, dict(TopicArn=topic, Protocol="email", Endpoint=address))
            requested.append(topics.index(topic))
            if fail:
                raise RuntimeError(address + topic)

        log = io.StringIO()
        with patch.object(alarm_mail, "aws", aws), contextlib.redirect_stdout(log):
            result = alarm_mail.check("dev", address, strict)
        for private in (address, "arn:", "123456789012"):
            self.assertNotIn(private, log.getvalue())
        return result, requested, log.getvalue()

    def test_private_cli_input_is_removed_on_failure(self):
        def fail(command, **options):
            nonlocal request
            self.assertNotIn("private@example.invalid", " ".join(command))
            self.assertTrue(options["capture_output"])
            request = Path(command[-1].removeprefix("file://"))
            self.assertEqual(request.stat().st_mode & 0o077, 0)
            self.assertEqual(json.loads(request.read_text())["Endpoint"], "private@example.invalid")
            raise RuntimeError()

        request = None
        with patch("alarm_mail.subprocess.run", fail), self.assertRaises(RuntimeError):
            alarm_mail.aws("eu-north-1", "sns", "subscribe", Endpoint="private@example.invalid")
        self.assertFalse(request.exists())

    def test_confirmed(self):
        self.assertEqual(self.run_check([1, 2, 1], True), (0, [], ""))

    def test_pending_and_missing(self):
        for strict in (False, True):
            result, requested, log = self.run_check([0, 1, 0], strict)
            self.assertEqual(requested, [0, 2])
            self.assertEqual(result, int(strict))
            self.assertIn("::warning::dev has 2", log)

    def test_sns_failure_does_not_skip_other_topics(self):
        result, requested, log = self.run_check([0, 1, 0], True, True)
        self.assertEqual((result, requested), (1, [0, 2]))
        self.assertIn("could not check or renew 2", log)

    @patch.dict(os.environ, GITHUB_ACTIONS="true", AWS_REGION="eu-north-1")
    def test_only_a_missing_confirmation_sets_the_release_output(self):
        sdk = Mock()
        sdk.describe_stacks.return_value = {"Stacks": [{"Outputs": [
            dict(OutputKey="RelayInstance", OutputValue="server"),
            dict(OutputKey="RelayAlarmTopic", OutputValue="topic")]}]}
        for count in ("0", "1"):
            sdk.get_topic_attributes.return_value = {"Attributes": {"SubscriptionsConfirmed": count}}
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "output"
                output.touch()
                with patch.dict(sys.modules, {"boto3": Mock(client=Mock(return_value=sdk))}), \
                     patch.dict(os.environ, GITHUB_OUTPUT=str(output)), contextlib.redirect_stdout(io.StringIO()):
                    deploy.main("subscription")
                self.assertEqual(output.read_text(), "unconfirmed=true\n" if count == "0" else "")

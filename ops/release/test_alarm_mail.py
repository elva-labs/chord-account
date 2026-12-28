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
from mail import forward


@patch.dict("os.environ", STAGE="dev")
class AlarmMail(unittest.TestCase):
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

    @patch.dict(os.environ, AWS_ACCOUNT_ID="owner")
    @patch.object(alarm_mail, "outputs")
    @patch.object(alarm_mail, "aws")
    def test_five_exact_endpoints_and_one_test(self, aws, outputs):
        topics = [f"arn:aws:sns:{region}:owner:input{i}" for i, region in enumerate(
            ["eu-north-1"] * 3 + ["us-east-1"] * 2)]
        outputs.return_value = {"AlarmTopics": ",".join(topics[:3]), "BudgetInputs": ",".join(topics[3:])}
        worker = "arn:aws:lambda:us-east-1:owner:function:chord-account-forward-dev"
        def reply(region, service, op, TopicArn=None, **kwargs):
            if op == "get-policy":
                return {"Policy": json.dumps({"Statement": [dict(
                    Effect="Allow", Action="lambda:InvokeFunction", Principal={"Service": "sns.amazonaws.com"},
                    Condition={"ArnLike": {"AWS:SourceArn": topic}}) for topic in topics]})}
            self.assertEqual(region, TopicArn.split(":")[3])
            if op == "publish":
                self.assertEqual((TopicArn, kwargs), (topics[2], {"Message": "CHORD_ALARM_MAIL_TEST"}))
                return
            self.assertEqual(op, "list-subscriptions-by-topic")
            return {"Subscriptions": [dict(Protocol="lambda", Endpoint=worker,
                                           SubscriptionArn=TopicArn + ":sub")]}
        aws.side_effect = reply
        alarm_mail.check("dev", "test")
        self.assertEqual(aws.call_count, 7)
        worker = "other"
        with self.assertRaises(SystemExit):
            alarm_mail.check("dev", "check")

    @patch.dict(os.environ, ALARM_EMAIL="address", DEV_ACCOUNT_ID="1"*12,
                ALARM_TOPIC_ARN="arn:aws:sns:us-east-1:owner:central")
    @patch.object(alarm_mail, "outputs")
    @patch.object(alarm_mail, "aws")
    def test_only_manual_renewal_requests_confirmation(self, aws, outputs):
        topic = os.environ["ALARM_TOPIC_ARN"]
        outputs.return_value = {"CentralTopic": topic}
        aws.return_value = {"Subscriptions": [dict(Protocol="email", Endpoint="address",
                                                   SubscriptionArn="PendingConfirmation")]}
        with self.assertRaises(SystemExit):
            alarm_mail.central("central")
        self.assertEqual(aws.call_count, 1)
        with contextlib.redirect_stdout(io.StringIO()):
            alarm_mail.central("renew")
        aws.assert_called_with("us-east-1", "sns", "subscribe", TopicArn=topic,
                               Protocol="email", Endpoint="address")

    def test_dev_grant_requires_named_role_and_tls(self):
        conditions = {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::dev:role/chord-account-forward-dev"},
                      "Bool": {"aws:SecureTransport": "true"}}
        statement = dict(Effect="Allow", Principal={"AWS": "arn:aws:iam::dev:root"},
                         Action="sns:Publish", Resource="central", Condition=conditions)
        self.assertTrue(alarm_mail.dev_grant(statement, "central", "dev"))
        self.assertFalse(alarm_mail.dev_grant(statement, "other", "dev"))
        for key in conditions:
            bad = dict(statement, Condition={k: v for k, v in conditions.items() if k != key})
            self.assertFalse(alarm_mail.dev_grant(bad, "central", "dev"))

    @patch.dict(os.environ, GITHUB_RUN_ID="current")
    @patch.object(alarm_mail, "aws")
    @patch("alarm_mail.subprocess.run")
    def test_independent_watch_catches_a_recovered_alarm_after_a_delay(self, run, aws):
        run.side_effect = [Mock(stdout=b'{"workflow_runs":[{"run_started_at":"previous"}]}'),
                           Mock(stdout=b'{"run_started_at":"now"}')]
        aws.return_value = {"AlarmHistoryItems": [
            {"HistoryData": json.dumps({"newState": {"stateValue": state}})} for state in ("OK", "ALARM")]}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            with patch.dict(os.environ, GITHUB_OUTPUT=str(output)):
                alarm_mail.trouble()
            self.assertEqual(output.read_text(), "report=true\n")
        self.assertEqual(aws.call_args.kwargs["StartDate"], "previous")
        self.assertEqual(aws.call_args.kwargs["EndDate"], "now")

    @patch.dict(os.environ, GITHUB_ACTIONS="true", AWS_REGION="eu-north-1")
    def test_only_a_missing_confirmation_sets_the_release_output(self):
        sdk = Mock()
        sdk.describe_stacks.return_value = {"Stacks": [{"Outputs": [
            dict(OutputKey="RelayInstance", OutputValue="server"),
            dict(OutputKey="MailForwarder", OutputValue="worker"),
            dict(OutputKey="RelayAlarmTopic", OutputValue="topic")]}]}
        for count in ("0", "1"):
            sdk.list_subscriptions_by_topic.return_value = {"Subscriptions": [
                dict(Protocol="lambda", Endpoint="worker", SubscriptionArn="arn:sub")] * int(count)}
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "output"
                output.touch()
                with patch.dict(sys.modules, {"boto3": Mock(client=Mock(return_value=sdk))}), \
                     patch.dict(os.environ, GITHUB_OUTPUT=str(output), CENTRAL_CHECK="success"), contextlib.redirect_stdout(io.StringIO()):
                    deploy.main("subscription")
                self.assertEqual(output.read_text(), "unconfirmed=true\n" if count == "0" else "")


@patch.dict(os.environ, STAGE="prod", TABLE="windows", CENTRAL="target")
class Forward(unittest.TestCase):
    def record(self, message, source="RelayAlarms"):
        return dict(TopicArn="topic:" + source, MessageId="id", Timestamp="2026-01-01T10:00:00Z",
                    Message=message if isinstance(message, str) else json.dumps(message))

    def test_moves_and_notices_bypass_cooldown(self):
        db, sns = Mock(), Mock()
        for kind in ("iot", "own", "daily", "warning"):
            record = self.record(dict(move=kind, detail="health"))
            forward.deliver(record, db, sns, 1)
            forward.deliver(record, db, sns, 2)
        self.assertEqual(sns.publish.call_count, 8)
        self.assertEqual(sns.publish.call_args_list[0].kwargs["Subject"], "[production] Relay: failed over to IoT Core")
        db.update_item.assert_not_called()

    def test_no_message_headers_or_links(self):
        text = "Watch\r\nBcc: other@invalid https://host.invalid www.example.invalid"
        for message in (text, dict(AlarmName=text, NewStateValue="ALARM", NewStateReason=text),
                        dict(move="iot", detail=text)):
            title, body, _ = forward.render(self.record(message))
            self.assertNotIn("Watch", title)
            self.assertIn("Watch", body)
            for unsafe in ("Bcc:", "@", "://", ".invalid", "\r"):
                self.assertNotIn(unsafe, body)
        self.assertIn("forecast", forward.render(self.record("forecast", "NotificationBudgetTopic"))[0])
        self.assertIn("TEST", forward.render(self.record("CHORD_ALARM_MAIL_TEST"))[0])

    def test_alarm_window_does_not_swallow_retries_or_recovery(self):
        db, sns = Mock(), Mock()
        db.exceptions.ConditionalCheckFailedException = ValueError
        db.update_item.side_effect = [None, None, None, ValueError(), None, None]
        sns.publish.side_effect = [RuntimeError(), None, None]
        record = self.record(dict(AlarmName="Check", NewStateValue="ALARM"))
        with self.assertRaises(RuntimeError):
            forward.deliver(record, db, sns, 1)
        forward.deliver(record, db, sns, 2)
        forward.deliver(self.record(dict(AlarmName="CheckErrors", NewStateValue="ALARM")), db, sns, 3)
        forward.deliver(self.record(dict(AlarmName="Check", NewStateValue="OK")), db, sns, 4)
        self.assertEqual(sns.publish.call_count, 3)
        self.assertIn("recovered", sns.publish.call_args.kwargs["Subject"])

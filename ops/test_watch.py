import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).parent / "watch"))
with patch.dict(sys.modules, {"boto3": Mock(), "botocore": Mock(), "botocore.config": Mock()}):
    import handlers
from policy import decide, drain, message, observe, warnings


class Clock:
    def __init__(self):
        self.now = 86400
        self.state = dict(destination="own", revision=3, sequence=0)

    def sleep(self, seconds):
        self.now += seconds

    def tick(self, *answers, race=False):
        original = self.state.copy()
        attempt = iter(answers or [""])
        failed, clean = observe(lambda: next(attempt), self.sleep, lambda: self.now)
        result = decide(original, self.now, failed, clean)
        if race:
            self.state["revision"] += 1
        if original["revision"] == self.state["revision"]:
            self.state = result
        self.now += 60

    def outage(self, **kwargs):
        self.tick("TLS", "TLS", "TLS", **kwargs)

    def minutes(self, count):
        for _ in range(count):
            self.tick()


class Probe(unittest.TestCase):
    def test_manual_hold_even_before_first_move(self):
        for destination, revision in (("own", 3), ("iot", 0)):
            c = Clock()
            c.state.update(destination=destination, revision=revision)
            c.state = decide(c.state, c.now, "", False, "iot")
            c.minutes(1500)
            self.assertEqual(c.state["destination"], "iot")
            self.assertEqual(decide(c.state, c.now, "", True, "own")["destination"], "own")

    def test_one_mail_and_warning_reset(self):
        c = Clock()
        c.outage()
        samples = dict(InstanceDown=1, MemoryLimit=1, TransferPercent=52, CertificateDays=29)
        warnings(c.state, c.now, samples, True)
        warnings(c.state, c.now, samples, False)
        warnings(c.state, c.now, dict(InstanceDown=1, MemoryLimit=1), False)
        self.assertEqual(len(c.state["mail"]), 1)
        warnings(c.state, c.now, dict(InstanceDown=0), False)
        warnings(c.state, c.now, dict(samples, TransferPercent=80), False)
        self.assertEqual(len(c.state["mail"]), 2)
        self.assertIn("80%", c.state["mail"][1][2])
        self.assertNotIn("50%", c.state["mail"][1][2])

    def test_move(self):
        c = Clock()
        c.tick("DNS", "")
        self.assertEqual(c.state["revision"], 3)
        c.outage()
        self.assertEqual(c.state["destination"], "iot")
        self.assertEqual(c.state["revision"], 4)
        self.assertEqual(c.state["since"], 86490)
        text = message("dev", c.state["mail"][0], None)
        for word in ("dev", "TLS", "charges per message", "00:01:30"):
            self.assertIn(word, text)

    def test_return_and_second_outage(self):
        c = Clock()
        c.outage()
        c.minutes(28)
        c.tick("timeout", "")
        c.minutes(28)
        c.sleep(60)
        c.minutes(30)
        self.assertEqual(c.state["destination"], "iot")
        c.tick()
        self.assertTrue(c.state["drain"])
        self.assertEqual(c.state["destination"], "own")
        c.outage()
        c.minutes(40)
        self.assertEqual(c.state["destination"], "iot")
        c.now = 2 * 86400
        c.minutes(31)
        self.assertEqual(c.state["destination"], "own")
        self.assertEqual(c.state["revision"], 7)

    def test_manual_return_before_second_outage(self):
        c = Clock()
        c.outage()
        c.state = decide(c.state, c.now, "", True, "own")
        self.assertTrue(c.state["drain"])
        c.outage()
        c.minutes(40)
        self.assertEqual(c.state["destination"], "iot")

    def test_race_and_absence(self):
        c = Clock()
        c.outage(race=True)
        self.assertEqual(c.state["destination"], "own")
        c.state = dict(destination="iot", revision=0, sequence=0)
        c.minutes(120)
        self.assertEqual(c.state["revision"], 0)

    def test_refused_mail_survives_daily_and_return(self):
        c = Clock()
        c.outage()
        c.sleep(86400)
        c.minutes(31)
        self.assertEqual([entry[0] for entry in c.state["mail"]], ["iot", "daily", "own"])

    def test_alternating_warnings_are_limited(self):
        state = {}
        for minute in range(60):
            warnings(state, minute * 60, dict(InstanceDown=minute % 2, MemoryLimit=minute % 2,
                                              TelemetryFailed=minute % 2), False)
        self.assertEqual(len(state["mail"]), 1)
        warnings(state, 3600, dict(InstanceDown=0), False)
        warnings(state, 3660, dict(InstanceDown=1), False)
        self.assertEqual(len(state["mail"]), 2)

    def test_two_passes_and_revision_stop(self):
        c = Clock()
        events = []
        pages = lambda: iter([[1, 2], [3]])
        drain(4, lambda: 4, pages, events.append, c.sleep)
        self.assertEqual(events, [1, 2, 3] * 2)
        self.assertGreater(c.now, 86410.12)
        events.clear()
        drain(4, lambda: 4 + len(events), pages, events.append, c.sleep)
        self.assertEqual(events, [1])


class SwitchReader(unittest.TestCase):
    @patch.dict(handlers.ENV, TABLE="table")
    def test_oversized_revision_does_not_seed_repair(self):
        db = Mock()
        db.get_item.return_value = {"Item": {"destination":{"S":"own"}, "revision":{"N":str(2**65)}}}
        state = handlers.read(db)
        self.assertEqual((state["destination"], state["revision"]), ("invalid", 0))
        self.assertIn(str(2**65), state["repair"])

    @patch.dict(handlers.ENV, TABLE="table")
    def test_bad_field_is_compared_without_logging_or_losing_its_type(self):
        db = Mock()
        item = {"destination": {"B": b"invalid"}, "revision": {"N": "8"}}
        db.get_item.return_value = {"Item": item}
        state = handlers.read(db)
        self.assertEqual(state["destination"], "invalid")
        self.assertEqual(state["revision"], 8)
        self.assertEqual(json.loads(state["repair"], object_hook=handlers.restore), item)


class Monitor(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.api = {"dynamodb": Mock(), "lambda": Mock(), "sns": Mock()}
        self.api["sns"].get_topic_attributes.return_value = {"Attributes": {"SubscriptionsConfirmed": "1"}}
        for substitute in [
            patch.dict(handlers.ENV, STAGE="dev", HOST="example.invalid", WRITER="write",
                       TOPIC="alarms", DRAIN="drain", TABLE="table"),
            patch.object(handlers, "client", side_effect=self.api.get),
            patch.object(handlers, "read", return_value=self.clock.state),
            patch.object(handlers, "telemetry", return_value=False),
            patch.object(handlers, "health", return_value="DNS"),
            patch.object(handlers.time, "time", side_effect=lambda: self.clock.now),
            patch.object(handlers.time, "sleep", side_effect=self.clock.sleep),
        ]:
            substitute.start()
            self.addCleanup(substitute.stop)

    def test_compare_failure_does_not_send_or_drain(self):
        executor = self.api["lambda"]
        executor.invoke.return_value = {"Payload": io.BytesIO(b"false")}
        self.assertFalse(handlers.run({}, {}))
        self.api["sns"].publish.assert_not_called()
        executor.invoke.assert_called_once()
        write = json.loads(executor.invoke.call_args.kwargs["Payload"])
        self.assertEqual(write["revision"], 3)
        self.assertEqual(write["state"]["revision"], 4)
        self.assertEqual(write["state"]["destination"], "iot")
        handlers.writer(write, None)
        update = self.api["dynamodb"].update_item.call_args.kwargs
        self.assertEqual(update["Key"], {"pk":{"S":"RELAY"}, "sk":{"S":"SWITCH"}})
        self.assertIn("#rev = :old", update["ConditionExpression"])
        self.assertEqual(update["ExpressionAttributeValues"][":old"], {"N":"3"})

    def test_publish_refused_then_retried_from_saved_switch(self):
        executor = self.api["lambda"]
        saved = []

        def write(FunctionName, Payload):
            saved.append(json.loads(Payload)["state"])
            return {"Payload": io.BytesIO(b"true")}

        executor.invoke.side_effect = write
        sns = self.api["sns"]
        sns.publish.side_effect = [RuntimeError(), None]
        metrics = {}
        self.assertTrue(handlers.run({}, metrics))
        self.assertEqual(metrics["MailPending"], 1)
        self.clock.sleep(60)
        self.clock.state.update(saved[0])
        self.assertTrue(handlers.run({}, metrics))
        self.assertEqual(sns.publish.call_count, 1)
        self.clock.sleep(840)
        self.assertTrue(handlers.run({}, {}))
        self.assertEqual(sns.publish.call_count, 2)
        self.assertEqual(sns.publish.call_args_list[0], sns.publish.call_args_list[1])
        self.assertEqual(saved[-1]["mail"], [])

    def test_failed_acknowledgement_does_not_resend_each_minute(self):
        executor = self.api["lambda"]
        executor.invoke.side_effect = [{"Payload": io.BytesIO(b"true")}, RuntimeError()]
        with self.assertRaises(RuntimeError):
            handlers.run({}, {})
        self.clock.state.update(json.loads(executor.invoke.call_args_list[0].kwargs["Payload"])["state"])
        handlers.health.return_value = ""
        executor.invoke.side_effect = RuntimeError()
        for _ in range(14):
            self.clock.sleep(60)
            with self.assertRaises(RuntimeError):
                handlers.run({}, {})
        self.api["sns"].publish.assert_called_once()

    def test_unconfirmed_mail_stays_queued_and_prevents_return(self):
        sns = self.api["sns"]
        sns.get_topic_attributes.return_value["Attributes"]["SubscriptionsConfirmed"] = "0"
        self.api["lambda"].invoke.side_effect = lambda **kw: {"Payload": io.BytesIO(b"true")}
        samples = {}
        handlers.run({}, samples)
        self.assertEqual(samples["MailPending"], 1)
        sns.publish.assert_not_called()
        handlers.health.return_value = ""
        self.assertFalse(handlers.run(dict(destination="own", revision=3), {}))

    def test_manual_iot_succeeds_while_subscription_is_pending(self):
        sns = self.api["sns"]
        sns.get_topic_attributes.return_value["Attributes"]["SubscriptionsConfirmed"] = "0"
        executor = self.api["lambda"]
        executor.invoke.side_effect = lambda **kw: {"Payload": io.BytesIO(b"true")}
        self.assertTrue(handlers.monitor(dict(destination="iot", revision=3), None))
        saved = json.loads(executor.invoke.call_args.kwargs["Payload"])["state"]
        self.assertEqual(saved["mail"][0][0], "iot")
        sns.publish.assert_not_called()

    def test_missing_after_service_and_repair(self):
        self.clock.state.update(destination="iot", revision=0)
        handlers.health.return_value = ""
        executor = self.api["lambda"]
        executor.invoke.side_effect = lambda **kw: {"Payload": io.BytesIO(b"true")}
        with patch.object(handlers, "served", return_value=True):
            handlers.run({}, {})
        self.assertIn("switch missing", self.api["sns"].publish.call_args.kwargs["Message"])
        self.clock.state.update(destination="invalid", revision=8, repair=json.dumps({"revision":{"N":"8"}}))
        handlers.run(dict(destination="iot", revision=8), {})
        write = json.loads(executor.invoke.call_args_list[-2].kwargs["Payload"])
        self.assertGreater(write["state"]["revision"], 8)
        handlers.writer(write, None)
        update = self.api["dynamodb"].update_item.call_args.kwargs
        self.assertIn("#wasrevision = :wasrevision", update["ConditionExpression"])

    def test_failed_write_metric(self):
        self.api["lambda"].invoke.side_effect = RuntimeError()
        metrics = {}
        with self.assertRaises(RuntimeError):
            handlers.run({}, metrics)
        self.assertEqual(metrics["WriteFailed"], 1)
        self.api["sns"].publish.assert_not_called()

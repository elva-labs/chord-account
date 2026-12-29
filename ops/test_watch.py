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

    def test_warns_before_the_server_is_full(self):
        c = Clock()
        quiet = dict(InstanceDown=0)
        warnings(c.state, c.now, dict(quiet, Filling=0, ProcessorPercent=6.9), False)
        self.assertNotIn("mail", c.state)
        warnings(c.state, c.now, dict(quiet, Filling=1, ProcessorPercent=7), False)
        # A minute without either reading neither clears nor repeats them.
        warnings(c.state, c.now + 60, quiet, False)
        warnings(c.state, c.now + 7200, dict(quiet, Filling=1, ProcessorPercent=7), False)
        self.assertEqual(len(c.state["mail"]), 1)
        self.assertIn("70% of the server's 2,000 connections", c.state["mail"][0][2])
        self.assertIn("processor load", c.state["mail"][0][2])

    def test_health_reads_how_full_the_server_is(self):
        for status, header, expected in ((200, None, 0), (200, "1", 1), (503, None, None)):
            conn = Mock()
            conn.sock.getpeercert.return_value = {"notAfter": ""}
            conn.getresponse.return_value = Mock(status=status, getheader=Mock(return_value=header))
            with patch.object(handlers.http.client, "HTTPSConnection", return_value=conn), \
                 patch.object(handlers.ssl, "cert_time_to_seconds", return_value=handlers.time.time() + 86400):
                metrics = {}
                handlers.health("host", metrics)
            self.assertEqual(metrics.get("Filling"), expected)

    def test_status_samples_keep_only_failed_minutes(self):
        from datetime import datetime, timezone
        api = Mock()
        api.get_instance_state.return_value = {"state": {"name": "running"}}
        points = [dict(timestamp=datetime.fromtimestamp(t, timezone.utc), maximum=value)
                  for t, value in [(86400, 1), (86460, 0), (86520, 1)]]
        api.get_instance_metric_data.return_value = {"metricData": points}
        with patch.object(handlers, "client", return_value=api), patch.dict(handlers.ENV, INSTANCE="i"), \
             patch.object(handlers, "datetime") as clock:
            clock.now.return_value = datetime.fromtimestamp(86580, timezone.utc)
            metrics = {}
            handlers.telemetry(metrics, {})
        self.assertEqual(api.get_instance_metric_data.call_args.kwargs["metricName"], "StatusCheckFailed")
        self.assertEqual(metrics["FailedMinutes"], [86400, 86520])

    def test_processor_load_needs_most_of_an_hour(self):
        from datetime import datetime, timezone
        for count, expected in ((12, 8), (9, None)):
            api = Mock()
            api.get_instance_state.return_value = {"state": {"name": "running"}}
            api.get_instance_metric_data.side_effect = lambda **a: {"metricData": {
                "CPUUtilization": [{"average": 8}] * count}.get(a["metricName"], [])}
            with patch.object(handlers, "client", return_value=api), patch.dict(handlers.ENV, INSTANCE="i"), \
                 patch.object(handlers, "datetime") as clock:
                clock.now.return_value = datetime(2026, 12, 28, 12, 5, tzinfo=timezone.utc)
                metrics = {}
                handlers.telemetry(metrics, {})
            self.assertEqual(metrics.get("ProcessorPercent"), expected)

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

    def test_recurring_warning_waits_for_the_hour_and_only_reports_what_is_still_wrong(self):
        state = {}
        both = dict(InstanceDown=1, MemoryLimit=1)
        down = dict(InstanceDown=1)
        warnings(state, 0, both, False)
        warnings(state, 60, dict(InstanceDown=0), False)
        warnings(state, 120, both, False)
        warnings(state, 3599, down, False)
        self.assertEqual(len(state["mail"]), 1)
        warnings(state, 3600, down, False)
        warnings(state, 7200, down, False)
        self.assertEqual(state["mail"][1:], [["warning", 3600, "instance or public health check down"]])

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
        self.api["sns"].list_subscriptions_by_topic.return_value = {"Subscriptions": [
            dict(Protocol="lambda", Endpoint="worker", SubscriptionArn="arn:confirmed"),
            dict(Protocol="email", Endpoint="address", SubscriptionArn="arn:confirmed")]}
        for substitute in [
            patch.dict(handlers.ENV, STAGE="dev", HOST="example.invalid", WRITER="write",
                       INSTANCE="relay-1", RESTART="restart",
                       TOPIC="alarms", CENTRAL="central", FORWARDER="worker", DRAIN="drain", TABLE="table"),
            patch.object(handlers, "client", side_effect=lambda name, **opts: self.api.get(name)),
            patch.object(handlers, "read", return_value=self.clock.state),
            patch.object(handlers, "telemetry", return_value=False),
            patch.object(handlers, "health", return_value="DNS"),
            patch.object(handlers.time, "time", side_effect=lambda: self.clock.now),
            patch.object(handlers.time, "sleep", side_effect=self.clock.sleep),
        ]:
            substitute.start()
            self.addCleanup(substitute.stop)

    def test_healthy_dev_switch_without_enrolment_needs_no_write(self):
        handlers.health.return_value = ""
        for _ in range(2):
            self.assertTrue(handlers.run({}, {}))
            self.clock.sleep(60)
        self.api["lambda"].invoke.assert_not_called()

    def restart(self):
        self.api["lambda"].invoke.side_effect = lambda **kw: {"Payload": io.BytesIO(b"true")}
        self.api["ssm"] = Mock()
        lookup = self.api["ssm"].get_parameter
        lookup.return_value = {"Parameter": {"Value": json.dumps(
            dict(instance="relay-1", start=86405, end=86490))}}
        return lookup

    def test_restart_on_iot_does_not_consume_the_down_warning(self):
        self.clock.state.update(destination="iot")
        lookup = self.restart()
        handlers.run({}, {})
        lookup.assert_called_once_with(Name="restart")
        self.api["lambda"].invoke.assert_not_called()
        self.api["sns"].publish.assert_not_called()
        self.clock.sleep(100)
        handlers.run({}, {})
        self.api["sns"].publish.assert_called_once()
        self.assertIn("public health check down", self.api["sns"].publish.call_args.kwargs["Message"])

    def test_failed_status_minute_warns_even_when_public_health_passes(self):
        self.clock.state.update(destination="iot")
        self.clock.now = 86600
        self.restart()
        handlers.health.return_value = ""
        handlers.telemetry.side_effect = lambda samples, state: samples.update(FailedMinutes=[86520])
        handlers.run({}, {})
        self.api["sns"].publish.assert_called_once()
        warning = json.loads(self.api["sns"].publish.call_args.kwargs["Message"])
        self.assertEqual(warning["move"], "warning")
        self.assertIn("instance or public health check down", warning["detail"])

    def test_restart_ignores_only_its_own_status_samples(self):
        lookup = self.restart()
        self.assertTrue(handlers.planned_restart(dict(InstanceDown=0, FailedMinutes=[86400, 86460]), 86600))
        self.assertFalse(handlers.planned_restart(dict(InstanceDown=0, FailedMinutes=[86460, 86520]), 86600))
        self.assertFalse(handlers.planned_restart(dict(InstanceDown=1, FailedMinutes=[86460]), 86600))
        with patch.dict(handlers.ENV, INSTANCE="relay-2"):
            self.assertFalse(handlers.planned_restart(dict(InstanceDown=1), 86430))
        lookup.return_value = {"Parameter": {"Value": json.dumps(
            dict(instance="relay-1", start=86405, end=87405))}}
        self.assertFalse(handlers.planned_restart(dict(InstanceDown=1), 86430))

    def test_restart_never_delays_failover_or_hides_other_warnings(self):
        lookup = self.restart()
        handlers.run({}, {})
        lookup.assert_not_called()
        sns = self.api["sns"]
        self.assertEqual(json.loads(sns.publish.call_args.kwargs["Message"])["move"], "iot")
        self.clock.state.update(destination="iot")
        handlers.telemetry.side_effect = RuntimeError()
        handlers.run({}, {})
        self.assertIn("telemetry unavailable", sns.publish.call_args.kwargs["Message"])
        self.assertNotIn("health check down", sns.publish.call_args.kwargs["Message"])
        lookup.side_effect = RuntimeError()
        handlers.run({}, {})
        self.assertIn("health check down", sns.publish.call_args.kwargs["Message"])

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

    def test_production_needs_email_and_the_exact_local_forwarder(self):
        api = Mock()
        def responses(TopicArn):
            return {"Subscriptions": [dict(Protocol="lambda", Endpoint="worker", SubscriptionArn="arn:sub"),
                                     dict(Protocol="email", Endpoint="address", SubscriptionArn=status)]}
        api.list_subscriptions_by_topic.side_effect = responses
        with patch.dict(handlers.ENV, STAGE="prod", CENTRAL="central"), patch.object(handlers, "client", return_value=api):
            status = "PendingConfirmation"
            self.assertFalse(handlers.confirmed())
            status = "arn:confirmed"
            self.assertTrue(handlers.confirmed())
            with patch.dict(handlers.ENV, FORWARDER="other"):
                self.assertFalse(handlers.confirmed())

    def test_failover_publishes_even_when_subscription_lookup_fails(self):
        sns = self.api["sns"]
        sns.list_subscriptions_by_topic.side_effect = RuntimeError()
        self.api["lambda"].invoke.side_effect = lambda **kw: {"Payload": io.BytesIO(b"true")}
        with patch.object(handlers, "confirmed", side_effect=RuntimeError()) as check:
            self.assertTrue(handlers.run({}, {}))
            check.assert_not_called()
        sns.publish.assert_called_once()
        self.assertEqual(json.loads(sns.publish.call_args.kwargs["Message"])["move"], "iot")

    def test_unconfirmed_mail_stays_queued_and_prevents_return(self):
        sns = self.api["sns"]
        sns.list_subscriptions_by_topic.return_value = {"Subscriptions": []}
        self.api["lambda"].invoke.side_effect = lambda **kw: {"Payload": io.BytesIO(b"true")}
        samples = {}
        handlers.run({}, samples)
        self.assertEqual(samples["MailPending"], 1)
        sns.publish.assert_not_called()
        handlers.health.return_value = ""
        self.assertFalse(handlers.run(dict(destination="own", revision=3, enrolment="*"), {}))

    def test_manual_iot_succeeds_while_subscription_is_pending(self):
        sns = self.api["sns"]
        sns.list_subscriptions_by_topic.return_value = {"Subscriptions": []}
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


@patch.dict(handlers.ENV, STAGE="prod", TABLE="table", SERVED="marker", REQUIRE_TICKETS="true",
            MIN_VERSION="1.0.0", FIRST_TICKET_VERSION="1.0.0")
class Production(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        clients = patch.object(handlers, "client", return_value=self.api)
        clients.start()
        self.addCleanup(clients.stop)

    def write(self, **changes):
        state = dict(destination="own", revision=8, sequence=2, enrolment="a"*64)
        state.update(changes)
        return handlers.writer(dict(revision=7, state=state), None)

    def test_writer_refuses_unsafe_manual_and_automatic_moves_even_with_forged_settings(self):
        for env in [dict(REQUIRE_TICKETS="false"), dict(MIN_VERSION="0.0.0"),
                    dict(MIN_VERSION="1.0.1"), dict(FIRST_TICKET_VERSION=""),
                    dict(FIRST_TICKET_VERSION="disabled"), dict(STAGE=""),
                    dict(MIN_VERSION="0.0.0", FIRST_TICKET_VERSION="0.0.0"),
                    dict(MIN_VERSION="1.0.0-beta.42", FIRST_TICKET_VERSION="1.0.0-beta.42")]:
            with self.subTest(env=env), patch.dict(handlers.ENV, **env):
                for automatic in (True, False):
                    self.assertFalse(self.write(automatic=automatic, REQUIRE_TICKETS="true", STAGE="dev"))
        for bad in (None, "", "x", "*,*", ",".join(["a"*64]*33)):
            self.assertFalse(self.write(enrolment=bad))
        self.api.update_item.assert_not_called()
        self.api.put_parameter.assert_not_called()
        with patch.dict(handlers.ENV, REQUIRE_TICKETS="false"):
            self.assertTrue(self.write(destination="iot"))

    def test_manual_and_automatic_move_keep_the_same_selection(self):
        for manual in (True, False):
            state = dict(destination="iot", revision=7, sequence=2, automatic=True,
                         start=1, minute=31, enrolment="b"*64)
            self.api.invoke.side_effect = lambda **kw: {"Payload": io.BytesIO(b"true")}
            with patch.dict(handlers.ENV, WRITER="write", DRAIN="drain", HOST="example.invalid", TOPIC="alarms"), \
                 patch.object(handlers, "read", return_value=state), patch.object(handlers.time, "time", return_value=1920), \
                 patch.object(handlers, "health",return_value=""), patch.object(handlers, "telemetry"), \
                 patch.object(handlers, "confirmed",return_value=True):
                event = dict(destination="own", revision=7, enrolment="a"*64) if manual else {}
                self.assertTrue(handlers.run(event, {}))
                saved = json.loads(self.api.invoke.call_args.kwargs["Payload"])["state"]
                self.assertEqual(saved["destination"], "own")
                self.assertEqual(saved["enrolment"], ("a" if manual else "b")*64)

    def test_wide_selection_requires_a_previous_selection_and_is_atomic(self):
        for value in ("a"*64, "a"*64 + "," + "b"*64, "*"):
            self.assertTrue(self.write(enrolment=value))
            request = self.api.update_item.call_args.kwargs
            self.assertEqual("attribute_exists(enrolment)" in request["ConditionExpression"], len(value) != 64)
            self.assertIn("enrolment = :list", request["UpdateExpression"])
            self.assertEqual(request["ExpressionAttributeValues"][":list"]["S"], value)

    def test_rollback_forces_a_hold_and_disabled_manual_selection_is_refused(self):
        for destination in ("own", "iot"):
            state = dict(destination=destination, revision=7, sequence=2, automatic=True, enrolment="*")
            self.api.invoke.side_effect = lambda **kw: {"Payload": io.BytesIO(b"true")}
            with patch.dict(handlers.ENV, REQUIRE_TICKETS="false", WRITER="write"), \
                 patch.object(handlers, "read", return_value=state), patch.object(handlers, "confirmed",return_value=False):
                self.assertFalse(handlers.run(dict(destination="own", revision=7, enrolment="*"), {}))
                self.assertTrue(handlers.run({}, {}))
                saved = json.loads(self.api.invoke.call_args.kwargs["Payload"])["state"]
                self.assertEqual(saved["destination"], "iot")
                self.assertFalse(saved["automatic"])
                self.assertEqual(saved["mail"][-1][2], "relay ticket requirements not met")

    def test_grants_are_paginated_filtered_and_deduplicated_across_hours(self):
        def grant(device, owner, ttl=8000):
            return {"sk":{"S":device}, "ownerHash":{"S":owner}, "ttl":{"N":str(ttl)}}
        self.api.get_paginator.return_value.paginate.side_effect = [
            [{"Items":[grant("same","other")]}, {"Items":[grant("new","a"), grant("old","a",7200)]}],
            [{"Items":[grant("same","a"), grant("prior","a")]}]]
        self.assertEqual(list(handlers.grants(self.api, "a", 7200)), [[], ["new"], ["prior"]])
        self.assertEqual([c.args for c in self.api.get_paginator.call_args_list], [("query",)]*2)
        requests = [c.kwargs for c in self.api.get_paginator.return_value.paginate.call_args_list]
        self.assertTrue(all(r["ConsistentRead"] for r in requests))
        self.assertEqual([r["ExpressionAttributeValues"][":hour"]["S"] for r in requests], ["IOT#2", "IOT#1"])

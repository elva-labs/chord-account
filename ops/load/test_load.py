import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import limits
import watch
import worker

PLAN = dict(connections=1900, streams=40, seconds=86400, echo_limit=100, setup_limit=1000)


class Buildspec(unittest.TestCase):
    def test_every_command_is_text(self):
        # YAML reads an unquoted ": " as a key and its value, and CodeBuild then refuses the file.
        with open(os.path.join(os.path.dirname(__file__), "buildspec.yml"), encoding="utf-8") as file:
            commands = [line.strip()[2:] for line in file if line.startswith("      - ")]
        self.assertGreater(len(commands), 5)
        for command in commands:
            if command != "|" and command[0] not in "\"'":
                self.assertNotRegex(command, r":(\s|$)|\s#")


class Limits(unittest.TestCase):
    def test_only_the_three_steps_within_budget(self):
        for count, streams, seconds in ((500, 25, 86400), (1900, 40, 86400), (1900, 95, 3600)):
            estimate = limits.validate(dict(PLAN, connections=count, streams=streams, seconds=seconds))
            self.assertLess(estimate["gb"], 200)
            self.assertEqual(estimate["build_usd"], round((seconds / 60 + 60) * .005, 2))
        for changes in (dict(connections=2000), dict(streams=50), dict(streams=95), dict(seconds=899), dict(seconds=86401), dict(echo_limit=0)):
            with self.assertRaises(limits.Stop):
                limits.validate(dict(PLAN, **changes))

    def test_pressure(self):
        limits.pressure({0: 0, 60: 0}, {0: 1, 60: 1}, [0, 60])
        with self.assertRaisesRegex(limits.Stop, "monitor"):
            limits.pressure({0: 0, 60: 0}, {0: 2}, [0, 60])
        with self.assertRaisesRegex(limits.Stop, "throttles"):
            limits.pressure({60: 1}, {0: 1}, [0])

    def test_host_transfer_memory_and_restart(self):
        start = dict(failed_rechecks=0, uptime_ms=1, out=0, memory=0)
        start["in"] = 0
        row = dict(start, out=100_000_000_000, uptime_ms=2, memory=599 * limits.MIB)
        limits.sample(start, start, row)
        for failure, changes in (("transfer", {"in": 99_000_000_000}), ("memory", dict(memory=600 * limits.MIB)),
                                 ("restart", dict(uptime_ms=0)), ("coverage", dict(uptime_ms=60002)),
                                 ("recheck", dict(failed_rechecks=1))):
            with self.assertRaisesRegex(limits.Stop, failure):
                limits.sample(start, start, dict(row, **changes))

    def test_other_devices_may_be_open_but_none_of_the_run_may_be_missing(self):
        report = {}
        limits.occupancy(500, 500, report)
        limits.occupancy(500, 503, report)
        for opened in (499, 511):
            with self.assertRaisesRegex(limits.Stop, "occupancy"):
                limits.occupancy(500, opened, report)
        self.assertEqual(watch.public(dict(report, result="occupancy")),
                         dict(result="occupancy", lowest_open=499, highest_open=511))

    def test_two_hours_check_growth(self):
        rows = [dict(memory=1, queue=1)] * 180 + [dict(memory=9 * limits.MIB, queue=1)] * 180
        limits.steady(rows, [9, 9], dict(PLAN, seconds=900), {})
        with self.assertRaisesRegex(limits.Stop, "growth"):
            limits.steady(rows, [9, 9], dict(PLAN, seconds=7200), {})

    def test_day(self):
        rows = [dict(memory=1, queue=1)] * 4200
        limits.steady(rows, [9, 10], dict(PLAN, seconds=86400), {})
        for reason, changes in (("growth", dict(memory=9 * limits.MIB)), ("queue", dict(queue=2 * limits.MIB))):
            with self.assertRaisesRegex(limits.Stop, reason):
                limits.steady(rows + [dict(rows[0], **changes)] * 120, [9, 9], dict(PLAN, seconds=86400), {})
        with self.assertRaisesRegex(limits.Stop, "cpu"):
            limits.steady(rows, [10, 10], dict(PLAN, seconds=86400), {})
        with self.assertRaisesRegex(limits.Stop, "cpu"):
            limits.steady(rows, [1, 1], dict(PLAN, seconds=86400), {"depleted_cpu_percent": 10})
        with self.assertRaisesRegex(limits.Stop, "coverage"):
            limits.steady(rows[:2], [1, 1], dict(PLAN, seconds=86400), {})

    def test_a_peak_may_draw_on_burst_capacity_but_not_use_it_up(self):
        rows, peak = [dict(memory=1, queue=1)] * 180, dict(PLAN, streams=95, seconds=900)
        limits.steady(rows, [22, 22], peak, {})
        with self.assertRaisesRegex(limits.Stop, "cpu"):
            limits.steady(rows, [22, 22], peak, {"depleted_cpu_percent": 5})

    def test_monthly_projection_uses_both_directions_and_one_fixed_host(self):
        report = dict(steady_seconds=3600, check_seconds=3600, check_calls=10000, check_ms=50000,
                      log_bytes=1000000, steady_in_bytes=3_000_000_000, steady_out_bytes=5_000_000_000)
        limits.costs(dict(PLAN, connections=2000, streams=100), report)
        self.assertEqual(report["monthly_gb_1"], 1.2)
        self.assertEqual(report["monthly_gb_100"], 120)
        self.assertAlmostEqual(report["monthly_usd_100"] - 8.32, (report["monthly_usd_1"] - 8.32) * 100, delta=.051)

    def test_public_allowlist(self):
        report = watch.public(dict(result="private", extra="private", sent=1, echo={"samples": 1, "private": 2},
                                   reasons={"142": 1, "private": 1}, loss="private"))
        self.assertNotIn("private", json.dumps(report))
        self.assertEqual(report["reasons"], {"142": 1})
        crash = dict(result="client", exit=-9, at="index/dep-1.2.3/src/state.rs:7")
        self.assertEqual(watch.public(crash), crash)
        for at in (None, 7, "private words:7", "https://private:7"):
            self.assertNotIn("at", watch.public(dict(crash, at=at)))


class Safety(unittest.TestCase):
    def test_switch_and_deadline_fail_closed(self):
        db = Mock()
        for row in ({}, {"destination": {"S": "iot"}}):
            db.get_item.return_value = {"Item": row}
            with self.assertRaisesRegex(limits.Stop, "switch"):
                limits.switch(db, "table")
            self.assertTrue(db.get_item.call_args.kwargs["ConsistentRead"])
        db.get_item.return_value = dict(Item=dict(destination={"S": "own"}, revision={"N": "1"}))
        self.assertEqual(limits.switch(db, "table"), {"N": "1"})
        db.get_item.return_value = {"Item": dict(owner="ours", endsAt=worker.number(0))}
        with self.assertRaisesRegex(limits.Stop, "cancelled"):
            limits.active(db, "table", "ours")

    @patch.dict(os.environ, VERSION="1.0.0")
    @patch("worker.active")
    def test_ambiguous_put_is_cleaned_by_marker(self, active):
        pairs = [worker.pair(i) for i in range(2000)]
        self.assertEqual(len(set(a for a, _ in pairs)), 1000)
        self.assertEqual(len(set(d for _, d in pairs)), 2000)
        self.assertTrue(all(len(a) == len(d) == 22 for a, d in pairs))
        a = worker.Accounts.__new__(worker.Accounts)
        a.db, a.owner, a.peers, a.written, a.table = Mock(), {"S": "ours"}, pairs, [], "table"
        a.db.put_item.side_effect = [None, TimeoutError()]
        with self.assertRaises(TimeoutError):
            a.create()
        a.db.exceptions.ConditionalCheckFailedException = KeyError
        a.db.delete_item.side_effect = [KeyError(), None]
        a.clean()
        self.assertEqual(a.db.delete_item.call_count, 2)
        for call in a.db.put_item.call_args_list:
            self.assertEqual(call.kwargs["ConditionExpression"], "attribute_not_exists(pk) OR attribute_exists(syntheticRelayLoad)")
            self.assertIn("ttl", call.kwargs["Item"])
            self.assertEqual(call.kwargs["Item"]["syntheticRelayLoad"], a.owner)
        for call in a.db.delete_item.call_args_list:
            self.assertEqual(call.kwargs["ConditionExpression"], "syntheticRelayLoad=:run")
            self.assertEqual(call.kwargs["ExpressionAttributeValues"][":run"], a.owner)

    @patch.dict(os.environ, MONITOR="test")
    def test_watch_requires_complete_series_after_reporting_delay(self):
        for absent, reason in (("Throttles", "coverage"), ("ConcurrentExecutions", "coverage"),
                               ("Invocations", "monitor"), (None, None)):
            def get(cw, name, *args, **kwargs):
                return {} if name == absent else {t: int(name != "Throttles") for t in range(0, 300, 60)}
            with patch("worker.metric", get):
                if reason:
                    with self.assertRaisesRegex(limits.Stop, reason):
                        worker.watch(None, {}, 600)
                else:
                    worker.watch(None, {}, 600)
                    with self.assertRaisesRegex(limits.Stop, "coverage"):
                        worker.watch(None, {}, 660)

    def test_one_recheck_in_a_day(self):
        report = dict(steady_seconds=86400, entries=100, rechecks=1)
        with self.assertRaisesRegex(limits.Stop, "coverage"):
            limits.rechecks(2000, report)
        limits.rechecks(2000, dict(report, entries=2880000, rechecks=28800))

    @patch("worker.time.sleep")
    @patch("worker.fetch_stats")
    def test_transient_stats_and_old_relay(self, fetch, sleep):
        data = dict.fromkeys("in out uptime_ms open queue memory rechecks failed_rechecks recheck_ms entries".split(), 0)
        fetch.side_effect = [TimeoutError(), dict(data, commit="same"), dict(data, commit="older")]
        report = {}
        worker.snapshot(None, None, "same", report)
        sleep.assert_called_once()
        with self.assertRaisesRegex(limits.Stop, "source"):
            worker.snapshot(None, None, "same", report)
        self.assertEqual(report["installed"], "older")

    @patch.dict(os.environ, VERSION="1")
    @patch("worker.active")
    def test_killed_worker_leaves_only_replaceable_marked_rows(self, active):
        rows = {}
        def put(Item, ConditionExpression, **kwargs):
            key = Item["pk"]["S"], Item["sk"]["S"]
            if key in rows and ("attribute_exists(syntheticRelayLoad)" not in ConditionExpression
                                or "syntheticRelayLoad" not in rows[key]):
                raise ValueError()
            rows[key] = Item
        a = worker.Accounts.__new__(worker.Accounts)
        a.db, a.owner, a.peers, a.written, a.table = Mock(), "old", [worker.pair(i) for i in range(500)], [], "t"
        a.db.put_item.side_effect = put
        a.create()
        self.assertEqual(len(rows), 750)
        a.owner, a.written = "new", []
        a.create()
        self.assertTrue(all(item["syntheticRelayLoad"] == "new" for item in rows.values()))
        rows[next(iter(rows))] = {}
        with self.assertRaises(ValueError):
            a.create()

    @patch.dict(os.environ, VERSION="1", LOAD_MODE="tickets")
    @patch("worker.time.sleep")
    @patch("worker.http.client.HTTPSConnection")
    def test_discovery_retries_once_without_relaxing_checks(self, connection, sleep):
        a = worker.Accounts.__new__(worker.Accounts)
        a.domain, a.host, a.peers = "stage", "broker", [worker.pair(0)]
        a.token = Mock(return_value="access")
        reply = Mock(status=200)
        reply.getheader.return_value = "no-store"
        reply.read.return_value = json.dumps(dict(state="on", host=a.host, ticket="ticket"))
        get = connection.return_value.getresponse
        get.side_effect = [Mock(status=503), reply]
        self.assertEqual(a.credential(0)["password"], "ticket")
        self.assertEqual(get.call_count, 2)
        a.token.assert_called_once()
        sleep.assert_called_once()
        get.reset_mock()
        get.side_effect = [TimeoutError(), TimeoutError(), reply]
        with self.assertRaisesRegex(limits.Stop, "discovery"):
            a.credential(0)
        self.assertEqual(get.call_count, 2)
        get.reset_mock()
        get.side_effect = [Mock(status=302), reply]
        with self.assertRaises(RuntimeError):
            a.credential(0)
        self.assertEqual(get.call_count, 1)

    @patch.dict(os.environ, VERSION="1", LOAD_MODE="tickets")
    def test_access_token_fallback_is_refused(self):
        a = worker.Accounts.__new__(worker.Accounts)
        a.peers = [worker.pair(0)]
        a.token = a.discover = Mock(return_value="same")
        with self.assertRaisesRegex(limits.Stop, "tickets"):
            a.credential(0)

    @patch.dict(os.environ, VERSION="1")
    @patch("worker.watch")
    @patch("worker.active")
    @patch("worker.snapshot")
    def test_pipe_closing_during_supply_preserves_verdict(self, snapshot, active, watch_metrics):
        # The child leaves a large credential write blocked until it exits.
        original = subprocess.Popen
        def child(args, **kwargs):
            code = ("import sys,time; sys.stdin.readline(); print('ready',flush=True); "
                    "time.sleep(1.1); print('" + json.dumps(dict(result=result)) + "',flush=True)")
            return original([sys.executable, "-c", code], **kwargs)
        def credential(i):
            time.sleep(.15)
            return "x" * 2000000
        a = Mock(peers=[worker.pair(0)], host="host", credential=credential)
        snapshot.side_effect = [dict({"in": 0}, uptime_ms=i, out=0, memory=0, failed_rechecks=0, queue=0, open=1)
                                for i in range(12)]
        for result in ("pass", "loss"):
            report = {}
            with patch("worker.subprocess.Popen", child):
                args = (a, None, None, dict(seconds=1, connections=1), report, "commit")
                if result == "pass":
                    worker.drive(*args)
                else:
                    with self.assertRaisesRegex(limits.Stop, "loss"):
                        worker.drive(*args)
                self.assertEqual(report["result"], result)

    @patch("worker.time.sleep")
    @patch("worker.time.monotonic", side_effect=[0, 0, 599, 600])
    @patch("worker.active")
    @patch("worker.finish", side_effect=limits.Stop("coverage"))
    def test_final_metric_wait_is_bounded_and_checks_the_run(self, finish, active, clock, sleep):
        args = (Mock(), None, None, PLAN, {}, 0, [])
        with self.assertRaisesRegex(limits.Stop, "coverage"):
            worker.collect(*args)
        self.assertEqual(active.call_count, 3)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [20, 1])
        clock.side_effect = None
        clock.return_value = 0
        finish.side_effect = limits.Stop("cpu")
        with self.assertRaisesRegex(limits.Stop, "cpu"):
            worker.collect(*args)
        self.assertEqual(sleep.call_count, 2)
        finish.side_effect = limits.Stop("coverage")
        active.side_effect = [None, limits.Stop("cancelled")]
        with self.assertRaisesRegex(limits.Stop, "cancelled"):
            worker.collect(*args)

    @patch.dict(os.environ, CHECK="test", CHECK_LOGS="logs", INSTANCE="host")
    @patch("worker.watch")
    def test_full_day_counts_complete_minutes_and_orders_cpu_samples(self, pressure):
        from datetime import datetime, timezone
        cw, host = Mock(), Mock()
        def points(**args):
            self.assertLessEqual(args["EndTime"] - args["StartTime"], 1440 * 60)
            return dict(Datapoints=[dict(Timestamp=datetime.fromtimestamp(t, timezone.utc), Sum=2)
                                    for t in range(args["StartTime"], args["EndTime"], 60)])
        cw.get_metric_statistics.side_effect = points
        host.get_instance_metric_data.return_value = dict(metricData=[
            dict(timestamp=datetime.fromtimestamp(t, timezone.utc), average=1 if t < 86100 else 5)
            for t in reversed(range(0, 86400, 300))])
        report = dict(steady_seconds=86400, steady_in_bytes=1000, steady_out_bytes=2000)
        complete = host.get_instance_metric_data.return_value
        # The newest five-minute CPU point appears only on the next read.
        host.get_instance_metric_data.side_effect = [
            dict(metricData=complete["metricData"][1:]), complete, complete, complete]
        with patch("worker.active"), patch("worker.time.sleep") as sleep:
            worker.collect(Mock(), cw, host, PLAN, report, 0, [dict(memory=1, queue=1)] * 4320)
        sleep.assert_called_once_with(20)
        calls = host.get_instance_metric_data.call_args_list
        self.assertEqual(calls[:2], calls[2:])
        self.assertEqual(report["tail_cpu_percent"], 3)
        self.assertEqual(report["check_calls"], 2880)
        self.assertEqual(report["log_bytes"], 2880)
        self.assertEqual(report["check_ms"], 2880)
        points = host.get_instance_metric_data.return_value["metricData"]
        host.get_instance_metric_data.side_effect = [dict(metricData=points[-3:]), dict(metricData=points[-1:])]
        with self.assertRaisesRegex(limits.Stop, "coverage"):
            worker.finish(cw, host, dict(PLAN, seconds=900), report, 0, [dict(memory=1, queue=1)] * 45)


@patch.dict(os.environ, GITHUB_REPOSITORY="elva-labs/chord-account", GITHUB_REF="refs/heads/main",
            GITHUB_EVENT_NAME="workflow_dispatch", AWS_REGION="eu-north-1", GITHUB_RUN_ID="run",
            GITHUB_RUN_ATTEMPT="attempt", GITHUB_SHA="a"*40, STREAMS="25", CONNECTIONS="500",
            MINUTES="15", IOT_SETUP="", IOT_ECHO="")
class Workflow(unittest.TestCase):
    def setUp(self):
        self.db, self.builds, stack = Mock(), Mock(), Mock()
        self.mode = dict(OutputKey="RelayLoadMode", OutputValue="tickets")
        self.outputs = [dict(OutputKey="AccountTable", OutputValue="t"), self.mode,
                        dict(OutputKey="RelayLoadCommit", OutputValue="a"*40)]
        stack.describe_stacks.return_value = dict(Stacks=[dict(Outputs=self.outputs)])
        self.summary = self.enterContext(tempfile.NamedTemporaryFile())
        self.enterContext(patch.dict(os.environ, GITHUB_STEP_SUMMARY=self.summary.name))
        boto = Mock()
        boto.client.side_effect = {"dynamodb": self.db, "codebuild": self.builds, "cloudformation": stack}.get
        self.enterContext(patch.dict(sys.modules, boto3=boto))
        self.enterContext(patch.object(sys, "argv", ["watch.py", "run"]))

    def test_refuses_another_branch_or_iot_before_writes(self):
        with patch.dict(os.environ, GITHUB_REF="refs/heads/test"), self.assertRaisesRegex(limits.Stop, "stage"):
            watch.main()
        self.db.get_item.return_value = dict(Item={})
        with self.assertRaisesRegex(limits.Stop, "switch"):
            watch.main()
        self.db.put_item.assert_not_called()
        self.builds.start_build.assert_not_called()

    def test_missing_or_stale_stack_commit_prevents_start(self):
        self.db.get_item.return_value = {}
        self.outputs[-1]["OutputValue"] = "b"*40
        with self.assertRaisesRegex(limits.Stop, "source"):
            watch.main()
        self.outputs.pop()
        with self.assertRaisesRegex(limits.Stop, "source"):
            watch.main()
        self.db.put_item.assert_not_called()
        self.builds.start_build.assert_not_called()

    def test_partial_own_switch_refuses_start_and_stops_an_active_run(self):
        switch = dict(destination={"S": "own"}, revision={"N": "1"}, enrolment={"S": "a" * 64})
        self.db.get_item.side_effect = [{}, dict(Item=switch)]
        with self.assertRaisesRegex(limits.Stop, "enrolment"):
            watch.main()
        self.assertIn("enrolment", self.db.get_item.call_args.kwargs["ProjectionExpression"])
        self.db.put_item.assert_not_called()
        self.builds.start_build.assert_not_called()
        row = dict(owner="ours", endsAt=worker.number(time.time() + 60), revision=switch["revision"])
        self.db.get_item.side_effect = [dict(Item=row), dict(Item=switch)]
        with self.assertRaisesRegex(limits.Stop, "enrolment"):
            limits.active(self.db, "table", "ours")

    def test_enrolment_and_ticket_gates_precede_start(self):
        self.db.get_item.return_value = {}
        for mode, reason in (("listed", "enrolment"), ("access", "tickets")):
            self.mode["OutputValue"] = mode
            with self.assertRaisesRegex(limits.Stop, reason):
                watch.main()
        self.builds.start_build.assert_not_called()
        self.db.put_item.assert_not_called()

    def launch(self, daily=False):
        self.row = dict(owner={"S": "run-attempt"}, workerBuild={"S": "worker"}, ready={"N": "1"},
                        commit={"S": "a"*40}, plan={"S": json.dumps(dict(watch.inputs(), tickets=True))})
        self.db.get_item.side_effect = [{}, dict(Item=dict(destination={"S": "own"}, revision={"N": "1"}, enrolment={"S": "*"})),
                                        dict(Item=self.row), dict(Item=self.row)]
        self.builds.start_build.return_value = dict(build=dict(id="worker"))
        status = "IN_PROGRESS" if daily else "SUCCEEDED"
        self.builds.batch_get_builds.return_value = dict(builds=[dict(buildStatus=status)])
        if not daily:
            self.row["report"] = dict(S=json.dumps(dict(result="pass", installed="a"*40)))
        with patch("sys.stdout"), patch.dict(os.environ, MINUTES="1440" if daily else "15"):
            watch.main()
        self.builds.start_build.assert_called_once_with(projectName=limits.PROJECT)
        self.assertEqual(self.db.update_item.call_count, 1)
        return self.db.put_item.call_args.kwargs["Item"]

    @patch("watch.summary")
    def test_short_run_waits_then_reports(self, summary):
        self.launch()
        summary.assert_called_once()
        self.db.delete_item.assert_called_once()

    @patch("watch.summary")
    def test_day_returns_at_full_load_and_report_can_be_retried(self, summary):
        item = self.launch(True)
        self.assertGreater(int(item["endsAt"]["N"]), time.time()+86400)
        summary.assert_not_called()
        self.assertIn(b"No result yet", self.summary.read())
        self.db.get_item.side_effect = None
        self.db.get_item.return_value = dict(Item=self.row)
        sys.argv[1] = "report"
        self.outputs[-1]["OutputValue"] = "b"*40
        watch.main()
        self.assertIn(b"No result yet", self.summary.read())
        self.db.delete_item.assert_not_called()
        self.row["report"] = dict(S=json.dumps(dict(result="pass", installed="a"*40)))
        self.builds.batch_get_builds.return_value = dict(builds=[dict(buildStatus="SUCCEEDED")])
        summary.side_effect = OSError()
        with self.assertRaises(OSError):
            watch.main()
        self.db.delete_item.assert_not_called()
        summary.side_effect = None
        watch.main()
        self.db.delete_item.assert_called_once()

    @patch("watch.summary")
    def test_report_cannot_pass_an_unverified_relay(self, summary):
        self.launch(True)
        self.row["report"] = dict(S=json.dumps(dict(result="pass", installed="b"*40)))
        self.db.get_item.side_effect = None
        self.db.get_item.return_value = dict(Item=self.row)
        self.builds.batch_get_builds.return_value = dict(builds=[dict(buildStatus="SUCCEEDED")])
        sys.argv[1] = "report"
        with self.assertRaises(SystemExit):
            watch.main()
        self.assertEqual(summary.call_args.args[2]["result"], "source")

    def test_stop_and_cancel_are_conditional(self):
        self.launch(True)
        with patch.dict(os.environ, GITHUB_RUN_ID="other"), patch("builtins.print"):
            self.db.get_item.side_effect = None
            self.db.get_item.return_value = dict(Item=self.row)
            sys.argv[1] = "cancel"
            watch.main()
            self.db.delete_item.assert_not_called()
            sys.argv[1] = "stop"
            watch.main()
        self.assertEqual(self.db.delete_item.call_args.kwargs["ExpressionAttributeValues"][":o"], self.row["owner"])

    def test_no_tickets_diagnostic_and_fixed_build_failure(self):
        self.mode["OutputValue"] = "access"
        with patch.dict(os.environ, ALLOW_WITHOUT_TICKETS="true"):
            item = self.launch(True)
        with patch("builtins.print", wraps=print) as log:
            watch.summary(item, "passed", dict(result="pass", installed="b"*40, private="secret"))
        logged = [call.args[0] for call in log.call_args_list if "file" not in call.kwargs]
        self.assertEqual([json.loads(line) for line in logged], [dict(result="pass")])
        text = self.summary.read().decode()
        self.assertIn("does not count", text)
        self.assertIn("b"*40, text)
        with patch("builtins.print") as log:
            watch.phases(dict(phases=[dict(phaseType="INSTALL", phaseStatus="FAILED", message="private"),
                                      dict(phaseType="private", phaseStatus="FAILED")]))
            log.assert_called_once_with("INSTALL", "FAILED")

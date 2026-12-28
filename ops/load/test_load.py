import json
import os
import unittest
from unittest.mock import Mock, patch

import limits
import watch
import worker

PLAN = dict(connections=2000, streams=100, seconds=86400, echo_limit=100, setup_limit=1000)


class Limits(unittest.TestCase):
    def test_only_the_three_steps_within_budget(self):
        for count in (500, 1000, 2000):
            estimate = limits.validate(dict(PLAN, connections=count, streams=count // 20))
            self.assertLess(estimate["gb"], 200)
            self.assertEqual(estimate["build_usd"], 7.5)
        for changes in (dict(streams=50), dict(seconds=899), dict(seconds=86401), dict(echo_limit=0)):
            with self.assertRaises(limits.Stop):
                limits.validate(dict(PLAN, **changes))

    def test_pressure(self):
        limits.pressure({}, {0: 1, 60: 1}, [0, 60])
        with self.assertRaisesRegex(limits.Stop, "monitor"):
            limits.pressure({}, {0: 2}, [0, 60])
        with self.assertRaisesRegex(limits.Stop, "throttles"):
            limits.pressure({60: 1}, {0: 1}, [0])

    def test_host_transfer_memory_and_restart(self):
        start = dict(uptime_ms=1, out=0, memory=0)
        start["in"] = 0
        row = dict(start, out=100_000_000_000, uptime_ms=2, memory=599 * limits.MIB)
        limits.sample(start, start, row)
        for failure, changes in (("transfer", {"in": 99_000_000_000}), ("memory", dict(memory=600 * limits.MIB)),
                                 ("restart", dict(uptime_ms=0))):
            with self.assertRaisesRegex(limits.Stop, failure):
                limits.sample(start, start, dict(row, **changes))

    def test_day(self):
        rows = [dict(memory=1, queue=1)] * 4200
        limits.steady(rows, [9, 10], 86400, {})
        for reason, changes in (("growth", dict(memory=9 * limits.MIB)), ("queue", dict(queue=2 * limits.MIB))):
            with self.assertRaisesRegex(limits.Stop, reason):
                limits.steady(rows + [dict(rows[0], **changes)] * 120, [9, 9], 86400, {})
        with self.assertRaisesRegex(limits.Stop, "cpu"):
            limits.steady(rows, [10, 10], 86400, {})
        with self.assertRaisesRegex(limits.Stop, "cpu"):
            limits.steady(rows, [1, 1], 86400, {"depleted_cpu_percent": 10})
        with self.assertRaisesRegex(limits.Stop, "coverage"):
            limits.steady(rows[:2], [1, 1], 86400, {})

    def test_monthly_projection_uses_both_directions_and_one_fixed_host(self):
        report = dict(steady_seconds=3600, check_seconds=3600, check_calls=10000, check_ms=50000,
                      log_bytes=1000000, steady_in_bytes=3_000_000_000, steady_out_bytes=5_000_000_000)
        limits.costs(PLAN, report)
        self.assertEqual(report["monthly_gb_1"], 1.2)
        self.assertEqual(report["monthly_gb_100"], 120)
        self.assertAlmostEqual(report["monthly_usd_100"] - 8.32, (report["monthly_usd_1"] - 8.32) * 100, delta=.051)

    def test_public_allowlist(self):
        report = watch.public(dict(result="private", extra="private", sent=1, echo={"samples": 1, "private": 2},
                                   reasons={"142": 1, "private": 1}, loss="private"))
        self.assertNotIn("private", json.dumps(report))
        self.assertEqual(report["reasons"], {"142": 1})


class Safety(unittest.TestCase):
    def test_switch_and_lease_fail_closed(self):
        db = Mock()
        for row in ({}, {"destination": {"S": "iot"}}):
            db.get_item.return_value = {"Item": row}
            with self.assertRaisesRegex(limits.Stop, "switch"):
                limits.switch(db, "table")
            self.assertTrue(db.get_item.call_args.kwargs["ConsistentRead"])
        db.get_item.return_value = {"Item": dict(owner="ours", leaseUntil=worker.number(0))}
        with self.assertRaisesRegex(limits.Stop, "cancelled"):
            limits.lease(db, "table", "ours")

    @patch.dict(os.environ, VERSION="1.0.0")
    @patch("worker.lease")
    def test_ambiguous_put_is_cleaned_by_marker(self, lease):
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
            self.assertEqual(call.kwargs["ConditionExpression"], "attribute_not_exists(pk)")
            self.assertIn("ttl", call.kwargs["Item"])
            self.assertEqual(call.kwargs["Item"]["syntheticRelayLoad"], a.owner)
        for call in a.db.delete_item.call_args_list:
            self.assertEqual(call.kwargs["ConditionExpression"], "syntheticRelayLoad=:run")
            self.assertEqual(call.kwargs["ExpressionAttributeValues"][":run"], a.owner)

    @patch.dict(os.environ, MONITOR="test")
    def test_watch_waits_for_recent_points_only(self):
        def get(**args):
            from datetime import datetime, timezone
            if args["MetricName"] == "Invocations":
                times = range(0, 480, 60)
            else:
                times = [] if args["MetricName"] == "Throttles" else [60]
            return dict(Datapoints=[dict(Timestamp=datetime.fromtimestamp(t, timezone.utc), Maximum=7, Sum=1)
                                    for t in times])
        cw = Mock()
        cw.get_metric_statistics.side_effect = get
        report = {}
        worker.watch(cw, report, 600)
        self.assertEqual(report["peak_concurrent"], 7)
        with self.assertRaisesRegex(limits.Stop, "monitor"):
            worker.watch(cw, report, 660)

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
        worker.finish(cw, host, PLAN, report, 0, [dict(memory=1, queue=1)] * 4320)
        self.assertEqual(report["tail_cpu_percent"], 3)
        self.assertEqual(report["check_calls"], 2880)
        self.assertEqual(report["log_bytes"], 2880)
        self.assertEqual(report["check_ms"], 2880)


@patch.dict(os.environ, GITHUB_REPOSITORY="elva-labs/chord-account", GITHUB_REF="refs/heads/main",
            GITHUB_EVENT_NAME="workflow_dispatch", AWS_REGION="eu-north-1", GITHUB_RUN_ID="run",
            GITHUB_RUN_ATTEMPT="attempt", GITHUB_SHA="commit", STREAMS="25", CONNECTIONS="500",
            MINUTES="15", IOT_SETUP="", IOT_ECHO="")
class Workflow(unittest.TestCase):
    def setUp(self):
        import sys
        self.db, self.builds, stack = Mock(), Mock(), Mock()
        stack.describe_stacks.return_value = dict(Stacks=[dict(Outputs=[dict(OutputKey="AccountTable", OutputValue="t")])])
        boto = Mock()
        boto.client.side_effect = {"dynamodb": self.db, "codebuild": self.builds, "cloudformation": stack}.get
        self.enterContext(patch.dict(sys.modules, boto3=boto))
        self.enterContext(patch.object(sys, "argv", ["watch.py", "watch"]))

    def test_refuses_another_branch_or_iot_before_writes(self):
        with patch.dict(os.environ, GITHUB_REF="refs/heads/test"), self.assertRaisesRegex(limits.Stop, "stage"):
            watch.main()
        self.db.get_item.return_value = dict(Item={})
        with self.assertRaisesRegex(limits.Stop, "switch"):
            watch.main()
        self.db.put_item.assert_not_called()
        self.builds.start_build.assert_not_called()

    def test_watchers_share_one_worker_and_cancel_by_deleting_the_lease(self):
        import sys
        row = dict(owner={"S": "run-attempt"}, workerBuild={"S": "worker"}, plan={"S": json.dumps(watch.inputs())})
        self.db.get_item.side_effect = [dict(Item={}), dict(Item=dict(destination={"S": "own"}, revision={"N": "1"})),
                                        dict(Item=row), dict(Item=row)]
        self.builds.start_build.return_value = dict(build=dict(id="worker"))
        self.builds.batch_get_builds.return_value = dict(builds=[dict(buildStatus="SUCCEEDED")])
        with patch("builtins.print"):
            watch.main()
            watch.main()
        self.builds.start_build.assert_called_once_with(projectName=limits.PROJECT)
        with patch.object(sys, "argv", ["watch.py", "finish"]), patch("watch.summary"), self.assertRaisesRegex(limits.Stop, "incomplete"):
            watch.main()
        self.db.delete_item.assert_called_once()
        self.assertEqual(self.db.delete_item.call_args.kwargs["ExpressionAttributeValues"][":o"], row["owner"])

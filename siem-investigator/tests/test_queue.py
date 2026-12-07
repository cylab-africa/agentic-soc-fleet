"""The investigation queue (work_queue.py) and the loop that works through it
(investigate.run_queue). No SIEM, network or .env needed.

    python3 -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import test_closure_hold  # noqa: E402,F401  (its stand-ins let investigate import)
import investigate as inv  # noqa: E402
import note_suggest  # noqa: E402
from work_queue import Queue, stamp  # noqa: E402

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


def rpt(rid, host, verdict="inconclusive", confidence="medium", ts=None, **kw):
    return {"id": rid, "host": host, "verdict": verdict, "confidence": confidence,
            "timestamp": (ts or datetime.now(timezone.utc)).isoformat(), "alert_ids": [], **kw}


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.q = Queue(os.path.join(tempfile.mkdtemp(), "q.db"))

    def hosts(self, now=NOW):
        return [r["host"] for r in self.q.waiting(now)]

    def test_most_urgent_first(self):
        self.q.add(rpt("1", "a"), now=NOW)
        self.q.add(rpt("2", "b", "malicious", "medium"), now=NOW)
        self.q.add(rpt("3", "c", "malicious", "high"), now=NOW)
        self.q.add(rpt("4", "d", criticality="high", max_severity="critical"), now=NOW)
        self.q.add(rpt("5", "e"), requested_by="kim", now=NOW)
        self.assertEqual(self.hosts(), ["e", "c", "b", "d", "a"])

    def test_waiting_raises_priority(self):
        self.q.add(rpt("1", "old"), now=NOW - timedelta(hours=40))
        self.q.add(rpt("2", "new", "malicious", "high"), now=NOW)
        self.assertEqual(self.hosts(), ["old", "new"])

    def test_one_entry_per_host_takes_every_report(self):
        self.assertEqual(self.q.add(rpt("1", "a"), now=NOW), "queued")
        self.assertEqual(self.q.add(rpt("2", "a", "malicious", "high"), now=NOW), "merged")
        self.assertEqual(self.q.add(rpt("1", "a"), now=NOW), "known")
        (e,) = self.q.waiting(NOW)
        self.assertEqual([r["id"] for r in self.q.reports(e["id"])], ["1", "2"])
        self.assertEqual(e["priority"], 75)

    def test_cooldown_waits_but_urgent_does_not(self):
        later = NOW + timedelta(hours=3)
        self.q.add(rpt("1", "a"), not_before=later, now=NOW)
        self.q.add(rpt("2", "b", "malicious", "high"), not_before=later, now=NOW)
        self.assertEqual([r["host"] for r in self.q.ready(now=NOW)], ["b"])
        self.q.add(rpt("3", "a"), not_before=later, now=NOW)            # still waits
        self.assertEqual([r["host"] for r in self.q.ready(now=NOW)], ["b"])
        self.q.add(rpt("4", "a", "malicious", "high"), not_before=later, now=NOW)
        self.assertEqual(sorted(r["host"] for r in self.q.ready(now=NOW)), ["a", "b"])
        self.assertEqual(len(self.q.ready(now=later)), 2)

    def test_retry_joins_reports_that_arrived_meanwhile(self):
        self.q.add(rpt("1", "a"), now=NOW)
        e = self.q.waiting(NOW)[0]["id"]
        self.q.start(e, NOW)
        self.q.add(rpt("2", "a"), now=NOW)
        self.q.retry(e, NOW + timedelta(minutes=30), "model error")
        (w,) = self.q.waiting(NOW)
        self.assertEqual([r["id"] for r in self.q.reports(w["id"])], ["1", "2"])
        self.assertEqual((w["attempts"], w["ready"]), (1, False))

    def test_recover_expire_and_hourly_count(self):
        self.q.add(rpt("1", "a"), now=NOW - timedelta(hours=100))
        self.q.add(rpt("2", "b"), requested_by="kim", now=NOW - timedelta(hours=100))
        self.q.start(self.q.waiting(NOW)[-1]["id"], NOW)
        self.assertEqual(self.q.started_since(NOW - timedelta(hours=1)), 1)
        self.assertEqual(self.q.recover(3), ["a"])
        self.assertEqual([e["host"] for e in self.q.expire(72, NOW)], ["a"])
        self.assertEqual(self.hosts(), ["b"])

    def test_snapshot_holds_no_report_contents(self):
        self.q.add(rpt("1", "a", summary="secret"), now=NOW)
        snap = self.q.snapshot(now=NOW)
        self.assertEqual(snap["entries"][0]["report_ids"], ["1"])
        self.assertEqual(snap["entries"][0]["position"], 1)
        self.assertNotIn("secret", str(snap))


class LoopTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.q = Queue(os.path.join(d, "q.db"))
        self.index, self.done = [], []
        status = {"value": "complete"}
        self.status = status

        def investigate(report, position=""):
            self.done.append((report["host"], sorted(report["merged_ids"]), inv.ON_DEMAND))
            return {"status": status["value"], "case": {"action": "none"},
                    "host": {"name": report["host"]}, "verdict": "inconclusive"}

        for p in (mock.patch.object(inv, "STATE_FILE", os.path.join(d, "state.json")),
                  mock.patch.object(inv, "QUEUE_STATUS_FILE", os.path.join(d, "status.json")),
                  mock.patch.object(inv, "new_reports", lambda since: list(self.index)),
                  mock.patch.object(inv, "cooldown_until", lambda q, host: None),
                  mock.patch.object(inv, "sync_analyst_notes", lambda: None),
                  mock.patch.object(inv, "covering_closure", lambda r: None),
                  mock.patch.object(inv, "model_check", lambda **k: None),
                  mock.patch.object(inv, "MAX_PER_HOUR", 3),
                  mock.patch.object(note_suggest, "update", lambda: None),
                  mock.patch.object(inv, "investigate_report", side_effect=investigate)):
            p.start()
            self.addCleanup(p.stop)

    def test_order_merge_and_hourly_limit(self):
        self.index = [rpt("1", "a"), rpt("2", "b", "malicious", "high"), rpt("3", "a"),
                      rpt("4", "c", "malicious", "medium"), rpt("5", "d")]
        self.assertEqual(inv.run_queue(self.q), 0)
        self.assertEqual(self.done, [("b", ["2"], False), ("c", ["4"], False), ("a", ["1", "3"], False)])
        self.assertEqual([e["host"] for e in self.q.waiting()], ["d"])
        self.assertTrue(os.path.exists(inv.QUEUE_STATUS_FILE))
        inv.run_queue(self.q)                       # the hour's limit still holds
        self.assertEqual(len(self.done), 3)

    def test_urgent_report_goes_next(self):
        self.index = [rpt("1", "a", "malicious", "medium"), rpt("2", "b")]
        real = inv.investigate_report

        def arrives(report, position=""):
            self.index.append(rpt("9", "z", "malicious", "high")) if report["host"] == "a" else None
            return real(report, position)
        with mock.patch.object(inv, "investigate_report", arrives):
            inv.run_queue(self.q)
        self.assertEqual([h for h, _, _ in self.done], ["a", "z", "b"])

    def test_request_is_on_demand_and_outside_the_limit(self):
        with mock.patch.object(inv, "MAX_PER_HOUR", 1):
            self.index = [rpt("1", "a"), rpt("2", "b")]
            inv.run_queue(self.q)
            self.q.add(rpt("3", "x", "benign"), requested_by="kim")
            inv.run_queue(self.q, requested_only=True)
        self.assertEqual(self.done, [("a", ["1"], False), ("x", ["3"], True)])
        self.assertFalse(inv.ON_DEMAND)

    def test_failed_model_check_keeps_the_queue(self):
        self.index = [rpt("1", "a")]
        with mock.patch.object(inv, "model_check", lambda **k: "no such model"):
            self.assertEqual(inv.run_queue(self.q), 1)
        self.assertEqual((self.done, len(self.q.waiting())), ([], 1))

    def test_model_error_is_retried_then_given_up(self):
        self.status["value"] = "model_error"
        self.index = [rpt("1", "a")]
        with mock.patch.object(inv, "RETRY_RUNS", 1):
            inv.run_queue(self.q)
            (e,) = self.q.waiting()
            self.assertFalse(e["ready"])
            self.q.db.execute("UPDATE entries SET not_before = NULL")
            inv.run_queue(self.q)
        self.assertEqual((len(self.done), self.q.waiting()), (2, []))

    def test_covered_reports_are_recorded_not_investigated(self):
        self.index = [rpt("1", "a"), rpt("2", "a")]
        rec = []
        with mock.patch.object(inv, "covering_closure", lambda r: {"x": 1} if r["id"] == "1" else None), \
                mock.patch.object(inv, "record_covered", lambda r, n: rec.append(r["id"])):
            inv.run_queue(self.q)
        self.assertEqual((rec, self.done), (["1"], [("a", ["2"], False)]))

    def test_old_state_is_imported_once(self):
        t = datetime.now(timezone.utc) - timedelta(hours=1)
        inv.save_json(inv.STATE_FILE, {"last_timestamp": t.isoformat(), "ids_at_last_timestamp": ["old"],
                                       "deferred": [{"id": "d1", "host": "h", "deferred_at": t.isoformat()}]})
        self.index = [rpt("old", "o", ts=t), rpt("n", "n")]
        with mock.patch.object(inv, "get_report", lambda i: rpt(i, "h")):
            inv.run_queue(self.q)
        self.assertEqual(sorted(h for h, _, _ in self.done), ["h", "n"])
        self.assertTrue(self.q.get("start") == stamp(t))


if __name__ == "__main__":
    unittest.main()

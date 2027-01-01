"""v0.4: a host whose data would make an oversized triage prompt gets its
linked events (then its alert groups) summarized before the model call.

Run from siem-investigator/:  python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import test_closure_hold  # noqa: E402,F401  (its stand-ins let the scripts import)
import correlate  # noqa: E402


def events(n, cmd_len=2000):
    return [{"@timestamp": f"2026-12-14T11:{i // 60 % 60:02d}:{i % 60:02d}Z", "event.action": "exec",
             "process.name": "python3" if i % 3 else "sh", "user.name": "root",
             "process.command_line": "x" * cmd_len} for i in range(n)]


def render(d):
    return json.dumps(d)


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.old = correlate.TRIAGE_MAX_PROMPT_TOKENS
        correlate.TRIAGE_MAX_PROMPT_TOKENS = 20000
        self.addCleanup(setattr, correlate, "TRIAGE_MAX_PROMPT_TOKENS", self.old)

    def test_small_data_unchanged(self):
        data = {"host": "h", "linked_events": events(10, 50)}
        out, note = correlate.fit_prompt_data("h", data, render)
        self.assertIs(out, data)
        self.assertIsNone(note)

    def test_events_summarized_first(self):
        data = {"host": "h", "new_alerts": [{"rule_name": "r", "count": 2}],
                "linked_events": events(400)}
        self.assertGreater(len(render(data)) // 4, 20000)
        out, note = correlate.fit_prompt_data("h", data, render)
        self.assertLessEqual(len(render(out)) // 4, 20000)
        ev = out["linked_events"]
        self.assertTrue(ev["summarized"])
        self.assertEqual(ev["rows"], 400)
        names = {t["value"]: t["count"] for t in ev["top_values"]["process.name"]}
        self.assertEqual(names, {"python3": 266, "sh": 134}, "counts cover every row")
        self.assertEqual(len(ev["sample"]), 40)
        self.assertIn("[+", ev["sample"][0]["process.command_line"], "long values are cut")
        self.assertIn("400 linked events", note)
        self.assertEqual(out["data_note"], note)
        self.assertEqual(out["new_alerts"], data["new_alerts"], "alerts untouched once it fits")
        self.assertEqual(len(data["linked_events"]), 400, "the caller's data is not changed")

    def test_few_but_huge_rows_are_summarized(self):
        # Finding 8: a collection of only 5 rows can still blow the budget when
        # the values are large. It must be summarized, not sent oversized.
        data = {"host": "h", "linked_events": events(5, 200000)}
        self.assertGreater(len(render(data)) // 4, 20000)
        out, note = correlate.fit_prompt_data("h", data, render)
        self.assertLessEqual(len(render(out)) // 4, 20000)
        self.assertTrue(out["linked_events"]["summarized"])
        self.assertIsNotNone(note)

    def test_hard_cap_reduces_sample_when_needed(self):
        # Even after summarizing, a tight budget forces the sample down so the
        # prompt is not sent over the cap.
        correlate.TRIAGE_MAX_PROMPT_TOKENS = 2500
        data = {"host": "h", "linked_events": events(400, 4000)}
        out, _ = correlate.fit_prompt_data("h", data, render)
        self.assertLessEqual(len(render(out)) // 4, 2500)
        self.assertTrue(out["linked_events"]["summarized"])
        self.assertLess(len(out["linked_events"]["sample"]), 40)

    def test_grouped_rows_weighted_by_count(self):
        rows = [{"alert_name": "ET SCAN", "count": 50, "first_seen": "2026-12-14T10:00:00Z"}] + \
               [{"alert_name": f"other {i}", "count": 1, "first_seen": "2026-12-14T10:00:00Z"} for i in range(60)]
        top = correlate.digest_rows(rows)["top_values"]["alert_name"]
        self.assertEqual(top[0], {"value": "ET SCAN", "count": 50})

    def test_long_host_context_is_trimmed(self):
        correlate.TRIAGE_MAX_PROMPT_TOKENS = 1000
        data = {"host": "h", "host_context": "x" * 20000}
        out, note = correlate.fit_prompt_data("h", data, render)
        self.assertLessEqual(len(render(out)) // 4, 1000)
        self.assertIn("[+", out["host_context"])
        self.assertIn("host_context", note)

    def test_memory_is_trimmed_before_sending(self):
        correlate.TRIAGE_MAX_PROMPT_TOKENS = 5000
        sent = {}

        def fake(prompt):
            sent["tokens"] = correlate.prompt_tokens(prompt)
            return json.dumps({"is_correlated": False, "mitre_tactics": [],
                               "verdict": "benign", "summary": "Who: nobody. How: none.",
                               "confidence": "low"})

        with mock.patch.object(correlate, "ask_json", fake):
            finding, error = correlate.analyze("h", {"host": "h"},
                                               "bob logged in\n" * 10000, [])
        self.assertIsNone(error)
        self.assertIsNotNone(finding)
        self.assertLessEqual(sent["tokens"], 5000)

    def test_memory_loses_only_its_oldest_part(self):
        memory = "\n".join(f"entry {i:04d}" for i in range(1000))
        limit = int(len(memory) * 0.95)
        out = correlate.fit_memory(memory, lambda m: len(m) <= limit)
        self.assertLessEqual(len(out), limit)
        self.assertGreater(len(out), len(memory) * 0.85, "a little over the cap costs a little memory")
        self.assertTrue(out.endswith("entry 0999"), "the newest entry is kept")
        self.assertNotIn("entry 0000", out)
        self.assertRegex(out.split("\n")[1], r"^entry \d{4}$", "cut at a line")
        for text in ("one long line " * 50, "a\nb"):      # always ends
            self.assertIn("trimmed", correlate.fit_memory(text, lambda m: False))
        long_line = "x" * 1000
        out = correlate.fit_memory(long_line, lambda m: len(m) <= 950)
        self.assertLessEqual(len(out), 950)
        self.assertGreater(len(out), 850, "a long single line is trimmed, not discarded")

    def test_oversize_prompt_is_refused_not_sent(self):
        correlate.TRIAGE_MAX_PROMPT_TOKENS = 1000
        sent = []
        with mock.patch.object(correlate, "ask_json", lambda p: sent.append(p)):
            finding, error = correlate.analyze("h", {"host": "h"}, "", [])
        self.assertIsNone(finding)
        self.assertIn("not sent", error)
        self.assertEqual(sent, [])

    def test_default_budget(self):
        self.assertEqual(self.old, 60000)


if __name__ == "__main__":
    unittest.main()

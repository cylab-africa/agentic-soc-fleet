"""v0.4: tool errors tell the model what to pass, and timed-out queries
retry once on the most recent half of the window.

Run from siem-investigator/:  python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import test_closure_hold  # noqa: E402,F401  (its stand-ins let the scripts import)
import investigate as inv  # noqa: E402

ENTITY = "MDk4YzE4ZjQtM2Q5Mi00YjI5LWE3ZTItZjE0NmNhNTk2NzQ1LTExMjgtMTcwMjYwNjQ0Ng=="


class EntityIdTests(unittest.TestCase):
    def test_real_entity_id_passes(self):
        self.assertIsNone(inv.entity_id_problem(ENTITY, ["web01"]))

    def test_host_name_rejected_with_how_to(self):
        msg = inv.entity_id_problem("pdp-analyzer-02-long-name", ["pdp-analyzer-02-long-name"])
        self.assertIn("not a process.entity_id", msg)
        self.assertIn("event_search", msg)

    def test_short_words_rejected(self):
        for bad in ("who", "6x", "sshd"):
            self.assertIsNotNone(inv.entity_id_problem(bad), bad)

    def test_pid_gets_pid_advice(self):
        msg = inv.entity_id_problem("4242")
        self.assertIn("process.pid eq 4242", msg)

    def test_process_tree_refuses_before_querying(self):
        class Ctx:
            host = "rancher-worker-node-4"
        with self.assertRaises(inv.ToolError) as cm:
            inv.t_process_tree(Ctx(), {"entity_id": "rancher-worker-node-4"})
        self.assertIn("not a process.entity_id", str(cm.exception))

    def test_messages_fit_the_error_line(self):
        for v in ("4242", "who"):
            self.assertLessEqual(len(inv.entity_id_problem(v)), 300)


class FieldHintTests(unittest.TestCase):
    def test_known_aliases(self):
        self.assertIn("'user.name'", inv.field_hint("process.user.name", inv.SEARCH_FIELDS))
        self.assertIn("'process.parent.name'", inv.field_hint("process.parent.executable", inv.SEARCH_FIELDS))

    def test_close_match(self):
        self.assertIn("process.command_line", inv.field_hint("process.commandline", inv.SEARCH_FIELDS))

    def test_prefix_listing(self):
        hint = inv.field_hint("dll.zz", inv.SEARCH_FIELDS)
        self.assertIn("dll.name", hint)

    def test_aliases_point_at_offered_fields(self):
        for target in inv.FIELD_ALIASES.values():
            self.assertIn(target, inv.SEARCH_FIELDS, target)


class TimeoutTests(unittest.TestCase):
    def test_timed_out(self):
        self.assertTrue(inv.timed_out(RuntimeError(
            "Elasticsearch at https://es:9200 did not answer within 120s (POST /_query)")))
        self.assertFalse(inv.timed_out(RuntimeError("circuit_breaking_exception")))


class FirstRoundTests(unittest.TestCase):
    def seed(self):
        return {"host": "web01", "processes": [
            {"entity_id": ENTITY, "name": "sh"},
            {"entity_id": "bad", "name": "x"},
            {"entity_id": ENTITY + "2", "name": "curl"}]}

    def test_fixed_queries_from_the_seed(self):
        calls = inv.first_round_calls(self.seed())
        self.assertEqual([c[0] for c in calls], ["host_alerts", "auth_events", "network_profile", "process_tree"])
        self.assertEqual(calls[3][1]["entity_id"], ENTITY, "an invalid entity ID is skipped, at most two trees")

    def test_run_first_round_records_ids_in_the_seed(self):
        class Ctx:
            host = "web01"
            def __init__(self, seed):
                self.seed, self.evidence, self.ran = seed, [], []
            def over_budget(self):
                return False
            def run_tool(self, name, args):
                self.ran.append(name)
                self.evidence.append({"id": f"Q{len(self.evidence) + 1}"})
        ctx = Ctx(self.seed())
        inv.run_first_round(ctx)
        self.assertEqual(len(ctx.ran), 4)
        self.assertIn("Q1, Q2, Q3, Q4 were run automatically", ctx.seed["first_round"])

    def test_on_by_default(self):
        self.assertTrue(inv.FIRST_ROUND)


if __name__ == "__main__":
    unittest.main()

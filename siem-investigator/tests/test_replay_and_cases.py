"""Replay mode, Investigate now, cases that follow the latest verdict, and run
retention."""
import fcntl
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
INV_DIR = os.path.join(HERE, "..")
sys.path.insert(0, INV_DIR)
os.environ.setdefault("ELASTIC_URL", "https://localhost:9200")
os.environ.setdefault("ELASTIC_API_KEY", "test")

import investigate as inv


# The scripts' third-party modules are not needed here; stand-ins let them
# import on a machine without the investigator's environment
STUBS = """
import types
for _n in ("requests", "urllib3", "dotenv"):
    try:
        __import__(_n)
    except ImportError:
        _s = types.ModuleType(_n)
        _s.load_dotenv = lambda *a, **k: None
        _s.disable_warnings = lambda *a, **k: None
        _s.exceptions = types.SimpleNamespace(InsecureRequestWarning=Warning)
        _s.Session = object
        _s.RequestException = Exception
        sys.modules[_n] = _s
"""


def run_py(code, argv, env=None):
    """Run `code` in a fresh interpreter whose sys.argv is argv, from the
    investigator's directory, so module-level settings are read anew."""
    e = {**os.environ, "ELASTIC_URL": "https://localhost:9200", "ELASTIC_API_KEY": "test",
         "CORRELATE_ENV": os.devnull, **(env or {})}
    prog = f"import sys; sys.argv = {argv!r}; sys.path.insert(0, {INV_DIR!r})\n" + STUBS + code
    return subprocess.run([sys.executable, "-c", prog], env=e, cwd=INV_DIR,
                          capture_output=True, text=True, check=False)


class Replay(unittest.TestCase):
    def test_settings_forced_before_import(self):
        r = run_py("import investigate as inv, siem_common as sc, json\n"
                   "print(json.dumps([sc.CLOSE_BENIGN_ALERTS, inv.CASES_ENABLED, inv.INVESTIGATION_INDEX,"
                   " sc.MEMORY_MAX_CHARS, sc.ANALYST_NOTE_DAYS, inv.FLEET_HOST_CONTEXT,"
                   " inv.DEPLOYMENT_CONTEXT, sc.ti_enabled(), sc.STANDING_NOTES_FILE]))",
                   ["investigate.py", "--replay", "--report", "x", "--notes-file", "/tmp/n.json"],
                   {"CLOSE_BENIGN_ALERTS": "true", "CASES_ENABLED": "true",
                    "ABUSEIPDB_API_KEY": "k", "INVESTIGATION_INDEX": "siem-host-investigations"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout.strip().splitlines()[-1]),
                         [False, False, "siem-replay-investigations", 0, 0, False, False, False,
                          "/tmp/n.json"])

    def test_not_forced_without_replay(self):
        r = run_py("import siem_common as sc; print(sc.CLOSE_BENIGN_ALERTS)",
                   ["investigate.py", "--report", "x"], {"CLOSE_BENIGN_ALERTS": "true"})
        self.assertEqual(r.stdout.strip().splitlines()[-1], "True", r.stderr)

    def test_refuses_without_notes_file(self):
        r = run_py("import investigate as inv\ninv.replay_report('x', '/nonexistent/n.json', None)",
                   ["investigate.py", "--replay", "--report", "x", "--notes-file", "/nonexistent/n.json"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no notes file", r.stderr)

    def test_refuses_live_index(self):
        r = run_py("import investigate as inv\ninv.replay_report('x', '/tmp/n.json', None)",
                   ["investigate.py", "--replay", "--report", "x", "--notes-file", "/tmp/n.json"],
                   {"REPLAY_INDEX": "siem-host-investigations"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INVESTIGATION_INDEX", r.stderr)

    def test_clock(self):
        fixed = datetime(2026, 12, 9, 15, 0, tzinfo=timezone.utc)
        inv._REPLAY["as_of"] = fixed
        try:
            self.assertEqual(inv.query_now(), fixed)
            ctx = inv.Context({"host": "h", "first_alert": "2026-12-09T14:00:00Z"})
            self.assertEqual(ctx.end, fixed)
        finally:
            inv._REPLAY.clear()
        self.assertGreater(inv.query_now(), fixed)


class FollowCase(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.orig = inv.kibana
        inv.kibana = lambda method, path, **kw: self.calls.append((method, path, kw)) or {}

    def tearDown(self):
        inv.kibana = self.orig

    def case(self, **kw):
        return {"id": "c1", "version": "v1", "title": "[AI] Inconclusive DoH Alert on h",
                "severity": "medium", "tags": ["ai-investigation", "host:h", "verdict:inconclusive"], **kw}

    def patched(self):
        self.assertEqual(len(self.calls), 1)
        return self.calls[0][2]["json"]["cases"][0]

    def test_lower_verdict_updates_tag_and_title(self):
        inv.follow_case(self.case(), {"verdict": "benign", "severity": "low"},
                        "[AI] Benign Copilot DoH on h")
        c = self.patched()
        self.assertIn("verdict:benign", c["tags"])
        self.assertNotIn("verdict:inconclusive", c["tags"])
        self.assertEqual(c["title"], "[AI] Benign Copilot DoH on h")
        self.assertEqual(c["severity"], "medium")          # never lowered

    def test_analyst_title_kept(self):
        inv.follow_case(self.case(title="Pentest week, ah-win10"),
                        {"verdict": "benign", "severity": "low"}, "[AI] Benign X on h")
        self.assertEqual(self.patched()["title"], "Pentest week, ah-win10")

    def test_higher_verdict_raises_severity(self):
        inv.follow_case(self.case(), {"verdict": "likely_malicious", "severity": "high"},
                        "[AI] Likely Malicious X on h")
        c = self.patched()
        self.assertEqual(c["severity"], "high")
        self.assertIn("verdict:likely_malicious", c["tags"])

    def test_nothing_to_change(self):
        inv.follow_case(self.case(), {"verdict": "inconclusive", "severity": "low"},
                        "[AI] Inconclusive DoH Alert on h")
        self.assertEqual(self.calls, [])


class InvestigateNow(unittest.TestCase):
    def test_busy_refuses_and_changes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            orig_state, orig_open = inv.STATE_FILE, inv.open_queue
            inv.STATE_FILE = os.path.join(d, "state.json")
            inv.open_queue = lambda: self.fail("the queue must not be touched")
            try:
                with open(inv.STATE_FILE + ".lock", "w") as held:
                    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertLogs(inv.log, "ERROR") as logs:
                        self.assertEqual(inv.investigate_now("r1", "alice"), 3)
                self.assertIn(inv.BUSY_MARK, "\n".join(logs.output))
            finally:
                inv.STATE_FILE, inv.open_queue = orig_state, orig_open


class RunRetention(unittest.TestCase):
    def test_prune_by_age(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["PIPELINE_RUNS_DIR"] = d
            os.environ["RUN_KEEP_DAYS"] = "90"
            path = os.path.join(INV_DIR, "..", "assistant", "backend", "pipeline_runner.py")
            spec = importlib.util.spec_from_file_location("pipeline_runner", path)
            pr = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(pr)
            now = datetime.now(timezone.utc)
            old = (now - timedelta(days=91)).strftime("%Y%m%dT%H%M%SZ") + "-0000aaaa"
            new = (now - timedelta(days=89)).strftime("%Y%m%dT%H%M%SZ") + "-0000bbbb"
            for rid in (old, new):
                for ext in (".json", ".log"):
                    open(os.path.join(d, rid + ext), "w").close()
            pr.prune()
            self.assertEqual(sorted(os.listdir(d)), [new + ".json", new + ".log"])


if __name__ == "__main__":
    unittest.main()

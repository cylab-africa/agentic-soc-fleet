"""Evaluation fields in the reports: tokens per triage report (all providers'
usage formats), Security copies found by a closing verdict, and citations
removed per investigation. No SIEM, network or .env needed.

    python3 -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
for name in ("requests", "urllib3", "dotenv"):
    try:
        __import__(name)
    except ImportError:
        stub = types.ModuleType(name)
        stub.load_dotenv = lambda *a, **k: None
        stub.disable_warnings = lambda *a, **k: None
        stub.exceptions = SimpleNamespace(InsecureRequestWarning=Warning)
        stub.Session = object
        stub.RequestException = Exception
        sys.modules[name] = stub
os.environ.setdefault("CORRELATE_ENV", os.path.join(tempfile.gettempdir(), "no-such.env"))
os.environ.setdefault("ELASTIC_URL", "https://elastic.invalid:9200")
os.environ.setdefault("ELASTIC_API_KEY", "test-placeholder")
os.environ.setdefault("KIBANA_URL", "https://kibana.invalid:5601")
os.environ.setdefault("INVESTIGATE_STATE_FILE",
                      os.path.join(tempfile.mkdtemp(), "investigate-state.json"))

import siem_common  # noqa: E402
import correlate  # noqa: E402
import investigate  # noqa: E402


class TokenUsage(unittest.TestCase):
    def test_every_provider_format(self):
        siem_common.reset_llm_usage()
        for reply in ({"usage": {"prompt_tokens": 100, "completion_tokens": 20}},   # OpenAI style
                      {"usage": {"input_tokens": 5, "output_tokens": 5}},           # Anthropic
                      {"usageMetadata": {"totalTokenCount": 7}},                    # Gemini
                      {"prompt_eval_count": 3, "eval_count": 4}):                   # Ollama
            siem_common._count_usage(reply, {})
        self.assertEqual(siem_common.LLM_USAGE, {"tokens": 144, "calls": 4, "reported": True, "cache_read": 0, "cache_write": 0})

    def test_estimated_when_the_reply_has_no_usage(self):
        siem_common.reset_llm_usage()
        siem_common._count_usage({"response": "x" * 40}, {"prompt": "y" * 400})
        self.assertGreater(siem_common.LLM_USAGE["tokens"], 100)
        self.assertFalse(siem_common.LLM_USAGE["reported"])


class TriageReportFields(unittest.TestCase):
    def test_tokens_and_copies_in_the_report(self):
        written = []
        orig_write, orig_remember = correlate.write_doc, correlate.remember
        correlate.write_doc = lambda index, doc: written.append(doc)
        correlate.remember = lambda *a, **k: None
        try:
            now = datetime.now(timezone.utc)
            finding = {"verdict": "benign", "confidence": "medium", "summary": "s"}
            correlate.write_report("web01", [], [], finding, None, now - timedelta(hours=24), now,
                                   closed=[], irows=[{"count": 82, "source": "Suricata",
                                                      "alert_name": "ET INFO x"}],
                                   copies_found=0, usage={"tokens": 1234, "calls": 2, "reported": True})
        finally:
            correlate.write_doc, correlate.remember = orig_write, orig_remember
        doc = written[0]
        self.assertEqual((doc["tokens_used"], doc["model_calls"], doc["tokens_estimated"]), (1234, 2, False))
        self.assertEqual(doc["security_copies_found"], 0)
        self.assertEqual((doc["integration_alerts"], doc["alerts_closed"]), (82, 0))


class CopyLookup(unittest.TestCase):
    def test_integration_delay_default(self):
        self.assertEqual(correlate.INTEGRATION_DELAY_MINUTES, 7)

    def test_closed_copies_are_looked_up_on_request(self):
        seen = []
        orig = correlate.security_copies
        correlate.security_copies = lambda *a, **k: seen.append(k["open_only"]) or []
        try:
            row = {"count": 3, "source": "Suricata", "alert_name": "ET INFO x",
                   "event.dataset": "suricata.eve", "first_seen": "2026-12-03T10:00:00Z",
                   "last_seen": "2026-12-03T10:05:00Z"}
            correlate.copies_for("web01", [], [row], ["192.0.2.5"])
            correlate.copies_for("web01", [], [row], ["192.0.2.5"], open_only=False)
        finally:
            correlate.security_copies = orig
        self.assertEqual(seen, [True, False])


class Citations(unittest.TestCase):
    def test_removed_citations_are_counted(self):
        ctx = SimpleNamespace(evidence=[{"id": "Q1"}, {"id": "Q2", "error": "timeout"}],
                              citations=0, citations_removed=0)
        kept = investigate.Context.valid_ids(ctx, ["Q1", "Q2", "Q9"])
        self.assertEqual(kept, ["Q1"])
        self.assertEqual((ctx.citations, ctx.citations_removed), (3, 2))


if __name__ == "__main__":
    unittest.main()

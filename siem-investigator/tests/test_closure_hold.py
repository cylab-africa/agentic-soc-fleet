"""The closure hold must tie a new investigation to a closed case only by a
real detection rule or a verified indicator, never by the rule that copied
the alerts into .alerts-security ("Endpoint Security", "External Alerts").

Run from siem-investigator/:  python3 -m unittest discover -s tests -v
Needs no SIEM, no network and no .env: Kibana and the stores are replaced.
"""
import os
import sys
import tempfile
import types
import unittest
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

# The scripts' third-party modules are not needed for these tests; stand-ins
# let them import on a machine without the investigator's environment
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
# Placeholders only: every call to Elasticsearch and Kibana is replaced below
os.environ.setdefault("ELASTIC_URL", "https://elastic.invalid:9200")
os.environ.setdefault("ELASTIC_API_KEY", "test-placeholder")
os.environ.setdefault("KIBANA_URL", "https://kibana.invalid:5601")
os.environ.setdefault("INVESTIGATE_STATE_FILE",
                      os.path.join(tempfile.mkdtemp(), "investigate-state.json"))

import investigate as inv           # noqa: E402
import siem_common as sc            # noqa: E402

HOST = "ws-17"
DEFEND_COPY = "Endpoint Security (Elastic Defend)"
LSASS = "Credential Access via LSASS Memory Dump"
BACKUP = "Unusual Backup Tool Execution"


def defend_copy(_id, source_rule, copier=DEFEND_COPY):
    """A Security copy of an Elastic Defend alert, as security_copies returns it."""
    return {"_id": _id, "_index": ".internal.alerts-security.alerts-default-000001",
            "kibana.alert.rule.uuid": "uuid-endpoint-security", "rule_name": copier,
            "source_rule": source_rule, "copy": True, "ancestors": [f"raw-{_id}"]}


def closed_note(rules, indicators=()):
    return {"case_id": "c-old", "title": "AI investigation: ws-17", "rules": list(rules),
            "indicators": list(indicators)}


def ctx_for(alerts, copies, report=None, indicators=()):
    ctx = SimpleNamespace(host=HOST, case={"indicators": [
        {"value": v, "verified": True} for v in indicators]})
    ctx.hold_rules = inv.investigation_rules(alerts, copies, report)
    ctx.hold_self = {HOST}
    return ctx


class PromotionRuleNames(unittest.TestCase):
    def test_copy_rules(self):
        for name in ("Endpoint Security", "endpoint security (elastic defend)",
                     "External Alerts", "CrowdStrike External Alerts",
                     "Microsoft Defender XDR External Alerts", "  External Alerts "):
            self.assertTrue(sc.promotion_rule(name), name)

    def test_detection_rules(self):
        for name in (LSASS, BACKUP, "Endpoint Security Bypass via Driver",
                     "External Alerts Forwarder Stopped", "", None):
            self.assertFalse(sc.promotion_rule(name), name)

    def test_detection_name(self):
        self.assertEqual(sc.detection_name(defend_copy("a", LSASS)), LSASS)
        self.assertIsNone(sc.detection_name(defend_copy("a", None)))
        self.assertIsNone(sc.detection_name(defend_copy("a", "External Alerts")))
        self.assertEqual(sc.detection_name({"rule_name": BACKUP}), BACKUP)


class ClosureHold(unittest.TestCase):
    """The reported scenario: a backup-tool case was closed, then an
    unrelated credential-dumping Defend alert fires on the same host."""

    def setUp(self):
        self.lsass = [defend_copy("n1", LSASS)]
        self.inconclusive = {"verdict": "inconclusive"}
        patcher = mock.patch.object(inv, "ON_DEMAND", False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def notes(self, *notes):
        return mock.patch.object(inv, "analyst_notes_for", return_value=list(notes))

    def test_copy_rule_does_not_tie_unrelated_activity(self):
        # Closure records written by v0.2.1 hold the copying rule's name
        for old in (["Endpoint Security"], [DEFEND_COPY], ["External Alerts"],
                    ["Endpoint Security", "External Alerts", BACKUP]):
            ctx = ctx_for([], self.lsass)
            with self.notes(closed_note(old)):
                self.assertEqual(inv.closure_matches(ctx), [], old)
                self.assertFalse(inv.held_by_closure(ctx, self.inconclusive), old)

    def test_copy_rule_in_report_rule_names_ignored(self):
        report = {"rule_names": [f"Elastic Security: {DEFEND_COPY}",
                                 "CrowdStrike: CrowdStrike External Alerts"]}
        ctx = ctx_for([], [defend_copy("n1", None)], report)
        self.assertEqual(ctx.hold_rules, set())
        with self.notes(closed_note([DEFEND_COPY, "CrowdStrike External Alerts"])):
            self.assertFalse(inv.held_by_closure(ctx, self.inconclusive))

    def test_same_detection_rule_still_holds(self):
        ctx = ctx_for([], self.lsass)
        with self.notes(closed_note([LSASS])):
            matches = inv.closure_matches(ctx)
            self.assertEqual([m[1] for m in matches], [[f"rule {LSASS}"]])
            self.assertTrue(inv.held_by_closure(ctx, self.inconclusive))

    def test_shared_indicator_still_holds(self):
        ctx = ctx_for([], self.lsass, indicators=["evil.example.net"])
        with self.notes(closed_note([BACKUP], ["evil.example.net"])):
            self.assertTrue(inv.held_by_closure(ctx, self.inconclusive))

    def test_likely_malicious_never_held(self):
        ctx = ctx_for([], self.lsass)
        with self.notes(closed_note([LSASS])):
            self.assertFalse(inv.held_by_closure(ctx, {"verdict": "likely_malicious"}))

    def test_on_demand_never_held(self):
        ctx = ctx_for([], self.lsass)
        with self.notes(closed_note([LSASS])), mock.patch.object(inv, "ON_DEMAND", True):
            self.assertFalse(inv.held_by_closure(ctx, self.inconclusive))


class RecordedRules(unittest.TestCase):
    """What a case records about its alerts, and what a closed case is read back as."""

    def test_attach_names_the_detection_rule(self):
        posts = []

        def fake_kibana(method, path, **kw):
            if method == "GET":
                return []
            posts.append(kw["json"])
            return {}

        alerts = [defend_copy("n1", LSASS), defend_copy("n2", LSASS),
                  defend_copy("n3", "Suspicious PowerShell Script"),
                  defend_copy("n4", None),
                  {"_id": "d1", "_index": ".internal.alerts-security.alerts-default-000001",
                   "kibana.alert.rule.uuid": "uuid-custom", "rule_name": BACKUP}]
        with mock.patch.object(inv, "kibana", side_effect=fake_kibana):
            inv.attach_alerts("case-1", alerts)
        by_name = {p["rule"]["name"]: p["alertId"] for p in posts}
        self.assertEqual(by_name[LSASS], ["n1", "n2"])
        self.assertEqual(by_name["Suspicious PowerShell Script"], ["n3"])
        self.assertEqual(by_name[BACKUP], ["d1"])
        # No source rule on the copy: it keeps the copying rule's name, which
        # matching ignores
        self.assertEqual(by_name[DEFEND_COPY], ["n4"])

    def test_closed_case_activity_drops_copy_rules(self):
        comments = [
            {"type": "alert", "rule": {"id": "u1", "name": "Endpoint Security"}},
            {"type": "alert", "rule": {"id": "u2", "name": "External Alerts"}},
            {"type": "alert", "rule": {"id": "u3", "name": BACKUP}},
            {"type": "user", "created_by": {"username": "ai-investigator"},
             "comment": "| domain | `backup.example.org` | yes | x |"}]
        with mock.patch.object(inv, "kibana", return_value={"comments": comments}):
            got = inv.closed_case_activity({"id": "c-old", "description": ""},
                                           "ai-investigator")
        self.assertEqual(got["rules"], [BACKUP])
        self.assertEqual(got["indicators"], ["backup.example.org"])

    def test_round_trip(self):
        """A case attached with v0.2.2 and later closed holds back a repeat
        of its own detection, and nothing else."""
        posts = []
        with mock.patch.object(inv, "kibana", side_effect=lambda m, p, **kw:
                               [] if m == "GET" else posts.append(kw["json"]) or {}):
            inv.attach_alerts("case-1", [defend_copy("b1", BACKUP)])
        comments = [{"type": "alert", "rule": p["rule"]} for p in posts]
        with mock.patch.object(inv, "kibana", return_value={"comments": comments}):
            record = inv.closed_case_activity({"id": "case-1", "description": ""}, "x")
        note = closed_note(record["rules"], record["indicators"])
        with mock.patch.object(inv, "analyst_notes_for", return_value=[note]), \
                mock.patch.object(inv, "ON_DEMAND", False):
            repeat = ctx_for([], [defend_copy("b2", BACKUP)])
            other = ctx_for([], [defend_copy("n1", LSASS)])
            self.assertTrue(inv.held_by_closure(repeat, {"verdict": "inconclusive"}))
            self.assertFalse(inv.held_by_closure(other, {"verdict": "inconclusive"}))


class FetchedCopies(unittest.TestCase):
    def test_fetch_by_id_keeps_source_rule(self):
        hits = {"hits": {"hits": [
            {"_id": "n1", "_index": ".internal.alerts-security.alerts-default-000001",
             "fields": {"kibana.alert.rule.name": [DEFEND_COPY], "rule.name": [LSASS]}},
            {"_id": "d1", "_index": ".internal.alerts-security.alerts-default-000001",
             "fields": {"kibana.alert.rule.name": [BACKUP], "rule.name": ["ignored"]}},
            {"_id": "r1", "_index": ".ds-logs-endpoint.alerts-default-000001",
             "fields": {"rule.name": [LSASS]}}]}}
        with mock.patch.object(inv, "es", return_value=SimpleNamespace(json=lambda: hits)):
            rows = {r["_id"]: r for r in inv.fetch_alerts_by_id(["n1", "d1", "r1"])}
        self.assertEqual(sc.detection_name(rows["n1"]), LSASS)
        self.assertNotIn("source_rule", rows["d1"])
        self.assertEqual(sc.detection_name(rows["d1"]), BACKUP)
        self.assertEqual(sc.detection_name(rows["r1"]), LSASS)

    def test_security_copies_reads_source_rule(self):
        hits = {"hits": {"total": {"value": 2}, "hits": [
            {"_id": "n1", "_index": ".internal.alerts-security.alerts-default-000001",
             "_source": {"kibana.alert.rule.uuid": "u", "kibana.alert.rule.name": DEFEND_COPY,
                         "rule": {"name": LSASS}, "kibana.alert.ancestors.id": ["raw-1"]}},
            {"_id": "x1", "_index": ".internal.alerts-security.alerts-default-000001",
             "_source": {"kibana.alert.rule.uuid": "v",
                         "kibana.alert.rule.name": "CrowdStrike External Alerts",
                         "rule.name": ["Credential Theft"], "event.dataset": "crowdstrike.alert",
                         "kibana.alert.ancestors.id": ["raw-2"]}}]}}
        with mock.patch.object(sc, "es", return_value=SimpleNamespace(json=lambda: hits)), \
                mock.patch.object(sc, "ALERT_INDICES",
                                  [".alerts-security.alerts-default", "logs-endpoint.alerts-*"]):
            out = {c["_id"]: c for c in sc.security_copies(
                [{"_id": "raw-1", "_index": "logs-endpoint.alerts-default"}], HOST)}
        self.assertEqual(out["n1"]["source_rule"], LSASS)
        self.assertEqual(sc.detection_name(out["x1"]), "Credential Theft")


class EsqlCondition(unittest.TestCase):
    def test_esql_matches_python(self):
        # The ES|QL condition names the same rules as promotion_rule
        cond = inv.PROMOTION_RULE_ESQL.lower()
        self.assertIn('"endpoint security"', cond)
        self.assertIn('"endpoint security (elastic defend)"', cond)
        self.assertIn('ends_with(to_lower(kibana.alert.rule.name), "external alerts")', cond)


if __name__ == "__main__":
    unittest.main()

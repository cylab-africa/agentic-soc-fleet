"""v0.3.0: the verdict field must agree with the report's written conclusion,
and a title names one verdict.

Run from siem-investigator/:  python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import test_closure_hold  # noqa: E402,F401  (its stand-ins let the scripts import)
import investigate as inv  # noqa: E402


def final(verdict, conclusion):
    return {"verdict": verdict, "summary": inv.format_summary(
        f"Who: a host. What: alerts. When: today. How: unclear. Verdict: {conclusion}", verdict)}


class StatedVerdictTests(unittest.TestCase):
    def test_clear_forms(self):
        cases = {
            "Inconclusive at low confidence, not confirmed malicious.": "inconclusive",
            "Inconclusive, leaning benign. The verdict is recorded as likely_malicious at low confidence.": "inconclusive",
            "It leans benign, but the parent is unknown, so the verdict is inconclusive at low confidence "
            "rather than benign.": "inconclusive",
            "The evidence favors benign, but lineage is unverified, so the verdict is inconclusive with a "
            "benign lean.": "inconclusive",
            "Likely malicious at medium confidence, with no endpoint compromise.": "likely_malicious",
            "Benign: a scheduled job.": "benign",
            "False positive: the rule misfired.": "false_positive",
        }
        for text, want in cases.items():
            self.assertEqual(inv.stated_verdict(text), want, text)

    def test_unclear_is_left_alone(self):
        for text in ("The evidence favors benign, but nothing is certain.", "", None,
                     "Nothing here shows malicious intent."):
            self.assertIsNone(inv.stated_verdict(text), text)


class CheckVerdictTests(unittest.TestCase):
    def test_field_follows_the_conclusion(self):
        f = final("likely_malicious", "Inconclusive at low confidence; the logins are unexplained.")
        inv.check_verdict(f, "h")
        self.assertEqual(f["verdict"], "inconclusive")
        self.assertEqual(f["verdict_check"], {"field": "likely_malicious", "stated": "inconclusive",
                                              "kept": "inconclusive"})
        self.assertIn("verdict follows the conclusion", f["summary"])

    def test_conclusion_never_closes_alerts(self):
        f = final("inconclusive", "Benign: routine maintenance.")
        inv.check_verdict(f, "h")
        self.assertEqual(f["verdict"], "inconclusive")
        self.assertEqual(f["verdict_check"]["kept"], "inconclusive")

    def test_a_closing_field_is_corrected(self):
        f = final("benign", "Inconclusive, because the agent was offline.")
        inv.check_verdict(f, "h")
        self.assertEqual(f["verdict"], "inconclusive")

    def test_agreement_and_plain_malicious(self):
        for field, text in (("benign", "Benign: health checks."),
                            ("confirmed_malicious", "Malicious: credential dumping confirmed."),
                            ("likely_malicious", "Malicious, at medium confidence.")):
            f = final(field, text)
            inv.check_verdict(f, "h")
            self.assertEqual(f["verdict"], field)
            self.assertNotIn("verdict_check", f)


class TitleTests(unittest.TestCase):
    def test_one_verdict_per_title(self):
        t = inv.case_title("Likely Malicious Inconclusive Root who Alert with Unattributed sshd Logons on ws-2",
                           "inconclusive", "ws-2")
        self.assertEqual(t, "Inconclusive Root who Alert with Unattributed sshd Logons on ws-2")
        t = inv.case_title("Inconclusive Root 'who' ML Alerts on ws-2, Leaning Benign", "inconclusive", "ws-2")
        self.assertEqual(t, "Inconclusive Root 'who' ML Alerts on ws-2")
        t = inv.case_title("Inconclusive Scan", "likely_malicious", "ws-2")
        self.assertEqual(t, "Likely Malicious Scan on ws-2")

    def test_ordinary_titles_unchanged(self):
        self.assertEqual(inv.case_title("Benign OpenClaw and Zoom Activity on host-01", "benign", "host-01"),
                         "Benign OpenClaw and Zoom Activity on host-01")
        self.assertEqual(inv.case_title("Malicious Macro Execution", "confirmed_malicious", "h"),
                         "Confirmed Malicious Macro Execution on h")


if __name__ == "__main__":
    unittest.main()

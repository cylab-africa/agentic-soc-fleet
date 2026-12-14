"""Read-only mode: REMEDIATION_ENABLED=false in remediation.env turns
remediation off in the SIEM AI Assistant.

    cd assistant/backend && python3 -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import soc_assistant as sa  # noqa: E402


class ReadOnlyTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.env = os.path.join(d, "remediation.env")
        self.db = os.path.join(d, "fleet.db")
        open(self.db, "w").close()
        req = os.path.join(d, "remediation", "requests")
        os.makedirs(req)
        sa.CFG = SimpleNamespace(state_db=self.db, remediation_env=self.env,
                                 remediation_dir=os.path.join(d, "remediation"),
                                 remediation_policy=os.path.join(d, "policy.json"))
        with open(sa.CFG.remediation_policy, "w") as fh:
            fh.write('{"version": 2, "ops": {"kill_process": {"args": {"pid": "int"}}}}')

    def write(self, text):
        with open(self.env, "w") as fh:
            fh.write(text)

    def test_switch(self):
        self.assertTrue(sa.remediation_switch())                       # no file: on
        self.write("CONTAIN_ALLOW=\n")
        self.assertTrue(sa.remediation_switch())                       # not stated: on
        for off in ("false", "0", "no", "OFF", '"false"'):
            self.write(f"REMEDIATION_ENABLED={off}\nCONTAIN_ALLOW=\n")
            self.assertFalse(sa.remediation_switch(), off)
        self.write("REMEDIATION_ENABLED=true\n")
        self.assertTrue(sa.remediation_switch())

    def test_enabled_reports_read_only(self):
        self.write("REMEDIATION_ENABLED=false\n")
        ok, why = sa.remediation_enabled()
        self.assertFalse(ok)
        self.assertIn("read-only", why)
        self.assertIn("--remediation", why)


if __name__ == "__main__":
    unittest.main()

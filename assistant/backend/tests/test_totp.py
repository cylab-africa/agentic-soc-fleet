"""Two-factor sign-in (totp.py) and how the assistant uses it.

    cd assistant/backend && python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import totp  # noqa: E402

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"      # base32 of "12345678901234567890"


def now_code(secret, offset=0):
    return totp.code_at(secret, int(time.time() // 30) + offset)


class CodeTests(unittest.TestCase):
    def test_rfc6238_vectors(self):
        # RFC 6238 Appendix B (SHA-1), last 6 of the 8 digits
        for t, want in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"),
                        (2000000000, "279037")):
            self.assertEqual(totp.code_at(RFC_SECRET, t // 30), want)

    def test_drift_and_replay(self):
        now = 1_000_000_000
        step = now // 30
        prev = totp.code_at(RFC_SECRET, step - 1)
        self.assertEqual(totp.matching_step(RFC_SECRET, prev, now), step - 1)
        self.assertIsNone(totp.matching_step(RFC_SECRET, totp.code_at(RFC_SECRET, step - 2), now))
        self.assertIsNone(totp.matching_step(RFC_SECRET, prev, now, after=step - 1))   # used before
        self.assertIsNone(totp.matching_step(RFC_SECRET, "12345", now))
        self.assertIsNone(totp.matching_step(RFC_SECRET, "abcdef", now))

    def test_secret_and_uri(self):
        s = totp.new_secret()
        self.assertEqual(len(s), 32)
        self.assertIn("otpauth://totp/SIEM%20AI%20Assistant%3Akim?secret=" + s, totp.provisioning_uri(s, "kim"))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "totp.json")
        self.store = totp.Store(self.path)

    def enroll(self, user="kim"):
        secret = self.store.start_enrollment(user)
        ok, err = self.store.finish_enrollment(user, now_code(secret), "10.0.0.5")
        self.assertTrue(ok, err)
        return secret

    def test_on_by_default_and_switch(self):
        self.assertTrue(self.store.enabled())
        self.store.set_enabled(False, "admin")
        self.assertFalse(self.store.enabled())
        o = self.store.overview()
        self.assertEqual((o["enabled"], o["changed_by"]), (False, "admin"))
        self.store.set_enabled(True, "admin")
        self.assertTrue(self.store.enabled())

    def test_self_enrollment_and_file(self):
        first = self.store.start_enrollment("kim")
        self.assertEqual(self.store.start_enrollment("kim"), first)          # a reload keeps the key
        wrong = "000000" if now_code(first) != "000000" else "111111"
        self.assertFalse(self.store.finish_enrollment("kim", wrong)[0])
        self.assertFalse(self.store.enrolled("kim"))
        self.assertTrue(self.store.finish_enrollment("kim", now_code(first))[0])
        self.assertTrue(self.store.enrolled("kim"))
        self.assertIsNone(self.store.start_enrollment("kim"))                # already has an app
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertNotIn(first, json.dumps(self.store.overview()))           # no secrets in the overview

    def test_codes_are_single_use(self):
        secret = self.enroll()
        self.assertFalse(self.store.verify("kim", now_code(secret)))         # the setup code
        nxt = now_code(secret, 1)
        self.assertTrue(self.store.verify("kim", nxt))
        self.assertFalse(self.store.verify("kim", nxt))
        self.assertFalse(self.store.verify("nobody", nxt))

    def test_setup_expires(self):
        secret = self.store.start_enrollment("kim")
        data = json.load(open(self.path))
        data["pending"]["kim"]["started_at"] = "2000-01-01T00:00:00Z"
        json.dump(data, open(self.path, "w"))
        self.assertFalse(self.store.finish_enrollment("kim", now_code(secret))[0])
        self.assertNotEqual(self.store.start_enrollment("kim"), secret)       # a fresh key

    def test_reset(self):
        self.enroll()
        self.assertEqual([u["username"] for u in self.store.overview()["users"]], ["kim"])
        self.assertTrue(self.store.reset("kim"))
        self.assertFalse(self.store.enrolled("kim"))
        self.assertIsNotNone(self.store.start_enrollment("kim"))              # sets up again


class AssistantTests(unittest.TestCase):
    """The assistant's use: the sign-in step owed, code checks with a lockout."""

    @classmethod
    def setUpClass(cls):
        import soc_assistant as sa
        cls.sa = sa

    def setUp(self):
        sa = self.sa
        sa.CFG = SimpleNamespace(totp_file=os.path.join(tempfile.mkdtemp(), "t.json"), idle_min=30)
        sa.TOTP = totp.Store(sa.CFG.totp_file)
        sa.FAILURES.clear()
        self.secret = sa.TOTP.start_enrollment("kim")
        sa.TOTP.finish_enrollment("kim", now_code(self.secret, -1))
        self.s = SimpleNamespace(username="kim", mfa="ok")

    def test_check_and_lockout(self):
        sa = self.sa
        wrong = "000000" if now_code(self.secret) != "000000" else "111111"
        ok, err = sa.totp_check(self.s, wrong, "test", "10.0.0.5")
        self.assertEqual((ok, err[0]), (False, 400))        # not 401, which the web app reads as signed out
        for _ in range(sa.FAIL_LIMIT):
            sa.record_failure_kind("totp", "kim")
        ok, err = sa.totp_check(self.s, now_code(self.secret), "test", "x")
        self.assertEqual(err[0], 429)
        sa.FAILURES.clear()
        ok, err = sa.totp_check(self.s, now_code(self.secret), "test", "x")
        self.assertTrue(ok, err)

    def test_step_owed_at_sign_in(self):
        """Mirrors login(): verify with an app, enroll without one, nothing when off."""
        sa = self.sa
        owed = lambda user: (("verify" if sa.TOTP.enrolled(user) else "enroll") if sa.TOTP.enabled() else "ok")
        self.assertEqual((owed("kim"), owed("lee")), ("verify", "enroll"))
        sa.TOTP.set_enabled(False, "admin")
        self.assertEqual((owed("kim"), owed("lee")), ("ok", "ok"))
        self.assertFalse(sa.totp_enabled())

    def test_pending_session_expires(self):
        sa = self.sa
        s = sa.Session()
        now = sa.utcnow()
        s.sid, s.username, s.key, s.key_id = "sid1", "kim", "k", "id"
        s.created = s.last_seen = now
        s.expires = now + timedelta(hours=8)
        s.mfa, s.mfa_until = "verify", now - timedelta(seconds=1)
        s.chats = []
        sa.SESSIONS["sid1"] = s
        with mock.patch.object(sa, "end_session"):
            self.assertIsNone(sa.get_session("sid1"))
        s.mfa, s.mfa_until = "ok", now - timedelta(seconds=1)
        sa.SESSIONS["sid1"] = s
        self.assertIs(sa.get_session("sid1"), s)       # a finished sign-in is not cut short


if __name__ == "__main__":
    unittest.main()

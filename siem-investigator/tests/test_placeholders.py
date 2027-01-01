"""v0.4: placeholders. Internal IP addresses, internal host names
and user names are swapped for tokens before a model call and back after.

Run from siem-investigator/:  python3 -m unittest discover -s tests -v
"""
import ipaddress
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import test_closure_hold  # noqa: E402,F401  (its stand-ins let the scripts import)
import siem_common as sc  # noqa: E402
import correlate  # noqa: E402


def ph_with(**kw):
    ph = sc.Placeholders()
    ph.add_hosts(kw.get("hosts", []))
    ph.add_users(kw.get("users", []))
    return ph


class MaskTests(unittest.TestCase):
    def setUp(self):
        p1 = mock.patch.object(sc, "INTERNAL_IP_RANGES", [ipaddress.ip_network("10.0.0.0/8")])
        p2 = mock.patch.object(sc, "INTERNAL_DOMAIN_SUFFIXES", ["corp.example"])
        p1.start(); p2.start()
        self.addCleanup(p1.stop); self.addCleanup(p2.stop)

    def test_internal_values_become_tokens_public_ones_stay(self):
        ph = ph_with(hosts=["web01"], users=["jdoe"])
        text = ("jdoe logged in to web01 from 10.1.2.3, then web01.corp.example reached "
                "8.8.8.8 and db7.corp.example; root ran id")
        masked = ph.mask(text)
        for secret in ("jdoe", "web01", "10.1.2.3", "db7.corp.example"):
            self.assertNotIn(secret, masked)
        self.assertIn("8.8.8.8", masked, "public addresses stay for reputation reasoning")
        self.assertIn("root ran id", masked, "built-in accounts stay")
        self.assertEqual(ph.unmask(masked), text)

    def test_tokens_are_stable_and_case_insensitive_for_hosts(self):
        ph = ph_with(hosts=["WEB01"])
        a, b = ph.mask("web01"), ph.mask("WEB01 and web01")
        self.assertEqual(a, "HOST_1")
        self.assertEqual(b, "HOST_1 and HOST_1")

    def test_user_case_variants_are_one_user_token(self):
        # Finding 3: a user registered as JDOE must mask to the same USER token
        # in any casing, and never be mistaken for a HOST.
        ph = ph_with(users=["JDOE"], hosts=["web01"])
        toks = [ph.mask(v) for v in ("JDOE", "jdoe", "Jdoe")]
        self.assertEqual(toks, ["USER_1", "USER_1", "USER_1"])
        self.assertEqual(ph.unmask("USER_1"), "JDOE")

    def test_name_that_is_both_user_and_host_classifies_as_host(self):
        ph = ph_with(hosts=["svc01"], users=["svc01"])
        self.assertEqual(ph.mask("SVC01"), "HOST_1")

    def test_preregistered_user_masks_identically_across_calls(self):
        # Finding 4: a user present only in a later host's data is registered up
        # front (in correlate), so shared memory text masks identically every
        # time it is sent. Here both users exist before any masking.
        ph = ph_with(users=["alice", "bob"])
        first = ph.mask("bob logged in earlier")
        self.assertNotIn("bob", first)
        self.assertEqual(ph.mask("bob logged in earlier"), first)

    def test_no_partial_matches(self):
        ph = ph_with(users=["ann"])
        self.assertEqual(ph.mask("annual planning by ann"), "annual planning by USER_1")
        self.assertEqual(ph.mask("10.1.2.300"), "10.1.2.300", "not an address")

    def test_unmask_tool_arguments_deeply(self):
        ph = ph_with(hosts=["web01"], users=["jdoe"])
        ph.mask("web01 jdoe 10.9.9.9")
        args = {"host": "HOST_1", "filters": [{"field": "user.name", "value": "USER_1"}], "ip": "IP_1", "n": 3}
        self.assertEqual(ph.unmask(args), {"host": "web01", "filters": [{"field": "user.name", "value": "jdoe"}],
                                           "ip": "10.9.9.9", "n": 3})

    def test_prompt_parts(self):
        ph = ph_with(hosts=["web01"])
        self.assertEqual(ph.mask_prompt(["on web01", "step"]), ["on HOST_1", "step"])


class CallTests(unittest.TestCase):
    def test_call_with_tools_masks_and_unmasks(self):
        sent = {}

        def adapter(system, user, tools, force):
            sent["user"] = user
            return sc.ToolReply([{"name": "q", "args": {"host": "HOST_1"}}], "HOST_1 looks fine", 10)

        ph = ph_with(hosts=["web01"])
        with mock.patch.object(sc, "LLM_PLACEHOLDERS", True), \
                mock.patch.dict(sc.TOOL_ADAPTERS, {sc.LLM_API: adapter}):
            sc.use_placeholders(ph)
            try:
                reply = sc.call_with_tools("sys", ["about web01", "now"],
                                           [{"name": "q", "description": "", "parameters": {}}])
            finally:
                sc.use_placeholders(None)
        self.assertEqual(sent["user"], ["about HOST_1", "now"])
        self.assertEqual(reply.calls[0]["args"], {"host": "web01"})
        self.assertEqual(reply.text, "web01 looks fine")

    def test_on_unless_turned_off(self):
        self.addCleanup(sc.use_placeholders, None)
        for value, on in ((None, True), ("", True), ("true", True), ("false", False), ("off", False)):
            env = {k: v for k, v in os.environ.items() if k != "LLM_PLACEHOLDERS"}
            if value is not None:
                env["LLM_PLACEHOLDERS"] = value
            with mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(sc.env_bool("LLM_PLACEHOLDERS", True), on, value)
        self.assertTrue(sc.LLM_PLACEHOLDERS)
        ph = sc.Placeholders()
        self.assertIs(sc.use_placeholders(ph), ph)
        with mock.patch.object(sc, "LLM_PLACEHOLDERS", False):
            self.assertIsNone(sc.use_placeholders(ph))


class RunWideUserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for name, value in (("MEMORY_FILE", os.path.join(self.tmp, "MEMORY.md")),
                            ("KNOWN_USERS_FILE", os.path.join(self.tmp, ".known_users.json"))):
            patcher = mock.patch.object(sc, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_memory_users_reads_correlate_and_investigation_lines(self):
        text = ("- Entities: users alice, bob; processes python3\n"
                "- Scope: hosts h1; users carol, none recorded\n"
                "- Context: users not-a-list here\n")
        self.assertEqual(sc.memory_users(text), ["alice", "bob", "carol"])

    def test_run_wide_registration_covers_events_notes_context_and_memory(self):
        memory = "- Entities: users memuser; processes x\n- Scope: hosts h; users carol"
        ph = sc.Placeholders()
        correlate.register_run_users(
            ph, memory,
            alerts=[{"user.name": "alertuser"}],
            integration_rows=[{"user.name": "intuser"}],
            events=[{"user.name": "eventuser"}],
            notes=[{"created_by": "noteuser"}],
            contexts=[{"owner": "owneruser"}])
        names = ["memuser", "carol", "alertuser", "intuser", "eventuser", "noteuser", "owneruser"]
        masked = ph.mask(" ".join(names))
        for name in names:
            self.assertNotIn(name, masked)

    def test_names_typed_in_failed_logons_cannot_rewrite_the_instructions(self):
        ph = sc.Placeholders()
        ph.add_users(["Malicious", "benign", "verdict", "HIGH", "summary", "false_positive",
                      "inconclusive", "confidence", "jdoe"])
        self.assertEqual(ph.mask(correlate.PROMPT), correlate.PROMPT)
        self.assertEqual(ph.mask("jdoe"), "USER_1", "real names are still masked")

    def test_known_users_persist_for_the_next_run(self):
        sc.remember_users(["alice", "bob"])
        self.assertTrue({"alice", "bob"} <= set(sc.known_users()))
        ph = sc.Placeholders()
        ph.add_users(sc.known_users())
        self.assertNotIn("alice", ph.mask("alice logged in earlier"))

    def test_known_users_expire_unless_seen_again(self):
        start = sc.utcnow()
        def run(day, *names):          # one run: recall, find names in the data, save
            with mock.patch.object(sc, "utcnow", lambda: start + sc.timedelta(days=day)):
                ph = sc.Placeholders()
                correlate.register_run_users(ph, "", alerts=[{"user.name": n} for n in names])
                sc.remember_users(ph.seen_users)
                return set(sc.known_users())
        keep = sc.KNOWN_USERS_DAYS
        self.assertEqual(run(0, "alice", "typed-by-attacker"), {"alice", "typed-by-attacker"})
        self.assertEqual(run(keep - 1, "alice"), {"alice", "typed-by-attacker"})
        self.assertEqual(run(keep + 1), {"alice"}, "recalling a name does not renew it")
        with open(sc.KNOWN_USERS_FILE, encoding="utf-8") as fh:
            self.assertNotIn("typed-by-attacker", fh.read(), "gone from the file too")

    def test_known_users_reads_the_undated_list_and_ignores_damage(self):
        for text, want in (('["alice"]', ["alice"]), ('{"bob": "not a date"}', []), ("{", []), ("3", [])):
            with open(sc.KNOWN_USERS_FILE, "w", encoding="utf-8") as fh:
                fh.write(text)
            self.assertEqual(sc.known_users(), want, text)


if __name__ == "__main__":
    unittest.main()

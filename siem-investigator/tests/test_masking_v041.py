"""User names in free text, passwords in command lines, and placeholders for note
suggestions (v0.4.1). Mirrors transport/tests/placeholders.test.mjs."""
import json
import os
import re
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import correlate  # noqa: E402
import investigate as inv  # noqa: E402
import note_suggest as sug  # noqa: E402
import siem_common as sc  # noqa: E402

JS = open(os.path.join(os.path.dirname(__file__), "../../transport/tests/placeholders.test.mjs"), encoding="utf-8").read()


def js_list(name):
    body = JS.split(f"const {name} = [", 1)[1].split("];", 1)[0]
    return [(m.group(1) if m.group(1) is not None else m.group(2)) for m in re.finditer(r"""'([^']*)'|"([^"]*)\"""", body)]


class Passwords(unittest.TestCase):
    def test_same_cases_as_the_nodes(self):
        secrets, plain = js_list("SECRETS"), js_list("PLAIN")
        self.assertGreater(len(secrets), 12)
        for c in secrets:
            out = sc.redact_passwords(c)
            self.assertNotIn("Zq9x", out, c)
            self.assertEqual(sc.redact_passwords(out), out)
        for c in plain:
            self.assertEqual(sc.redact_passwords(c), c)

    def test_the_instructions_are_not_changed(self):
        for text in (inv.SYSTEM_PROMPT, sug.PROPOSE, sug.MERGE):
            self.assertEqual(sc.redact_passwords(text), text)
            self.assertEqual(sc.user_names_in(text, paths_only=True), [])


class Names(unittest.TestCase):
    def test_free_text(self):
        for text, want in (("cat /home/dave/x", "dave"), (r"C:\Users\frank\x", "frank"), (r"CORP\gina ran", "gina"),
                           ("Accepted password for ivy from 10.0.0.5", "ivy"), ("uid=1000(jane)", "jane"), ("USER=karl", "karl"),
                           (json.dumps({"p": r"C:\Users\lena\x"}), "lena")):
            self.assertIn(want, sc.user_names_in(text), text)
        self.assertEqual(sc.user_names_in(r"HKLM\SOFTWARE\Microsoft"), [])

    def test_speed(self):
        text = 'alice /usr/bin/python3 --token abcdefgh /home/alice/a@b.c user=bob "x"\n' * 8000
        t = time.time(); sc.user_names_in(text); sc.redact_passwords(text)
        self.assertLess(time.time() - t, 6)


class Calls(unittest.TestCase):
    def setUp(self):
        self.seen = []
        p = mock.patch.object(sc, "LLM_PLACEHOLDERS", True); p.start(); self.addCleanup(p.stop)
        self.addCleanup(sc.use_placeholders, None)

    def test_triage_prompt(self):
        ph = sc.Placeholders(); ph.add_hosts(["web01"]); sc.use_placeholders(ph)
        with mock.patch.dict(sc.ASK, {sc.LLM_API: lambda p: self.seen.append(p) or '{"summary": "USER_1 on HOST_1"}'}):
            reply = sc.ask_json(["Give a verdict.\n", "web01: cp /home/dave/a; tool --password Zq9x!k"])
        sent = "".join(self.seen[0])
        for secret in ("dave", "web01", "Zq9x"):
            self.assertNotIn(secret, sent)
        self.assertIn("dave on web01", reply)

    def test_note_suggestion_sees_tokens_and_returns_real_values(self):
        def model(prompt):
            self.seen.append(prompt)
            host = re.search(r'"hosts": \["(HOST_\d+)"\]', prompt).group(1)
            net = re.search(r"IP_\d+/24", prompt).group(0)
            return json.dumps({"useful": True, "text": f"Backup on {host}", "hosts": [host], "networks": [net]})
        with mock.patch.dict(sc.ASK, {sc.LLM_API: model}), mock.patch.object(sug, "fleet_agents", lambda: []), \
                mock.patch.object(sug, "known_users", lambda: ["dave"]):
            reply = sug.ask('Notes: [{"hosts": ["srv-9"], "networks": ["10.1.2.0/24"], "text": "dave runs it"}]', hosts=["srv-9"])
        for secret in ("srv-9", "10.1.2.0", "dave"):
            self.assertNotIn(secret, self.seen[0])
        self.assertEqual((reply["hosts"], reply["networks"], reply["text"]), (["srv-9"], ["10.1.2.0/24"], "Backup on srv-9"))
        self.assertIsNone(sc.current_placeholders())

    def test_account_named_like_an_instruction_word(self):
        ph = sc.Placeholders(); sc.use_placeholders(ph)
        with mock.patch.dict(sc.TOOL_ADAPTERS, {sc.LLM_API: lambda s, u, t, f: self.seen.append((s, u)) or sc.ToolReply([], "", 0)}):
            sc.call_with_tools("Call the answer tool.", "user=answer user=olga", [{"name": "answer", "description": "", "parameters": {}}])
        self.assertEqual(self.seen[0], ("Call the answer tool.", "user=answer user=USER_1"))


if __name__ == "__main__":
    unittest.main()

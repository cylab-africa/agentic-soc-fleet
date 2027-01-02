"""Analyst notes: which reports a note reaches (note_scope), what is suggested
(note_suggest) and how the assistant's settings service changes them.

    python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE),
                os.path.join(HERE, "..", "..", "assistant", "backend")]
import test_closure_hold  # noqa: E402,F401  (its stand-ins let siem_common import)
import note_scope as ns  # noqa: E402
import note_suggest as sug  # noqa: E402
import siem_common as sc  # noqa: E402

try:
    import settings_agent as agent  # noqa: E402
except ImportError:                 # an install of the investigator alone
    agent = None


def note(nid="a", text="A known-good tool", **kw):
    return {"id": nid, "text": text, "hosts": [], "networks": [], "alerts": [],
            "expires_at": None, "state": "active", "created_by": "kim",
            "created_at": "2026-12-01T00:00:00Z", **kw}


class ScopeTests(unittest.TestCase):
    def test_hosts_networks_and_alerts(self):
        m = ns.matches
        self.assertTrue(m(note(), "any"))
        self.assertTrue(m(note(hosts=["WS-17"]), "ws-17.example.edu"))
        self.assertTrue(m(note(hosts=["192.0.2.9"]), "ws", ["192.0.2.9"]))
        self.assertFalse(m(note(hosts=["ws-17"]), "ws-18"))
        self.assertTrue(m(note(networks=["192.0.2.0/24"]), "ws", ["192.0.2.9"]))
        self.assertTrue(m(note(networks=["192.0.2.0/24"]), "192.0.2.9"))
        self.assertFalse(m(note(networks=["192.0.2.0/24"]), "ws", ["198.51.100.1", "fe80::1"]))
        self.assertTrue(m(note(hosts=["x"], networks=["192.0.2.0/24"]), "x", []))
        n = note(hosts=["ws"], alerts=["ET POLICY *"])
        self.assertTrue(m(n, "ws", [], ["Suricata: ET POLICY Dropbox"]))
        self.assertFalse(m(n, "ws", [], ["ET SCAN Nmap"]))
        self.assertFalse(m(n, "other", [], ["ET POLICY Dropbox"]))
        self.assertTrue(m(note(alerts=["[x] Odd name"]), "ws", [], ["[X] odd NAME"]))

    def test_old_notes_keep_host_and_end_date(self):
        n = ns.upgrade({"id": "1", "text": "hello", "host": "ws", "expires_at": "2026-12-31T00:00:00Z"})
        self.assertEqual((n["hosts"], n["expires_at"][:10]), (["ws"], "2026-12-31"))
        self.assertFalse(ns.active(n, datetime(2027, 1, 1, tzinfo=timezone.utc)))
        self.assertTrue(ns.active(ns.upgrade({"id": "1", "text": "hello", "host": None})))
        # an unreadable end date or scope never becomes a note for everything, forever
        self.assertIsNone(ns.upgrade({"id": "1", "text": "hello", "expires_at": "soon"}))
        self.assertIsNone(ns.upgrade({"id": "1", "text": "hello", "host": 5}))

    def test_clean_scope(self):
        s, e = ns.clean_scope({"hosts": "ws-1, 192.0.2.0/24", "alerts": ["A", "a"], "expires_at": "2027-01-02"})
        self.assertEqual((s["hosts"], s["networks"], s["alerts"], s["expires_at"], e),
                         (["ws-1"], ["192.0.2.0/24"], ["A"], "2027-01-02T23:59:59Z", []))
        for bad in ({"hosts": ["a b"]}, {"networks": ["x"]}, {"alerts": ["*"]}, {"expires_at": "soon"},
                    {"hosts": {"a": 1}}):
            self.assertTrue(ns.clean_scope(bad)[1], bad)

    def test_merged_scope_stays_within_the_originals(self):
        a, b = note(hosts=["x"], alerts=["R1"]), note(hosts=["y"], alerts=["R2"])
        self.assertTrue(ns.within(note(hosts=["x"], alerts=["R1"]), [a, b]))
        self.assertFalse(ns.within(note(hosts=["x", "y"], alerts=["R1", "R2"]), [a, b]))  # x+R2
        self.assertTrue(ns.within(note(hosts=["x", "y"]), [note(hosts=["x"]), note(hosts=["y"])]))
        self.assertFalse(ns.within(note(), [note(hosts=["x"]), note(hosts=["y"])]))
        self.assertTrue(ns.within(note(networks=["192.0.2.0/25"]), [note(networks=["192.0.2.0/24"])]))
        self.assertFalse(ns.within(note(networks=["192.0.0.0/16"]), [note(networks=["192.0.2.0/24"])]))
        self.assertTrue(ns.within(note(alerts=["ET X"]), [note(alerts=["ET *"])]))
        self.assertFalse(ns.within(note(alerts=["E*"]), [note(alerts=["ET *"])]))
        end = "2026-12-31T00:00:00Z"
        self.assertFalse(ns.within(note(), [note(expires_at=end)]))
        self.assertTrue(ns.within(note(expires_at=end), [note(expires_at=end), note(expires_at=end)]))


class PromptTests(unittest.TestCase):
    def setUp(self):
        self.file = os.path.join(tempfile.mkdtemp(), "notes.json")
        self.closures = []
        for p in (mock.patch.object(sc, "STANDING_NOTES_FILE", self.file),
                  mock.patch.object(sc, "load_analyst_notes", lambda: self.closures)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(sc.reset_notes)

    def write(self, *notes, handled=()):
        with open(self.file, "w") as fh:
            json.dump({"notes": list(notes), "handled": {k: {} for k in handled}}, fh)
        sc.reset_notes()

    def test_only_matching_notes_specific_first(self):
        self.write(note("all", created_at="2026-12-05"), note("ws", hosts=["ws"]),
                   note("other", hosts=["zz"]), note("gone", state="removed"),
                   note("late", expires_at="2020-01-01T00:00:00Z"))
        found = sc.notes_for("ws")
        self.assertEqual([n["id"] for n in found], ["ws", "all"])
        text = sc.render_notes(found)
        self.assertIn("- N1 [ws] A known-good tool (by kim, 2026-12-01)", text)
        self.assertEqual(sc.applied_notes(["N2", "N9", "x"], found), ["all"])
        self.assertEqual(sc.applied_notes(None, found), [])

    def test_cap(self):
        self.write(*[note(str(i), "x" * 1000) for i in range(40)])
        self.assertLess(len(sc.notes_for("ws")), 8)

    def test_closure_counts_until_its_proposal_is_handled(self):
        at = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        self.closures = [{"case_id": "c1", "host": "ws", "closed_at": at, "title": "t", "closed_by": "kim",
                          "comments": [{"at": at, "text": "Authorized test"}]}]
        self.write()
        (n,) = sc.notes_for("ws")
        self.assertIn("Authorized test", n["text"])
        self.assertEqual(sc.notes_for("other"), [])
        self.write(handled=[ns.closure_key("c1", at)])
        self.assertEqual(sc.notes_for("ws"), [])

    def test_unreadable_file_is_no_notes(self):
        with open(self.file, "w") as fh:
            fh.write("{")
        sc.reset_notes()
        self.assertEqual(sc.notes_for("ws"), [])


class SuggestTests(unittest.TestCase):
    CLOSURE = {"case_id": "c1", "host": "ws", "closed_at": datetime.now(timezone.utc).isoformat(),
               "title": "AI investigation: ws", "rules": ["R1"], "comments": [{"at": "", "text": "Our backup tool."}]}

    def run_one(self, reply, closure=None, handled=()):
        data = {"proposals": {}, "merges": []}
        with mock.patch.object(sug, "ask", side_effect=reply if isinstance(reply, Exception) else lambda p, **kw: reply), \
                mock.patch.object(sug, "load_analyst_notes", lambda: [closure or self.CLOSURE]), \
                mock.patch.object(sug, "handled_closures", lambda: set(handled)):
            sug.propose_notes(data)
        return data["proposals"]

    def test_proposal(self):
        (p,) = self.run_one({"useful": True, "text": "The backup tool is ours.", "hosts": ["ws"],
                             "alerts": ["R1"], "until": None}).values()
        self.assertEqual((p["text"], p["alerts"], p["by_model"]), ("The backup tool is ours.", ["R1"], True))
        (p,) = self.run_one({"useful": False}).values()
        self.assertFalse(p["useful"])

    def test_bad_reply_falls_back_to_the_comment(self):
        for reply in ({"useful": True, "text": "x"}, {"useful": True, "text": "long enough", "networks": ["bad"]},
                      RuntimeError("down")):
            (p,) = self.run_one(reply).values()
            self.assertEqual((p["text"], p["hosts"], p["by_model"]), ("Our backup tool.", ["ws"], False))

    def with_notes(self, reply, *notes, pending=None):
        data, seen = {"proposals": pending or {}, "merges": []}, []
        with mock.patch.object(sug, "ask", side_effect=lambda p, **kw: seen.append(p) or reply), \
                mock.patch.object(sug, "load_analyst_notes", lambda: [self.CLOSURE]), \
                mock.patch.object(sug, "handled_closures", set), \
                mock.patch.object(sug, "all_notes", lambda: list(notes)):
            sug.propose_notes(data)
        return data["proposals"].get(ns.closure_key("c1", self.CLOSURE["closed_at"])), seen

    def test_existing_notes_are_compared(self):
        mine, other = note("a", "About ws", hosts=["ws"]), note("b", "Elsewhere", hosts=["zz"])
        by_alert = note("c", "Same alert", hosts=["yy"], alerts=["R*"])
        p, (prompt,) = self.with_notes({"covered_by": "N1"}, mine, other, by_alert)
        self.assertIn("About ws", prompt)
        self.assertIn("Same alert", prompt)
        self.assertNotIn("Elsewhere", prompt)
        self.assertEqual((p["useful"], p["covered_by"]), (False, "a"))

    def test_covered_only_by_a_note_that_applies(self):
        reply = {"covered_by": "N1", "text": "The backup tool is ours.", "hosts": ["ws"]}
        p, _ = self.with_notes(reply, note("c", hosts=["yy"], alerts=["R1"]))    # another host
        self.assertTrue(p["useful"])
        p, _ = self.with_notes(reply, note("c", hosts=["ws"], alerts=["R9"]))    # another alert
        self.assertTrue(p["useful"])
        p, _ = self.with_notes(dict(reply, covered_by="N7"))                     # no such note
        self.assertTrue(p["useful"])

    def test_covered_by_a_pending_proposal(self):
        old = {"key": "c0@t", "useful": True, "closed_at": "2020-01-01", "at": "", **note(None, "Proposed")}
        p, (prompt,) = self.with_notes({"covered_by": "P1"}, pending={"c0@t": old})
        self.assertIn("Proposed", prompt)
        self.assertEqual((p["useful"], p["covered_by"]), (False, "c0@t"))

    def test_update_keeps_the_end_date(self):
        end = "2099-01-01T00:00:00Z"
        reply = {"updates": "N1", "text": "The tool is ours, on both.", "hosts": ["yy", "ws"], "until": None}
        p, _ = self.with_notes(reply, note("a", hosts=["yy"], alerts=["R1"], expires_at=end))
        self.assertEqual((p["updates"], p["expires_at"], p["useful"]), ("a", end, True))
        p, _ = self.with_notes(dict(reply, updates="P1"), pending={
            "c0@t": {"key": "c0@t", "useful": True, "closed_at": "2020", "at": "", **note(None)}})
        self.assertNotIn("updates", p)

    def test_update_of_a_changed_note_is_written_again(self):
        key = ns.closure_key("c1", self.CLOSURE["closed_at"])
        stale = {"key": key, "useful": True, "updates": "gone", "at": "", **note(None)}
        p, seen = self.with_notes({"text": "A new note now", "hosts": ["ws"]}, pending={key: stale})
        self.assertEqual((len(seen), p["text"], "updates" in p), (1, "A new note now", False))

    def test_nothing_to_propose(self):
        key = ns.closure_key("c1", self.CLOSURE["closed_at"])
        self.assertEqual(self.run_one({}, handled=[key]), {})
        self.assertEqual(self.run_one({}, dict(self.CLOSURE, comments=[])), {})

    def merge(self, notes, *merges):
        data = {"proposals": {}, "merges": []}
        with mock.patch.object(sug, "ask", return_value={"merges": list(merges)}) as ask:
            sug.suggest_merges(data, notes)
            sug.suggest_merges(data, notes)          # unchanged notes: not asked again
        self.assertEqual(ask.call_count, 1)
        return data["merges"]

    def test_merge_kept_only_within_scope(self):
        notes = [note("a", hosts=["x"]), note("b", hosts=["y"])]
        ok = {"ids": ["N1", "N2"], "text": "Both hosts run it", "hosts": ["x", "y"]}
        (m,) = self.merge(notes, ok)
        self.assertEqual(sorted(m["originals"]), ["a", "b"])
        self.assertEqual(self.merge(notes, dict(ok, hosts=[])), [])
        self.assertEqual(self.merge(notes, dict(ok, ids=["N1"])), [])


@unittest.skipUnless(agent, "the assistant is not in this copy")
class AgentTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.file = os.path.join(self.d, ".standing_notes.json")
        self.n = 0

    def do(self, kind, **kw):
        self.n += 1
        req = {"id": f"20261207T0000{self.n:02}Z-0000000{self.n % 10}", "kind": kind, "requested_by": "kim", **kw}
        return agent.note_change(req, self.file, 5)

    def notes(self):
        agent.notes_snapshot(self.file, self.d)
        with open(os.path.join(self.d, "notes.json")) as fh:
            return json.load(fh)

    def suggest(self, **kw):
        with open(os.path.join(self.d, ".note_suggestions.json"), "w") as fh:
            json.dump({"proposals": {}, "merges": [], **kw}, fh)

    def test_add_edit_remove_restore(self):
        a = self.do("note_add", text="hello there", hosts=["ws"], expires_at=None)["note"]
        b = self.do("note_edit", note_id=a["id"], text="hello again", hosts=["ws"])["note"]
        self.assertEqual([n["state"] for n in self.notes()["notes"]], ["replaced", "active"])
        self.assertFalse(self.do("note_edit", note_id=a["id"], text="too late")["ok"])
        self.assertTrue(self.do("note_remove", note_id=b["id"])["ok"])
        self.assertFalse(self.do("note_remove", note_id=b["id"])["ok"])
        self.assertTrue(self.do("note_restore", note_id=b["id"])["ok"])
        self.assertFalse(self.do("note_add", text="expired one", expires_at="2020-01-01")["ok"])

    def test_limit(self):
        for _ in range(5):
            self.assertTrue(self.do("note_add", text="hello there")["ok"])
        self.assertFalse(self.do("note_add", text="hello there")["ok"])

    def test_damaged_file_is_never_overwritten(self):
        with open(self.file, "w") as fh:
            fh.write("{broken")
        with self.assertRaises(OSError):
            self.do("note_add", text="hello there")
        self.assertTrue(self.notes()["error"])
        with open(self.file) as fh:
            self.assertEqual(fh.read(), "{broken")

    def test_proposal_accepted_or_dismissed(self):
        p = {"key": "c1@t", "case_id": "c1", "title": "T", "useful": True, "text": "x", "closed_at": "t"}
        self.suggest(proposals={"c1@t": p, "c2@t": dict(p, key="c2@t"), "c3@t": dict(p, useful=False)})
        self.assertEqual(len(self.notes()["proposals"]), 2)
        n = self.do("note_add", text="from a case", closure="c1@t")["note"]
        self.assertEqual(n["source"], {"case_id": "c1", "title": "T"})
        self.do("proposal_dismiss", closure="c2@t")
        snap = self.notes()
        self.assertEqual((snap["proposals"], snap["handled"]), ([], ["c1@t", "c2@t"]))

    def test_accepted_update(self):
        a = self.do("note_add", text="on host x", hosts=["x"])["note"]
        p = {"key": "c1@t", "case_id": "c1", "useful": True, "text": "x", "closed_at": "t", "updates": a["id"]}
        self.suggest(proposals={"c1@t": p, "c2@t": dict(p, key="c2@t")})
        self.assertEqual(len(self.notes()["proposals"]), 2)
        self.assertTrue(self.do("note_edit", note_id=a["id"], text="on x and y", hosts=["x", "y"], closure="c1@t")["ok"])
        snap = self.notes()
        self.assertEqual([n["state"] for n in snap["notes"]], ["replaced", "active"])
        # the second update is of a note that has changed: hidden until written again
        self.assertEqual((snap["handled"], snap["proposals"]), (["c1@t"], []))

    def test_merge(self):
        a = self.do("note_add", text="on host x", hosts=["x"])["note"]
        b = self.do("note_add", text="on host y", hosts=["y"])["note"]
        m = {"id": "m1", "text": "on x and y", "originals": {a["id"]: a["text"], b["id"]: b["text"]}}
        self.suggest(merges=[dict(m, hosts=[]), dict(m, id="m2", hosts=["x", "y"])])
        self.assertFalse(self.do("merge_apply", merge_id="m1")["ok"])       # would reach all hosts
        self.assertTrue(self.do("merge_apply", merge_id="m2")["ok"])
        snap = self.notes()
        self.assertEqual([n["state"] for n in snap["notes"]], ["merged", "merged", "active"])
        self.assertEqual(snap["merges"], [])                                # no longer apply
        self.assertFalse(self.do("merge_apply", merge_id="m2")["ok"])

    def test_old_file_is_upgraded(self):
        with open(self.file, "w") as fh:
            json.dump({"notes": [{"id": "o", "text": "an old note", "host": "ws",
                                  "expires_at": "2099-01-01T00:00:00Z", "created_by": "kim"}]}, fh)
        self.do("note_add", text="a new note")
        self.assertEqual([n["hosts"] for n in self.notes()["notes"]], [["ws"], []])


if __name__ == "__main__":
    unittest.main()

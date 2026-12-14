"""Remediation catalogue (policy version 3) in the SIEM AI Assistant: argument
types, hidden arguments, per-node actions, previews and undo requests.

    cd assistant/backend && python3 -m unittest discover -s tests -v
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import soc_assistant as sa  # noqa: E402

POLICY = os.path.join(HERE, "..", "..", "..", "transport", "node", "policy.json")


class CatalogueTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.d = d
        self.db = os.path.join(d, "fleet.db")
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE bindings (node_uid TEXT, hostname TEXT, current_hostname TEXT, last_seen TEXT, exec_status TEXT)")
        v3 = {"live": True, "contained": False, "policy_version": 3, "platform": "linux", "exec_mode": "orchestrator",
              "actions": ["contain_host", "release_host", "block_ip", "unblock_ip", "disable_local_account",
                          "enable_local_account", "kill_process", "block_domain"]}
        con.execute("INSERT INTO bindings VALUES ('n-new', 'web01', 'web01', '2026-12-14T12:00:00Z', ?)", (json.dumps(v3),))
        con.execute("INSERT INTO bindings VALUES ('n-old', 'db02', 'db02', '2026-12-14T12:00:00Z', ?)",
                    (json.dumps({"live": True, "contained": False}),))
        con.commit()
        con.close()
        rdir = os.path.join(d, "remediation")
        for sub in ("requests", "sent", "results"):
            os.makedirs(os.path.join(rdir, sub))
        sa.CFG = SimpleNamespace(state_db=self.db, remediation_env=os.path.join(d, "remediation.env"),
                                 remediation_dir=rdir, remediation_policy=POLICY)
        self.s = SimpleNamespace(can_remediate=True, username="analyst1", key="k")
        sa.wait_for = lambda *a, **k: None

    def ask(self, op, args, node="n-new", reason="Confirmed attacker activity"):
        return sa.remediation_request(self.s, {"node_uid": node, "op": op, "args": args, "reason": reason},
                                      True, "127.0.0.1")

    def test_fleet_execution_mode(self):
        # A new install (no settings file) is dry-run
        self.assertFalse(sa.remediation_settings()["live"])
        res, err = self.ask("disable_local_account", {"user": "mallory"})
        self.assertFalse(res["live"])
        self.assertIn("dry-run for the fleet", " ".join(res["warnings"]))
        # Only administrators change it
        sa.user_is_admin = lambda s: s.username == "admin"
        self.assertEqual(sa.remediation_settings_change(self.s, {"live": True}, "127.0.0.1")[1][0], 403)
        admin = SimpleNamespace(username="admin")
        self.assertEqual(sa.remediation_settings_change(admin, {"live": "yes"}, "127.0.0.1")[1][0], 400)
        st, err = sa.remediation_settings_change(admin, {"live": True}, "127.0.0.1")
        self.assertIsNone(err)
        self.assertEqual((st["live"], st["changed_by"]), (True, "admin"))
        # Nodes that follow the orchestrator are live now; an analyst can still ask for a dry run
        res, err = self.ask("disable_local_account", {"user": "mallory"})
        self.assertTrue(res["live"])
        res, err = sa.remediation_request(self.s, {"node_uid": "n-new", "op": "disable_local_account",
                                                   "args": {"user": "mallory"}, "reason": "Confirmed attacker activity",
                                                   "dry_run": True}, True, "127.0.0.1")
        self.assertFalse(res["live"])
        self.assertTrue(res["dry_run"])
        # A host pinned to dry-run stays dry-run
        self.assertFalse(sa.node_effective_live({"exec_status": {"exec_mode": "dry-run"}}, True))
        self.assertTrue(sa.node_effective_live({"exec_status": {"exec_mode": "orchestrator"}}, True))
        self.assertIsNone(sa.node_effective_live({"exec_status": None}, True))
        # Administrators turn remediation off; requests are refused, the Settings view still shows it
        view, err = sa.remediation_settings_change(admin, {"enabled": False}, "127.0.0.1")
        self.assertIsNone(err)
        self.assertEqual((view["available"], view["enabled"], view["live"]), (True, False, True))
        ok, why = sa.remediation_enabled()
        self.assertFalse(ok)
        self.assertIn("Settings tab", why)
        self.assertEqual(self.ask("disable_local_account", {"user": "mallory"})[1][0], 503)
        view, err = sa.remediation_settings_change(admin, {"enabled": True}, "127.0.0.1")
        self.assertTrue(view["enabled"])
        self.assertIsNone(self.ask("disable_local_account", {"user": "mallory"})[1])
        # A read-only deployment (installer --no-remediation) cannot be turned on from here
        with open(sa.CFG.remediation_env, "w") as fh:
            fh.write("REMEDIATION_ENABLED=false\n")
        self.assertEqual(sa.remediation_settings_change(admin, {"enabled": True}, "127.0.0.1")[1][0], 503)
        self.assertFalse(sa.remediation_settings_view()["available"])

    def test_types_match_intent_js(self):
        bad = ["a;b", "$(id)", "`id`", 'a b"', "a'b", "../x", "a\nb", "a\rb", "\u0430dmin", "-rf", "", "x" * 300]
        good = {"username": "alice", "token": "evil.service", "domain": "evil.example", "label": "com.evil.agent",
                "ipnet": "203.0.113.9", "timestamp": "2026-12-14T11:50:00Z", "fingerprint": "SHA256:" + "A" * 43,
                "sha256": "a" * 64, "evidence": "rem-20261214T1-abcdef12"}
        for t, v in good.items():
            self.assertTrue(sa.REMEDIATION_TYPES[t](v), t)
            for b in bad:
                self.assertFalse(sa.REMEDIATION_TYPES[t](b), (t, b))
        for p in ["/tmp/x\nrm", "/etc/../etc/shadow", "/a/./b", "C:\\Windows\\..\\x", "C:\\a\\b?.exe", "/a//b", "rel/x"]:
            self.assertFalse(sa.REMEDIATION_TYPES["filepath"](p), p)
        for ip in ["10.0.0.0/0", "::/0", "1.2.3.4/33", "fe80::1%eth0"]:
            self.assertFalse(sa.REMEDIATION_TYPES["ipnet"](ip), ip)
        self.assertTrue(sa.REMEDIATION_TYPES["ipnet"]("2001:db8::/48"))
        # every type the policy uses is known here
        for spec in json.load(open(POLICY))["ops"].values():
            for t in spec["args"].values():
                t = t.rstrip("?")
                self.assertTrue(t.startswith("enum:") or t in sa.REMEDIATION_TYPES, t)

    def test_actions_hide_orchestrator_args(self):
        acts = {a["op"]: a for a in sa.remediation_actions()}
        self.assertEqual([x["name"] for x in acts["block_ip"]["args"]], ["ip", "direction"])
        self.assertEqual(acts["contain_host"]["args"], [])
        self.assertEqual(acts["block_ip"]["undo"], "unblock_ip")
        self.assertTrue(acts["unblock_ip"]["is_undo"])
        self.assertFalse(acts["block_ip"]["is_undo"])
        self.assertEqual(acts["block_ip"]["mitre"], "T1071, T1041")
        kp = {x["name"]: x for x in acts["kill_process"]["args"]}
        self.assertTrue(kp["tree"]["optional"])
        self.assertFalse(kp["start_time"]["optional"])

    def test_nodes_offer_what_they_run(self):
        nodes = {n["node_uid"]: n for n in sa.remediation_nodes()}
        self.assertIn("disable_local_account", nodes["n-new"]["actions"])
        self.assertEqual(nodes["n-old"]["actions"], ["contain_host", "release_host"])
        res, err = self.ask("disable_local_account", {"user": "mallory"}, node="n-old")
        self.assertIsNone(res)
        self.assertIn("a version older than v0.3.0", err[1])
        self.assertIsNone(nodes["n-old"]["version"])
        res, err = self.ask("disable_launch_item", {"label": "com.evil.agent"})
        self.assertIsNone(res)

    def test_preview_shows_commands_and_injects_nothing(self):
        res, err = self.ask("block_ip", {"ip": "198.51.100.0/24", "direction": "both", "protect": "evil:1"})
        self.assertIsNone(err)
        self.assertNotIn("protect", res["args"])
        self.assertTrue(any("198.51.100.0/24" in c for c in res["commands"]))
        self.assertEqual(res["undo"], "unblock_ip")
        res, err = self.ask("kill_process", {"pid": "4242", "start_time": "2026-12-14T11:50:00Z", "tree": "true"})
        self.assertIsNone(err)
        self.assertEqual(res["args"], {"pid": 4242, "start_time": "2026-12-14T11:50:00Z", "tree": True})
        self.assertIn("cannot be undone", " ".join(res["warnings"]))
        res, err = self.ask("block_domain", {"domain": "evil.example"})
        self.assertIn("DNS over HTTPS", " ".join(res["warnings"]))
        res, err = self.ask("disable_local_account", {"user": "alice; reboot"})
        self.assertIsNone(res)

    def test_undo_must_name_a_matching_request_on_this_node(self):
        sent = os.path.join(sa.CFG.remediation_dir, "sent")
        rid = "rem-20261214T120000Z-ab12cd34"
        with open(os.path.join(sent, f"{rid}.json"), "w") as fh:
            json.dump({"id": rid, "node_uid": "n-new", "op": "block_ip", "args": {"ip": "198.51.100.7", "direction": "both"},
                       "requested_by": "analyst2"}, fh)
        res, err = self.ask("unblock_ip", {"evidence_id": rid})
        self.assertIsNone(err)
        self.assertEqual(res["undoes"]["op"], "block_ip")
        self.assertEqual(self.ask("enable_local_account", {"evidence_id": rid})[1][0], 400)
        self.assertEqual(self.ask("unblock_ip", {"evidence_id": "rem-20261214T120000Z-ffffffff"})[1][0], 400)


if __name__ == "__main__":
    unittest.main()

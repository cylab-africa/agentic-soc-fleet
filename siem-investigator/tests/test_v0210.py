"""v0.2.10: notes about traffic with an address (scope "sources"), proposals
that must reach their own case, no hosts for broadcast addresses, and the
sample behind authentication "successes" that name no user or source.

Run from siem-investigator/:  python3 -m unittest discover -s tests -v
Needs no SIEM, no network and no .env.
"""
import ipaddress
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import test_closure_hold  # noqa: E402,F401  (its stand-ins let the scripts import)
import correlate  # noqa: E402
import investigate as inv  # noqa: E402
import note_scope as ns  # noqa: E402
import note_suggest as sug  # noqa: E402
import siem_common as sc  # noqa: E402

PENTEST = ["198.51.100.82/31", "198.51.100.84/30", "198.51.100.88/31"]


def note(nid="a", text="Authorized pentest hosts", **kw):
    base = {"id": nid, "text": text, "hosts": [], "networks": [], "sources": [], "alerts": [],
            "expires_at": None, "state": "active", "created_by": "kim",
            "created_at": "2026-12-01T00:00:00Z"}
    base.update(kw)
    return base


class SourceScopeTests(unittest.TestCase):
    def test_clean_scope(self):
        s, e = ns.clean_scope({"sources": "198.51.100.85, 10.0.0.0/8"})
        self.assertEqual((s["sources"], e), (["198.51.100.85/32", "10.0.0.0/8"], []))
        _, e = ns.clean_scope({"sources": ["not-an-ip"]})
        self.assertTrue(e)

    def test_upgrade_adds_sources(self):
        self.assertEqual(ns.upgrade({"id": "x", "text": "older note", "hosts": []})["sources"], [])

    def test_matches_on_the_other_side_of_the_alerts(self):
        n = note(sources=PENTEST)
        self.assertTrue(ns.matches(n, "siem-01", ["10.20.30.21"], [], ["198.51.100.88"]))
        self.assertFalse(ns.matches(n, "siem-01", ["10.20.30.21"], [], ["198.51.100.7"]))
        self.assertFalse(ns.matches(n, "siem-01", ["10.20.30.21"]))          # no peers
        # the host's own address never counts as the other side
        self.assertFalse(ns.matches(n, "198.51.100.85", ["198.51.100.85"], [], ["198.51.100.85"]))
        # hosts and alert names still narrow it
        narrow = note(sources=PENTEST, hosts=["vpn-gw"], alerts=["ET SCAN *"])
        self.assertTrue(ns.matches(narrow, "vpn-gw", [], ["ET SCAN Nmap"], ["198.51.100.83"]))
        self.assertFalse(ns.matches(narrow, "siem-01", [], ["ET SCAN Nmap"], ["198.51.100.83"]))
        self.assertFalse(ns.matches(narrow, "vpn-gw", [], ["Other"], ["198.51.100.83"]))

    def test_the_old_scope_reaches_no_target(self):
        """A v0.2.9 note: pentest ranges typed as host ranges."""
        wrong = note(networks=PENTEST)
        self.assertFalse(ns.matches(wrong, "siem-01", ["10.20.30.21"], [], ["198.51.100.88"]))
        self.assertEqual(ns.unmatched_networks(wrong, ["10.20.30.21", "10.60.0.165"]), PENTEST)
        self.assertEqual(ns.unmatched_networks(note(networks=["10.20.30.0/24"]), ["10.20.30.21"]), [])

    def test_scope_text_and_within(self):
        self.assertEqual(ns.scope_text(note(sources=["198.51.100.82/31"])),
                         "all hosts; traffic with: 198.51.100.82/31")
        orig = [note(sources=["198.51.100.80/28"])]
        self.assertTrue(ns.within(note(sources=["198.51.100.84/30"]), orig))
        self.assertFalse(ns.within(note(sources=["198.51.0.0/16"]), orig))
        self.assertFalse(ns.within(note(), orig))                 # dropping sources widens it
        self.assertTrue(ns.within(note(sources=["10.0.0.1/32"]), [note()]))

    def test_notes_for_passes_the_peers(self):
        data = {"notes": [note("p", sources=PENTEST), note("h", hosts=["other"])], "handled": set()}
        with mock.patch.object(sc, "_notes_data", lambda: data), \
                mock.patch.object(sc, "analyst_notes_for", lambda host: []):
            got = sc.notes_for("siem-01", ["10.20.30.21"], [], ["198.51.100.88", "10.20.30.21"])
            self.assertEqual([n["id"] for n in got], ["p"])
            self.assertEqual(sc.notes_for("siem-01", ["10.20.30.21"], [], ["8.8.8.8"]), [])


class ProposalScopeTests(unittest.TestCase):
    """A model reply that puts the pentest ranges in the host ranges, for
    closures on three target hosts, as seen in a pilot."""
    ADDRS = {"siem-01": ["10.20.30.21"], "vpn-gw": ["10.20.30.1"]}
    REPLY = {"useful": True, "text": "198.51.100.82-89 are the red team's authorized pentest hosts.",
             "hosts": [], "networks": PENTEST, "alerts": [], "until": None}

    def closure(self, host):
        return {"case_id": f"c-{host}", "host": host, "closed_at": datetime.now(timezone.utc).isoformat(),
                "title": f"[AI] scanning on {host}", "rules": ["ET SCAN Nmap"],
                "comments": [{"at": "", "text": "Red team authorized pentest from 198.51.100.82-89."}]}

    def propose(self, host, reply=None, notes=(), addresses=None):
        addrs = (lambda h: list(self.ADDRS.get(h, []))) if addresses is None else (lambda h: addresses)
        with mock.patch.object(sug, "ask", lambda p, **kw: dict(reply or self.REPLY)), \
                mock.patch.object(sug, "host_addresses", side_effect=lambda h: (
                    [h] if h.count(".") == 3 and h.replace(".", "").isdigit() else addrs(h))):
            return sug.propose(self.closure(host), list(notes))

    def test_pentest_ranges_move_to_sources(self):
        for host in ("siem-01", "vpn-gw", "10.20.30.255"):
            p = self.propose(host)
            self.assertEqual((p["hosts"], p["networks"], p["sources"]), ([], [], PENTEST), host)
            self.assertTrue(p["scope_repaired"])
            self.assertTrue(sug.reaches(p, self.closure(host), self.ADDRS.get(host, [host])))

    def test_a_correct_host_range_is_kept(self):
        reply = dict(self.REPLY, networks=["10.20.30.0/24"], text="Backups run on the lab subnet.")
        p = self.propose("siem-01", reply)
        self.assertEqual((p["networks"], p["sources"]), (["10.20.30.0/24"], []))
        self.assertNotIn("scope_repaired", p)

    def test_unknown_addresses_leave_ranges_alone(self):
        p = self.propose("ws-unknown", addresses=[])
        self.assertEqual(p["networks"], PENTEST)          # the assistant flags it instead

    def test_wrong_host_gets_the_case_host(self):
        p = self.propose("siem-01", dict(self.REPLY, networks=[], hosts=["other-host"]))
        self.assertEqual(p["hosts"], ["other-host", "siem-01"])

    def test_update_of_an_all_hosts_note_stays_all_hosts(self):
        old = note("o", sources=PENTEST)
        reply = dict(self.REPLY, updates="N1", hosts=["somewhere"], networks=[])
        p = self.propose("siem-01", reply, notes=[old])
        self.assertEqual((p.get("updates"), p["hosts"]), ("o", []))

    def test_related_needs_the_host_in_the_range(self):
        c = self.closure("siem-01")
        wrong = note("w", networks=PENTEST)
        right = note("r", networks=["10.20.30.0/24"])
        everywhere = note("e")
        got = [n["id"] for n in sug.related(c, [wrong, right, everywhere], ["10.20.30.21"])]
        self.assertEqual(got, ["r", "e"])


class BroadcastTests(unittest.TestCase):
    def test_can_be_host(self):
        for ip in ("10.20.30.255", "10.20.30.0", "255.255.255.255", "224.0.0.251",
                   "0.0.0.0", "127.0.0.1", "ff02::1", "x"):
            self.assertFalse(correlate._can_be_host(ip), ip)
        for ip in ("10.20.30.27", "10.60.0.188", "fd00::5"):
            self.assertTrue(correlate._can_be_host(ip), ip)

    def test_configured_subnet(self):
        with mock.patch.object(correlate, "INTERNAL_IP_RANGES", [ipaddress.ip_network("10.1.0.0/23")]):
            self.assertFalse(correlate._can_be_host("10.1.1.255"))
            self.assertTrue(correlate._can_be_host("10.1.0.200"))

    def test_attribution_skips_broadcast(self):
        rows = [{"_kind": "network", "source.ip": "198.51.100.83", "destination.ip": "10.20.30.255", "count": 4},
                {"_kind": "network", "source.ip": "10.20.30.232", "destination.ip": "10.20.30.255", "count": 75}]
        out, unattributed = correlate.attribute_integration_alerts(rows, {}, {})
        self.assertEqual(sorted(out), ["10.20.30.232"])
        self.assertEqual(unattributed, 4)

    def test_known_host_keeps_its_name(self):
        rows = [{"_kind": "network", "source.ip": "198.51.100.83", "destination.ip": "10.0.0.255"}]
        out, _ = correlate.attribute_integration_alerts(rows, {}, {"10.0.0.255": "odd-server"})
        self.assertEqual(sorted(out), ["odd-server"])

    def test_peer_ips(self):
        alerts = [{"source.ip": "198.51.100.88", "destination.ip": "10.20.30.28"}]
        irows = [{"source.ip": "198.51.100.83", "destination.ip": ["10.20.30.28"], "count": 9}]
        self.assertEqual(correlate.peer_ips(alerts, irows, ["10.20.30.28"]), ["198.51.100.83", "198.51.100.88"])


class UnnamedSuccessTests(unittest.TestCase):
    TYPES = {f: "keyword" for f in ["@timestamp", "event.outcome", "user.name", "process.name",
                                    "system.auth.ssh.event", "data_stream.dataset", "message"]}

    def run_sample(self, rows, found, fail_message=False):
        seen = []

        def esql(q, params=None):
            seen.append(q)
            if fail_message and "message" in q:
                raise RuntimeError("unsupported type")
            return [dict(r) for r in found]
        types = dict(self.TYPES, **{"source.ip": "ip"})
        with mock.patch.object(inv, "esql", esql), \
                mock.patch.object(inv, "field_types", lambda idx, want: {f: types[f] for f in want if f in types}):
            out = inv.unnamed_success(rows, ["logs-system.auth-*"], ["@timestamp >= x"], inv.Params())
        return out, seen

    def test_sample_for_unnamed_successes(self):
        rows = [{"count": 41, "host.name": "app-03", "event.outcome": "success", "process.name": "sshd"}]
        found = [{"@timestamp": "2026-12-10T08:39:14Z", "process.name": "sshd",
                  "message": "Received disconnect from 198.51.100.85 port 51234:11: Bye Bye [preauth] " + "x" * 400}]
        out, seen = self.run_sample(rows, found)
        (title, sample, note_text), = out
        self.assertIn("name no user", title)
        self.assertEqual(len(sample[0]["message"]), 300)
        self.assertIn("user.name IS NULL", seen[0])
        self.assertIn("source.ip IS NULL", seen[0])
        self.assertIn("Accepted", note_text)

    def test_named_logons_need_no_sample(self):
        rows = [{"count": 3, "event.outcome": "success", "user.name": "admin", "source.ip": "10.60.0.100"},
                {"count": 40, "event.outcome": "failure"}]
        self.assertEqual(self.run_sample(rows, [{"x": 1}]), ([], []))

    def test_message_that_cannot_be_read(self):
        rows = [{"count": 41, "event.outcome": "success"}]
        out, seen = self.run_sample(rows, [{"process.name": "sshd"}], fail_message=True)
        self.assertEqual(len(seen), 2)
        self.assertNotIn("message", seen[1])
        self.assertEqual(out[0][1], [{"process.name": "sshd"}])


if __name__ == "__main__":
    unittest.main()

"""The investigation queue: correlation reports waiting for investigate.py.

A small SQLite database beside the scripts. Triage (correlate.py) writes
reports to Elasticsearch on its own schedule; investigate.py adds the ones that
qualify here and works through them, most urgent first, one at a time.

One waiting entry per host. A report for a host that is already waiting joins
its entry, so one investigation covers them all, instead of being skipped. A
host investigated within the cooldown waits it out (not_before); a report that
is urgent does not.

Priority, highest first: an analyst's request, then the report's verdict and
confidence, its alerts' severity and the host's criticality. It rises by
AGING points for every hour waited, so nothing starves behind a busy host.

Only investigate.py writes the database, holding its run lock, except for an
analyst's request, which may be added while an investigation runs. Standard
library only, and no dependency on siem_common, so it can be tested alone.
"""

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone

REQUESTED = 1000          # an analyst's request outranks everything else
VERDICT_POINTS = {"malicious": 60, "inconclusive": 20}
CONFIDENCE_POINTS = {"high": 15, "medium": 8, "low": 0}
SEVERITY_POINTS = {"critical": 12, "high": 8, "medium": 4, "low": 0}
CRITICALITY_POINTS = {"critical": 12, "high": 10, "medium": 5}

SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL, state TEXT NOT NULL,       -- queued running done failed expired skipped
  priority REAL NOT NULL, requested_by TEXT, urgent INTEGER NOT NULL DEFAULT 0,
  queued_at TEXT NOT NULL, not_before TEXT, started_at TEXT, finished_at TEXT,
  attempts INTEGER NOT NULL DEFAULT 0, note TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS one_waiting_per_host ON entries(host) WHERE state = 'queued';
CREATE INDEX IF NOT EXISTS entries_state ON entries(state);
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY, entry INTEGER NOT NULL, added_at TEXT NOT NULL,
  report TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def utcnow():
    return datetime.now(timezone.utc)


def stamp(dt):
    """One fixed-width UTC format, so stored times compare as text."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def unstamp(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def urgent(report):
    """High-confidence malicious: investigated at once, cooldown or not."""
    return report.get("verdict") == "malicious" and report.get("confidence") == "high"


def priority(report):
    verdict = report.get("verdict") or ("malicious" if report.get("is_correlated") else "")
    low = lambda key: str(report.get(key) or "").strip().lower()
    return (VERDICT_POINTS.get(verdict, 10) + CONFIDENCE_POINTS.get(low("confidence"), 0)
            + SEVERITY_POINTS.get(low("max_severity"), 0)
            + CRITICALITY_POINTS.get(low("criticality"), 0))


class Queue:
    def __init__(self, path, aging=2.0):
        self.path, self.aging = path, float(aging)
        fresh = not os.path.exists(path)
        # autocommit: every multi-step change below opens its own transaction
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        if fresh:
            os.chmod(path, 0o600)

    def close(self):
        self.db.close()

    # ---------------------------------------------------------------- meta

    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set(self, key, value):
        self.db.execute("INSERT INTO meta(key, value) VALUES(?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))

    # ---------------------------------------------------------------- adding

    def known(self, report_id):
        return self.db.execute("SELECT 1 FROM reports WHERE id = ?", (report_id,)).fetchone() is not None

    def add(self, report, requested_by=None, not_before=None, now=None, attempts=0, queued_at=None):
        """Queue a report. Returns "queued", "merged" (the host was already
        waiting) or "known" (queued before; ignored unless an analyst asks)."""
        now = now or utcnow()
        rid, host = report["id"], report["host"]
        if self.known(rid) and not requested_by:
            return "known"
        points = priority(report) + (REQUESTED if requested_by else 0)
        rush = bool(requested_by) or urgent(report)
        wait = None if rush or not not_before else stamp(not_before)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT * FROM entries WHERE host = ? AND state = 'queued'",
                                  (host,)).fetchone()
            if row:
                entry, result = row["id"], "merged"
                # The most urgent report sets the entry's place; a rush lifts a
                # cooldown wait, and an ordinary report never adds one
                self.db.execute(
                    "UPDATE entries SET priority = MAX(priority, ?), urgent = MAX(urgent, ?), "
                    "requested_by = COALESCE(requested_by, ?), "
                    "not_before = CASE WHEN ? THEN NULL ELSE not_before END WHERE id = ?",
                    (points, int(rush), requested_by, int(rush), entry))
            else:
                result = "queued"
                entry = self.db.execute(
                    "INSERT INTO entries(host, state, priority, requested_by, urgent, queued_at, "
                    "not_before, attempts) VALUES(?, 'queued', ?, ?, ?, ?, ?, ?)",
                    (host, points, requested_by, int(rush), stamp(queued_at or now), wait,
                     attempts)).lastrowid
            self.db.execute(
                "INSERT INTO reports(id, entry, added_at, report) VALUES(?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET entry = excluded.entry, added_at = excluded.added_at, "
                "report = excluded.report", (rid, entry, stamp(now), json.dumps(report)))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return result

    # ---------------------------------------------------------------- working

    def _score(self, row, now):
        waited = max(0.0, (now - unstamp(row["queued_at"])).total_seconds() / 3600)
        return row["priority"] + self.aging * waited

    def waiting(self, now=None):
        """Waiting entries, next first: those that may start now by score, then
        those waiting out a cooldown or a retry delay by when they may start."""
        now = now or utcnow()
        rows = [dict(r) for r in self.db.execute("SELECT * FROM entries WHERE state = 'queued'")]
        for r in rows:
            r["score"] = round(self._score(r, now), 1)
            r["ready"] = not r["not_before"] or unstamp(r["not_before"]) <= now
        rows.sort(key=lambda r: (not r["ready"], r["not_before"] if not r["ready"] else "",
                                 -r["score"], r["queued_at"]))
        return rows

    def ready(self, requested_only=False, now=None):
        return [r for r in self.waiting(now) if r["ready"]
                and (r["requested_by"] or not requested_only)]

    def reports(self, entry_id):
        return [json.loads(r["report"]) for r in self.db.execute(
            "SELECT report FROM reports WHERE entry = ? ORDER BY added_at, id", (entry_id,))]

    def settle(self, report_id):
        """A report that needs no investigation: remembered, in no entry."""
        self.db.execute("UPDATE reports SET entry = 0 WHERE id = ?", (report_id,))

    def start(self, entry_id, now=None):
        self.db.execute("UPDATE entries SET state = 'running', started_at = ?, "
                        "attempts = attempts + 1 WHERE id = ?", (stamp(now or utcnow()), entry_id))

    def finish(self, entry_id, state="done", note=None, now=None):
        self.db.execute("UPDATE entries SET state = ?, finished_at = ?, note = ? WHERE id = ?",
                        (state, stamp(now or utcnow()), note, entry_id))

    def retry(self, entry_id, not_before=None, note=None):
        """Back to waiting. Reports for the host that arrived meanwhile are in
        an entry of their own, which takes these over."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            me = self.db.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
            other = self.db.execute("SELECT * FROM entries WHERE host = ? AND state = 'queued' "
                                    "AND id != ?", (me["host"], entry_id)).fetchone()
            wait = stamp(not_before) if not_before else None
            if other:
                self.db.execute("UPDATE reports SET entry = ? WHERE entry = ?", (other["id"], entry_id))
                self.db.execute(
                    "UPDATE entries SET priority = MAX(priority, ?), attempts = ?, "
                    "queued_at = MIN(queued_at, ?), urgent = MAX(urgent, ?), "
                    "requested_by = COALESCE(requested_by, ?), not_before = ?, note = ? WHERE id = ?",
                    (me["priority"], me["attempts"], me["queued_at"], me["urgent"],
                     me["requested_by"], wait, note, other["id"]))
                self.db.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
            else:
                self.db.execute("UPDATE entries SET state = 'queued', not_before = ?, note = ? "
                                "WHERE id = ?", (wait, note, entry_id))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def recover(self, max_attempts):
        """Entries left running by a run that died: waiting again, or given up
        after max_attempts. The caller holds the run lock."""
        back = []
        for r in self.db.execute("SELECT * FROM entries WHERE state = 'running'").fetchall():
            if r["attempts"] >= max_attempts:
                self.finish(r["id"], "failed", "the run ended unexpectedly, too many times")
            else:
                self.retry(r["id"], note="the previous run ended unexpectedly")
            back.append(r["host"])
        return back

    def expire(self, max_hours, now=None):
        """Drop entries that waited too long; an analyst's request never expires."""
        cutoff = stamp((now or utcnow()) - timedelta(hours=max_hours))
        rows = [dict(r) for r in self.db.execute(
            "SELECT * FROM entries WHERE state = 'queued' AND requested_by IS NULL "
            "AND queued_at < ?", (cutoff,))]
        for r in rows:
            self.finish(r["id"], "expired", f"waited longer than {max_hours} hours")
        return rows

    def started_since(self, since):
        """Scheduled investigations that began at or after `since` (analyst
        requests do not count against the hourly limit)."""
        return self.db.execute(
            "SELECT COUNT(*) n FROM entries WHERE started_at >= ? AND requested_by IS NULL "
            "AND state IN ('running', 'done', 'failed', 'queued')", (stamp(since),)).fetchone()["n"]

    def prune(self, days=14, now=None):
        cutoff = stamp((now or utcnow()) - timedelta(days=days))
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("DELETE FROM reports WHERE entry = 0 AND added_at < ?", (cutoff,))
        self.db.execute("DELETE FROM reports WHERE entry IN (SELECT id FROM entries WHERE "
                        "finished_at < ? AND state NOT IN ('queued', 'running'))", (cutoff,))
        self.db.execute("DELETE FROM entries WHERE finished_at < ? AND state NOT IN "
                        "('queued', 'running')", (cutoff,))
        self.db.execute("COMMIT")

    def last_done(self, host):
        """When the host's last completed investigation ended, or None."""
        row = self.db.execute("SELECT MAX(finished_at) t FROM entries WHERE host = ? "
                              "AND state = 'done'", (host,)).fetchone()
        return unstamp(row["t"]) if row and row["t"] else None

    def host_ready(self, host):
        return any(r["host"] == host and r["ready"] for r in self.waiting())

    # ---------------------------------------------------------------- status

    def snapshot(self, recent=50, now=None):
        """The queue as the SIEM AI Assistant shows it (no report contents)."""
        now = now or utcnow()
        ids = {}
        for r in self.db.execute("SELECT id, entry FROM reports"):
            ids.setdefault(r["entry"], []).append(r["id"])
        keep = ("host", "state", "requested_by", "urgent", "queued_at", "not_before", "started_at",
                "finished_at", "attempts", "note")
        shape = lambda r, **extra: {**{k: r[k] for k in keep}, "urgent": bool(r["urgent"]),
                                    "report_ids": ids.get(r["id"], []), **extra}
        out = [shape(r) for r in self.db.execute("SELECT * FROM entries WHERE state = 'running'")]
        out += [shape(r, position=i, score=r["score"], ready=r["ready"])
                for i, r in enumerate(self.waiting(now), 1)]
        done = self.db.execute("SELECT * FROM entries WHERE state NOT IN ('queued', 'running') "
                               "ORDER BY finished_at DESC LIMIT ?", (recent,)).fetchall()
        return {"updated": stamp(now), "entries": out, "recent": [shape(r) for r in done]}

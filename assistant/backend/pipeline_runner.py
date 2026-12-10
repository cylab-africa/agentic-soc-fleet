#!/usr/bin/env python3
"""Run the SIEM AI investigator on request from the SIEM AI Assistant.

Started by systemd (siem-ai-run.service, triggered by siem-ai-run.path when
PIPELINE_RUNS_DIR/requests is not empty), as the investigator's own account,
in the investigator's directory. For each request, oldest first, it runs the
same commands as the scheduled jobs, with -v:

    triage       correlate.py -v
    investigate  investigate.py -v
    both         correlate.py -v, then investigate.py -v (whatever the first
                 returned)
    report       investigate.py -v --report <id> --requested-by <user>: one
                 correlation report, whatever its verdict or confidence,
                 ahead of everything in the investigation queue
    case         investigate.py -v --open-case <id> --requested-by <user>: a
                 Kibana case for a saved investigation that opened none (for
                 example one held back by a recent analyst closure)

Output goes to PIPELINE_RUNS_DIR/<id>.log; progress and exit codes to
<id>.json, which the assistant reads. The request file is the only input, and
only its job name chooses what runs, from the fixed list above; nothing in it
is passed to a shell. The values passed to a script are a report or case
job's document ID, as its own argument, after checking it against
REPORT_ID_RE, and the requester's name (word characters, '.',
'@' and '-' only). If a scheduled run holds the investigator's
lock, the script exits at once and the run is marked skipped.

Standard library only. Settings from the environment:
  PIPELINE_RUNS_DIR  default /var/lib/agentic-fleet/assistant-runs
  INVESTIGATOR_DIR   default /opt/siem_ai_investigator
  RUN_PYTHON         default /usr/bin/python3 (the interpreter cron uses)
  RUN_KEEP_DAYS      days a run's log and status are kept, default 90
  RUN_TIMEOUT_MIN    per script, default 240
"""

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

RUNS = os.environ.get("PIPELINE_RUNS_DIR", "/var/lib/agentic-fleet/assistant-runs")
INV = os.environ.get("INVESTIGATOR_DIR", "/opt/siem_ai_investigator")
PY = os.environ.get("RUN_PYTHON", "/usr/bin/python3")
KEEP_DAYS = max(1, int(os.environ.get("RUN_KEEP_DAYS", "90")))
TIMEOUT = int(os.environ.get("RUN_TIMEOUT_MIN", "240")) * 60
JOBS = {"triage": ["correlate.py"], "investigate": ["investigate.py"],
        "both": ["correlate.py", "investigate.py"], "report": ["investigate.py"],
        "case": ["investigate.py"], "now": ["investigate.py"]}
RUN_ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
REPORT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")      # an Elasticsearch document _id
LOCKED = "Previous run still in progress"
QUEUED = "An investigation is in progress"      # investigate.py QUEUED_MARK
BUSY = "Another investigation is running"       # investigate.py BUSY_MARK


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def say(msg):
    print(msg, flush=True)          # to the journal


def write_status(st):
    path = os.path.join(RUNS, f"{st['id']}.json")
    tmp = os.path.join(RUNS, f".{st['id']}.json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(st, fh)
    os.replace(tmp, path)


def run_one(req_path):
    try:
        with open(req_path, encoding="utf-8") as fh:
            req = json.load(fh)
    except (OSError, ValueError) as exc:
        say(f"ignoring unreadable request {os.path.basename(req_path)}: {exc}")
        os.unlink(req_path)
        return
    rid, job = str(req.get("id", "")), str(req.get("job", ""))
    user = re.sub(r"[^\w.@-]", "?", str(req.get("requested_by", "")))[:128]
    report_id = str(req.get("report_id") or "")
    if (not RUN_ID_RE.match(rid) or os.path.basename(req_path) != f"{rid}.json" or job not in JOBS
            or (job in ("report", "case", "now") and not REPORT_ID_RE.match(report_id))
            or (job == "case" and not user)):
        say(f"ignoring invalid request {os.path.basename(req_path)}")
        os.unlink(req_path)
        return
    by = ["--requested-by", user] if user else []
    extra_args = (["--report", report_id] + by if job == "report"
                  else ["--now", report_id] + by if job == "now"
                  else ["--open-case", report_id, "--requested-by", user] if job == "case" else [])
    st = {"id": rid, "job": job, "requested_by": user, "requested_at": req.get("requested_at"),
          "state": "running", "started_at": now(), "finished_at": None, "note": None,
          "report_id": report_id or None, "report_host": str(req.get("report_host") or "")[:253] or None,
          "steps": [{"script": s, "exit_code": None, "started_at": None, "finished_at": None} for s in JOBS[job]]}
    write_status(st)
    os.unlink(req_path)
    say(f"run {rid} ({job}{' ' + report_id if report_id else ''}) for {user}: started")
    log_path = os.path.join(RUNS, f"{rid}.log")
    skipped, queued, busy = [], False, False
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PIPELINE_", "RUN_"))}
    with open(log_path, "ab", buffering=0) as log:
        for step in st["steps"]:
            step["started_at"] = now()
            write_status(st)
            shown = " ".join([step["script"], "-v"] + extra_args)
            log.write(f"$ cd {INV} && {os.path.basename(PY)} {shown}   # {step['started_at']}\n".encode())
            start = log.tell()
            try:
                p = subprocess.run([PY, step["script"], "-v"] + extra_args, cwd=INV, env=env, stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=subprocess.STDOUT, timeout=TIMEOUT, check=False)
                step["exit_code"] = p.returncode
            except subprocess.TimeoutExpired:
                step["exit_code"] = -1
                log.write(f"\n[stopped after {TIMEOUT // 60} minutes]\n".encode())
            except OSError as exc:
                step["exit_code"] = -1
                log.write(f"\n[could not start: {exc}]\n".encode())
            step["finished_at"] = now()
            log.write(f"[exit code {step['exit_code']}]\n\n".encode())
            # The investigator exits 0 at once when a scheduled run holds its lock
            with open(log_path, "rb") as fh:
                fh.seek(start)
                head = fh.read(65536)
                if LOCKED.encode() in head:
                    skipped.append(step["script"])
                if QUEUED.encode() in head:
                    queued = True
                if BUSY.encode() in head:
                    busy = True
            write_status(st)
    failed = any(s["exit_code"] for s in st["steps"])
    st["state"] = "failed" if failed else "skipped" if len(skipped) == len(st["steps"]) else "finished"
    if skipped:
        st["note"] = (f"{' and '.join(skipped)} did not run: a scheduled run held the "
                      "investigator's lock")
    if queued:
        st["note"] = ("Queued: an investigation is in progress, and this report is first in line "
                      "after it. Its result appears under Investigations, not in this log.")
    if busy:
        st["state"] = "refused"
        st["note"] = ("Another investigation is running. Nothing changed: the report is still "
                      "in the queue. Try again when that investigation finishes.")
    st["finished_at"] = now()
    write_status(st)
    codes = ", ".join("%s %s" % (s["script"], s["exit_code"]) for s in st["steps"])
    say(f"run {rid} ({job}) for {user}: {st['state']} ({codes})")


def prune():
    """Remove runs older than RUN_KEEP_DAYS (the run ID starts with its UTC time)."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)).strftime("%Y%m%dT%H%M%SZ")
    ids = {n.split(".")[0] for n in os.listdir(RUNS) if RUN_ID_RE.match(n.split(".")[0])}
    for rid in sorted(i for i in ids if i[:16] < cutoff):
        for ext in (".json", ".log"):
            try:
                os.unlink(os.path.join(RUNS, rid + ext))
            except FileNotFoundError:
                pass


def main():
    req_dir = os.path.join(RUNS, "requests")
    if not os.path.isdir(INV):
        sys.exit(f"INVESTIGATOR_DIR {INV} does not exist")
    while True:
        pending = sorted(n for n in os.listdir(req_dir) if n.endswith(".json") and not n.startswith("."))
        if not pending:
            break
        run_one(os.path.join(req_dir, pending[0]))
    prune()


if __name__ == "__main__":
    main()

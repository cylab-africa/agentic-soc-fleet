#!/usr/bin/env python3
"""Replay past correlation reports through several models, for comparison.

Runs `investigate.py --replay` for every report x model x notes condition x
repeat, in a shuffled order (so no model always runs against older data
than another), and records each run's exit code, wall time and label in a
CSV. A replay changes nothing in the SOC: see REPLAY in investigate.py. The
results are investigation documents in REPLAY_INDEX (default
siem-replay-investigations), each with a `replay.label` that names the
model, condition, run and report-set row, ready to join with your labels.

Usage:
  python3 replay.py --reports reports.csv --models models.json \\
      --condition N=notes-all.json --condition X=notes-without-authorization.json \\
      [--runs 2] [--seed 1] [--out replay-runs.csv] [--dry-run]

reports.csv   columns: row, report_id (more columns are ignored)
models.json   {"name": {"LLM_BACKEND": "...", "LLM_MODEL": "...",
                        "LLM_URL": "...", "LLM_API_KEY_ENV": "VAR"}, ...}
              LLM_API_KEY_ENV names an environment variable holding the key,
              so no key is written in the file. Other keys are passed to
              investigate.py as environment variables.
--condition   NAME=FILE: a frozen analyst-notes file (the format of
              .standing_notes.json). Give one per condition.

Before the first replay, create the result data stream once with a key that
can manage index templates:
  python3 investigate.py --replay --setup
The account running the replay needs read on the alert and event indices and
write on REPLAY_INDEX only; it needs no Kibana case privileges. Run a few
reports first and confirm that no alert, case, memory file or note changed.

Standard library only.
"""

import argparse
import csv
import json
import os
import random
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--reports", required=True)
    ap.add_argument("--models", required=True)
    ap.add_argument("--condition", action="append", required=True, metavar="NAME=FILE")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--seed", type=int, default=1, help="shuffle seed (recorded)")
    ap.add_argument("--out", default="replay-runs.csv")
    ap.add_argument("--dry-run", action="store_true", help="list the runs, start none")
    a = ap.parse_args()

    with open(a.reports, newline="", encoding="utf-8") as fh:
        reports = [(r["row"], r["report_id"].strip()) for r in csv.DictReader(fh) if r.get("report_id")]
    with open(a.models, encoding="utf-8") as fh:
        models = json.load(fh)
    conditions = {}
    for c in a.condition:
        name, _, path = c.partition("=")
        if not name or not os.path.isfile(path):
            sys.exit(f"--condition {c}: give NAME=FILE with an existing file")
        conditions[name] = os.path.abspath(path)
    for name, cfg in models.items():
        var = cfg.get("LLM_API_KEY_ENV")
        if var and not os.environ.get(var):
            sys.exit(f"model {name}: environment variable {var} (its API key) is not set")

    plan = [(row, rid, m, c, n) for row, rid in reports for m in models for c in conditions
            for n in range(1, a.runs + 1)]
    random.Random(a.seed).shuffle(plan)
    print(f"{len(plan)} replays: {len(reports)} reports x {len(models)} models x "
          f"{len(conditions)} conditions x {a.runs} runs (seed {a.seed})", file=sys.stderr)
    if a.dry_run:
        for p in plan:
            print(*p, sep="\t")
        return

    new = not os.path.exists(a.out)
    with open(a.out, "a", newline="", encoding="utf-8") as out:
        w = csv.writer(out)
        if new:
            w.writerow(["started", "row", "report_id", "model", "condition", "run", "label",
                        "exit_code", "seconds", "seed"])
        for i, (row, rid, m, c, n) in enumerate(plan, 1):
            cfg = dict(models[m])
            env = dict(os.environ)
            var = cfg.pop("LLM_API_KEY_ENV", None)
            if var:
                env["LLM_API_KEY"] = os.environ[var]
            env.update({k: str(v) for k, v in cfg.items()})
            label = f"model={m} condition={c} run={n} row={row}"
            started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            t0 = time.monotonic()
            print(f"[{i}/{len(plan)}] {label} report {rid}", file=sys.stderr)
            code = subprocess.run([sys.executable, os.path.join(HERE, "investigate.py"), "--replay",
                                   "--report", rid, "--notes-file", conditions[c], "--label", label],
                                  env=env, cwd=HERE, check=False).returncode
            w.writerow([started, row, rid, m, c, n, label, code,
                        round(time.monotonic() - t0, 1), a.seed])
            out.flush()


if __name__ == "__main__":
    main()

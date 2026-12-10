# SIEM AI investigator

The SIEM AI analyst pipeline, vendored into the fleet repository so the
orchestrator installer and the release bundles carry it. It runs on the
orchestrator:

- `correlate.py` groups new Elastic and integration alerts by host every hour and
  asks a model for a verdict. It closes benign and false-positive alerts.
- `investigate.py` investigates malicious and inconclusive hosts with read-only
  query tools and opens a Kibana Security case, tagged `ai-investigation`,
  `host:<name>` and `verdict:<verdict>`, as the user `svc-siem-investigator`.
  A later investigation of the host adds its report to the open case, and the
  case's verdict tag, and its title while it is still the AI's (`[AI] ...`),
  follow the latest verdict in either direction; severity only rises.
- `replay.py` reruns past reports through several models for comparison,
  changing nothing in the SOC (see [Replaying reports](#replaying-reports-model-comparison)).
- `siem_common.py` is shared by both. `install.sh` installs the pipeline;
  `siem-host-correlations.dashboard.ndjson` is its Kibana dashboard.

`install.sh` imports the dashboard, **SIEM AI Investigator**, into Kibana. It
lists the alert triage reports and the escalated investigations, with saved
searches for the source alerts and related events behind them:

![SIEM AI Investigator dashboard in Kibana: the Alert Triage Reports table (time, host, status, verdict, correlated, confidence, MITRE tactics, alerts analyzed and closed, events analyzed, alert sources, rule names, summary, model) above the Escalated Investigations table (time, host, verdict, confidence, severity, status, title, alerts closed, affected users, case URL, model). Host names and addresses are replaced with examples.](../docs/figures/SIEM_AI_Investigator_Dashboard.png)

Operation and settings are documented in the pipeline's setup guide
(*SIEM AI Analyst Pipeline: Setup and Operations Guide*, Version 2.0).

## Installing

Use the orchestrator installer, which runs `install.sh` here:

```bash
./deploy/install-orchestrator.sh --mode investigator   # the pipeline only
./deploy/install-orchestrator.sh --mode full           # the pipeline + fleet dispatch
```

`install.sh` runs as a login account that can use `sudo` (not as root), asks
for an Elastic superuser credential that it does not store, and schedules triage
(hourly) and investigation (every 5 minutes) with cron. It asks only for what it cannot
know; `--ask-all` asks for every setting.

**One installation per Elasticsearch cluster.** The installer uses fixed names
for the Elastic objects it creates (API key `correlate-runtime`, role
`siem_investigator`, user `svc-siem-investigator` and its key
`siem-investigator`), so a second installation on the same cluster invalidates
the first one's keys.

## With fleet dispatch

In the `full` option, the case dispatcher
([`transport/case-dispatch`](../transport/case-dispatch/README.md)) queues the
alerts attached to the open AI cases for the security node each case names, and
the report-sink posts the node's finding to the case as a comment under the
fleet's own Kibana user. The installer adds that user to `ANALYST_IGNORE_USERS`
in the pipeline's `.env`, so the fleet's comments are never read as analyst
decisions. Only analysts close cases.

## Deployment context

Triage, investigation and the assistant's Chat are told which of the SOC's own
components to expect (this orchestrator, the SIEM AI Assistant, the fleet and
its enrolled nodes, the SIEM back end, the model endpoint and `SOC_COMPONENTS`),
worked out at the start of each run from the installation and enrollment
records. See
[What the AI knows about this SOC](../docs/07-operations.md#what-the-ai-knows-about-this-soc).
`investigate.py --deployment-context [HOST]` prints it.

## Replaying reports (model comparison)

`investigate.py --replay --report <id> --notes-file FILE [--label TEXT]`
reruns the investigation of a past correlation report so models can be
compared on the same input. A replay changes nothing: no alert is closed, no
case is opened or commented, nothing is written to memory, the queue or the
analyst notes, and the result goes to its own data stream, `REPLAY_INDEX`
(default `siem-replay-investigations`), with a `replay` field (label, report,
the time it was run as of, notes file). Every model sees the same context:

| Input | In a replay |
|---|---|
| Analyst notes | Only the frozen file given with `--notes-file` (the format of `.standing_notes.json`; `{"notes": []}` for none). Closed-case notes are not read |
| Memory, host context, deployment context | Off (they are read live and change between runs) |
| Reputation lookups | Off |
| Clock | Fixed at the report's time plus `REPLAY_DELAY_MINUTES` (default 60), for the prompt and every query, so "later activity" means the same however late the replay runs |
| Prompts, tools, limits, citation check | As in production |

The settings are forced before the investigator reads them, and the run refuses
to start if any is not in effect. Create the data stream once with a key that
can manage index templates (`python3 investigate.py --replay --setup`); the
account running replays needs read on the alert and event indices and write on
`REPLAY_INDEX` only.

`replay.py` runs a whole comparison: every report in a CSV (`row,report_id`)
for every model in a JSON file, every notes condition (`--condition
N=all-notes.json --condition X=without-authorization.json`) and `--runs`
repeats, in a shuffled order, and records exit code, time and label per run in
a CSV. Model API keys are read from environment variables the JSON names
(`LLM_API_KEY_ENV`), never from the file. Replay a few reports first and
confirm that no alert, case, memory file or note changed. The events behind a
report must still be in Elasticsearch: replay before they age out.

## Updating the vendored copy

Copy the five files over from the pipeline's source and record the change in
`CHANGELOG.md`. Keep the file names: `install.sh` looks for them beside itself.

## Tests

`tests/` holds tests that need no SIEM, network or `.env` (Elasticsearch and
Kibana calls are replaced). From this folder:

    python3 -m unittest discover -s tests -v


# Case dispatcher — v0.2

Deterministic dispatch from the SIEM AI investigator's Kibana cases to the fleet
queue. It replaces the OpenClaw `soc-alert-poll` job on orchestrators installed
with `deploy/install-orchestrator.sh --mode full`: nodes investigate only the
alerts attached to open cases that the AI investigator opened.

## What a run does

`agentic-fleet-case-dispatch.timer` runs `case-dispatch.js` every few minutes
(default 5) as the orchestrator's service account.

1. **Expiries.** A case directive that its node did not fetch before it
   expired is reported once, as a comment on the case. It is not re-dispatched
   automatically.
2. **Cases.** Lists cases with tag `ai-investigation`, reporter
   `svc-siem-investigator` and status `open` or `in-progress` (one request per
   status). Cases not updated for `CASE_MAX_IDLE_DAYS` (7) are skipped.
3. **Routing** (after reading the new alerts below). By `host.id`: the one node
   whose machine ID, reported at enrollment, equals the alerts' `host.id`, so
   renames and DHCP leases do not matter. Else by name: the case's `host:<name>`
   tag and the alerts' `host.name`, without case, against every name the node
   has had (nodes report their current name on each poll); refused when the
   alerts' `host.id` belongs to another machine. `HOST_NODE_OVERRIDES`
   (`host=node-ID` or `host=enrolled-name`) overrides both. Otherwise the case is
   logged as unroutable, with the reason, and nothing is sent
   (`resolveNode` in `transport/common/state.js`).
4. **New alerts.** Reads the case's attached alerts and keeps those not yet
   dispatched for that case (table `case_dispatch` in `fleet.db`). Only alerts
   in the Security alerts index can be attached to a case; Elastic Defend and
   integration alerts reach a case as copies made by the Endpoint Security and
   External Alerts rules, which the AI investigator requires.
5. **Directive.** One directive per case: a trusted objective, then the case
   title, alert clusters and an excerpt of the AI report inside a
   nonce-delimited `ALERT_DATA` block that the node treats as data. Severity is
   the highest of the alerts and the case, and sets the queue TTL
   (72/48/24/12 hours). The dedup key is the case ID, so alerts attached while
   the case's directive is undelivered merge into it; once the node has
   received it, new alerts go out as a new task. Task IDs are
   `siem-case-<node>-<UTC time>`.
6. **State.** The enqueue, the ledger entry and the dispatched alert IDs are
   written in one SQLite transaction. `state/case-tasks.json` (task to case,
   rules, severity) is exported for the report-sink.

The report-sink posts each node's finding for a `siem-case-` task to its case
as a comment, under the fleet's Kibana user, and adds `case_id` to the
dashboard document. The orchestrator only comments; analysts close cases.

## Files

| File | Purpose |
|---|---|
| `case-dispatch.js` | The dispatcher. `--dry-run` prints what it would queue and writes nothing. |
| `elastic-setup.js` | One-time setup, run by the installer: Kibana role `fleet_case_dispatch`, user `svc-fleet-report-sink` and its API key. Credentials arrive as JSON on stdin; the superuser password is not stored and the service user's password is discarded after the key is granted. |
| `/etc/agentic-fleet/siem/case-dispatch.env` | Settings (mode 600), read on every run. |
| `/etc/agentic-fleet/siem/fleet-kibana.apikey` | The fleet's API key (mode 600), used by the dispatcher and the report-sink. |

The role grants read on the Security alerts indices, Kibana Security Cases
`all` (adding comments needs it; on a Basic license narrower sub-feature
privileges were refused) and Security `read`.

## Operating

```bash
journalctl -u agentic-fleet-case-dispatch -n 30          # last runs
set -a; . /etc/agentic-fleet/siem/case-dispatch.env; set +a
node ~/agentic-fleet/case-dispatch/case-dispatch.js --dry-run
node ~/agentic-fleet/registration/queue-status.js    # node queues
```

The fleet's Kibana user must be listed in the AI investigator's
`ANALYST_IGNORE_USERS`; the installer does this.

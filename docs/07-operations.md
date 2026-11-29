# Operations

## Alert to case to finding

Day to day, the fleet runs unattended:

1. Every hour the SIEM AI investigator correlates new alerts by host, closes
   benign and false-positive alerts, investigates the rest and opens a Kibana
   case for each malicious or inconclusive host (tags `ai-investigation`,
   `host:<name>`).
2. Every few minutes (default 5) the case dispatcher queues, for each open AI
   case whose host is an enrolled node, one directive with the case's new
   alerts. Alerts attached while that directive is still undelivered merge
   into it; later alerts go out as a new task. Severity sets how long an
   undelivered directive waits (72, 48, 24 or 12 hours); an expired one is
   reported on the case, not resent.
3. The node fetches the directive, investigates, and reports. The report sink
   adds the finding to the case as a comment.
4. An analyst reviews the case, in Kibana or the SIEM AI Assistant, and closes
   it. The fleet never closes cases.

Cases whose host is not an enrolled node are logged as unroutable
(`journalctl -u agentic-fleet-case-dispatch`). A host whose SIEM name differs
from the node's can be mapped with `HOST_NODE_OVERRIDES` in
`/etc/agentic-fleet/siem/case-dispatch.env`.

## Asking a node for more

From the SIEM AI Assistant:

- **Fleet > Send directive:** a free-form objective for one node. Preview it,
  then queue it. The ledger records it under your name.
- **Case > Send to node** (shown when the case's host is enrolled): the same,
  with the case's title and report attached as untrusted data. The finding is
  posted to the case.

Directives are read-only: a node cannot change the host while investigating,
whatever the directive says.

The assistant also offers **Run analysis** (start the investigator now),
**Chat** (questions answered with read-only SIEM queries that run with your own
Elastic privileges), **Memory** (the investigator's notes and standing notes),
and **Settings** (superusers can change the investigator's settings). See
[`assistant/README.md`](../assistant/README.md).

## Remediation

Remediation is gated and, on a new install, dry-run.

1. **Write the intent** on the orchestrator. The actions and their policy are
   in `transport/node-exec/policy.json`:

   | Action | Arguments | Policy |
   |---|---|---|
   | `block_ip` | `ip` (IPv4), `direction` (`inbound`, `outbound`, `both`) | allow |
   | `kill_process` | `pid` | ask: refused by the executor, operator does it by hand |
   | `disable_service` | `name` | ask |
   | `quarantine_file_unix`, `quarantine_file_win` | `path` | ask (not mapped to a command yet) |
   | `isolate_host` | | deny |

   ```json
   {"op":"block_ip","args":{"ip":"203.0.113.9","direction":"inbound"},"task_id":"<CASE_OR_TASK_REF>"}
   ```

2. **Mint the approval** (takes your sudo password, so no agent can do it):

   ```bash
   sudo node /opt/agentic-fleet-mint/mint-approval.js \
     --key-file /etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key --intent intent.json | tee request.json
   ```

3. **Send it on the node** (commands in
   [06-verification.md](06-verification.md#remediation-executor-dry-run)).
   The executor re-checks the policy, checks the approval against the exact
   intent, uses it once, and runs the command only if it is live.

What each action runs: iptables on Linux, pf (anchor
`com.apple/agentic-fleet`) on macOS, `netsh advfirewall` on Windows; blocks
last until reboot. Every decision is logged (`exec_log` on Linux and macOS,
`exec-log.jsonl` on Windows).

**Making an executor live:** re-run the node installer with `--exec-live`
(`-ExecLive` on Windows) and confirm. `--exec-dry-run` turns it back.

## Changing a node's model or settings

Re-run the node's installer, answer No to keeping the settings, and change
what you need. It keeps the enrollment unless you choose to enroll again.

## Running a penetration test

The pentest agent progresses through reconnaissance, vulnerability scanning,
exploitation and reporting, using the skills in
[`workspace/pentest-agent/`](../workspace/pentest-agent/). The operator
confirms the target profile (hosts, ports, application, authentication,
excluded areas) at the start of each engagement; the agent has no default
target and refuses any host not in the confirmed scope. See
[05-pentest-agent-setup.md](05-pentest-agent-setup.md).

## Red/blue feedback loop

When a pentest runs against hosts the SIEM monitors:

1. The pentest agent logs its attack timeline
   (`evidence/report/attack-timeline.txt`).
2. The SIEM raises alerts; the investigator opens cases; nodes investigate.
3. The operator asks the pentest agent to compare its timeline with the
   alerts and cases: what was detected, what was missed, what was a false
   positive.
4. The gaps inform SIEM rule changes.

Alerts from authorized pentest hosts are expected activity. Record those hosts
for the investigator (for example as standing notes in the SIEM AI Assistant)
so their alerts are judged in that light, rather than hard-coding addresses.

## Report dashboards

The report sink can ship each node report to an Elasticsearch index for Kibana
dashboards, with optional MITRE ATT&CK mapping. Off by default; see
[10-report-dashboards.md](10-report-dashboards.md).

## Rotating secrets

| Secret | How |
|---|---|
| Report-ingest token | Delete `/etc/agentic-fleet/mcp-tls/report-ingest.token` and re-run the orchestrator installer (it generates a new one), then re-run each node installer (answer No to keeping settings) with the new token |
| Enrollment secret | Delete `/etc/agentic-fleet/enrollment.secret` and re-run the orchestrator installer (it creates a new one), or write a new value into it and `sudo systemctl restart agentic-fleet-registration`; enrolled nodes are unaffected |
| Node key and certificate | Re-run the node installer with `--reenroll` (`-Reenroll`) |
| Remediation key | Write a new `/etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key`, then re-run the node installer (answer No to keeping settings) and paste it |

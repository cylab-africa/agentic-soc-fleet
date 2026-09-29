# Operations

## Running a SIEM Alert Investigation

Investigations reach the fleet by two paths: the scheduled poll configured in [03-orchestrator-setup.md](03-orchestrator-setup.md), which runs unattended, and a manual dispatch the operator initiates. Both converge on the same delegation mechanism and the same reporting path.

### Scheduled Path

On each interval the orchestrator loads the `soc-alert-poll` skill and runs one cycle: it retrieves alerts newer than its stored cursor, groups them by `host.name`, resolves each host to a registered node, and dispatches one read-only investigation per affected host. Alerts naming an unmapped host are reported as unroutable rather than dispatched. The cursor advances only once every dispatch in the cycle has succeeded or been recorded as failed, so an alert is never silently dropped. Each poll announces its result — alerts retrieved, hosts affected, task IDs dispatched, and any failures — and a cycle that finds nothing reports a single line.

A scheduled poll never requests remediation. It dispatches investigations only; any remediation follows the authorization path in [04-security-node-setup.md](04-security-node-setup.md) and requires an explicit operator decision.

### Manual Path

The operator can also delegate directly, which is the usual route for an alert that arrived out of band or one that warrants investigation ahead of the next poll:

Operator asks the orchestrator to investigate an alert by pasting the alert JSON into the orchestrator's chat interface.

Orchestrator composes a TASK_DESCRIPTION describing what to collect and produces a TASK_NAME for log correlation.

Orchestrator calls the node's `investigate` MCP tool with the directive and a `task_id`. The node acknowledges immediately and runs the investigation in the background.

Security node loads sys-guard-triage, executes the investigation, and autonomously escalates to sys-guard-scanning, sys-guard-disk-forensics, or sys-guard-memory-forensics if findings warrant.

Security node compiles a unified report and calls the orchestrator's `submit_report` MCP tool with the `task_id`, status, and findings.

Orchestrator aggregates findings and presents them to the operator, including any remediation recommendations that require operator authorization.

## Running a Penetration Test

When the operator requests a pentest, the Kali agent progresses through four phases autonomously:

- **Phase 1 — Reconnaissance.** Load `pentest-recon`. Map the target, enumerate services, fingerprint the application.
- **Phase 2 — Vulnerability Scanning.** Load `pentest-vuln-scan`. Run automated scanners and parameter fuzzing.
- **Phase 3 — Exploitation.** Load `pentest-web-exploit`. Validate findings through controlled exploitation.
- **Phase 4 — Reporting.** Load `pentest-report`. Compile findings into a structured Markdown report.

The operator confirms the target profile (host, port, application, authentication, excluded areas) at the start of each engagement. All skills use placeholder variables that the agent resolves from this target profile — the agent has no default target and refuses any host not named in the confirmed scope. See [05-pentest-agent-setup.md](05-pentest-agent-setup.md).

## SIEM Correlation (Red/Blue Feedback Loop)

When a pentest runs against a target that is monitored by the same SIEM stack feeding the orchestrator, the two agents can close a feedback loop:

The pentest agent logs its attack timeline to evidence/report/attack-timeline.txt.

The orchestrator receives SIEM alerts triggered by the pentest activity and investigates them through the security node.

The operator asks the pentest agent to correlate its timeline against the SIEM alerts — which attacks were detected, which were missed, which produced false positives.

Detection gaps identified through this correlation inform SIEM rule improvements.

## Report Dashboards (Kibana)

Investigation reports are written to the orchestrator's report spool
(`/var/lib/openclaw/reports/<task_id>.json`), which is only visible on the
orchestrator filesystem. To review them operationally, the report-sink can ship
each report into a dedicated Elasticsearch index (`agentic-soc-reports`) over
the REST API, and Kibana renders them as dashboards in the existing SIEM — no
separate UI, and no Elastic Enterprise features.

Once set up, an analyst works from the **Agentic SOC — Investigation Reports**
dashboard: investigations over time by status, breakdowns by severity, node,
origin (poll vs manual vs remediation), and triggering alert rule, a glanceable
count of escalations and failures, and a table of every report with the full
finding one click away in Discover. The `rule_names` and `severity` on each
report are joined from the dispatch record, so a finding is always tied back to
the alert that triggered it.

Shipping is off by default and fail-safe (the spool file is always written
first; indexing errors are logged, never fatal), and it uses a separate,
write-only API key scoped to the dashboard index alone — it cannot read the
SIEM alert indices. Full setup — scoped key, index template, report-sink
wiring, and the prebuilt Kibana 8.19.17 dashboard import — is in
[10-report-dashboards.md](10-report-dashboards.md).

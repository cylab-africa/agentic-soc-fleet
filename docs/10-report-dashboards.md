# Report Dashboards (Kibana)

The orchestrator writes each completed investigation report to its report spool
(`/var/lib/openclaw/reports/<task_id>.json`) — useful for aggregation, but only
visible on the orchestrator filesystem. This chapter ships those reports into a
dedicated Elasticsearch index and visualizes them with Kibana dashboards in the
**existing** Elastic SIEM deployment, rather than standing up a separate UI.

This reuses the pull/analyze/write/visualize pattern from the course
AI-analytics pipeline, collapsed to **ship → visualize**: the security node has
already produced the analysis (the finding), so the report-sink only needs to
write a structured document to a new index over the Elasticsearch REST API, and
Kibana renders it. Nothing here needs an Elastic Enterprise subscription, a
connector, or an ML node — it runs on the Basic-license, self-hosted stack the
fleet already uses.

```
security node --submit_report--> report-sink --PUT _doc--> Elasticsearch --> Kibana dashboard
                                  (spool file, source of truth)   (agentic-soc-reports)
```

Shipping is **off by default** and fail-safe: the spool file is always written
first, and an indexing error is logged, never fatal. The feature turns on only
when both the target URL and a readable scoped key file are configured.

## 1. Create the scoped write API key

Reuse the least-privilege idea from the acknowledge design: a **separate** key
from the read-only alert-poll key, scoped to **write only** the dashboard
indices, with no read of the SIEM alert indices and no cluster privileges. The
role is in [`deploy/config/dashboard-ingest.role.json`](../deploy/config/dashboard-ingest.role.json).

Create the key with an administrative credential (needs `manage_api_key`):

```bash
set -a; . /etc/openclaw/siem/siem.env; set +a   # ELASTIC_URL + an admin key for THIS step only
curl -k -sS -X POST "${ELASTIC_URL}/_security/api_key" \
  -H "Authorization: ApiKey ${ELASTIC_ADMIN_API_KEY}" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "agentic-soc-dashboard-ingest",
    "role_descriptors": {
      "agentic_soc_dashboard_ingest": '"$(cat deploy/config/dashboard-ingest.role.json)"'
    }
  }'
```

The response contains an `encoded` field — that base64 value is the API key the
report-sink uses. Store it to a permission-restricted file and discard the admin
credential; it is not needed again:

```bash
sudo mkdir -p /etc/openclaw/mcp-tls   # exists already on a set-up orchestrator; harmless if so
sudo install -m 600 -o "$USER" -g "$USER" /dev/null /etc/openclaw/mcp-tls/dashboard-ingest.apikey
printf '%s' '<ENCODED_VALUE_FROM_RESPONSE>' | sudo tee /etc/openclaw/mcp-tls/dashboard-ingest.apikey >/dev/null
```

`/etc/openclaw/mcp-tls` is where the orchestrator's own TLS material lives, so on
a set-up orchestrator it already exists (the `mkdir -p` is a harmless no-op). If
your deployment keeps its TLS/secrets elsewhere, put the key file there instead
and set `DASHBOARD_INGEST_APIKEY_FILE` to that path.

## 2. Install the index template

Install the mapping so `origin`, `status`, `node_id`, and timestamps are typed
correctly (and `findings_preview` gets a keyword sub-field for table columns).
Template: [`deploy/config/agentic-soc-reports.index-template.json`](../deploy/config/agentic-soc-reports.index-template.json).

```bash
curl -k -sS -X PUT "${ELASTIC_URL}/_index_template/agentic-soc-reports" \
  -H "Authorization: ApiKey ${ELASTIC_ADMIN_API_KEY}" \
  -H 'Content-Type: application/json' \
  -d @deploy/config/agentic-soc-reports.index-template.json
```

## 3. Point the report-sink at Elasticsearch

Add three environment lines to the report-sink service
(`/etc/systemd/system/openclaw-report-sink.service`), then reload and restart:

```ini
Environment=DASHBOARD_ES_URL=<ELASTIC_URL>
Environment=DASHBOARD_INGEST_APIKEY_FILE=/etc/openclaw/mcp-tls/dashboard-ingest.apikey
Environment=DASHBOARD_INDEX=agentic-soc-reports
```

```bash
sudo systemctl daemon-reload
sudo systemctl restart openclaw-report-sink
journalctl -u openclaw-report-sink -n 5   # expect: "dashboard shipping enabled -> .../agentic-soc-reports"
```

The API key never appears in the unit file or the process list — the sink reads
it from the file at startup. Leaving either `DASHBOARD_ES_URL` or the key file
unset keeps shipping disabled (the log line says so).

Each report is indexed with the document id set to its `task_id`, so a
re-submitted report updates in place rather than duplicating. Fields per
document: `@timestamp` (received time), `task_id`, `node_id`, `status`
(`complete`/`escalation`/`failed`), `origin` (`poll`/`manual`/`remediation`,
derived from the task id), `rule_names` (the SIEM alert rules that triggered
the investigation), `severity` (the highest severity in the group), `findings`
(full report text), and `findings_preview` (first 300 characters, for table
columns).

`rule_names` and `severity` are not known to the report-sink from the report
itself — the node returns only its finding. The orchestrator records them in
`inflight.json` at dispatch (soc-alert-poll Section 5), and the sink joins them
back onto the report by `node_task_id`. The join is best-effort: an operator's
manual dispatch, or an unreadable `inflight.json`, simply ships the report
without those two fields. If the orchestrator workspace is not under the
report-sink service user's `HOME`, set `REPORT_INFLIGHT` in the service to the
absolute path of `inflight.json`.

## 4. Verify documents are landing

```bash
curl -k -sS -H "Authorization: ApiKey ${ELASTIC_ADMIN_API_KEY}" \
  "${ELASTIC_URL}/agentic-soc-reports/_search?size=1&sort=@timestamp:desc&pretty"
```

Dispatch a manual investigation (or wait for the next poll) and confirm a new
document appears.

## 5. Build the Kibana dashboard

Authored for Kibana **8.19.17**.

**Fastest path — import the prebuilt dashboard.** In **Stack Management > Saved
Objects > Import**, select
[`deploy/config/kibana-agentic-soc-reports.dashboard.ndjson`](../deploy/config/kibana-agentic-soc-reports.dashboard.ndjson).
It contains the data view, six Lens panels (investigations over time by status,
by severity, by origin, escalations & failures, top alert rules, by node), a
Discover saved search for the raw report table, and the **Agentic SOC —
Investigation Reports** dashboard wiring them together. Open it under
**Analytics > Dashboards**. (The standalone
[`kibana-agentic-soc-reports.dataview.ndjson`](../deploy/config/kibana-agentic-soc-reports.dataview.ndjson)
remains for importing just the data view.)

**Manual path — build the panels yourself.** If you prefer to build from
scratch, or on a different Kibana version, import only the data view (or create
one with index pattern `agentic-soc-reports*` and time field `@timestamp`), then
under **Analytics > Dashboards > Create dashboard** add panels with Lens:
   - **Investigations over time** — a date histogram of count, broken down by
     `status`.
   - **By node** — a bar chart of count by `node_id`.
   - **By severity** — a pie/donut of count by `severity`.
   - **Top alert rules** — a bar chart or table of count by `rule_names`
     (top N), so the rules driving the most investigations are visible.
   - **By origin** — a pie/donut of count by `origin` (poll vs manual vs
     remediation).
   - **Escalations & failures** — a metric filtered to
     `status: (escalation or failed)`, so anything needing attention is a
     glanceable number.
   - **Report table** — a table of `@timestamp`, `node_id`, `severity`,
     `rule_names`, `status`, `origin`, `task_id`, and `findings_preview.keyword`.

Save the panels to the dashboard.

**Keep the raw finding one click away.** Add a saved Discover search on the same
data view showing the full `findings` field, and link it from the dashboard, so
an analyst can always read the complete report behind any row — the report text,
not just the preview, is the evidence.

## Security notes

- The dashboard-ingest key is **write-only and index-scoped**: it can create and
  write `agentic-soc-reports*` and nothing else. It cannot read the SIEM alert
  indices, and it is a different key from the read-only alert-poll key. Compromise
  of the report-sink yields the ability to write investigation documents to one
  index, not to read alerts or touch any other data.
- Reports contain host names, process names, file paths, and hashes from
  investigated hosts. The dashboard index inherits the access controls of the
  Elastic deployment; scope Kibana space/role access to it accordingly.
- `-k` / `rejectUnauthorized: false` accepts the deployment's self-signed
  certificate, matching the convention used for the SIEM elsewhere in these
  docs. In production, trust the Elastic HTTP CA instead.
- This is a **write** path into Elasticsearch, but only into a fleet-owned index
  the SIEM does not otherwise use — it does not modify alerts. Acknowledging
  alerts in place remains deferred future work with a separate, tighter key.

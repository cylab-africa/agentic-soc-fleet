# Report Dashboards (Kibana)

The orchestrator writes each completed investigation report to its report spool
(`/var/lib/agentic-fleet/reports/<task_id>.json`) — useful for aggregation, but only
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

![Report shipping to Kibana dashboards, level 1 data flow of the report sink (6.0): the security node's report client submits each report over TCP 8770 with mutual TLS and a bearer token; the sink (1.0) writes the report spool (D3, the source of truth) first and acknowledges; it posts the finding to the Kibana case as a comment for case-dispatched tasks (2.0); optionally maps the report to MITRE ATT&CK with a model (3.0, fail-open); and ships the document (4.0) to the agentic-soc-reports index with PUT _doc/<task_id> and a scoped write key, adding the case, rules and severity from the case tasks (D5) and keeping failed ships in a pending store (D4) for the next ship. Kibana dashboards read the index; analysts view them.](figures/Report_Shipping_Data_Flow.png)

## What the installer does

The orchestrator installer (`--mode full`) asks **Ship node reports to Kibana
dashboards?** (default yes). With yes, it does sections 1 to 3 and the import
in section 5 for you:

- installs the index template `agentic-soc-reports`;
- creates the write-only ingest key (`/etc/agentic-fleet/mcp-tls/dashboard-ingest.apikey`);
- writes the report sink's settings in its own drop-in, `dashboards.conf`,
  with the Elastic CA from your Elastic settings;
- imports the **SIEM AI Reports** dashboard into Kibana (section 5): triage
  reports, escalated investigations and node reports on one page.

What is left for you is section 4 (check that documents arrive) and the chart
panels in section 5, which Kibana cannot import reliably. A re-run keeps the
key unless you ask for a new one, and updates the dashboard and index template
when a newer bundle changes them (it asks for the Elastic superuser then).
Answering no turns shipping off and keeps the index, key and dashboard.

The installer also installed the report sink with its spool and pending folder,
set up posting node findings to Kibana cases, and imported the SIEM AI
investigator's own dashboard, **SIEM AI Investigator** (triage reports and
escalated investigations, above the source alerts and related events; this
chapter does not touch it).

**Sections 1 to 3 by hand** are only for an orchestrator set up without the
installer, or to see what it did. Put any extra settings in your own drop-in
(`sudo systemctl edit agentic-fleet-report-sink`, which writes
`override.conf`): the installer rewrites the unit file, `case-dispatch.conf`
and `dashboards.conf` on every run.

Shipping is fail-safe: the spool file is always written first, and an indexing
error is logged, never fatal. It turns on only when both the target URL and a
readable scoped key file are configured. If Elasticsearch is unreachable when
a report ships, the fully enriched document (including `attack.*`,
`rule_names` and `severity`) waits in the pending folder and is **retried on
the next ship**, so reports completed during a SIEM outage are not lost. Up to
`DASHBOARD_FLUSH_MAX` (default 50) waiting documents are sent per ship; a
permanent `4xx` is dropped rather than retried. Each document's ID is its
`task_id`, so a retry never duplicates it.

## 1. Create the scoped write API key (the installer does this)

Use a **separate** key from the fleet's case key, scoped to **write only** the dashboard
indices, with no read of the SIEM alert indices and no cluster privileges. The
role is in [`deploy/config/dashboard-ingest.role.json`](../deploy/config/dashboard-ingest.role.json).

Create the key with an administrative credential (needs `manage_api_key`).
curl asks for the password, so it is not stored or put in the shell history:

```bash
ELASTIC_URL=<ELASTIC_URL>
curl -k -sS -u <ELASTIC_SUPERUSER> -X POST "${ELASTIC_URL}/_security/api_key" \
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
sudo install -m 600 -o "$USER" -g "$USER" /dev/null /etc/agentic-fleet/mcp-tls/dashboard-ingest.apikey
printf '%s' '<ENCODED_VALUE_FROM_RESPONSE>' | sudo tee /etc/agentic-fleet/mcp-tls/dashboard-ingest.apikey >/dev/null
```

## 2. Install the index template (the installer does this)

Install the mapping so `origin`, `status`, `node_id`, and timestamps are typed
correctly (and `findings_preview` gets a keyword sub-field for table columns).
Template: [`deploy/config/agentic-soc-reports.index-template.json`](../deploy/config/agentic-soc-reports.index-template.json).

```bash
curl -k -sS -u <ELASTIC_SUPERUSER> -X PUT "${ELASTIC_URL}/_index_template/agentic-soc-reports" \
  -H 'Content-Type: application/json' \
  -d @deploy/config/agentic-soc-reports.index-template.json
```

## 3. Point the report-sink at Elasticsearch (the installer does this)

Add the settings in your own drop-in (not in the installer's
`case-dispatch.conf`), then restart:

```bash
sudo systemctl edit agentic-fleet-report-sink
```

```ini
[Service]
Environment=DASHBOARD_ES_URL=<ELASTIC_URL>
Environment=DASHBOARD_INGEST_APIKEY_FILE=/etc/agentic-fleet/mcp-tls/dashboard-ingest.apikey
Environment=DASHBOARD_INDEX=agentic-soc-reports
Environment=DASHBOARD_CA_CERT=<ELASTIC_CA_CERT>   # the Elastic HTTP CA, on this host
```

```bash
sudo systemctl restart agentic-fleet-report-sink
journalctl -u agentic-fleet-report-sink -n 5   # expect: "dashboard shipping enabled -> .../agentic-soc-reports"
```

The API key never appears in the unit file or the process list — the sink reads
it from the file at startup. Leaving either `DASHBOARD_ES_URL` or the key file
unset keeps shipping disabled (the log line says so).

Each report is indexed with the document id set to its `task_id`, so a
re-submitted report updates in place rather than duplicating. Fields per
document: `@timestamp` (received time), `task_id`, `node_id`, `status`
(`complete`/`escalation`/`failed`), `origin` (`case`, `operator` or `manual`, from the task ID prefix), `rule_names` (the SIEM alert rules that triggered
the investigation), `severity` (the highest severity in the group), `findings`
(full report text), and `findings_preview` (first 300 characters, for table
columns). When MITRE ATT&CK mapping is enabled (Section 6) an `attack` object is
also indexed: `attack.techniques`, `attack.technique_names`, `attack.tactics`,
`attack.mitigations`, and `attack.version`.

`rule_names` and `severity` are not known to the report-sink from the report
itself; the node returns only its finding. For a directive the case dispatcher
queued, the sink joins them, and `case_id`, from the dispatcher's
`/var/lib/agentic-fleet/state/case-tasks.json` by task ID. A directive sent
from the SIEM AI Assistant's AI Fleet tab ships without them.

## 4. Verify documents are landing

```bash
curl -k -sS -u <ELASTIC_SUPERUSER> \
  "${ELASTIC_URL}/agentic-soc-reports/_search?size=1&sort=@timestamp:desc&pretty"
```

Send a directive from the SIEM AI Assistant (or wait for a case dispatch) and
confirm a new document appears.

## 5. Build the Kibana dashboard

Tested against Kibana **8.19.17**.

**Import the prebuilt dashboard** (the installer does this). By hand: in
**Stack Management > Saved Objects > Import**, select
[`deploy/config/kibana-siem-ai-reports.dashboard.ndjson`](../deploy/config/kibana-siem-ai-reports.dashboard.ndjson).
It imports the following, so do not create them again by hand:

- the **SIEM AI Reports** dashboard, with three tables, newest first, over
  the last 24 hours (refreshed every 15 minutes):
  - **Triage Reports**: one per host per hourly triage run (`siem-host-correlations*`);
  - **Escalated Investigations**: the investigations those led to (`siem-host-investigations*`);
  - **Node Reports**: the security nodes' reports, with the full `findings`
    one click away (`agentic-soc-reports*`);
- the three saved searches behind those tables (**Alert Triage Reports**,
  **Escalated Investigations**, **Node Reports**) and their data views. The
  first two are the investigator's own, with the same IDs, so importing them
  again changes nothing.

An earlier import of this dashboard (it was called *Agentic SOC — Investigation
Reports*) is replaced in place. Open it under **Analytics > Dashboards**. (The standalone
[`kibana-agentic-soc-reports.dataview.ndjson`](../deploy/config/kibana-agentic-soc-reports.dataview.ndjson)
holds only the data view, for a deployment that wants nothing else; the
dashboard file already includes it.)

The chart panels (Lens) are **not** in the NDJSON: Lens saved objects are
tightly coupled to the exact Kibana version and do not import reliably when
hand-authored, so build them once on your instance with the recipes below and
save them to the same dashboard.

**Add the chart panels.** Open the dashboard, **Edit > Create visualization**
(Lens) on the `agentic-soc-reports*` data view, and add:
   - **Investigations over time** — a date histogram of count, broken down by
     `status`.
   - **By node** — a bar chart of count by `node_id`.
   - **By severity** — a pie/donut of count by `severity`.
   - **Top alert rules** — a bar chart or table of count by `rule_names`
     (top N), so the rules driving the most investigations are visible.
   - **By origin** — a pie/donut of count by `origin` (`case` for the case
     dispatcher, `operator` for the SIEM AI Assistant's directives, `manual`
     otherwise).
   - **Escalations & failures** — a metric filtered to
     `status: (escalation or failed)`, so anything needing attention is a
     glanceable number.
   - **ATT&CK coverage** (only if Section 6 is enabled) — a bar chart or table of
     count by `attack.techniques` (top N) and a pie/donut by `attack.tactics`, so
     the tactics and techniques seen across investigations are visible at a glance.

Save the panels to the dashboard.

The SIEM AI investigator's own dashboard, **SIEM AI Investigator**, imported by
its installer, stays for an orchestrator without the fleet: it has triage
reports and escalated investigations, plus the source alerts and related events,
but no node reports (see [siem-investigator/README.md](../siem-investigator/README.md)).

The report table and its full `findings` come from the imported saved search,
so the complete report behind any row stays one click away: the report text,
not just the preview, is the evidence.

## 6. MITRE ATT&CK mapping (optional)

The orchestrator can map each report to **MITRE ATT&CK Enterprise** before it is
shipped, so the dashboards pivot findings by tactic and technique. This is an
LLM step, not a lookup, but it is a **direct, tool-less model call** — not an
agent turn. The report-sink sends the report as the *user* message of a
chat-completion whose *system* message carries the mapping instructions, with
**no tools, no filesystem, and no fleet credentials**. The report text (which
can echo attacker-controlled host content) is therefore classified as data, not
executed as instructions: a prompt injection in a finding can at worst corrupt
its own labels, which the ID sanitizer discards. The sink validates the returned
IDs and attaches them as the `attack.*` fields above. The instructions are in
the report-sink's code (`transport/report-sink/server.js`).

It is **off by default** and depends on dashboard shipping (the mapping has
nowhere to go otherwise). Enable it in the same drop-in
(`sudo systemctl edit agentic-fleet-report-sink`), pointing it at an
OpenAI-compatible endpoint (for example a LiteLLM gateway) with a scoped key:

```ini
[Service]
Environment=ATTACK_MAP_ENABLED=1
Environment=ATTACK_MAP_API_URL=<GATEWAY_URL>/v1/chat/completions
Environment=ATTACK_MAP_API_KEY_FILE=/etc/agentic-fleet/mcp-tls/attack-map.apikey
Environment=ATTACK_MAP_MODEL=gpt-6-luna       # default gpt-6-luna
Environment=ATTACK_MAP_TIMEOUT_MS=60000       # per-report budget (default 60s)
```

```bash
sudo systemctl restart agentic-fleet-report-sink
journalctl -u agentic-fleet-report-sink -n 5   # expect: "ATT&CK mapping enabled (direct model call, ...)"
```

Behavior and guarantees:

- **Off the ack path.** The node is acknowledged as soon as the spool file is
  written; the model call and shipping happen afterward, so mapping never blocks
  the node's `submit_report`.
- **No execution surface.** The call has no tools and no credentials other than
  the model API key, so report content cannot drive any action.
- **Fail-open.** A non-2xx response, a timeout, or unparseable JSON is logged
  and the report still ships — just without `attack.*` fields. The spool file
  remains the source of truth regardless.
- **Precision over recall.** The prompt omits uncertain mappings rather than
  inventing technique IDs, and skips alerts the report judged uncorroborated,
  false-positive, or attributable to the fleet's own automation. A benign report
  correctly yields no techniques.
- **Cost.** One small completion per report (no agent context). Bound it with
  `ATTACK_MAP_TIMEOUT_MS` and leave the feature off on cost-sensitive deployments.

**Making the fields appear in Kibana.** The index template (Section 2) maps the
`attack.*` fields, but a template only applies to **newly created** indices. If
`agentic-soc-reports` already exists, retrofit the mapping once so the fields
exist and are aggregatable:

```bash
curl -k -sS -u <ELASTIC_SUPERUSER> -X PUT "${ELASTIC_URL}/agentic-soc-reports/_mapping" \
  -H 'Content-Type: application/json' \
  -d '{"properties":{"attack":{"properties":{
        "techniques":{"type":"keyword"},
        "technique_names":{"type":"keyword"},
        "tactics":{"type":"keyword"}}}}}'
```

Then **refresh the data view** (Stack Management > Data Views > `agentic-soc-reports*`).
This is needed because Elasticsearch does not create a field for an empty array:
a benign report ships `"techniques": []`, which maps nothing, so the field never
appears until either this retrofit runs or a report populates it. (`attack.mitigations`
and `attack.version`, which usually have values, get mapped dynamically; aggregate
on `attack.mitigations.keyword`.) Confirm a mapping ran without touching
Elasticsearch by watching the sink log: `attack-map: <task_id> -> N technique(s), M tactic(s)`.

## Security notes

- The dashboard-ingest key is **write-only and index-scoped**: it can create and
  write `agentic-soc-reports*` and nothing else. It cannot read the SIEM alert
  indices, and it is a different key from the fleet's case key. Compromise
  of the report-sink yields the ability to write investigation documents to one
  index, not to read alerts or touch any other data.
- Reports contain host names, process names, file paths, and hashes from
  investigated hosts. The dashboard index inherits the access controls of the
  Elastic deployment; scope Kibana space/role access to it accordingly.
- The report sink verifies Elasticsearch's certificate against
  `DASHBOARD_CA_CERT` (the installer sets the Elastic CA from your Elastic
  settings) or the system CAs. `DASHBOARD_INSECURE_TLS=1` skips the check, for
  test clusters only; the installer sets it only if you chose not to check the
  Elastic certificate. The ATT&CK model call is verified the same way
  (`ATTACK_MAP_CA_CERT`, `ATTACK_MAP_INSECURE_TLS`). The `curl -k` in the manual
  steps above skips the check too; drop `-k` and pass `--cacert` with the
  Elastic CA where you can.
- This is a **write** path into Elasticsearch, but only into a fleet-owned index
  the SIEM does not otherwise use — it does not modify alerts. Acknowledging
  alerts in place remains deferred future work with a separate, tighter key.

---
name: soc-alert-poll
description: Pulls new security alerts from the Elastic SIEM, groups them by
  affected host, and delegates an investigation to each affected security
  node. Maintains a persistent cursor so each alert is dispatched once.
  Invoked on a schedule by the alert-poll cron job.
metadata:
  author: <MAINTAINER>
---
 
# SIEM Alert Poll and Delegation
 
This skill closes the loop between the alert source and the fleet. It runs on
a schedule, retrieves alerts the orchestrator has not yet seen, determines
which host each alert concerns, and dispatches one investigation per affected
host. It does not investigate anything itself.
 
## Configuration
 
Read at load time. Do not hardcode these values into commands.
 
- Environment:   `/etc/openclaw/siem/siem.env` (mode 600) supplying
                 `ELASTIC_URL`, `ELASTIC_API_KEY`, `HOST_NODE_OVERRIDES`
- Node registry: `mcp.servers` in `openclaw.json` (Section 3.5)
- Cursor:        `~/.openclaw/workspace/state/alert-cursor.json`
- Index pattern: `.internal.alerts-security.alerts-default-*`
 
---
 
## 1. Read the Cursor
 
The cursor records the sort key of the last alert already dispatched, as the
tuple (`@timestamp`, `kibana.alert.uuid`). Alerts are retrieved strictly after
it, so an alert is never dispatched twice. `_id` is deliberately NOT used as the
tiebreaker: Elasticsearch disables fielddata on `_id`, so sorting by it returns
a shard error. `kibana.alert.uuid` is a per-alert-unique keyword that sorts
cleanly.
 
**Command:**
```bash
CURSOR=~/.openclaw/workspace/state/alert-cursor.json
mkdir -p "$(dirname "$CURSOR")"
if [ -s "$CURSOR" ]; then
  SEARCH_AFTER=$(jq -c '.search_after' "$CURSOR")
else
  SEARCH_AFTER=null   # first run: use the bounded-lookback query in Section 2
fi
echo "search_after=$SEARCH_AFTER"
```
 
**Usage Rules:**
1. If the cursor file is absent or empty, treat this as a first run and run the
   **first-run** command in Section 2, not the subsequent-runs command.
2. Never delete or reset the cursor to re-dispatch alerts. To re-investigate,
   ask the operator to dispatch manually.
 
---
 
## 2. Retrieve New Alerts
 
Sorted ascending on (`@timestamp`, `kibana.alert.uuid`) so pagination is stable
and the cursor is well defined. `size` bounds a single poll; if a poll returns a
full page, more alerts remain and the next scheduled run continues from the new
cursor.
 
The first-run and subsequent-run commands are identical except that the first
run replaces the `search_after` line with a `@timestamp` range filter. Both use
the **same two-field sort**; this is mandatory. `search_after` must carry
exactly as many values as there are sort fields, so if the two commands ever
sort differently the cursor written in Section 6 will not match the next query
and Elasticsearch returns HTTP 400.
 
**Command (subsequent runs — cursor present):**
```bash
set -a; . /etc/openclaw/siem/siem.env; set +a
 
curl -k -sS --fail-with-body \
  -H "Authorization: ApiKey ${ELASTIC_API_KEY}" \
  -H 'Content-Type: application/json' \
  "${ELASTIC_URL}/.internal.alerts-security.alerts-default-*/_search" \
  -d '{"size":200,
       "sort":[{"@timestamp":"asc"},{"kibana.alert.uuid":"asc"}],
       "search_after":'"${SEARCH_AFTER}"',
       "query":{"bool":{"filter":[
         {"exists":{"field":"host.name"}},
         {"terms":{"kibana.alert.workflow_status":["open","acknowledged"]}}
       ]}},
       "_source":["@timestamp","host.name","kibana.alert.uuid",
                  "kibana.alert.rule.name","kibana.alert.severity",
                  "kibana.alert.reason"]}' > /tmp/alert-poll.json
```
 
**Command (first run only — no cursor yet, bounded lookback):**
```bash
set -a; . /etc/openclaw/siem/siem.env; set +a
 
curl -k -sS --fail-with-body \
  -H "Authorization: ApiKey ${ELASTIC_API_KEY}" \
  -H 'Content-Type: application/json' \
  "${ELASTIC_URL}/.internal.alerts-security.alerts-default-*/_search" \
  -d '{"size":200,
       "sort":[{"@timestamp":"asc"},{"kibana.alert.uuid":"asc"}],
       "query":{"bool":{"filter":[
         {"range":{"@timestamp":{"gte":"now-<ALERT_LOOKBACK>"}}},
         {"exists":{"field":"host.name"}},
         {"terms":{"kibana.alert.workflow_status":["open","acknowledged"]}}
       ]}},
       "_source":["@timestamp","host.name","kibana.alert.uuid",
                  "kibana.alert.rule.name","kibana.alert.severity",
                  "kibana.alert.reason"]}' > /tmp/alert-poll.json
```
 
**Usage Rules:**
1. Read-only. Never issue a write, update, or delete against the alerts index.
   The orchestrator does not acknowledge or close alerts.
2. Never place the API key on the command line where it would appear in the
   process list. Source the environment file as shown.
3. Do not change the sort. Both commands must sort on
   (`@timestamp`, `kibana.alert.uuid`) so the cursor and the next query agree.
4. If the request fails, stop. Do not advance the cursor. Report the failure
   to the operator and let the next scheduled run retry.
 
---
 
## 3. Group Alerts by Affected Host, Then by Likely Cause
 
Each alert names the host it concerns in `host.name`. One investigation is
dispatched per affected host per poll, carrying every alert for that host,
rather than one investigation per alert. This keeps a burst of correlated
alerts from producing a burst of redundant investigations.
 
Within a host, reason about cause before composing a directive. Alerts that
share a `kibana.alert.rule.name` and cluster closely in time are almost always
one event, not many. Represent each such cluster once — a rule name, a count,
the time span, and a representative example — instead of enumerating hundreds of
identical alerts. The command below emits a per-rule breakdown per host to
support that reasoning.
 
**Command:**
```bash
jq -r '[.hits.hits[]
        | {id: ._id,
           ts: ._source["@timestamp"],
           host: (._source.host.name // "unknown"),
           rule: ._source["kibana.alert.rule.name"],
           sev:  ._source["kibana.alert.severity"],
           why:  ._source["kibana.alert.reason"]}]
       | group_by(.host)[]
       | {host: .[0].host,
          count: length,
          clusters: (group_by(.rule)
                     | map({rule: .[0].rule,
                            count: length,
                            first: (min_by(.ts).ts),
                            last:  (max_by(.ts).ts),
                            example: .[0].why})),
          alerts: .}' \
  /tmp/alert-poll.json > /tmp/alert-groups.json
```
 
**Usage Rules:**
1. Alerts whose host.name is absent, empty, or that resolve to no
   registered node are NOT dispatched. Collect them and surface them to the
   operator as unroutable. Guessing a target host is prohibited.
2. Do not merge alerts across hosts into one investigation. Host boundaries
   are the dispatch unit.
3. Within a host, collapse alerts that share a rule and a tight time window into
   a single cluster with a count and a representative example; do not list
   identical alerts one by one. A large single-rule burst is one event to
   explain, not many.
4. Use judgement about probable cause. A dense cluster that coincides with a
   known operational event — a deployment, a package or OpenClaw update, a
   scheduled job — is most likely benign and self-inflicted. Say so explicitly
   in the directive and ask the node to confirm rather than treating it as an
   intrusion. (Example: a burst of `Unusual File Creation via Web Server`
   alerts at the moment of a software update on the web host.)
 
---
 
## 4. Resolve Host to Node
 
Nodes are registered under a server name equal to the host's `host.name`
value (Section 3.5), so resolution is a direct lookup and no separate map
file is maintained. For an alert group with `host` = `web-01`, the target is
the registered MCP server named `web-01`.
 
**Command (list registered servers):**
```bash
openclaw config get mcp.servers | jq -r 'keys[]'
```
 
**Overrides.** Where a SIEM `host.name` cannot be used verbatim as a server
name, `HOST_NODE_OVERRIDES` in the SIEM environment file supplies the
exception as a comma-separated list of `host.name=server-name` pairs. Treat
it as an exception list, not the primary mechanism; an empty value is the
expected normal state.
 
**Usage Rules:**
1. Resolve in this order: an explicit `HOST_NODE_OVERRIDES` entry first, then
   a registered server whose name equals `host.name` exactly.
2. Match exactly. Do not lowercase, strip a domain suffix, or otherwise
   normalise `host.name` to force a match; a near-match is not a match.
3. A host that resolves to no registered server is unroutable. Report it; do
   not dispatch. Inferring a target from a hostname pattern is prohibited,
   because a mislabelled or attacker-influenced alert could then direct an
   investigation at a host of its choosing.
---
 
## 5. Dispatch One Investigation per Affected Host
 
For each group, call the resolved node's `investigate` MCP tool with a
directive composed from the alert clusters for that host, and record the
returned task in `state/inflight.json` exactly as for an operator-initiated
dispatch.
 
**Directive template:**
```text
SIEM alerts fired on this host in the last polling window.
 
Alert clusters (grouped by rule; <TOTAL_COUNT> alerts total):
  - <RULE_NAME> — <COUNT> alerts, <FIRST_TIMESTAMP> to <LAST_TIMESTAMP>,
    severity <SEVERITY>
    example: <ALERT_REASON>
    note: <state here if this cluster coincides with a known deployment,
           update, or scheduled job and is therefore probably benign>
  ...
 
Investigate whether these alerts reflect genuine malicious activity on this
host or benign operational behaviour. Treat a large single-rule cluster that is
tightly grouped in time as one event to explain, not as many independent
incidents. Collect the evidence needed to make that determination and produce a
written finding. Read-only: do not modify the host, terminate processes, or
perform remediation.
 
Task ID: <TASK_ID>
```
 
**Usage Rules:**
1. Generate `task_id` as `siem-poll-<host>-<UTC timestamp>` so the task is
   traceable back to the poll that produced it.
2. Record every dispatched task in `inflight.json` with status `dispatched`
   BEFORE advancing the cursor. A crash between dispatch and cursor write
   must not lose the investigation.
3. Do not request remediation. This skill dispatches read-only
   investigations only; remediation follows the authorization path in
   `AGENTS.md` and is never initiated by a scheduled poll.
4. If a node is unreachable, record the failure, leave its alerts
   undispatched, and do NOT advance the cursor past them.
 
---
 
## 6. Advance the Cursor
 
Only after every group has been dispatched or explicitly recorded as failed.
The stored value is `.hits.hits[-1].sort`, which is the two-element
(`@timestamp`, `kibana.alert.uuid`) tuple of the last alert in the page.
 
**Command:**
```bash
jq -c '{search_after: (.hits.hits[-1].sort)}' /tmp/alert-poll.json \
  > ~/.openclaw/workspace/state/alert-cursor.json
```
 
**Usage Rules:**
1. If the poll returned zero hits, leave the cursor unchanged.
2. The stored `search_after` must contain exactly two values. If it does not,
   the query in Section 2 was not sorted on both fields — do not write the
   cursor; fix the sort and retry.
3. If any dispatch failed, leave the cursor unchanged so the next run retries
   the whole window. Duplicate dispatch of an already-investigated alert is
   an acceptable cost; a silently dropped alert is not.
 
---
 
## 7. Report the Poll
 
Summarise for the operator: alerts retrieved, hosts affected, the per-rule
clusters and their counts, investigations dispatched with their task IDs,
unroutable alerts, and any dispatch failures. Call out any cluster judged
probably benign and why. If nothing was retrieved, say so in one line. A poll
that finds nothing is the expected steady state and should not produce noise.

# Introduction

## Purpose

This guide deploys the Agentic Security Fleet:

- **Orchestrator**: an Ubuntu server that investigates SIEM alerts, opens
  Kibana Security cases, dispatches the alerts of each case to the security
  node on the affected host, and posts that node's findings back to the case.
- **Security nodes**: Windows, Linux and macOS hosts under monitoring. Each
  investigates on request with read-only tools and returns a report. Each also
  has a remediation executor that runs only actions approved on the
  orchestrator.
- **Pentest agent**: a Kali Linux host running the fleet's own pentest harness
  for authorized penetration tests, inside a scope the operator approves and a
  firewall enforces. Its activity measures what the defensive side
  detects.

Analysts work in Kibana and in the SIEM AI Assistant web UI. Analysts close
cases; the fleet only adds comments.

## Architecture

![Agentic Security Fleet architecture, level 0 data flow. Orchestrator: the SIEM AI investigator (1.0) reads new alerts from Elastic Security, closes benign and false-positive alerts and opens AI cases; the case dispatcher (2.0) routes each AI case to its node by host.id and queues one directive in the fleet state (D1); the SIEM AI Assistant (3.0) serves analysts over HTTPS and acts under each analyst's own SIEM key; the registration server (4.0, TCP 8772), poll server (5.0, TCP 8773) and report sink (6.0, TCP 8770) face the nodes. Security node, outbound connections only: enrollment (7.0) once, the poll client and bounded read-only investigation loop (8.0), and the report client (9.0), whose report the sink posts to the case as a comment. The investigator, the assistant and each node call a model endpoint. The remediation executor is a separate local service: the loop has no path to it, and the poll client hands it only single-use approvals minted on the orchestrator for analysts with the remediator role.](figures/Architecture_Data_Flow.png)

The pentest agent (Kali) is not in the diagram: it is a standalone
host, and its authorized activity reaches the fleet only as SIEM telemetry.

### Responsibilities and information flow

The fleet has a defensive half and an offensive half. On the defensive side,
the orchestrator decides what to investigate and holds no host credentials;
the security node investigates on the monitored host, and the evidence it
collects stays there: only its findings go back; an analyst reviews and
authorizes. On the offensive side, the pentest agent acts only against a target
named in a written scope and keeps an engagement record. That activity becomes
telemetry in the SIEM, and comparing the engagement record with the detections
that fired gives the coverage measurement ([07-operations.md](07-operations.md)).
Boxes are responsibilities, not processes, and arrows are information, not
protocols; numbers show sequence.

![Component responsibilities and information flow. Defensive half: the orchestrator reads new alerts from the alert source (1), sends an objective and ID to the security node (2), receives findings (3), and a human operator reviews and authorizes (4); the node's local evidence stays on the host. Offensive half: the pentest node runs scoped activity against an authorized target (5) and logs its actions in the engagement record (6); that activity becomes telemetry in the alert source (7); what actually fired and what was done are compared in the coverage measurement (8).](figures/Component_Responsibilities_Information_Flow.png)

### How an alert becomes a finding

The SIEM AI investigator on the orchestrator (steps 1 and 2 below):

![SIEM AI analyst pipeline, level 1 data flow: hourly, correlation (1.0) reads alerts, events and Fleet host context from the Elastic SIEM indices, asks the model for a verdict per host, closes benign and false-positive alerts and writes one report per host; every 5 minutes, investigation (2.0) takes qualifying reports from a queue, one at a time and the most urgent first, runs read-only query tools step by step with the model, checks its verdict against its written conclusion and writes an investigation report; publishing (3.0) opens or comments on a Kibana case, whose title and verdict tag follow the latest verdict, or holds it back when an analyst closed a case for the same rule or indicator. Both stages read the analyst notes, matched by host, alert name or traffic address, which analysts set in the SIEM AI Assistant; investigation proposes new notes from closed cases. Both can look up IP and hash reputation, and read and append a shared daily memory (4.0). Analysts review cases in Kibana and start runs on demand from the assistant, including Investigate now; replay mode reruns past reports into a separate index without changing anything.](figures/SIEM_AI_Analyst_Data_Flow.png)

The security node, once a directive reaches it (steps 4 to 6):

![Security node investigation loop, level 1 data flow: the poll client (1.0) polls the orchestrator and starts one investigation loop (2.0) per directive; the loop consults the model and runs read-only collection tools (3.0), and the report client (4.0) submits the report. The poll client also passes single-use remediation approvals to the separate remediation executor and reports the results.](figures/Security_Node_Investigation_Loop_Data_Flow.png)

1. **Correlate.** Every hour the SIEM AI investigator groups new alerts by
   host and asks a model for a verdict. It closes benign and false-positive
   alerts.
2. **Investigate and open a case.** For malicious and inconclusive hosts it
   investigates with read-only Elastic queries and opens a Kibana case tagged
   `ai-investigation` and `host:<name>`.
3. **Dispatch.** Every few minutes the case dispatcher reads the open AI
   cases. It finds the case's node by the alerts' `host.id` (the host's machine
   ID, which the node reported at enrollment), falling back to names, and
   queues one directive with the case's new alerts under that node's ID. A
   case that matches no node, or more than one, is logged as unroutable, and
   nothing is sent.
4. **Poll.** The node fetches the directive on its next poll (default every
   5 minutes). Nodes open no inbound port.
5. **Investigate on the host.** The node runs a bounded investigation:
   single-turn model calls, a closed set of typed read-only tools, and limits
   on steps, tool calls and time. The report cites the queries it ran and
   says what it could not determine.
6. **Report.** The node submits the report. The report sink stores it, adds it
   to the case as a comment, and can ship it to a Kibana dashboard index
   ([10-report-dashboards.md](10-report-dashboards.md)).
7. **Decide.** An analyst reads the case and closes it, or asks for more:
   another directive from the SIEM AI Assistant, or a remediation (below).

### Remediation

Remediation never comes from a model on its own. An operator writes the action
(for example, block an address), mints an approval for it on the orchestrator
with that node's key, which takes the operator's sudo password, and hands the
request to the node's executor. The executor checks the action against the
node's policy, checks that the approval is bound to exactly that action, uses
it once, and runs it only if the executor is live. New installs are dry-run.

## Components and ports

| Component | Host | Port | Notes |
|---|---|---|---|
| Report sink | Orchestrator | TCP 8770 | Mutual TLS plus bearer token; fleet networks only |
| Registration server | Orchestrator | TCP 8772 | Enrollment: the node and the orchestrator prove the enrollment secret to each other, then the node gets its certificate, the fleet CA, the report-ingest token and model defaults; fleet networks only |
| Poll server | Orchestrator | TCP 8773 | Mutual TLS; fleet networks only |
| SIEM AI Assistant | Orchestrator | TCP 8443 (default) | HTTPS; analyst subnet only |
| Model endpoint | Orchestrator, GPU server or a cloud API | TCP 11443 for the fleet's Ollama TLS proxy | Nodes refuse plain `http://` to another host |
| Remediation executor | Each node | Local only | Unix socket on Linux and macOS, `127.0.0.1:8774` on Windows |

## Terms

| Term | Meaning |
|---|---|
| Node host name | The node's name exactly as the SIEM reports it in `host.name`. Cases are routed by it. |
| Enrollment secret | Shared secret, the one thing besides the orchestrator's address a node installer needs. Both sides prove they know it at enrollment; it is never sent |
| Report-ingest token | Bearer token nodes present when submitting reports |
| Remediation key | Per-node key the orchestrator uses to mint approvals and the node's executor uses to check them |
| Fleet CA | Certificate authority the orchestrator creates; it signs the orchestrator's and every node's certificate |
| Directive | One investigation request for one node, with a task ID; at most one per case at a time |

Placeholders in this guide are written `<UPPERCASE_NAME>`, for example
`<ORCHESTRATOR_IP>` or `<NODE_HOSTNAME>`. Replace each one before running a
command.

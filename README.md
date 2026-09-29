# Agentic SOC Fleet

A distributed fleet of three LLM agents that operate a Security Operations
Center (SOC) collaboratively across hosts, with all agent behavior expressed as
plain, human-editable Markdown. Built on [OpenClaw](https://openclaw.ai) and the
Model Context Protocol (MCP), and deployed in the Upanzi Network at Carnegie
Mellon University Africa as both an operational capability and a teaching
artifact for the 04-722 Cybersecurity Operations course.

This repository contains everything needed to replicate the deployment: the agents' Markdown
policy files, the MCP transport code, the TLS/CA and service setup, and
step-by-step documentation.


---

## What this is

Three agents, each on its own host, communicating over MCP in a bidirectional
(Pattern 2) configuration — every host runs both an MCP server and an MCP
client:

| Agent | Role |
|---|---|
| **Orchestrator** | Polls the SIEM, groups new alerts by affected host, and delegates one investigation per host. Holds no credentials on monitored hosts. |
| **Security node** | Runs on each monitored host. Performs local triage and read-only forensics on demand; destructive remediation is withheld at the transport and gated again in policy. |
| **Pentest agent** | Conducts scoped, authorized engagements whose recorded activity, compared against the alerts the defensive half raised, measures detection coverage. |

The defining idea is **Markdown-as-policy**: an agent's identity (`SOUL.md`),
procedure (`AGENTS.md`), learned patterns (`MEMORY.md`), and capabilities
(`SKILL.md`) are all plain Markdown a security analyst can read and edit without
touching code. See [`docs/01-architecture.md`](docs/01-architecture.md).

## Repository layout

```
workspace/    Markdown-as-policy files: orchestrator/, security-node-ubuntu/,
              security-node-windows/ (native PowerShell port), pentest-agent/
transport/    MCP Pattern-2 servers and the report client (Node.js)
deploy/       systemd CA-trust drop-ins and config templates
docs/         Setup and operations guide, converted from the deployment guide
```

- **`workspace/`** mirrors `~/.openclaw/workspace/` on each host. Copy each
  agent's subtree onto the corresponding host.
- **`transport/`** is the report-sink server (`report-sink/server.js`), the
  node's investigate server and the report client (`node-mcp/`).
- **`deploy/`** holds the `NODE_EXTRA_CA_CERTS` systemd drop-ins and no-secret
  `<PLACEHOLDER>` config templates. The full CA/TLS and service commands live
  inline in `docs/`.


## Quick start

**Automated install.** Interactive installers do the fleet-specific setup on each host. **Install and onboard OpenClaw first** (which configures your LLM provider and model) — the installers require it and abort with `openclaw -V` if it is missing; they do not install OpenClaw or configure a model. They then prompt for every placeholder, install prerequisites, issue/trust TLS, deploy the transport and workspace files, and register/schedule as appropriate:

```bash
sudo -v && deploy/install-orchestrator.sh     # on the orchestrator host
sudo -v && deploy/install-security-node.sh    # on each Ubuntu security node
sudo -v && deploy/install-pentest-agent.sh    # on the Kali pentest host
```

For a native Windows 11 security node, run the PowerShell installer from an **elevated** PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\install-security-node-windows.ps1
```

The manual steps below remain the authoritative reference and explain what the installers do.

Full instructions are in [`docs/`](docs/), in order. In brief:

1. **Understand the architecture** — [`docs/01-introduction.md`](docs/01-introduction.md).
2. **Prerequisites** — OpenClaw, Node.js, and a reachable Elastic Security
   cluster. See [`docs/02-prerequisites.md`](docs/02-prerequisites.md).
3. **Orchestrator setup** — installs OpenClaw, creates the fleet CA and TLS
   material (and wires it into the gateway and report sink with
   `NODE_EXTRA_CA_CERTS`), deploys the report sink, registers nodes, and
   configures + schedules SIEM alert ingestion:
   [`docs/03-orchestrator-setup.md`](docs/03-orchestrator-setup.md).
4. **Security node setup** — [`docs/04-security-node-setup.md`](docs/04-security-node-setup.md).
5. **Pentest agent setup** (Kali) — [`docs/05-pentest-agent-setup.md`](docs/05-pentest-agent-setup.md).
6. **Verify** the end-to-end loop (poll → cluster → dispatch → investigate →
   report): [`docs/06-verification.md`](docs/06-verification.md).
7. **Operate** — running investigations and the red/blue feedback loop:
   [`docs/07-operations.md`](docs/07-operations.md).
8. **Troubleshooting** and **security considerations**:
   [`docs/08-troubleshooting.md`](docs/08-troubleshooting.md),
   [`docs/09-security-considerations.md`](docs/09-security-considerations.md).
9. **Visualize reports** — ship investigation reports to Kibana dashboards via a
   scoped write key: [`docs/10-report-dashboards.md`](docs/10-report-dashboards.md).

## Placeholders and secrets

Every environment-specific or sensitive value appears as a placeholder —
`<UPPERCASE_NAME>` (e.g. `<ORCHESTRATOR_IP>`, `<ALERT_LOOKBACK>`) or a
per-engagement `{{DOUBLE_BRACE}}`. **Resolve every placeholder before first
use.** Private keys, bearer tokens, API keys, and `siem.env` are never committed
— see [`.gitignore`](.gitignore). Do not add real hostnames, IP addresses, or
credentials to this repository.

## Safety model

Destructive remediation is gated in two independent layers: the node's
`remediate` tool is excluded from the orchestrator's view at the transport
(`toolFilter`), and the node's written policy forbids loading the remediation
skill without an explicit, operator-authorized directive. Neither layer depends
on the language model behaving correctly. The pentest agent ships with no
default target and is inert until an operator supplies a written scope.

## How to cite

If you use this work, please cite it as described in [`CITATION.cff`](CITATION.cff).

## Acknowledgments

Developed within the Upanzi Network initiative at Carnegie Mellon University
Africa, with support from CyLab-Africa. Funded in part by the Gates Foundation
(Investment ID INV-032036).

## License

MIT License — Copyright (c) 2026 Carnegie Mellon University. See [LICENSE](LICENSE).

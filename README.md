# Agentic SOC Fleet

A distributed fleet that operates a Security Operations Center (SOC) with LLM
agents across hosts: an orchestrator that investigates SIEM alerts and opens
cases, security nodes that investigate on the affected hosts, and a pentest
agent that measures detection coverage. Deployed in the Upanzi Network at Carnegie
Mellon University Africa as both an operational capability and a teaching
artifact for the [04-722 Cybersecurity Operations](https://www.africa.engineering.cmu.edu/academics/courses/04-722.html) course.

This repository contains everything needed to replicate the deployment: the
orchestrator and node code, the pentest harness, the installers, and
step-by-step documentation. `main` holds the current release. Nothing in it
needs OpenClaw; v0.1, which ran OpenClaw agents on every host, is kept in its
tags.

## New in v0.4

- **A pentest agent on our own harness.** You describe the job in a chat, the
  agent drafts the scope, and you approve it. It then works on its own inside
  that scope, which a firewall enforces, with its commands in a sandbox. See
  [The pentest agent](#the-pentest-agent).
- **Placeholder-based privacy, on by default.** Internal addresses, host
  names and user names are replaced with placeholders such as `IP_1`, `HOST_2`
  and `USER_3` before a prompt leaves your network, in investigations, chat,
  relayed nodes and the pentest agent. See [Privacy with a hosted model](#privacy-with-a-hosted-model).

Also new: a [model relay](docs/03-orchestrator-setup.md#model-relay-no-provider-key-on-nodes),
so nodes need no model provider key, and prompt caching. The full list is in
the [changelog](CHANGELOG.md).

---

## What this is

| Component | Where | Role |
|---|---|---|
| **Orchestrator** | Ubuntu 24.04 or 22.04 server | Runs the SIEM AI investigator (correlates Elastic alerts by host every hour and opens a Kibana case for each malicious or inconclusive host), the case dispatcher (queues each case's alerts for the security node it names), enrollment and polling for nodes, the report sink (posts each node's finding to its case), and the SIEM AI Assistant web UI for analysts. |
| **Security node** | Each monitored Windows, Linux or macOS host | Polls the orchestrator over mutual TLS (no inbound port), runs each directive through a bounded, read-only investigation loop with a per-node model, and submits a report. A remediation executor is installed with it, dry-run by default; every action needs an approval minted on the orchestrator. Installed with `--no-remediation`, the node is investigation-only, with no executor (see [Read-only deployments](#read-only-deployments)). |
| **Pentest agent** | Kali Linux | Runs scoped, authorized penetration tests on its own harness, driven from a chat page on that host. Its activity, compared with the alerts the defensive side raised, measures detection coverage. |

Analysts close cases; the fleet only comments on them. See [`docs/01-introduction.md`](docs/01-introduction.md).

## The pentest agent

The harness is a small agent runtime written for this project. The model
chooses what to do next; the harness decides what is allowed to run.

1. **Agree the scope.** You say what to test in plain language. The agent asks
   for what is missing and drafts the scope: targets, exclusions, ports, and
   whether exploitation, password attacks and post-exploitation are allowed.
2. **Approve it.** Nothing runs until you do. Approval loads the scope as
   firewall rules.
3. **Let it work.** It plans, scans, tests and records findings without asking
   at every step. You can ask questions, change direction or stop it meanwhile.
4. **Read the report.** Findings, the full output behind them and a log of what
   ran stay in one folder per engagement.

| Control | What it does |
|---|---|
| **Scope firewall** | `nftables` rules drop outgoing traffic to anything outside the scope, apart from the model endpoint and DNS, whatever the model asks for |
| **Command sandbox** | Commands see a read-only file system except for the evidence folder, with known credential locations and other engagements hidden |
| **Destructive actions** | Commands recognized as destructive or denial of service (deleting, overwriting, flooding, shutting down, changing accounts) wait for your approval; unattended runs refuse them |
| **Passwords** | Kept in a file you name in the chat. Passwords recognized in it are redacted from prompts and evidence |
| **Lessons** | General lessons carry over to later engagements. One that contains an address, URL, credential or a name from the scope is refused. Can be turned off |

A live engagement does not start without the firewall and the sandbox, unless
you override that, and the report then says so. `--supervised` makes the agent
ask before every command that is not known to be read-only. It works with
hosted models or a local one (Ollama), and with Greenbone if you install it.

**Status:** tested for functionality. Use it only on systems you are authorized
to test.

Setup and use: [`docs/05-pentest-agent-setup.md`](docs/05-pentest-agent-setup.md).
How it works: [`pentest-harness/`](pentest-harness/README.md) and its
[design](pentest-harness/DESIGN.md).

## Read-only deployments

**Remediation is optional.** Organizations that want the fleet to look but
never touch can deploy it read-only, at one of three levels:

| Deployment | How | What runs on monitored hosts |
|---|---|---|
| **Full** (default) | `install-orchestrator.sh --mode full` | Nodes investigate, and analysts with the remediator role can contain hosts, block IP addresses, kill processes and disable services from the SIEM AI Assistant |
| **Read-only fleet** | `install-orchestrator.sh --mode full --no-remediation`, and each node installer with `--no-remediation` (Windows: `-NoRemediation`) | Nodes only investigate and report. No remediation executor is installed, and the orchestrator neither offers, signs nor delivers remediation |
| **Orchestrator only** | `install-orchestrator.sh --mode investigator` | Nothing. The SIEM AI investigator and assistant work from the SIEM alone; no AI Fleet nodes are installed |

`REMEDIATION_ENABLED` (`true` by default) is the switch behind the read-only
fleet. Turned off on the orchestrator, the assistant offers no remediation, the
minting service refuses to sign approvals, and the poll server hands nodes
none. Turned off on a node, no executor is installed there and the node's
poll client refuses any remediation it receives. Each side holds on its own, so
a node set up read-only stays read-only whatever the orchestrator does. Re-run
an installer with `--remediation` to turn it back on.

Where remediation is installed, administrators can also turn it off and on
again in the SIEM AI Assistant (**Settings > Remediation**), without
reinstalling: off, nothing is requested, signed or delivered. The installer's
`--no-remediation` is the stronger choice for a read-only deployment, because
the Settings tab cannot turn it back on. Highly cautious
organizations can start with the orchestrator only, add read-only nodes once
they trust the reports, and turn on remediation last, if ever.

## Repository layout

```
siem-investigator/  The SIEM AI investigator (correlate.py, investigate.py) the orchestrator installs
assistant/          The SIEM AI Assistant web UI (orchestrator)
transport/          Orchestrator services (report-sink/, registration/, case-dispatch/, common/)
                    and node code: node/ (Linux and macOS, Node.js), windows/ (PowerShell),
                    each with the poll client, investigation loop and remediation executor
deploy/             Installers, deploy/make-bundles.sh, deploy/setup-ollama-tls.sh
pentest-harness/    The pentest agent's runtime: scope firewall, sandbox, agent loop, web page
workspace/          The pentest agent's instructions and skills (Markdown)
docs/               Setup and operations guide
```

## Quick start

1. **Download the packages** from the
   [latest release](https://github.com/cylab-africa/agentic-soc-fleet/releases/latest): `orchestrator-install.tgz`,
   `ubuntu-node.tgz`, `macos-node.tgz`, `windows-node.zip`,
   `kali-pentest.tgz` and `SHA256SUMS`. Check them with `SHA256SUMS`. The
   orchestrator and nodes need no git. To build the packages yourself from a
   checkout instead (git, Node.js and npm), run
   `deploy/make-bundles.sh origin/main dist`, which writes the same files to
   `dist/v0.4-<commit>/`.
2. **Orchestrator** (as its service account, not with `sudo`; it calls `sudo`
   itself): `./deploy/install-orchestrator.sh --mode full`.
   See [`docs/03-orchestrator-setup.md`](docs/03-orchestrator-setup.md).
3. **Security nodes**, one installer per operating system, each installing
   every node component in one run
   ([`docs/04-security-node-setup.md`](docs/04-security-node-setup.md)):

   ```bash
   ./deploy/install-node-linux.sh      # Linux, from ubuntu-node.tgz (asks for sudo)
   ./deploy/install-node-macos.sh      # macOS, from macos-node.tgz (an administrator account)
   ```

   ```powershell
   # Windows, from windows-node.zip, in Windows PowerShell opened with "Run as administrator"
   powershell -ExecutionPolicy Bypass -File .\deploy\install-node-windows.ps1
   ```
4. **Pentest agent** (Kali Linux), from `kali-pentest.tgz` or a checkout, as
   your own account (it calls `sudo` itself):

   ```bash
   ./deploy/install-pentest-agent.sh   # harness, skills, tools; asks for a model
   sudo /usr/local/bin/pentest         # then open http://127.0.0.1:8080/
   ```

   Greenbone (GVM/OpenVAS) scans are optional and need their own setup first.
   See [`docs/05-pentest-agent-setup.md`](docs/05-pentest-agent-setup.md).

Then verify ([`docs/06-verification.md`](docs/06-verification.md)) and operate
([`docs/07-operations.md`](docs/07-operations.md)). Troubleshooting, security
considerations and the Kibana report dashboards are in chapters 08 to 10.

There is no upgrade from v0.1. Re-running an installer from a newer
bundle upgrades in place; earlier test installs are reinstalled and their
nodes enroll again.

## Secrets

The fleet stores no account password. The Elastic superuser password the
orchestrator installer asks for is kept in memory for that run only. The
enrollment secret, report-ingest token, per-node remediation keys and the
fleet CA key stay on the orchestrator in root-only files. A node installer
asks only for the orchestrator's address and the enrollment secret (hidden
prompt); enrollment brings the rest over TLS checked against the fleet CA,
and the secret itself is never sent. Never commit keys, tokens, `.env`
files, real host names or addresses (see [`.gitignore`](.gitignore)).

## Privacy with a hosted model

Alerts and scan results name your hosts, users and internal addresses. If you
use a hosted (cloud) model, the fleet hides many of those values from the
provider **by default** (the second table shows which). It replaces each one
with a placeholder just before the model call and puts the real value back in
the reply:

| | Example |
|---|---|
| In your SIEM | `jsmith logged in to web01 from 10.0.0.5` |
| What the model provider receives | `USER_1 logged in to HOST_1 from IP_1` |
| What the model replies | `Check IP_1 and reset USER_1's password` |
| In your report and case | `Check 10.0.0.5 and reset jsmith's password` |

A value keeps its placeholder for the whole investigation or engagement, so the
model can still connect the events. The list that maps placeholders to real
values stays on your own host (the orchestrator, or the Kali host for the
pentest agent) and is never sent. The pentest agent puts real values back
*before* it checks a command against the scope, so a placeholder cannot send a
tool to the wrong host.

| Part of the fleet | Internal IP addresses | Internal host names | User names |
|---|---|---|---|
| Triage and investigations | Hidden | Hidden | Hidden |
| Chat and note suggestions | Hidden | Hidden | Hidden |
| Security nodes on the model relay, ATT&CK mapping | Hidden | Hidden | Hidden, if recognized |
| Pentest agent | Hidden | Hidden, if declared or recognized | Hidden, if recognized |
| Security nodes with their own model key | **Sent** | **Sent** | **Sent** |

Passwords recognized in command lines (`--password ...`, `mysql -p...`,
`user:password@host`) are replaced with `[REDACTED]` and never put back,
except in the pentest agent, whose findings depend on them; it redacts the
passwords in the credentials file you give it. Nodes with their own model key
bypass all of this, so put them on the
[model relay](docs/03-orchestrator-setup.md#model-relay-no-provider-key-on-nodes).

This reduces what a provider learns; it does not make the data anonymous.
Command lines, file names, times, public addresses and public websites are still
sent, and only names the fleet recognizes are replaced. The pentest agent asks
for your bare host names before its first model call. Set `INTERNAL_IP_RANGES` and
`INTERNAL_DOMAIN_SUFFIXES` so that it recognizes yours. To send nothing
outside your network, use a self-hosted model (Ollama) for every part. Details,
and how to turn it off (`LLM_PLACEHOLDERS`):
[What the model provider sees](docs/09-security-considerations.md#what-the-model-provider-sees).

## Safety model

- Nodes investigate with a closed set of typed, read-only tools; the loop has
  step, tool-call and time limits, and a report may cite only queries that ran.
- Case text and alert data reach a node inside a delimited untrusted-data
  block; only the orchestrator's objective is trusted.
- Remediation is optional (`REMEDIATION_ENABLED`; see
  [Read-only deployments](#read-only-deployments)). When it is on, only
  analysts with the remediator role can request it, from the SIEM AI Assistant,
  which requires two-factor sign-in by default. It runs only through the node's
  executor: the action must pass the node's policy, carry an HMAC approval
  bound to the exact action and minted on the orchestrator with that node's key
  by a root service with no network access, and is used once. The executor is
  dry-run unless an operator makes it live.
- The pentest agent has no default target and runs nothing until an operator
  approves a scope, which the firewall then enforces
  ([The pentest agent](#the-pentest-agent)).

## How to cite

If you use this work, please cite it as described in [`CITATION.cff`](CITATION.cff).

## Acknowledgments

Developed within the Upanzi Network initiative at Carnegie Mellon University
Africa. Funded in part by the Gates Foundation (Investment ID INV-032036).

## License

MIT License — Copyright (c) 2026 Carnegie Mellon University. See [LICENSE](LICENSE).

# Agentic SOC Fleet

A distributed fleet that operates a Security Operations Center (SOC) with LLM
agents across hosts: an orchestrator that investigates SIEM alerts and opens
cases, security nodes that investigate on the affected hosts, and a pentest
agent that measures detection coverage. Deployed in the Upanzi Network at Carnegie
Mellon University Africa as both an operational capability and a teaching
artifact for the [04-722 Cybersecurity Operations](https://www.africa.engineering.cmu.edu/academics/courses/04-722.html) course.

This repository contains everything needed to replicate the deployment: the orchestrator and
node code, the installers, and step-by-step documentation. `main` and
`v0.2-dev` hold the current v0.2 release, in which only the pentest agent uses
OpenClaw; v0.1, which ran OpenClaw agents on every host, is kept in its tags.


---

## What this is (v0.2)

| Component | Where | Role |
|---|---|---|
| **Orchestrator** | Ubuntu 24.04 or 22.04 server | Runs the SIEM AI investigator (correlates Elastic alerts by host every hour and opens a Kibana case for each malicious or inconclusive host), the case dispatcher (queues each case's alerts for the security node it names), enrollment and polling for nodes, the report sink (posts each node's finding to its case), and the SIEM AI Assistant web UI for analysts. |
| **Security node** | Each monitored Windows, Linux or macOS host | Polls the orchestrator over mutual TLS (no inbound port), runs each directive through a bounded, read-only investigation loop with a per-node model, and submits a report. A remediation executor is installed with it, dry-run by default; every action needs an approval minted on the orchestrator. |
| **Pentest agent** | Kali Linux | An OpenClaw agent for scoped, authorized engagements. Its activity, compared with the alerts the defensive side raised, measures detection coverage. |

Only the pentest agent uses OpenClaw. Analysts close cases; the fleet only
comments on them. See [`docs/01-introduction.md`](docs/01-introduction.md).

## Repository layout

```
siem-investigator/  The SIEM AI investigator (correlate.py, investigate.py) the orchestrator installs
assistant/          The SIEM AI Assistant web UI (orchestrator)
transport/          Orchestrator services (report-sink/, registration/, case-dispatch/, common/)
                    and node code: node/ (Linux and macOS, Node.js), windows/ (PowerShell),
                    each with the poll client, investigation loop and remediation executor
deploy/             Installers, deploy/make-bundles.sh, deploy/setup-ollama-tls.sh
workspace/          Markdown-as-policy files for the OpenClaw pentest agent
docs/               Setup and operations guide
```

## Quick start

1. **Build the bundles** on a machine with git, Node.js and npm. The
   orchestrator and nodes need no git:

   ```bash
   git clone --branch v0.2-dev https://github.com/cylab-africa/agentic-soc-fleet.git
   cd agentic-soc-fleet
   deploy/make-bundles.sh origin/v0.2-dev dist
   ```

   This writes `orchestrator-install.tgz`, `ubuntu-node.tgz`,
   `macos-node.tgz`, `windows-node.zip`, `kali-pentest.tgz` and `SHA256SUMS`
   to `dist/v0.2-<commit>/`.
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
4. **Pentest agent** (Kali, OpenClaw installed and onboarded first), from
   `kali-pentest.tgz` or a checkout: `./deploy/install-pentest-agent.sh`. See
   [`docs/05-pentest-agent-setup.md`](docs/05-pentest-agent-setup.md).

   **Optional: Greenbone (GVM/OpenVAS) scans.** The `pentest-vuln-scan` skill
   can run a Greenbone Full and fast scan through `gvm-cli`. On the Kali host,
   set up GVM (`sudo apt install gvm gvm-tools && sudo gvm-setup`), let the
   feeds finish syncing, and add the agent's user to the `_gvm` group
   (`sudo usermod -aG _gvm <user>`, then log in again). Copy
   `workspace/pentest-agent/skills/pentest-vuln-scan/scripts/gvm-scan.example.json`
   to `~/.config/agentic-pentest/gvm-scan.json` (the installer does this), list
   the in-scope hosts in `allowed_targets`, and export the GMP password as
   `GVM_PASSWORD`. Then `gvm_scan.py check` and `gvm_scan.py scan --host <host>
   --ports "T:22,80,443,U:53,161"`. Details:
   [Greenbone scans](docs/05-pentest-agent-setup.md#greenbone-gvm--openvas-scans).

Then verify ([`docs/06-verification.md`](docs/06-verification.md)) and operate
([`docs/07-operations.md`](docs/07-operations.md)). Troubleshooting, security
considerations and the Kibana report dashboards are in chapters 08 to 10.

There is no upgrade from v0.1. Re-running an installer from a newer v0.2
bundle upgrades in place; earlier test installs are reinstalled and their
nodes enroll again.

## Secrets

No password is stored anywhere. The Elastic superuser password the
orchestrator installer asks for is kept in memory for that run only. The
enrollment secret, report-ingest token, per-node remediation keys and the
fleet CA key stay on the orchestrator in root-only files. A node installer
asks only for the orchestrator's address and the enrollment secret (hidden
prompt); enrollment brings the rest over TLS checked against the fleet CA,
and the secret itself is never sent. Never commit keys, tokens, `.env`
files, real host names or addresses (see [`.gitignore`](.gitignore)).

## Safety model

- Nodes investigate with a closed set of typed, read-only tools; the loop has
  step, tool-call and time limits, and a report may cite only queries that ran.
- Case text and alert data reach a node inside a delimited untrusted-data
  block; only the orchestrator's objective is trusted.
- Remediation runs only through the node's executor: the action must pass the
  node's policy, carry an HMAC approval bound to the exact action and minted
  on the orchestrator with that node's key (which takes the operator's sudo
  password), and is used once. The executor is dry-run unless an operator
  makes it live.
- The pentest agent ships with no default target and is inert until an
  operator supplies a written scope.

## How to cite

If you use this work, please cite it as described in [`CITATION.cff`](CITATION.cff).

## Acknowledgments

Developed within the Upanzi Network initiative at Carnegie Mellon University
Africa. Funded in part by the Gates Foundation (Investment ID INV-032036).

## License

MIT License — Copyright (c) 2026 Carnegie Mellon University. See [LICENSE](LICENSE).

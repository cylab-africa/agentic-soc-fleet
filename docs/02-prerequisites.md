# Prerequisites

## Hosts

| Host | Operating system | Software the installer needs | Installed for you |
|---|---|---|---|
| Orchestrator | Ubuntu 24.04 LTS | Node.js 22.5 or later, Python 3 | Everything else (systemd services, nginx for the optional Ollama proxy) |
| Linux node | Ubuntu 24.04 first; Debian-family with apt; other systemd distributions with a root-owned Node.js 22.5 or later | apt and systemd | Node.js (current LTS from the NodeSource apt repository), OpenSSL |
| macOS node | A supported macOS release, Apple silicon or Intel | Nothing | Node.js (current LTS from nodejs.org, checksum and Apple signature checked, in `/opt/agentic-fleet/runtime`) |
| Windows node | Windows 10 1803 or later, Windows 11, Windows Server 2019 or later | Windows PowerShell 5.1 and .NET Framework 4.7.2 or later (both part of these releases) | Nothing: no Node.js, OpenSSL or PowerShell 7 |
| Pentest agent | Kali Linux 2024.x or later | OpenClaw, installed and onboarded with a model | The pentest skills and tools |
| Build machine | Any, with the repository | git, Node.js and npm (builds the assistant's web UI) | |

The orchestrator and the nodes need no git: they receive bundles built by
`deploy/make-bundles.sh`.

## Accounts and elevation

- **Orchestrator:** run the installer as the account the services will run
  under, a login account that can use `sudo` with its password. Do not start it
  with `sudo`; it calls `sudo` itself. Do not grant `NOPASSWD`. The SIEM AI
  investigator's own installer, which it runs, needs the same kind of account.
- **Linux node:** run the installer as an account that can use `sudo` (it
  asks for the password once), or as root. The services run as root, confined
  by systemd.
- **macOS node:** run the installer as an administrator; it uses `sudo`. The
  services are LaunchDaemons running as root.
- **Windows node:** open Windows PowerShell with **Run as administrator**,
  then run the installer. It stops if PowerShell is not elevated. The services
  are scheduled tasks running as SYSTEM.

No password is stored by any installer or service.

## Elastic

- An Elastic Security deployment (Elasticsearch and Kibana) the orchestrator
  can reach. The fleet runs on the Basic license.
- An Elastic superuser credential for the orchestrator install. The installer
  uses it to create the fleet's own users, roles and API keys, and keeps it in
  memory for that run only.
- On each monitored host, an Elastic Agent or other shipper whose events carry
  `host.name`. A node's host name must equal that value, or cases for it are
  logged as unroutable.

## Models

Each node has its own model setting: Ollama, an OpenAI-compatible endpoint,
LiteLLM, Anthropic or Gemini. The model must support tool calling; the
installers check it.

Node prompts carry command lines, user names and addresses, so a node refuses
a plain `http://` model URL unless the model runs on the node itself. For an
Ollama server on the LAN, put it behind the fleet's TLS proxy
(`deploy/setup-ollama-tls.sh`, see [03-orchestrator-setup.md](03-orchestrator-setup.md)).

## Network

| From | To | Port |
|---|---|---|
| Nodes | Orchestrator | TCP 8770, 8772, 8773 |
| Nodes | Model endpoint | Its port (11443 for the Ollama TLS proxy) |
| Analysts | Orchestrator | TCP 8443 (SIEM AI Assistant) |
| Orchestrator | Elasticsearch and Kibana | Their ports (usually 9200 and 5601) |
| Linux and macOS nodes (install only) | `deb.nodesource.com` or `nodejs.org` | TCP 443 |

Nodes need no inbound port. The orchestrator installer opens its ports to the
fleet subnet and the assistant's port to the analyst subnet with `ufw`.

## Before installing nodes

Have these from the orchestrator (its installer prints where each one is):

- the fleet CA file (`/etc/agentic-fleet/ca/ca.crt`) or the orchestrator's
  certificate fingerprint;
- the enrollment secret;
- the report-ingest token;
- the node's remediation key, created on the orchestrator for that node (see
  [04-security-node-setup.md](04-security-node-setup.md));
- the node's model URL, model name and, if the backend needs one, its API key.

Pass the secrets over a trusted channel; the node installers read them from
hidden prompts.

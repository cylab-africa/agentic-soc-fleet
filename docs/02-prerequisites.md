# Prerequisites

## Hosts

| Host | Operating system | Software the installer needs | Installed for you |
|---|---|---|---|
| Orchestrator | Ubuntu 24.04 or 22.04 LTS (both tested) | Node.js 22.5 or later, Python 3 | Everything else (systemd services, nginx for the optional Ollama proxy) |
| Linux node | Ubuntu 24.04, 22.04 and 20.04 (tested); other Debian-family systems with apt; other systemd distributions with a root-owned Node.js 22.5 or later | apt and systemd | Node.js (current LTS from the NodeSource apt repository), OpenSSL |
| macOS node | A supported macOS release, Apple silicon or Intel | Nothing | Node.js (current LTS from nodejs.org, checksum and Apple signature checked, in `/opt/agentic-fleet/runtime`) |
| Windows node | Windows 10 1803 or later, Windows 11, Windows Server 2019 or later | Windows PowerShell 5.1 and .NET Framework 4.7.2 or later (both part of these releases) | Nothing: no Node.js, OpenSSL or PowerShell 7 |
| Pentest agent | Kali Linux 2024.x or later | `sudo`, and a model: a hosted provider's URL and API key, or Ollama. The scope firewall needs Linux 5.16 or later and nftables 1.0.1 or later | The harness, skills and tools, Node.js, bubblewrap and nftables. Greenbone (GVM) is optional and set up separately |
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
  `host.id` (Elastic Agent and the Beats do), so cases reach the right node
  after a rename or a new DHCP lease. Without `host.id`, cases are matched by
  `host.name` against the node's names.
- Cloned VMs need their own machine ID (on Linux, regenerate
  `/etc/machine-id`; on Windows, run Sysprep). Cases for a machine ID that two
  nodes report are not routed.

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
fleet networks and the assistant's port to the analyst subnet with `ufw`, which
must be active to enforce them. Remote nodes can connect through a TCP
pass-through proxy or a VPN ([03-orchestrator-setup.md](03-orchestrator-setup.md), section 10).

## Before installing nodes

Each node installer needs only:

- the orchestrator's name or IP address, one its certificate lists (its
  installer prints them);
- the enrollment secret (`sudo cat /etc/agentic-fleet/enrollment.secret` on
  the orchestrator), passed over a trusted channel;
- for a cloud model, its API key, unless the node uses the orchestrator's model
  relay. The relay also hides internal addresses and host names from the
  provider ([what the model provider sees](09-security-considerations.md#what-the-model-provider-sees)).

Enrollment brings the fleet CA, the node's certificate, the report-ingest token
and the model defaults from the orchestrator, and registers the node's
remediation key there. See [04-security-node-setup.md](04-security-node-setup.md).

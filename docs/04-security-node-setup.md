# Security Node Setup

Each operating system has one installer, which installs every node component
in one run:

- the poll client, which fetches directives from the orchestrator over mutual
  TLS (no inbound port);
- the bounded, read-only investigation loop, with this node's model;
- the remediation executor, dry-run unless you make it live, and left out
  entirely with `--no-remediation` (Windows: `-NoRemediation`);
- enrollment with the orchestrator, which needs only the orchestrator's
  address and the enrollment secret, as a Wazuh agent needs only its
  manager's address and password.

Re-running an installer upgrades the node in place and keeps its settings,
enrollment and secrets unless you choose to change them.

> **Investigation-only nodes.** For a read-only deployment, install every node
> with `--no-remediation` (Windows: `-NoRemediation`): the node investigates and
> reports, has no remediation executor, and refuses any remediation it is sent.
> Organizations that want nothing on their hosts can skip nodes altogether and
> run the orchestrator only (`--mode investigator`). See
> [Read-only deployments](../README.md#read-only-deployments).

## How a node works

The node always connects out; the orchestrator never connects to it. Every
five minutes the poll client sends a poll request (its addresses, MACs, the
directives it has reported, and free slots) and the orchestrator replies with
any directives queued for it. Each directive runs as one bounded investigation
loop: the model chooses read-only collection tools, the loop runs them and
records each result under a query ID, and the finished report goes to the
orchestrator's report sink. If no report arrives by the deadline, the poll
client submits an escalation instead, so a failure is never silent.

Each process exists twice: in Node.js for Linux and macOS, and in Windows
PowerShell 5.1 for Windows, which needs no Node.js. The table under the diagram
names both files; the prompts and control tools come from one shared file,
`transport/node/loop-spec.json`.

The loop also tells the model what the node's own fleet software is (its
services or scheduled tasks, paths, collection commands and connections, from
`fleet-footprint.json`, with the orchestrator address and the enrollment time),
so the node does not report its own install as unexplained persistence
(`NODE_DEPLOYMENT_CONTEXT=off` leaves it out, for example to measure what it
changes; the report's engine line then says so). See
[What the AI knows about this SOC](07-operations.md#what-the-ai-knows-about-this-soc).

![Security node investigation loop, level 1 data flow: the poll client (1.0) polls the orchestrator and starts one investigation loop (2.0) per directive; the loop consults the model and runs read-only collection tools (3.0), and the report client (4.0) submits the report. The poll client also passes single-use remediation approvals to the separate remediation executor and reports the results.](figures/Security_Node_Investigation_Loop_Data_Flow.png)

## Before you start

Have ready:

- the orchestrator's name or IP address, one its certificate lists (the
  orchestrator installer printed them);
- the enrollment secret (in the SIEM AI Assistant, **AI Fleet > Add a Node**,
  for administrators; or on the orchestrator:
  `sudo cat /etc/agentic-fleet/enrollment.secret`), passed over a trusted
  channel;
- for a cloud model only, its API key. A node that calls a cloud model with its
  own key sends it real addresses, host names, user names and command lines,
  and holds the key; on the orchestrator's model relay, which is recommended,
  they are hidden and the node needs no key
  ([what the model provider sees](09-security-considerations.md#what-the-model-provider-sees)).

Nothing else is copied by hand. Enrollment brings the rest from the
orchestrator:

| From the orchestrator | Used for |
|---|---|
| Fleet CA certificate | Verifying the orchestrator on every later connection, and the fleet's Ollama TLS proxy |
| This node's certificate (3 years), for a key made on the node | Polling and report submission over mutual TLS |
| Report-ingest token | Submitting reports |
| The orchestrator's model provider and model (`/etc/agentic-fleet/node-model.env`) | Used unless you choose another for this node. With the orchestrator's model relay on (see [03-orchestrator-setup.md](03-orchestrator-setup.md#model-relay-no-provider-key-on-nodes)), the node uses `LLM_BACKEND=fleet`: its model calls go through the orchestrator and it holds no API key. Otherwise the API key never comes from the orchestrator: the installer asks for it |

The node also generates its own remediation key and registers it with the
orchestrator, which stores it in `/etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key`
for minting approvals.

**Remediation and host containment.** Analysts with the
`agentic-fleet-remediator` role remediate nodes from the SIEM AI Assistant
([07-operations.md](07-operations.md#remediation)); nobody signs in to the
host. The poll client hands each approved request to the local executor and
reports its result, and reports the executor's state (live or dry-run,
contained or not) on every poll. The executor starts at boot, re-applies
containment after a reboot, and checks a contained host's connection to the
orchestrator every minute: if the orchestrator was never reachable within 10
minutes of containment, the host releases itself. While contained, a host
reaches only the orchestrator, the orchestrator's containment allowlist
(normally Elasticsearch and Fleet Server), its model endpoint, DNS and DHCP.

The enrollment secret is never sent. The node and the orchestrator each prove
they know it (an HMAC challenge and response), and the orchestrator's proof
names the TLS certificate the node sees, so a machine in between cannot pose
as the orchestrator or capture the secret. A wrong secret stops enrollment
before the node sends anything.

Download the package for the node's operating system (`ubuntu-node.tgz`,
`macos-node.tgz` or `windows-node.zip`) from the SIEM AI Assistant
(**AI Fleet > Add a Node**, which lists each package's SHA-256 and the steps
for its operating system); from the
[latest release](https://github.com/cylab-africa/agentic-soc-fleet/releases/latest) with `SHA256SUMS`; or from
`dist/v0.4-<commit>/` if you built them yourself. Check the hash before
unpacking. The assistant offers the packages that came with the
orchestrator's own install bundle, so nodes get the same version.

## The installer's questions

All three installers ask the same things:

| Prompt | Notes |
|---|---|
| Node host name | As the SIEM reports `host.name`. Cases are routed by the host's machine ID (`host.id`) first, and by name when alerts lack it |
| Orchestrator host name or IP address | One the orchestrator certificate lists (its installer printed them) |
| Enrollment secret | From the orchestrator; hidden prompt |
| Model backend, URL, model name, model CA | Asked after enrollment, with the orchestrator's defaults filled in (press Enter to accept). Backends: `ollama`, `litellm`, `anthropic`, `openai`, `gemini`, or an OpenAI-compatible cloud (`xai`/`grok`, `deepseek`, `moonshot`/`kimi`, `mistral`, `qwen`, `groq`, `openrouter`, `together`, `fireworks`, `bedrock`). Model CA: `fleet` for the fleet's Ollama TLS proxy, a CA file for another private CA, or blank for a public endpoint |
| Model API key | Only for backends that need one |

Before enrolling it shows a review, including whether the executor will be
dry-run or live, and asks to proceed. The model questions come after you
proceed. Then it checks that the model answers with a tool call; if not, it
warns and investigations fail until the model settings are fixed.

**Re-running the installer** shows the installed settings and asks two separate
questions: whether to keep the host name and orchestrator, and, when a model is
set, whether to change the model (backend, URL, name and API key). A node with no
model yet uses the orchestrator's unless you choose another, and asks for the API
key. So changing only the model means Yes to
the first and Yes to the second.

## Windows

The bundle is `windows-node.zip`. Everything runs on Windows PowerShell 5.1,
which is part of Windows.

```powershell
Get-FileHash .\windows-node.zip -Algorithm SHA256     # compare with SHA256SUMS
Expand-Archive .\windows-node.zip -DestinationPath C:\fleet-install
cd C:\fleet-install
```

Open **Windows PowerShell** with **Run as administrator** (the installer stops
if PowerShell is not elevated), then:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\install-node-windows.ps1
```

| Option | Effect |
|---|---|
| `-Reenroll` | Enroll again: new key, certificate and remediation key |
| `-ExecDryRun` / `-ExecFollow` | Pin this host's executor to dry-run, or (the default) follow the orchestrator's live or dry-run setting (SIEM AI Assistant > Settings); re-runs keep the host's choice. `-ExecLive` is an older name for `-ExecFollow` |
| `-NoRemediation` / `-Remediation` | **Investigation-only node**: no remediation executor is registered (an existing one is removed) and the poll client refuses any remediation. `-Remediation` turns it back on; re-runs keep the choice; default on. See [Read-only deployments](../README.md#read-only-deployments) |
| `-Uninstall` | Remove the tasks and code; asks before deleting settings, certificates, secrets and the node key |

| Item | Location |
|---|---|
| Code | `%ProgramFiles%\agentic-fleet` |
| Settings | `%ProgramData%\agentic-fleet\node.json` |
| Certificates; node key | `%ProgramData%\agentic-fleet\tls`; machine key container `agentic-fleet-node` (non-exportable) |
| Secrets, executor key | `%ProgramData%\agentic-fleet\secrets`, `%ProgramData%\agentic-fleet\exec` (SYSTEM and Administrators only) |
| Directives and reports | `%ProgramData%\agentic-fleet\spool` |
| Logs | `%ProgramData%\agentic-fleet\logs` (`poll.log`, `investigate.log`, `exec.log`) |
| Services | Scheduled tasks "Agentic Fleet Poll" and "Agentic Fleet Exec" (SYSTEM, at startup); the executor listens on `127.0.0.1:8774` |

An earlier node install (OpenClaw, the inbound port 8771, the Node.js
executor) is detected and removed after you confirm. Details:
[`transport/windows/README.md`](../transport/windows/README.md).

## Linux

The bundle is `ubuntu-node.tgz`. Run the installer as an account that can use
`sudo` (it asks for the password once), or as root:

```bash
sha256sum -c --ignore-missing SHA256SUMS
mkdir -p ~/fleet-install && tar -xzf ubuntu-node.tgz -C ~/fleet-install && cd ~/fleet-install
./deploy/install-node-linux.sh
```

**Node.js.** On Debian and Ubuntu the installer adds the NodeSource apt
repository for the current Node.js LTS, checks the repository key's
fingerprint, and pins `nodejs` to it, so `apt upgrade` keeps it patched. If
switching from the distribution's Node.js would remove packages (for example
`npm` or `libnode-dev`), it lists them and asks first. If
`unattended-upgrades` is installed, it offers to let it install NodeSource
updates too. Other distributions need a root-owned Node.js 22.5 or later on
the `PATH`.

| Option | Effect |
|---|---|
| `--reenroll` | Enroll again: new key, certificate and remediation key |
| `--update-node` | Move the NodeSource repository to the newest LTS major |
| `--exec-dry-run` / `--exec-follow` | Executor mode, as on Windows (`--exec-live` is an older name for `--exec-follow`) |
| `--no-remediation` / `--remediation` | Investigation-only node (no executor; remediations refused), as on Windows |
| `--uninstall` | Remove the services and code; asks before deleting settings and reports. Node.js and the NodeSource repository stay |

| Item | Location |
|---|---|
| Code | `/opt/agentic-fleet` (root-owned) |
| Settings, certificates, secrets, executor key | `/etc/agentic-fleet` (`node.env`, `mcp-tls/`, `secrets/`, `exec/`; root only) |
| Directives and reports | `/var/lib/agentic-fleet/spool` |
| Services | `agentic-fleet-poll-client.service`; `agentic-fleet-exec.socket` (`/run/agentic-fleet-exec.sock`, root and the `sudo` group) and `agentic-fleet-exec.service` |
| Logs | `journalctl -u agentic-fleet-poll-client`, `journalctl -u agentic-fleet-exec`; each investigation also leaves a `.log` in the spool |

The poll client runs as root, confined by systemd: only the capabilities to
read any file and other processes' `/proc` entries, no ptrace or other
debugging system calls, a read-only file system except the spool, and no new
privileges. The installer prints its `systemd-analyze security` score.

## macOS

The bundle is `macos-node.tgz`. Run the installer as an administrator:

```bash
shasum -a 256 -c --ignore-missing SHA256SUMS
mkdir -p ~/fleet-install && tar -xzf macos-node.tgz -C ~/fleet-install && cd ~/fleet-install
./deploy/install-node-macos.sh
```

**Node.js.** The installer downloads the current LTS macOS tarball from
nodejs.org, checks it against the release's `SHASUMS256.txt` and its Apple
Developer ID signature (Node.js or OpenJS Foundation), and installs it,
root-owned, in `/opt/agentic-fleet/runtime`. No Homebrew; any other Node.js on
the Mac is left alone and unused.

| Option | Effect |
|---|---|
| `--reenroll` | Enroll again: new key, certificate and remediation key |
| `--update-node` | Install the newest Node.js LTS and remove the old runtime |
| `--exec-dry-run` / `--exec-follow` | Executor mode, as on Windows (`--exec-live` is an older name for `--exec-follow`) |
| `--no-remediation` / `--remediation` | Investigation-only node (no executor; remediations refused), as on Windows |
| `--uninstall` | Remove the LaunchDaemons and code; asks before deleting settings, reports and logs |

| Item | Location |
|---|---|
| Code and Node.js | `/opt/agentic-fleet` (root-owned) |
| Settings, certificates, secrets, executor key | `/etc/agentic-fleet` (root only) |
| Directives and reports | `/var/db/agentic-fleet/spool` |
| Services | LaunchDaemons `agentic-fleet.poll-client` and `agentic-fleet.exec` (root); the executor's socket is `/var/run/agentic-fleet/exec.sock` (root and the `admin` group) |
| Logs | `/Library/Logs/agentic-fleet` (`poll.log`, `exec.log`) |

macOS privacy controls apply to root too. For full visibility of protected
folders, give the Node.js binary in `/opt/agentic-fleet/runtime` Full Disk
Access (System Settings > Privacy & Security). The tools work without it but
see less.

## What a node investigates with

The loop sends the model one step at a time and offers it a closed set of
typed, read-only tools:

| Windows | Linux | macOS |
|---|---|---|
| `host_overview`, `list_processes`, `process_detail`, `network_connections`, `dns_cache`, `query_events` (allowlisted event logs), `logon_activity`, `persistence_check`, `file_info`, `recent_files`, `firewall_log`, `defender_status`, `local_accounts` | `host_overview`, `list_processes`, `process_detail`, `network_connections`, `dns_cache`, `query_journal`, `logon_activity`, `persistence_check`, `file_info`, `recent_files`, `firewall_log`, `local_accounts`, `package_changes` | `host_overview`, `list_processes`, `process_detail`, `network_connections`, `query_unified_log`, `logon_activity`, `persistence_check`, `file_info`, `recent_files`, `local_accounts` |

Each result gets a query ID (Q1, Q2, ...). The report may cite only queries
that ran; citations to failed or missing queries are removed and flagged. A
query the investigation already ran is not run again: the same tool and
arguments, or the same filters with only a different `limit` after the
earlier run returned all of its rows. The model gets the earlier result.

Limits, in `node.env` (Linux, macOS) or `node.json` (Windows):

| Setting | Default | Meaning |
|---|---|---|
| `NODE_MAX_STEPS` | 8 | Model steps per investigation |
| `NODE_MAX_TOOL_CALLS` | 24 | Tool calls per investigation |
| `NODE_CALLS_PER_STEP` | 4 | Tool calls per step |
| `NODE_TOOL_TIMEOUT` | 60 | Seconds per tool call |
| `NODE_DEADLINE_MIN` | 25 | Minutes per investigation |
| `NODE_RESULT_CHARS` | 12000 | Characters of one tool result shown to the model. A longer result is shown as a digest (row count, most frequent values per column over every row, and as many whole rows as fit); the full result stays on the node next to the job file |
| `NODE_MAX_ROWS` | 200 | Rows per tool result |
| `NODE_DEPLOYMENT_CONTEXT` | on (`true` in `node.json`) | Tell the model what this node's own fleet software is; `off` (`false`) leaves it out |
| `NODE_FIRST_ROUND` | on (`true` in `node.json`) | Run the opening queries in `loop-spec.json` (`first_round`: host overview, recent logons, current network connections) before the first model call, so the model starts from their results; `off` (`false`) leaves every query to the model |
| `LLM_PROMPT_CACHE` | auto | Prompt caching: the system prompt, tool definitions and the directive are marked for the provider's cache, so later steps read them at a fraction of the input price. `auto`: on for Claude models through the `anthropic` or `litellm` backend; `on`: always; `off`: never. The run log line ends with the tokens read from and written to the cache |

Re-run the installer to change the model; to check the model after editing
settings by hand, run `check-model.js` (Linux and macOS; the installer prints
the command).

## Re-enroll, move or remove a node

- **New keys:** re-run with `--reenroll` (`-Reenroll`).
- **Another orchestrator, or a new orchestrator install** (new fleet CA):
  re-run the installer, answer No to keeping the host name and orchestrator, give the new
  address, and enroll again with its enrollment secret.
- **Renamed host or new address:** nothing to do. The node reports its current
  name and addresses on each poll, and cases reach it by its machine ID (the
  SIEM's `host.id`), so it keeps its node ID and its cases. Re-enrolling under
  the new name also keeps the node ID (it is found by machine ID).
- **Cloned VM:** give the clone its own machine ID before installing (Linux:
  `sudo rm /etc/machine-id && sudo systemd-machine-id-setup`; Windows: Sysprep).
  Cases for a machine ID two nodes report are not routed.
- **Remove:** `--uninstall` (`-Uninstall`).

There is no upgrade from v0.1 nodes: the installers offer to remove the old
OpenClaw services and the inbound port 8771, then install fresh.

# Security Node Setup

Each operating system has one installer, which installs every node component
in one run:

- the poll client, which fetches directives from the orchestrator over mutual
  TLS (no inbound port);
- the bounded, read-only investigation loop, with this node's model;
- the remediation executor, dry-run unless you make it live;
- enrollment with the orchestrator: a key made on the node, a certificate from
  the fleet CA.

Re-running an installer upgrades the node in place and keeps its settings,
enrollment and secrets unless you choose to change them.

## Before you start

On the orchestrator ([03-orchestrator-setup.md](03-orchestrator-setup.md), section 5):

1. Create this node's remediation key, named by the node's host name exactly
   as the SIEM reports it:

   ```bash
   sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key'
   ```

2. Have ready: the fleet CA file (`/etc/agentic-fleet/ca/ca.crt`) or the
   orchestrator's fingerprint, the enrollment secret, the report-ingest token,
   the remediation key, and the node's model URL, model name and API key (if
   the backend needs one).

Copy the bundle for the node's operating system from `dist/v0.2-<commit>/`
with `SHA256SUMS`, and check its hash before unpacking.

## The installer's questions

All three installers ask the same things:

| Prompt | Notes |
|---|---|
| Node host name | Exactly as the SIEM reports `host.name`; cases are routed by it |
| Orchestrator host name or IP address | One the orchestrator certificate lists (its installer printed them) |
| Model backend, URL, model name, model CA | `ollama`, `openai`, `litellm`, `anthropic` or `gemini`. Model CA: `fleet` for the fleet's Ollama TLS proxy, a CA file for another private CA, or blank for a public endpoint |
| Model API key | Only for backends that need one |
| Report-ingest token | From the orchestrator |
| Remediation key | From the orchestrator; at least 64 hex characters |
| Fleet CA file or fingerprint | The orchestrator is verified with it before the enrollment secret is sent |
| Enrollment secret | From the orchestrator |

It then shows a review, including whether the executor will be dry-run or
live, and asks to proceed. After enrolling it checks that the model answers
with a tool call; if not, it warns and investigations fail until the model
settings are fixed.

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
| `-Reenroll` | Enroll again with a new key |
| `-ExecLive` / `-ExecDryRun` | Make the executor live (asks to confirm) or dry-run; re-runs keep the current mode |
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
| `--reenroll` | Enroll again with a new key |
| `--update-node` | Move the NodeSource repository to the newest LTS major |
| `--exec-live` / `--exec-dry-run` | Executor mode, as on Windows |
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
| `--reenroll` | Enroll again with a new key |
| `--update-node` | Install the newest Node.js LTS and remove the old runtime |
| `--exec-live` / `--exec-dry-run` | Executor mode, as on Windows |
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
that ran; citations to failed or missing queries are removed and flagged.

Limits, in `node.env` (Linux, macOS) or `node.json` (Windows):

| Setting | Default | Meaning |
|---|---|---|
| `NODE_MAX_STEPS` | 8 | Model steps per investigation |
| `NODE_MAX_TOOL_CALLS` | 24 | Tool calls per investigation |
| `NODE_CALLS_PER_STEP` | 4 | Tool calls per step |
| `NODE_TOOL_TIMEOUT` | 60 | Seconds per tool call |
| `NODE_DEADLINE_MIN` | 25 | Minutes per investigation |
| `NODE_RESULT_CHARS` | 12000 | Characters of one tool result shown to the model |
| `NODE_MAX_ROWS` | 200 | Rows per tool result |

Re-run the installer to change the model; to check the model after editing
settings by hand, run `check-model.js` (Linux and macOS; the installer prints
the command).

## Re-enroll, move or remove a node

- **New key or orchestrator:** re-run with `--reenroll` (`-Reenroll`).
- **A new orchestrator install** (new fleet CA): re-run the installer, answer
  No to keeping the settings, and enroll again with the new CA, secret, token
  and remediation key.
- **Remove:** `--uninstall` (`-Uninstall`).

There is no upgrade from v0.1 nodes: the installers offer to remove the old
OpenClaw services and the inbound port 8771, then install fresh.

# Security Considerations

## Secrets

| Secret | Where it lives | Who needs it |
|---|---|---|
| Fleet CA key | `/etc/agentic-fleet/ca/` on the orchestrator | Nobody else; it never leaves the orchestrator |
| Enrollment secret | `/etc/agentic-fleet/enrollment.secret` | Node installers, once, at enrollment |
| Report-ingest token | `/etc/agentic-fleet/mcp-tls/report-ingest.token`; each node's secrets | Every node, to submit reports |
| Remediation keys | `/etc/agentic-fleet/exec-keys/<node>.key` (root only); the node's executor key | One per node; the minting tool and that node's executor |
| Node private key | Linux and macOS: root-only file; Windows: non-exportable machine key container | That node only |
| Elastic superuser password | Nowhere: kept in memory for one installer run | |
| Model API keys | Each node's secrets (root or SYSTEM only) | That node |

No password is stored. Secrets reach nodes only through hidden installer
prompts; pass them over a trusted channel. Never commit them, or real host
names and addresses, to the repository.

## Network

- Nodes open no inbound port. They connect out to the orchestrator: enrollment
  (8772), polling over mutual TLS (8773), reports over mutual TLS with the
  bearer token (8770).
- The orchestrator installer limits those ports to the fleet subnet, and the
  SIEM AI Assistant's port to the analyst subnet, with `ufw`.
- A node verifies the orchestrator with the fleet CA or its fingerprint before
  it sends the enrollment secret.
- Node prompts carry command lines, user names and addresses, so nodes refuse
  plain `http://` to a remote model. Ollama stays on `127.0.0.1` behind the
  fleet's TLS proxy, which admits only the fleet subnet.

## Nodes run privileged, read-only

Investigation needs to read what an attacker may have touched, so the poll
client and loop run as root (Linux, macOS) or SYSTEM (Windows). They are kept
read-only by design and confinement:

- the model can call only a closed set of typed, read-only tools with checked
  arguments, never a shell;
- the loop has limits on steps, tool calls, time and result size;
- on Linux, systemd allows only the capabilities to read files and other
  processes' `/proc` entries, blocks ptrace and other debugging system calls,
  and makes the file system read-only except the spool;
- code, settings and Node.js must be root-owned (the installers refuse a
  Node.js a regular user could change), and on Windows the code and data
  folders are writable only by Administrators and SYSTEM.

## Untrusted input

Alert data, case text and the AI report reach a node inside a nonce-delimited
block that the node treats as data, not instructions; only the orchestrator's
objective is trusted. A prompt injection in an alert can at worst mislead one
investigation's report, which an analyst reviews. It cannot make a node change
the host.

## Remediation gating

Remediation never comes from a model:

1. An operator writes the action, and mints an approval with the node's key on
   the orchestrator. Minting takes the operator's sudo password.
2. The node's executor re-checks the action against its policy (`allow`,
   `ask` or `deny`); `ask` and `deny` never run.
3. The approval must be an HMAC over exactly this action; any change is
   refused.
4. Each approval is used once.
5. The executor runs the command only if it is live. New installs are dry-run;
   going live takes an installer flag and a confirmation.

On Linux and macOS only administrators can reach the executor (a socket for
the `sudo` or `admin` group); on Windows it listens on loopback only. The
endpoint is not the security boundary: without an approval minted with
the node's key, nothing runs. Keep this gating; do not remove it to speed up
response.

## Supply chain

- Bundles are built from a git ref; check them against `SHA256SUMS` before
  installing.
- Linux nodes take Node.js from the NodeSource repository, with the key checked
  against a known fingerprint; macOS nodes take the nodejs.org tarball,
  checked against its checksums and Apple signature.
- Windows nodes run only the PowerShell that ships with Windows, so they need
  no runtime outside Windows Update.

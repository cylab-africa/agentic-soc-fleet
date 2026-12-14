# Security Considerations

## Secrets

| Secret | Where it lives | Who needs it |
|---|---|---|
| Fleet CA key | `/etc/agentic-fleet/ca/` on the orchestrator | Nobody else; it never leaves the orchestrator |
| Enrollment secret | `/etc/agentic-fleet/enrollment.secret` | Node installers, once, at enrollment |
| Report-ingest token | `/etc/agentic-fleet/mcp-tls/report-ingest.token`; each node's secrets | Every node, to submit reports; sent to the node at enrollment |
| Remediation keys | `/etc/agentic-fleet/exec-keys/<node>.key` (root only); the node's executor key | One per node; generated on the node at enrollment and registered with the orchestrator; the minting tool and that node's executor |
| Node private key | Linux and macOS: root-only file; Windows: non-exportable machine key container | That node only |
| Elastic superuser password | Nowhere: kept in memory for one installer run | |
| Model API keys | Each node's secrets (root or SYSTEM only) | That node |

No password is stored. A node installer asks for one secret, the enrollment
secret (hidden prompt); pass it over a trusted channel. Everything else a node
needs comes with enrollment. Never commit them, or real host
names and addresses, to the repository.

## Network

- Nodes open no inbound port. They connect out to the orchestrator: enrollment
  (8772), polling over mutual TLS (8773), reports over mutual TLS with the
  bearer token (8770).
- The orchestrator installer limits those ports to the fleet networks, and the
  SIEM AI Assistant's port to the analyst subnet, with `ufw`. The rules are
  only enforced while `ufw` is active; the installer, `agentic-fleet-firewall`
  and the assistant's AI Fleet tab warn when it is not.
- Remote nodes behind a proxy: the proxy must pass TLS through, so client
  certificates still authenticate nodes end to end. Allowing the proxy's
  address lets anyone who reaches the proxy reach the enrollment port, so limit
  8772 at the proxy. Enrollment no longer records the connection's source
  address in node certificates or bindings: behind NAT, a proxy or a VPN it is
  the gateway's.
- Enrollment never sends the enrollment secret. The orchestrator proves it
  knows the secret with an HMAC over both sides' random values, the fleet CA
  and the TLS certificate the node sees; only then does the node trust the CA
  it received and send its certificate request, with its own proof. A machine
  in between can neither pose as the orchestrator nor learn the secret. The
  secret must be at least 32 characters (the installer makes 64 random hex
  characters), so it cannot be guessed offline from a recorded exchange.
- Remediation from the SIEM AI Assistant: only analysts with the Elastic
  application privilege `agentic-fleet:remediate` (role
  `agentic-fleet-remediator`, or superusers) can request it, and the assistant
  checks that with the analyst's own key. The assistant runs as the service
  account and never reads a node key. Root minting (`agentic-fleet-remediate-mint`,
  no network, no access to the fleet database) approves only actions the node
  policy marks `allow`, with arguments of the policy's types, and takes the
  containment allowlist from its own settings, never from the request. **Trust
  change:** the minting service trusts the service account to have checked the
  analyst. Whoever controls the service account can therefore request any
  allowed action on any node, which before required root. The node's policy,
  single-use approvals, the dry-run default and the hash-chained ledger (which
  records each request, its analyst and reason) bound the damage. Keep nodes
  dry-run until you need live remediation.
- Host containment keeps DNS to the host's configured resolvers, DHCP and
  loopback open, so a contained host could still tunnel data over DNS
  through those resolvers. It also keeps the orchestrator, the containment
  allowlist and the node's model endpoint reachable. Requests take up to one
  poll interval (5 minutes by default) to reach a node.
- The containment lockout guard releases a host that never reached the
  orchestrator within 10 minutes of containment. An attacker on the host's
  network who can block the node's traffic to the orchestrator during those 10
  minutes could thus have it released. The release is in the ledger
  (`containment-auto-release`) and on the AI Fleet tab.
- `block_ip` has no matching unblock action: remove the rule on the host, or
  reboot (block rules do not survive a reboot; containment does).
- The registration service cannot write the root-only remediation keys: it
  drops each node's key in `/var/lib/agentic-fleet/exec-keys-incoming`, and a
  root-owned path unit checks it and moves it into `/etc/agentic-fleet/exec-keys`.
  Anyone holding the enrollment secret can enroll a host name, so treat the
  secret like a password and rotate it if it leaks; every enrollment is in the
  ledger.
- Node prompts carry command lines, user names and addresses, so nodes refuse
  plain `http://` to a remote model. Ollama stays on `127.0.0.1` behind the
  fleet's TLS proxy, which admits only the fleet networks.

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

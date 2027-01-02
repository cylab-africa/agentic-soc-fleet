# Security Considerations

## Secrets

| Secret | Where it lives | Who needs it |
|---|---|---|
| Fleet CA key | `/etc/agentic-fleet/ca/` on the orchestrator | Nobody else; it never leaves the orchestrator |
| Enrollment secret | `/etc/agentic-fleet/enrollment.secret` (the service account, mode 600) | Node installers, once, at enrollment; the registration server; administrators in the SIEM AI Assistant (shown and changed on request, logged) |
| Report-ingest token | `/etc/agentic-fleet/mcp-tls/report-ingest.token`; each node's secrets | Every node, to submit reports; sent to the node at enrollment |
| Remediation keys | `/etc/agentic-fleet/exec-keys/<node>.key` (root only); the node's executor key | One per node; generated on the node at enrollment and registered with the orchestrator; the minting tool and that node's executor |
| Node private key | Linux and macOS: root-only file; Windows: non-exportable machine key container | That node only |
| Elastic superuser password | Nowhere: kept in memory for one installer run | |
| Model API keys | With the model relay (default on new installs): `/etc/agentic-fleet/secrets/model-relay.key` on the orchestrator only (root and the service account). Without it: each node's secrets (root or SYSTEM only) | The orchestrator's poll server, which calls the model for nodes on `LLM_BACKEND=fleet`; or each node for its own calls |

No password is stored. A node installer asks for one secret, the enrollment
secret (hidden prompt); pass it over a trusted channel. Everything else a node
needs comes with enrollment. Never commit them, or real host
names and addresses, to the repository.

## What the model provider sees

Prompts carry host names, user names, addresses and command lines from the
SIEM and the hosts. With a self-hosted model (Ollama), none of it leaves your
network. By default (`LLM_PLACEHOLDERS`, Settings > Model in the SIEM AI
Assistant), triage, investigations, chat, note suggestions, relayed nodes, ATT&CK mapping
and the pentest agent send placeholders instead of the most identifying values:

- **Triage and investigations:** internal IP addresses (`INTERNAL_IP_RANGES`,
  or the private ranges when it is unset), internal host names (the Fleet
  host names and any name under `INTERNAL_DOMAIN_SUFFIXES`) and the user
  names in the data become `IP_1`, `HOST_2`, `USER_3`. That includes user names
  found in paths, command lines and log text, and the names of the SOC's own
  machines.
- **Chat and note suggestions:** the same. For chat, the names an analyst may
  type are first looked up in the last 30 days of logons and alerts, with the
  analyst's own permissions. The answer and a saved note hold the real values.
- **Nodes on the model relay:** the orchestrator does the same for internal
  addresses and the fleet's host names in each relayed call (it copies the
  setting and the ranges into `model-relay.env` on every installer run).
  User names are recognized in the node's results: table columns that hold
  them, home folders, `DOMAIN\name`, and the usual log and command output forms.
- **ATT&CK mapping of node reports:** the same as the relay, with its settings.
- **Pentest agent:** internal addresses, names under
  `INTERNAL_DOMAIN_SUFFIXES`, and the host names it knows: those in the scope,
  in `/etc/hosts` and `--hostnames`, and the bare names it asks you for before
  its first model call. User names are recognized as on the relay. Public
  targets, such as a website, are sent. Passwords it recognizes in the credentials file you name are replaced
  with `[REDACTED]`. The real values are put back before a command is checked
  against the scope and run. The switch is on its page, or `LLM_PLACEHOLDERS`
  in `~/.agentic-pentest/model.env`; it does not follow the orchestrator's.

**Passwords in command lines** are replaced with `[REDACTED]` before the call and
never put back, everywhere except the pentest agent: options such as
`--password` and `/p:`, `NAME_PASSWORD=` assignments, `user:password@host`
addresses, `Authorization` headers, and the short options of common tools
(`mysql -p`, `sshpass -p`, `curl -u`, `net user`). A password in a form that is
not recognized is still sent.

**Not covered:** nodes that call a model with their own key. They send the real
values, and the key is stored on the node. The node installers warn about it.
Put such nodes on the
[model relay](03-orchestrator-setup.md#model-relay-no-provider-key-on-nodes),
or use a self-hosted model, or a provider whose terms you accept for this data.

### How the real values stay out of the prompt and in the report

1. A host's data says `web01 connected to 10.0.0.9`.
2. Just before the model call, the orchestrator replaces each value it
   recognizes and notes the pair in a table: the provider receives
   `HOST_1 connected to IP_1`.
3. The model replies about `HOST_1` and `IP_1`. If it asks for a query, such as
   the connections to `IP_1`, the real address is put back before the query
   runs.
4. The real values are put back in the reply, so the report and the case say
   `web01` and `10.0.0.9`.

Each value keeps its token for a whole triage run, investigation, or node
investigation. The table is held in the orchestrator's memory and is never
sent to the model: one per triage run or investigation, and one per node on the
relay, dropped after the node has made no call for an hour. The pentest agent
keeps its own on the Kali host, one per engagement. The SIEM, reports,
cases and logs keep the real values, so protect them as before.

### What it does not hide

Only recognized values are replaced: set `INTERNAL_IP_RANGES` and
`INTERNAL_DOMAIN_SUFFIXES` to match your network, and note that a host that is
neither enrolled in Elastic Fleet nor under one of those domains, a user name
in a form nobody has seen yet, or a person's name inside a file name, is sent
as it is. Built-in accounts such as `root` and
`Administrator` are not replaced: they identify nobody.
Public addresses, hashes and external domain names stay as they are: the
model needs them to reason about reputation. The model reasons about tokens,
so a verdict that depends on what a name means (for example a host named
after its role) can be less specific; command lines and file paths are sent
as they are, apart from the replaced values inside them. Someone who knows
your network could still recognize a host from what happened on it.

### Turning it off

Set `LLM_PLACEHOLDERS=false` in Settings > Model, for example with a
self-hosted model, where it protects nothing and costs some detail. For nodes
on the relay, and for ATT&CK mapping, run `install-orchestrator.sh` again, which
copies the setting to the relay.

## Network

- Nodes open no inbound port. They connect out to the orchestrator: enrollment
  (8772), polling over mutual TLS (8773), reports over mutual TLS with the
  bearer token (8770).
- Every node holds the same bearer token, so the report sink identifies a node
  by its client certificate, and refuses a report for another node's task.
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
- `block_ip` rules stay until **Unblock IP address** removes them, and like
  containment they survive a reboot: Linux and macOS executors put them back at
  start-up, and Windows Firewall keeps them itself.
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

## The pentest agent

The scope firewall is the main control. The per-command checks and the
destructive-action approval sit on top of it and can miss a disguised command,
so do not rely on them alone.

- **What the firewall allows:** in-scope hosts on in-scope ports, the model
  endpoint, DNS, and replies on SSH sessions already open into the Kali host. DNS stays open,
  so data could still leave through it.
- **Scripts:** a script the agent wrote is read when it runs, and a destructive
  action in it needs your approval. This is a best effort: code that is built
  while running, downloaded or disguised can get past it. For sensitive
  engagements, `--supervised` asks before every command that is not known to be
  read-only.
- **What commands can read:** known credential locations, the model key and
  other engagements are hidden. Every other file the account can read stays
  readable, so use a dedicated Kali host, or hide more with `--confine-blind`.
- **The page has no login.** It listens on `127.0.0.1` only, but any program on
  the host can reach it, the agent's own commands included. Approvals guard
  against mistakes, not against a hostile program on that host.
- **Evidence is not tamper-proof:** the agent's commands can write to the
  engagement's evidence folder.
- **Hostile targets:** a tested host controls the text the model reads and can
  try to mislead it. The firewall still limits where commands can connect.
- **Lessons** are kept on the host for later engagements and refuse anything
  that looks like an address, URL, credential or a name from the scope. A
  client's plain name from another engagement could still slip through. For
  client work, `--no-save-lessons` holds them for review.

## Untrusted input

Alert data, case text and the AI report reach a node inside a nonce-delimited
block that the node treats as data, not instructions; only the orchestrator's
objective is trusted. A prompt injection in an alert can at worst mislead one
investigation's report, which an analyst reviews. It cannot make a node change
the host.

## Read-only deployments

Remediation is the only part of the system that changes a monitored host. For
organizations that do not want that risk, it is optional
(`REMEDIATION_ENABLED`, on by default):

- **Read-only fleet.** The orchestrator installer's `--no-remediation` turns
  remediation off for the whole deployment: the SIEM AI Assistant offers no
  remediation, `agentic-fleet-remediate-mint` refuses to sign approvals and is
  not started, and the poll server hands nodes none. A node installed with
  `--no-remediation` (Windows: `-NoRemediation`) has no remediation executor
  at all, and its poll client refuses any remediation it is sent, so the node
  stays investigation-only even if the orchestrator were compromised or
  misconfigured. Turn it off on both sides for the strongest guarantee.
- **Turned off in the Settings tab.** Where remediation is installed,
  administrators can turn it off (and on) in the SIEM AI Assistant
  (**Settings > Remediation**): the assistant offers none, the minting and
  queueing services refuse, and the poll server delivers none, including
  requests approved before. It is convenient, not a guarantee: anyone who can
  act as an administrator, or as the assistant's service account, can turn it
  back on. A deployment that must stay read-only uses `--no-remediation`,
  which the Settings tab cannot undo.
- **Orchestrator only.** `--mode investigator` installs nothing on monitored
  hosts: the SIEM AI investigator and assistant work from the SIEM's data
  alone. This is the most cautious option: no software of ours runs on the
  hosts, and nothing can act on them.

Nodes still run as root (or SYSTEM) to read the host in either read-only
fleet mode; see [Nodes run privileged, read-only](#nodes-run-privileged-read-only).

## Remediation gating

Remediation never comes from a model:

1. An operator writes the action, and mints an approval with the node's key on
   the orchestrator. Minting takes the operator's sudo password.
2. The node's executor re-checks the action and its typed arguments against
   its policy (`allow`, `ask` or `deny`); `ask` and `deny` never run. An action
   or argument the node's policy version does not know is refused.
3. The approval must be an HMAC over exactly this action; any change is
   refused.
4. Each approval is used once.
5. The executor runs the command only if the approval says live. Live or
   dry-run is one fleet-wide setting on the orchestrator, signed into each
   approval; only administrators change it, and new installs are dry-run. A
   host pinned to dry-run (`--exec-dry-run`) never changes, whatever the
   approval says.
6. Even then, it refuses protected objects (below), records the prior state,
   and checks the result.

On Linux and macOS only administrators can reach the executor (a socket for
the `sudo` or `admin` group); on Windows it listens on loopback only. The
endpoint is not the security boundary: without an approval minted with
the node's key, nothing runs. Keep this gating; do not remove it to speed up
response.

### Who can make the fleet live

Because nodes follow the orchestrator, the orchestrator now decides both what
runs and whether it runs: someone with root on the orchestrator, or with the
assistant's service account, could turn the fleet live and request actions.
Before, each host's own installer setting was a second barrier. What still
holds on every node: only actions in its policy, typed arguments, single-use
approvals bound to the exact action, and the protected objects below. Protect
the orchestrator accordingly, and pin hosts that must never be changed
remotely with `--exec-dry-run`.

### Protected objects

The executor, not the model and not the assistant, refuses these, whatever
the approval says, and reports each refusal with its reason:

- **Accounts:** root and any account with user ID 0, Administrator, SYSTEM,
  the other built-in Windows accounts (by SID), the fleet's and Elastic's
  service accounts, and `PROTECTED_ACCOUNTS`. The installer adds the
  administrator who ran it. Nothing may leave the host without an enabled
  administrator; on Windows only local accounts count, so domain
  administrators do not satisfy the check.
- **Services and processes:** the poll client, the executor, Elastic Agent,
  Elastic Defend, init and the core OS services containment and logging need,
  `PROTECTED_SERVICES` and `SECURITY_AGENTS`. The installer protects sshd on
  Linux and macOS, and WinRM and Remote Desktop on Windows if they were enabled
  when it ran, so remediation cannot take away remote administration.
- **Addresses and names:** the orchestrator, the node's model endpoint, its
  DNS servers, the containment allowlist (which the orchestrator adds to every
  `block_ip` and `block_domain` request) and, while contained, the
  containment plan. A block covering any of them is refused. The containment
  lockout guard is unchanged.
- **Files:** system binary and library directories (`/bin`, `/usr`, `/lib*`,
  `/boot`, `/System`, `C:\Windows`…), the fleet's code, settings and state,
  Elastic's directories, and `PROTECTED_PATHS`. Symbolic links and
  directories are refused.

`PROTECTED_ACCOUNTS`, `PROTECTED_SERVICES`, `SECURITY_AGENTS` and
`PROTECTED_PATHS` are comma-separated settings in the node's `node.env`
(Linux, macOS) or `node.json` (Windows). The built-in lists cannot be
shortened from settings.

### Evidence and undo

Every change is recorded before it is made: the prior state, and a copy of any
file or registry value edited, with its SHA-256, owner, mode and times. The
records sit in the executor's state directory, readable only by root or SYSTEM
and Administrators. Nothing is removed permanently: services and accounts are
disabled, files and plists are moved aside, configuration lines are commented
out, registry values are exported first. Undo actions name the request whose
change they reverse and restore what it recorded, with their own approval.
`kill_process`, `end_user_sessions` and `restore_security_agent` cannot be
undone; the preview says so.

The evidence directory grows with use. Copy it off the host for an
investigation before reimaging, and clear old records by hand.

### Limits of the catalogue

- **Block domain** edits the hosts file. Software that resolves names itself,
  through DNS over HTTPS or a hard-coded resolver, bypasses it, and so does
  malware that connects by address. It complements **Block IP address**; it
  does not replace network-level DNS filtering.
- **Restore audit policy** re-applies the baseline captured when the node was
  installed. A host already compromised at install has a baseline the
  attacker chose; re-capture it after the host is rebuilt by deleting the
  baseline and re-running the installer.
- Accounts, groups and keys are local. Domain accounts (Active Directory or
  LDAP), identity providers, databases and cloud services are out of scope:
  they need their own connectors, not host commands.
- On Linux, the executor unit runs as root with the capabilities the
  catalogue needs (network, kill, ptrace for reading other users' processes,
  file ownership and permission overrides, audit control). It can write to
  `/etc`, home directories and `/tmp`, because the actions edit them;
  `/usr` and `/boot` stay read-only. Its protected-object rules, its policy
  and the single-use approvals are what limit it.

### Two-factor sign-in

Sign-in to the SIEM AI Assistant takes the analyst's Elastic password and a
code from their authenticator app (on by default; an administrator can turn it
off in the Settings tab). A stolen password alone therefore cannot open a
session, and so cannot reach Chat, Run Analysis, analyst writes or, for
analysts with the remediator role, remediation. An analyst without an app sets
one up at their next sign-in, so between turning it on and that sign-in, the
password alone still lets someone set up an app: turn it on before analysts
first sign in, and reset any app an analyst did not set up themselves. Codes
are single-use and rate-limited. The secrets sit in a file only the
assistant's account can read; an attacker with that account on the
orchestrator could read them, as they could the session keys in its memory.

## Supply chain

- Bundles are built from a git ref; check them against `SHA256SUMS` before
  installing.
- Linux nodes take Node.js from the NodeSource repository, with the key checked
  against a known fingerprint; macOS nodes take the nodejs.org tarball,
  checked against its checksums and Apple signature.
- Windows nodes run only the PowerShell that ships with Windows, so they need
  no runtime outside Windows Update.

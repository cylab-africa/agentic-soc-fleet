# Changelog

All notable changes to the Agentic SOC Fleet are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/), and the project aims to
follow semantic versioning.

- **v0.1 line** — the orchestrator-*push* architecture (MCP Pattern 2): the
  orchestrator pushes investigate directives to each security node's inbound
  MCP server; alerts route by `host.name` and by IP.
- **v0.2 line** (in progress) — switches to a node-*fetch* (poll) architecture
  with Wazuh-style registration. Design record:
  [`docs/design/v0.2-node-fetch.md`](docs/design/v0.2-node-fetch.md).

## [Unreleased] — v0.2 (node-fetch)

Work begins against the frozen `v0.1.1` baseline. Planned per the design record:
two-port TLS (server-TLS registration, mutual-TLS polling), node-issued client
certificates (3-year default), outbound polling that removes inbound listeners
from monitored endpoints, DHCP-index correlation, and hostname→MAC→IP routing.

### Added
- **Queue dispatch cutover.** `soc-alert-poll` now queues investigations for
  enrolled nodes (`enqueue-directive.js`) instead of pushing to `:8771`; an
  alert for an offline node waits for it. Nodes not yet enrolled keep the v0.1
  push until they are. Directive text reaches the queue via a file the agent
  writes, never a command line.
- **Queue safeguards.** Per-directive expiry for undelivered directives
  (severity-based in `soc-alert-poll`: 72/48/24/12 h), with expiries ledgered,
  exported to `state/expired.json`, and reported each poll; merging of
  undelivered duplicates (same node, same rules); capacity-limited release so a
  node runs one investigation at a time (`POLL_MAX_CONCURRENT`) instead of its
  whole backlog at once; a trusted queue-age note on directives that waited.
  New `queue-status.js`. Schema migrates in place on first start.
- **Routable-only SIEM poll scoping.** `soc-alert-poll` now scopes the poll
  query to alerts that carry a known fleet identifier — `host.name`, node IP
  (`source.ip`/`destination.ip`), or node MAC (`host.mac`/`source.mac`/
  `destination.mac`) — instead of pulling every alert that merely had a
  `host.name`. Identifier sets are sourced from the v0.2 binding table unioned
  with the v0.1 registry/overrides; MACs are matched in the SIEM's format
  (uppercase hyphen-separated, e.g. `66-D6-A7-99-30-79`) with binding values
  normalised to match. Asset resolution gains a `host.name → MAC → IP`
  precedence (a MAC maps to the node's hostname via the binding table), so the
  query filter and the router use the same identifier set. This stops
  unroutable noise from consuming the 200-alert page budget.
- **Registration (enrollment) flow** (`transport/registration/`): server-TLS
  enrollment where a node generates its key/CSR locally, authenticates with an
  operator-set enrollment secret, and receives the fleet CA plus a
  fleet-CA-signed 3-year client certificate; the orchestrator records a
  `node_uid` binding (hostname, MACs, IPs, cert fingerprint). Server verifies
  the secret in constant time and sets SANs itself; the node verifies the
  server by pre-seeded CA or pinned fingerprint. See
  `transport/registration/README.md`.
- **Mutual-TLS polling port** (`transport/registration/poll-server.js`): a
  registered node connects outbound with its issued client certificate (no
  inbound listener on the monitored host), reports current IP/MAC, acks taken
  directives, and receives queued ones. Identity is the client cert mapped to
  `node_uid`; routing IPs are node-reported (NAT-safe). Updates the binding's
  `ips`/`macs`/`last_seen`.
- **Directive queue + enqueue helper** (`enqueue-directive.js`) and the node
  **poll client** (`poll-client.js`): at-least-once delivery with idempotent
  directive ids; the client runs each directive via the local OpenClaw agent
  (reporting through the existing report-sink path) and acks it. Shared
  cross-platform launcher resolution in `transport/common/launcher.js`.

### Security hardening (research-informed)
- **Governed remediation (recs #1–#3):** `transport/node-exec/` adds a
  deterministic ALLOW/ASK/DENY gate over closed-vocabulary structured intents,
  a separate privileged executor sharing one `policy.json` allow-list, and
  digest-bound single-use HMAC approvals (swapped-arg and replay both rejected).
- **Privilege split provisioned (rec #2):** `exec-service.js` runs the executor
  as an OS-started privileged service, with no second account and no stored
  password. On Ubuntu it is a socket-activated, capability-bounded root systemd
  unit with its key via `LoadCredential` (`deploy/install-node-exec.sh`). On
  Windows it is a SYSTEM scheduled task on loopback
  (`deploy/install-node-exec-windows.ps1`). The agent reaches it only through
  `exec-client.js`. The service refuses to start if its code, policy, key or
  Node binary is writable by a non-root user. Approval minting
  (`mint-approval.js`) uses root-only per-node keys behind a root-owned copy on
  the orchestrator, so it needs the operator's sudo password. Installs dry-run;
  remediation dispatch over the poll path is not wired yet. Shared logic moved
  to `exec-core.js`.
- **No stored passwords on Windows:** the Gateway, poll-client, and
  node-MCP scheduled tasks run as the node account with the **S4U** logon type
  (boot trigger, no stored password), the design OpenClaw itself uses for the
  managed Gateway task. The installer no longer prompts for the account
  password. Linux units already need none; the guide checks lingering for a
  user-unit Gateway.
- **Optional sudo hardening:** the upgrade guide recommends
  `Defaults:<NODE_USER> timestamp_timeout=0`, since the operator and the agent
  share the node account.

- **Alert text as inert data (rec #4):** dispatch directives wrap SIEM-derived
  text in a nonce-delimited `ALERT_DATA` block; node `AGENTS.md` treats it as
  data, not instructions.
- **ATT&CK mapping is a tool-less model call (rec #5):** no agent, no tools, no
  fleet credentials (see Fixed).
- **MCP description pinning (rec #6):** `transport/common/mcp-pin.js` +
  `pin-check.js` detect tool-description/schema rug-pulls on the residual MCP
  surface; the poll path already removes the inbound `:8771` investigate server.
- **Concurrency-safe state + ledger (rec #7):** SQLite + hash-chained audit ledger
  (see Added).

### Fixed
- **node-exec:** Linux `block_ip` with `direction` outbound/both inserted an `OUTPUT` rule
  matching the *source* address (`-s`), which never matches outbound traffic
  to the blocked host; it now matches the destination (`-d`). Added Windows
  mappings (`netsh advfirewall`, `taskkill`, `sc.exe`).
- **Poll client owns report transmission.** The node poll client now submits
  each directive's report itself and acks only after a confirmed submit, instead
  of relying on the agent to call `report-client`. The agent only writes
  `<task>.txt` (+ optional `<task>.status`); if it finishes but cannot transmit
  (lost tool access, turn limit, crash), the report file is enough and the
  directive is retried on the next poll. A directive with no report by
  `POLL_REPORT_DEADLINE_MS` (default 30 min) is escalated rather than looping.
- **Windows firewall-log readability.** `sys-guard-triage` now distinguishes
  *logging disabled* from *log present but not readable by the node account*
  (default `pfirewall.log` ACL grants only SYSTEM / the firewall service), and
  reports the latter as a fixable permission issue rather than missing data.
  `docs/04` documents granting the node account read (or relocating the log).
- **Report-sink retries failed dashboard ships.** If the SIEM is offline when a
  report is shipped, the fully-enriched document (ATT&CK, rule_names, severity)
  is persisted to `DASHBOARD_PENDING_DIR` and retried on the next
  `shipToDashboard` (idempotent PUT by `task_id`), so reports completed during
  an outage are no longer lost. Backlog is drained up to `DASHBOARD_FLUSH_MAX`
  per ship; permanent `4xx` responses are dropped rather than retried forever.
  Previously a single failed PUT was logged and discarded.

### Not yet implemented
- `soc-alert-poll` integration (enqueue instead of push), alert→`node_uid`
  routing (hostname→MAC→IP), DHCP-index correlation, cert revocation / secret
  rotation.

## [v0.1.1] — 2026-10-07

Frozen baseline of the v0.1 (orchestrator-push) line. Hardens the fleet into
full cross-OS operation and adds reporting enrichment; no architecture change
from v0.1.

### Added
- **Windows security node (native).** PowerShell installer
  (`deploy/install-security-node-windows.ps1`), `security-node-windows`
  workspace and `sys-guard-*` skills, scheduled-task service, firewall rule,
  and tooling prerequisites — the node now runs end to end on Windows 10/11 /
  Server (2016+).
- **MITRE ATT&CK mapping.** An optional orchestrator `attack-map` skill maps
  each report's findings to ATT&CK techniques/tactics and response steps to
  mitigations before the report-sink ships it to Kibana; indexed as the
  `attack.*` fields. Off by default, fail-open, precision-over-recall. See
  `docs/10-report-dashboards.md` §6.
- **Windows historical flow reconstruction.** `sys-guard-triage` parses
  `pfirewall.log` (header-aware) to attribute scan sources and ALLOW/DROP
  disposition for network alerts instead of deferring to the SIEM.

### Fixed
- **Windows node dispatch.** Node server resolves the `openclaw` `.cmd`/`.bat`/
  `.ps1` npm shim to its Node CLI entry (`.js`/`.mjs`/`.cjs`) before spawning
  (Node refuses to `spawn()` a shim since CVE-2024-27980), and self-heals an
  unsubstituted `OPENCLAW_BIN` placeholder from `PATH`.
- **Report delivery on Windows.** `report-client` receives the TLS directory
  explicitly from the node server and falls back to platform-aware defaults, so
  the report-ingest token is found rather than resolved to the Ubuntu path.
- **Per-node TLS material.** `docs`/guide §4.2 issue each node its own
  `node_<CLIENT_HOSTNAME>.{key,csr,crt}` from a shared `node.ext` with per-host
  `[<CLIENT_HOSTNAME>]` sections selected via `-extensions`, preventing SAN
  cross-contamination.
- Windows bootstrap commands (`Microsoft.Sysinternals.Suite`, `python -m pip`,
  `py` launcher) and the dead `docs/01` README link.

### Changed
- Report-sink logs a per-report `attack-map` outcome line for operator
  confirmation.
- Index template gains the `attack.*` keyword fields; `docs/10` documents the
  retrofit for a pre-existing `agentic-soc-reports` index.

## [v0.1] — 2026-09-30

Initial tagged release: the distributed orchestrator-push fleet.

### Added
- Orchestrator, security node, and pentest agent over MCP Pattern 2 with mutual
  TLS (fleet CA + per-request bearer token).
- `soc-alert-poll`: cursor-based Elastic SIEM alert polling, per-asset grouping,
  host-name and IP routing with fail-closed `unroutable` handling.
- Report-sink with optional Kibana report dashboards (scoped write-only ingest
  key, idempotent indexing, rule/severity join from `inflight.json`).
- Deployment guide, per-component `docs/`, and the Ubuntu security-node setup.

# Registration (enrollment) — v0.2

Server-TLS enrollment for the v0.2 node-fetch architecture. A node that has no
client certificate yet authenticates once with an operator-set **enrollment
secret**, submits a CSR it generated locally, and receives the **fleet CA
certificate** plus a **fleet-CA-signed client certificate** (3-year default).
The orchestrator records a `node_uid` binding. All later traffic uses the
mutual-TLS polling port (separate component). Design:
[`docs/design/v0.2-node-fetch.md`](../../docs/design/v0.2-node-fetch.md).

> Status: v0.2 work in progress on `v0.2-dev`. `soc-alert-poll` dispatches to
> enrolled nodes through this queue; nodes not yet enrolled still get the v0.1
> push.

## Flow

1. Node generates `node.key` + a CSR locally — **the private key never leaves
   the node**.
2. Node POSTs `{ enrollment_secret, hostname, macs[], csr_pem }` to the
   registration server over **server TLS**.
3. Server verifies the secret (constant-time), signs the CSR with the fleet CA
   (SANs set by the server, not taken from the CSR), allocates/reuses a
   `node_uid`, and records the binding `uid -> { hostname, macs[], ips[],
   cert_fingerprint, registered_at, last_seen }`.
4. Server returns `{ node_uid, ca_cert, client_cert, cert_days }`; the node
   installs `ca.crt` and `node.crt` beside its `node.key`.

## Server (`registration-server.js`)

Runs on the orchestrator (or a host trusted to hold the fleet CA key).

| Env | Default | Purpose |
|---|---|---|
| `REG_PORT` | `8772` | Listen port (server TLS). |
| `REG_TLS_DIR` | `/etc/openclaw/mcp-tls` | Server `orchestrator.crt`/`.key`. |
| `REG_CA_CERT` | `/etc/openclaw/ca/ca.crt` | Fleet CA cert (returned to nodes). |
| `REG_CA_KEY` | `/etc/openclaw/ca/ca.key` | Fleet CA key (signs client certs). |
| `REG_ENROLLMENT_SECRET_FILE` | — (**required**) | File holding the shared enrollment secret. |
| `REG_CERT_DAYS` | `1095` | Issued client-cert validity (3 years). |
| `REG_BINDINGS` | `$HOME/.openclaw/workspace/state/bindings.json` | Binding table (atomic writes). |

```bash
REG_ENROLLMENT_SECRET_FILE=/etc/openclaw/enrollment.secret \
  node transport/registration/registration-server.js
```

## Node client (`register-node.js`)

No external dependencies (uses `openssl` + Node built-ins). Run once per node:

```bash
node register-node.js \
  --url https://<orchestrator>:8772/register \
  --secret-file /etc/openclaw/enrollment.secret \
  --tls-dir /etc/openclaw/mcp-tls \
  [--hostname <name>] \
  ( --ca /path/to/ca.crt | --pin sha256:<hex> )
```

**First-contact server verification is mandatory** (the node has no CA yet):
pass `--ca` (a pre-seeded fleet CA) or `--pin` (the server cert's SHA-256
fingerprint, read out-of-band). The client refuses to proceed with neither —
it never trusts the registration server blindly.

## Security notes

- The registration server **holds the fleet CA private key** to sign client
  certs. Run it only on a trusted host; keep `REG_CA_KEY` at mode 600; consider
  a dedicated intermediate CA for node issuance rather than the root.
- The **enrollment secret** authenticates first contact only; rotate it and
  restrict the file (mode 600). The issued X.509 cert authenticates everything
  afterward (Wazuh's `client.keys` analogue).
- **SANs are set by the server** from the hostname (and observed IP), never
  copied from the node's CSR, so a node cannot assert an identity it was not
  granted.
- Re-enrollment of an existing `hostname` reuses its `node_uid` and re-issues
  the cert. Revocation and enrollment-secret rotation procedures are TBD
  (tracked in the design doc's open questions).

## Polling (steady state)

After enrollment the node talks to the orchestrator only over the **mutual-TLS
polling port**, outbound, on a schedule — no inbound listener on the monitored
host. Identity comes from the node's issued client certificate (mapped to
`node_uid` by the binding's cert fingerprint); routing IPs come from what the
node reports, not the TCP source address, so NAT does not confuse routing.

- **`poll-server.js`** (orchestrator, mutual TLS, default `:8773`) — maps the
  client cert to a `node_uid`, updates the binding's `ips`/`macs`/`last_seen`,
  removes directives the node acked, expires undelivered directives past their
  TTL (also on a timer, since an offline node does not poll), and returns
  directives already delivered but unacked plus up to `slots` new ones, oldest
  first. Env: `POLL_PORT`, `POLL_TLS_DIR`, `POLL_INTERVAL_HINT`,
  `QUEUE_DEFAULT_TTL_HOURS` (24), `QUEUE_EXPIRE_CHECK_MS` (60000).
- **`enqueue-directive.js`** (orchestrator) — queues a directive for an
  enrolled `hostname` or `node_uid`: `--id`, `--ttl-hours`, `--dedup-key`
  (merge into a pending undelivered directive with the same key), `--json`.
  `soc-alert-poll` dispatches through it.
- **`queue-status.js`** (orchestrator) — read-only view of each node's queue,
  last poll, and recent expiries.
- **`poll-client.js`** (node) — outbound mutual-TLS poll loop: reports current
  IP/MAC, runs each directive by spawning the local OpenClaw agent, **submits
  the agent's report itself** via `report-client`, and acks the directive only
  after a confirmed submit. `--once` for a single cycle; `--interval` for the loop.
  Runs at most `POLL_MAX_CONCURRENT` (default 1) investigations at once and
  reports its free `slots`, so a node returning from an outage works through
  its backlog one directive at a time. A directive that waited longer than
  `POLL_STALE_NOTICE_MS` (15 min) is run with a trusted note saying when it was
  queued and that short-lived evidence may be gone.

Delivery is **at-least-once** with idempotent directive ids: a directive stays
queued until the node acks it, and the node tracks dispatched ids so a
redelivery is not run twice. **Expiry:** a directive the node has not yet
received expires at its `expires_at` (set per directive; `soc-alert-poll` uses
72/48/24/12 h by severity), moves to the `expired` table, is ledgered, and is
exported to `state/expired.json` for `soc-alert-poll` to report. A directive
already delivered never expires at the orchestrator; the node's report
deadline covers it. **Merging:** with `--dedup-key`, a new directive for the
same node and key is appended to a pending undelivered one instead of queued
separately.

**Report transmission is the poll client's responsibility, not the agent's.**
The agent only writes its report to `<spool>/<task>.txt` (and an optional
one-word `<task>.status` of `complete`/`escalation`/`failed`); the poll client
reconciles each dispatched directive against that file and submits it, acking
only on success. This removes the failure class where an agent finishes but
cannot transmit (lost tool access, turn limit, crash): the report file is
enough, and an un-submitted directive is retried on the next poll. A directive
that produces no report within `POLL_REPORT_DEADLINE_MS` (default 30 min) is
escalated so a silent failure still surfaces rather than looping forever.

```bash
# orchestrator
node transport/registration/poll-server.js
node transport/registration/enqueue-directive.js --hostname oc-ubuntu-server --directive "Investigate ..."
# node
node transport/registration/poll-client.js --url https://<orchestrator>:8773/poll --tls-dir /etc/openclaw/mcp-tls
```

## Not yet implemented

- **Alert→`node_uid` routing** by the binding table (hostname → MAC → IP
  precedence) and **DHCP-index correlation** per the design doc.
- Certificate **revocation** and enrollment-secret **rotation** procedures.

# Registration (enrollment)

Enrollment for the node-fetch architecture (introduced in v0.2), modeled on Wazuh agent
enrollment: a node needs only the **orchestrator's address** and the operator's
**enrollment secret**. Everything else it needs comes from the orchestrator.
Design: [`docs/design/v0.2-node-fetch.md`](../../docs/design/v0.2-node-fetch.md).

## Flow

The secret authenticates both ends and is never sent.

1. The node generates `node.key` and a CSR locally (**the private key never
   leaves the node**) and a random `client_nonce`.
2. `POST /enroll/hello {hostname, client_nonce}`. The node has no fleet CA
   yet, so it accepts any certificate for this one request and keeps the one
   it saw. The server answers `{server_nonce, ca_cert, server_cert_sha256,
   proof}`, where

   ```
   proof = HMAC-SHA256(secret, "agentic-fleet-enroll-v1|server|" + hostname + "|"
           + client_nonce + "|" + server_nonce + "|" + sha256(CA DER) + "|"
           + sha256(server certificate DER))
   ```

   The node recomputes it with its secret, over the certificate *it saw*. A
   wrong secret, or anything in between with its own certificate, fails here
   and the node stops. It then checks that the certificate is issued by the
   CA it received and lists the address it connected to.
3. `POST /register` over TLS verified against that CA:
   `{hostname, server_nonce, macs, csr_pem, exec_key, proof}`, where `exec_key`
   is a remediation key generated on the node and

   ```
   proof = HMAC-SHA256(secret, "agentic-fleet-enroll-v1|client|" + hostname + "|"
           + client_nonce + "|" + server_nonce + "|" + sha256(csr_pem) + "|"
           + sha256(exec_key))
   ```

4. The server checks the proof and the single-use, five-minute `server_nonce`,
   signs the CSR with the fleet CA (SANs set by the server, not taken from the
   CSR), allocates or reuses a `node_uid`, records the binding and a ledger
   entry, and drops `exec_key` for the root-owned importer. It returns
   `{node_uid, ca_cert, client_cert, cert_days, report_ingest_token,
   model_defaults}`.
5. The node installs `ca.crt`, `node.crt` and `report-ingest.token` beside
   `node.key`, its remediation key, and the model defaults for its installer.

## Server (`registration-server.js`)

Runs on the orchestrator (or a host trusted to hold the fleet CA key).

| Env | Default | Purpose |
|---|---|---|
| `REG_PORT` | `8772` | Listen port (server TLS). |
| `REG_TLS_DIR` | `/etc/agentic-fleet/mcp-tls` | Server `orchestrator.crt`/`.key` (read at start). |
| `REG_CA_CERT` | `/etc/agentic-fleet/ca/ca.crt` | Fleet CA cert (sent to nodes). |
| `REG_CA_KEY` | `/etc/agentic-fleet/ca/ca.key` | Fleet CA key (signs client certs). |
| `REG_ENROLLMENT_SECRET_FILE` | — (**required**) | The shared enrollment secret, at least 32 characters. |
| `REG_REPORT_TOKEN_FILE` | `$REG_TLS_DIR/report-ingest.token` | Report-ingest token sent to nodes. |
| `REG_EXEC_KEY_INCOMING` | `/var/lib/agentic-fleet/exec-keys-incoming` | Where nodes' remediation keys are dropped for `import-exec-keys.sh`. |
| `REG_NODE_MODEL_FILE` | `/etc/agentic-fleet/node-model.env` | The model nodes use by default, written by `install-orchestrator.sh` (`LLM_BACKEND`, `LLM_URL`, `LLM_MODEL`, `LLM_CA_CERT`) sent to nodes. |
| `REG_CERT_DAYS` | `1095` | Issued client-cert validity (3 years). |

`import-exec-keys.sh` runs as root from `agentic-fleet-exec-keys.path`: it
checks each dropped key (file named `<host name>.key`, 64 hex characters, a
plain file) and moves it to `/etc/agentic-fleet/exec-keys/`, where
`mint-approval.js` reads it. The registration service cannot write there.

## Node client (`register-node.js`)

Linux and macOS (Windows: `transport/windows/register-node.ps1`, the same
protocol). No dependencies beyond `openssl` and Node built-ins. The node
installers run it during the install; there is no need to run it yourself:

```bash
node register-node.js --url https://<orchestrator>:8772 \
  --secret-file <file> --tls-dir /etc/agentic-fleet/mcp-tls \
  --exec-key-file /etc/agentic-fleet/exec/approval.key \
  --defaults-file /etc/agentic-fleet/model-defaults.json [--hostname <name>]
```

## Security notes

- The registration server **holds the fleet CA private key** to sign client
  certs. Run it only on a trusted host; keep `REG_CA_KEY` at mode 600.
- The **enrollment secret** is never sent, but the hello reply is an HMAC of
  it over values an observer can see, so it must be long and random (the
  orchestrator installer writes 64 hex characters; the server refuses fewer
  than 32). Anyone with the secret can enroll a host name: treat it like a
  password, rotate it if it leaks, and watch the ledger (`enroll`,
  `re-enroll`, `enroll-refused`).
- **SANs are set by the server** from the hostname (and observed IP), never
  copied from the node's CSR, so a node cannot assert an identity it was not
  granted.
- Re-enrollment of an existing `hostname` reuses its `node_uid`, re-issues the
  certificate and replaces its remediation key. Certificate revocation is not
  implemented yet (tracked in the design record's open questions).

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
  The case dispatcher uses the same queue functions.
- **`queue-status.js`** (orchestrator) — read-only view of each node's queue,
  last poll, and recent expiries.
- **`poll-client.js`** (node) — outbound mutual-TLS poll loop: reports current
  IP/MAC, runs each directive through the bounded read-only investigation
  loop (`transport/node/`), **submits the report itself** via `report-client`, and acks the directive only
  after a confirmed submit. `--once` for a single cycle; `--interval` for the loop.
  Runs at most `POLL_MAX_CONCURRENT` (default 1) investigations at once and
  reports its free `slots`, so a node returning from an outage works through
  its backlog one directive at a time. A directive that waited longer than
  `POLL_STALE_NOTICE_MS` (15 min) is run with a trusted note saying when it was
  queued and that short-lived evidence may be gone.

Delivery is **at-least-once** with idempotent directive ids: a directive stays
queued until the node acks it, and the node tracks dispatched ids so a
redelivery is not run twice. **Expiry:** a directive the node has not yet
received expires at its `expires_at` (set per directive; the case dispatcher
sets it by case severity), moves to the `expired` table and is ledgered;
`queue-status.js` lists recent expiries. A directive
already delivered never expires at the orchestrator; the node's report
deadline covers it. **Merging:** with `--dedup-key`, a new directive for the
same node and key is appended to a pending undelivered one instead of queued
separately.

**Report transmission is the poll client's responsibility, not the investigation loop's.**
The loop only writes its report to `<spool>/<task>.txt` (and an optional
one-word `<task>.status` of `complete`/`escalation`/`failed`); the poll client
reconciles each dispatched directive against that file and submits it, acking
only on success. This removes the failure class where an investigation finishes but
cannot transmit (lost tool access, turn limit, crash): the report file is
enough, and an un-submitted directive is retried on the next poll. A directive
that produces no report within `POLL_REPORT_DEADLINE_MS` (default 30 min) is
escalated so a silent failure still surfaces rather than looping forever.

The installers run both sides as services (`agentic-fleet-poll` on the
orchestrator, the poll client on each node), and analysts send directives from
the SIEM AI Assistant's AI Fleet tab. Run these by hand only for development, on a
test system without the installed services (the poll server would otherwise
find port 8773 in use):

```bash
# orchestrator
node transport/registration/poll-server.js
node transport/registration/enqueue-directive.js --hostname web01 --directive "Investigate ..."
# node
node transport/node/poll-client.js --url https://<orchestrator>:8773/poll --tls-dir /etc/agentic-fleet/mcp-tls
```

## Not yet implemented

- **Alert→`node_uid` routing** by the binding table (hostname → MAC → IP
  precedence) and **DHCP-index correlation** per the design doc.
- Certificate **revocation** and enrollment-secret **rotation** procedures.

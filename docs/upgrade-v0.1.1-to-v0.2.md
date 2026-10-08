# Manual upgrade: v0.1.1 → v0.2 (`v0.2-dev`)

How to layer the `v0.2-dev` features onto a running **v0.1.1** fleet. The v0.2
additions run **alongside** the v0.1 push path, so you can adopt them per node
and roll back cleanly. Nothing here modifies the frozen v0.1.1 release on `main`.

> Status: `v0.2-dev` is in progress. The dashboard-ship retry (Part 1) is
> production-ready. The node-fetch path (Part 2) works end to end — enroll →
> poll → run → submit — but `soc-alert-poll` does not enqueue yet, so dispatch
> is operator-driven (`enqueue-directive.js`) until that increment lands.

Get the files on your build host (the nodes receive them by `scp`):

```bash
git fetch origin && git checkout v0.2-dev
```

Paths below assume the v0.1.1 layout: TLS in `/etc/openclaw/mcp-tls`, report-sink
at `~/openclaw-report-sink`, node MCP at `~/openclaw-node-mcp`.

---

## Part 1 — Dashboard-ship retry (safe drop-in)

Replaces only the report-sink; behavior is unchanged when Elasticsearch is
healthy. On an outage, completed reports (with their ATT&CK/rule/severity
enrichment) are persisted and retried on the next ship.

**Orchestrator:**

```bash
scp transport/report-sink/server.js user@orch:~/openclaw-report-sink/server.js
```

Optionally set the backlog location in
`/etc/systemd/system/openclaw-report-sink.service` under `[Service]`
(default: a `dashboard-pending` dir beside the report spool):

```ini
Environment=DASHBOARD_PENDING_DIR=/var/lib/openclaw/dashboard-pending
```

```bash
sudo systemctl daemon-reload && sudo systemctl restart openclaw-report-sink
journalctl -u openclaw-report-sink -n 5
```

No node changes. During an outage you will see `dashboard backfill ok: <task_id>`
once Elasticsearch recovers.

---

## Part 2 — Node-fetch preview (registration + polling)

Runs alongside v0.1 push. **Prerequisite (orchestrator):** the fleet CA cert
*and key* (`/etc/openclaw/ca/ca.crt`, `ca.key`) — the registration server signs
client certs. Run it only on a host trusted to hold the CA key.

### Orchestrator

```bash
ssh user@orch 'mkdir -p ~/openclaw-registration/common'
scp transport/registration/{registration-server,poll-server,enqueue-directive}.js user@orch:~/openclaw-registration/
scp transport/common/launcher.js user@orch:~/openclaw-registration/common/
# registration-server and poll-server need express:
ssh user@orch 'cd ~/openclaw-registration && npm init -y >/dev/null && npm install express'
# enrollment secret (mode 600):
ssh user@orch 'umask 077; openssl rand -hex 32 | sudo tee /etc/openclaw/enrollment.secret >/dev/null'
```

Run the two services (systemd units recommended):

```bash
REG_ENROLLMENT_SECRET_FILE=/etc/openclaw/enrollment.secret \
REG_TLS_DIR=/etc/openclaw/mcp-tls REG_CA_CERT=/etc/openclaw/ca/ca.crt REG_CA_KEY=/etc/openclaw/ca/ca.key \
  node ~/openclaw-registration/registration-server.js      # :8772 server TLS

POLL_TLS_DIR=/etc/openclaw/mcp-tls \
  node ~/openclaw-registration/poll-server.js              # :8773 mutual TLS
```

Open the firewall to the node subnet for **8772** and **8773**. Both services
default the binding table and queue to `~/.openclaw/workspace/state/`.

### Node (per node)

```bash
ssh user@node 'mkdir -p ~/openclaw-node-mcp/common'
scp transport/registration/{register-node,poll-client}.js user@node:~/openclaw-node-mcp/
scp transport/common/launcher.js user@node:~/openclaw-node-mcp/common/
# report-client.js is already present from v0.1.1 and is reused.
```

Enroll once (verify the server by pre-seeded CA or pinned fingerprint):

```bash
node ~/openclaw-node-mcp/register-node.js \
  --url https://<orch>:8772/register \
  --secret-file /etc/openclaw/enrollment.secret \
  --tls-dir /etc/openclaw/mcp-tls \
  --ca /etc/openclaw/mcp-tls/ca.crt            # or: --pin sha256:<server-cert-fp>
```

This writes `node.key` (local), `node.crt` (issued, 3-yr), `ca.crt`, and prints
the `node_uid`. Then run the poll client under your service manager / Scheduled
Task:

```bash
OPENCLAW_BIN=$(command -v openclaw) \
  node ~/openclaw-node-mcp/poll-client.js \
    --url https://<orch>:8773/poll --tls-dir /etc/openclaw/mcp-tls --interval 300
```

The poll client runs each directive via the local agent, **submits the report
itself**, and acks only after a confirmed submit — so a report is never lost if
the agent cannot transmit.

Dispatch a test investigation (until `soc-alert-poll` enqueues):

```bash
node ~/openclaw-registration/enqueue-directive.js --hostname <node-hostname> \
  --directive "Investigate ..."
```

### Windows node: firewall-log read access

If this node is Windows and you want historical network-flow reconstruction,
enable firewall logging **and grant the node account read** — logging alone is
not enough (default ACL grants only SYSTEM / the firewall service):

```powershell
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed True -LogMaxSize 32767
icacls C:\Windows\System32\LogFiles\Firewall\pfirewall.log /grant sysadmin:R
icacls C:\Windows\System32\LogFiles\Firewall /grant "sysadmin:(OI)(CI)R"
```

Only *add* the read grant (do not change the owner or strip the firewall
service's access). Re-check after the first `LogMaxSize` rollover.

---

## Coexistence & rollback

- **Drive each node by push OR poll, not both** during transition, or you will
  get duplicate investigations. The poll path is purely additive; the v0.1 push
  components (`node-mcp` investigate server) are untouched.
- Poll-run reports flow through the **same report-sink** (and the Part 1
  backfill), so dashboards and ATT&CK enrichment work unchanged.
- **Rollback** is stopping the new services (and restoring the v0.1.1
  `server.js` if you applied Part 1). Nothing in the v0.1 push path depends on
  the v0.2 additions.

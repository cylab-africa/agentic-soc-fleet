# In-place upgrade: v0.1.1 → v0.2 (`v0.2-dev`)

Step-by-step upgrade of a running **v0.1.1** fleet to the `v0.2-dev` feature
set. **The orchestrator and nodes need no git** — they receive prebuilt bundles
by `scp` and unpack them with `tar` (Ubuntu) or `Expand-Archive` (Windows).
Every step is additive or a file swap with a backup, and the v0.1 push path
keeps running throughout.

## What changes

| Component | Change | Where |
|---|---|---|
| report-sink | Retries dashboard ships that failed while the SIEM was offline | Orchestrator |
| `soc-alert-poll` skill | Poll query scoped to routable fleet identifiers (host.name / IP / MAC); `host.name → MAC → IP` routing | Orchestrator |
| Registration server (`:8772`, server TLS) | Node enrollment: issues fleet-CA-signed client certs, records bindings | Orchestrator (new) |
| Poll server (`:8773`, mutual TLS) | Directive queue delivered to polling nodes | Orchestrator (new) |
| Poll client | Outbound polling; owns report submission | Each node (new) |
| `sys-guard-triage` (Windows) | Distinguishes unreadable vs disabled firewall log | Windows nodes |

> **Dispatch is still v0.1 push in `v0.2-dev`.** `soc-alert-poll` routes and
> pushes to `:8771` as before; it does not enqueue yet. Keep each node's v0.1
> `openclaw-node-mcp` service running — it is still the live alert path. The
> poll path receives only directives you enqueue manually (Step 7), so running
> both on a node does not duplicate investigations.

Placeholders: `<ORCH_IP>`, `<ORCH_USER>` (orchestrator service account),
`<NODE_USER>` (Ubuntu node service account), `<FLEET_SUBNET_CIDR>`.

---

## Step 0 — Build the bundles (build host only)

On any machine with a clone of the repo (not the orchestrator or nodes):

```bash
git fetch origin
deploy/make-upgrade-bundles.sh origin/v0.2-dev dist
```

This writes `dist/v0.2-<sha>/` containing:

| Bundle | Target | Contents |
|---|---|---|
| `orchestrator.tgz` | Orchestrator | `report-sink/server.js`, `skills/soc-alert-poll/SKILL.md`, `openclaw-v02/{common,registration}/` (registration server, poll server, enqueue helper) |
| `ubuntu-node.tgz` | Ubuntu nodes | `openclaw-v02/{common,registration}/` (register-node, poll-client) |
| `windows-node.zip` | Windows nodes | same `openclaw-v02/` tree + `skills/sys-guard-triage/SKILL.md` |
| `SHA256SUMS` | — | checksums for all three |

Copy each bundle and `SHA256SUMS` to its target:

```bash
scp dist/v0.2-*/orchestrator.tgz dist/v0.2-*/SHA256SUMS <ORCH_USER>@<ORCH_IP>:~/
scp dist/v0.2-*/ubuntu-node.tgz  dist/v0.2-*/SHA256SUMS <NODE_USER>@<UBUNTU_NODE_IP>:~/
scp dist/v0.2-*/windows-node.zip dist/v0.2-*/SHA256SUMS sysadmin@<WINDOWS_NODE_IP>:/Users/sysadmin/
```

You will also transfer the enrollment secret (created in Step 4c) to each node
over a trusted channel.

---

## Step 1 — Verify and stage (orchestrator)

```bash
cd ~ && sha256sum -c --ignore-missing SHA256SUMS      # expect: orchestrator.tgz: OK
mkdir -p ~/v02-bundle && tar xzf orchestrator.tgz -C ~/v02-bundle
```

**Back up** the files being replaced:

```bash
B=~/v01-backup-$(date +%Y%m%d); mkdir -p "$B"
cp ~/openclaw-report-sink/server.js                          "$B/"
cp ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md      "$B/soc-alert-poll.SKILL.md"
cp ~/.openclaw/workspace/state/{alert-cursor,inflight}.json  "$B/" 2>/dev/null
```

---

## Step 2 — Report-sink retry/backfill (orchestrator)

```bash
cp ~/v02-bundle/report-sink/server.js ~/openclaw-report-sink/server.js
sudo mkdir -p /var/lib/openclaw/dashboard-pending
sudo chown <ORCH_USER>: /var/lib/openclaw/dashboard-pending
```

Add to `[Service]` in `/etc/systemd/system/openclaw-report-sink.service`:

```ini
Environment=DASHBOARD_PENDING_DIR=/var/lib/openclaw/dashboard-pending
```

```bash
sudo systemctl daemon-reload && sudo systemctl restart openclaw-report-sink
journalctl -u openclaw-report-sink -n 5    # expect "report-sink on :8770"
```

---

## Step 3 — Routable-only poll scoping (orchestrator)

```bash
cp ~/v02-bundle/skills/soc-alert-poll/SKILL.md ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md
```

No restart — the agent reads the skill each run. On the next hourly poll the run
log should show a line like:

```
fleet_hosts=["oc-ubuntu-server","oc-windows-11"] ips=[...] macs=[]
```

`macs` stays empty until nodes enroll (Steps 5–6); hosts and IPs come from the
v0.1 registry meanwhile. **Behavior change:** alerts for hosts that are not
registered nodes are no longer pulled (they previously surfaced as
`unroutable`).

---

## Step 4 — Registration and poll servers (orchestrator)

**4a. Install the code and dependency.** `npm` is already present from the
v0.1 install. The bundle ships a `package.json` with `"type": "module"` (the
scripts use ES-module `import`) and the `express` dependency — do **not** run
`npm init`, which would replace it with one lacking `"type": "module"`:

```bash
cp -r ~/v02-bundle/openclaw-v02 ~/openclaw-v02
cd ~/openclaw-v02 && npm install
grep '"type"' package.json        # expect: "type": "module"
```

**4b. Fleet CA on the orchestrator.** The registration server signs client
certificates, so it needs the CA **key**. If the CA lives on a separate
provisioning host, copy it over a trusted channel, then:

```bash
sudo mkdir -p /etc/openclaw/ca
sudo install -m 644 -o <ORCH_USER> ca.crt /etc/openclaw/ca/ca.crt
sudo install -m 600 -o <ORCH_USER> ca.key /etc/openclaw/ca/ca.key
```

**4c. Enrollment secret.**

```bash
openssl rand -hex 32 | sudo tee /etc/openclaw/enrollment.secret >/dev/null
sudo chown <ORCH_USER>: /etc/openclaw/enrollment.secret && sudo chmod 600 /etc/openclaw/enrollment.secret
```

**4d. Services.** Run both as the orchestrator user so they share
`~/.openclaw/workspace/state/bindings.json` with the `soc-alert-poll` skill.

```bash
NODE_BIN=$(command -v node)
sudo tee /etc/systemd/system/openclaw-registration.service >/dev/null <<EOF
[Unit]
Description=OpenClaw v0.2 registration server
After=network.target
[Service]
User=<ORCH_USER>
Environment=HOME=/home/<ORCH_USER>
Environment=REG_ENROLLMENT_SECRET_FILE=/etc/openclaw/enrollment.secret
Environment=REG_TLS_DIR=/etc/openclaw/mcp-tls
Environment=REG_CA_CERT=/etc/openclaw/ca/ca.crt
Environment=REG_CA_KEY=/etc/openclaw/ca/ca.key
ExecStart=$NODE_BIN /home/<ORCH_USER>/openclaw-v02/registration/registration-server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/openclaw-poll.service >/dev/null <<EOF
[Unit]
Description=OpenClaw v0.2 poll server
After=network.target
[Service]
User=<ORCH_USER>
Environment=HOME=/home/<ORCH_USER>
Environment=POLL_TLS_DIR=/etc/openclaw/mcp-tls
ExecStart=$NODE_BIN /home/<ORCH_USER>/openclaw-v02/registration/poll-server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now openclaw-registration openclaw-poll
journalctl -u openclaw-registration -u openclaw-poll -n 10
# expect "registration server on :8772" and "poll server on :8773"
```

**4e. Firewall.**

```bash
sudo ufw allow from <FLEET_SUBNET_CIDR> to any port 8772:8773 proto tcp
```

**4f. Server fingerprint** (optional, for `--pin` instead of `--ca`):

```bash
openssl x509 -in /etc/openclaw/mcp-tls/orchestrator.crt -noout -fingerprint -sha256
```

---

## Step 5 — Ubuntu node

**5a. Verify and install.** The poll client imports `../common/` and calls
`../node-mcp/report-client.js`, so the tree must keep `registration/`,
`common/`, and `node-mcp/` as siblings. Reuse the node's already-configured
v0.1 report client:

```bash
cd ~ && sha256sum -c --ignore-missing SHA256SUMS      # expect: ubuntu-node.tgz: OK
tar xzf ubuntu-node.tgz -C ~                           # creates ~/openclaw-v02/{common,registration}
mkdir -p ~/openclaw-v02/node-mcp
cp ~/openclaw-node-mcp/report-client.js ~/openclaw-v02/node-mcp/
```

**5b. Separate v0.2 TLS dir** — do **not** enroll into `/etc/openclaw/mcp-tls`,
which the v0.1 node server and report client still use:

```bash
sudo install -d -m 700 -o <NODE_USER> /etc/openclaw/mcp-tls-v02
sudo install -m 600 -o <NODE_USER> /etc/openclaw/mcp-tls/report-ingest.token /etc/openclaw/mcp-tls-v02/
```

**5c. Enroll once.** With the enrollment secret copied to `~/enrollment.secret`:

```bash
node ~/openclaw-v02/registration/register-node.js \
  --url https://<ORCH_IP>:8772/register \
  --secret-file ~/enrollment.secret \
  --tls-dir /etc/openclaw/mcp-tls-v02 \
  --ca /etc/openclaw/mcp-tls/ca.crt
shred -u ~/enrollment.secret
```

Expect `registered as node-…; installed ca.crt + node.crt`.

**5d. Poll client service.**

```bash
NODE_BIN=$(command -v node); OC_BIN=$(command -v openclaw)
sudo tee /etc/systemd/system/openclaw-poll-client.service >/dev/null <<EOF
[Unit]
Description=OpenClaw v0.2 poll client
After=network-online.target
[Service]
User=<NODE_USER>
Environment=HOME=/home/<NODE_USER>
Environment=OPENCLAW_BIN=$OC_BIN
Environment=TASK_SPOOL_DIR=/var/lib/openclaw/spool
ExecStart=$NODE_BIN /home/<NODE_USER>/openclaw-v02/registration/poll-client.js --url https://<ORCH_IP>:8773/poll --tls-dir /etc/openclaw/mcp-tls-v02 --interval 300
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
sudo install -d -o <NODE_USER> /var/lib/openclaw/spool
sudo systemctl daemon-reload && sudo systemctl enable --now openclaw-poll-client
journalctl -u openclaw-poll-client -n 5    # expect "poll ok as node-…"
```

---

## Step 6 — Windows node (elevated PowerShell)

**6a. Verify and unpack.**

```powershell
cd $env:USERPROFILE
(Get-FileHash .\windows-node.zip -Algorithm SHA256).Hash.ToLower()
Select-String windows-node.zip .\SHA256SUMS            # hashes must match
Expand-Archive .\windows-node.zip -DestinationPath .\v02-bundle -Force
```

**6b. Firewall-log read access** (skip if already done):

```powershell
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed True -LogMaxSize 32767
icacls C:\Windows\System32\LogFiles\Firewall\pfirewall.log /grant sysadmin:R
icacls C:\Windows\System32\LogFiles\Firewall /grant "sysadmin:(OI)(CI)R"
```

**6c. Updated triage skill** (back up first; takes effect on the next
investigation — no Gateway restart needed):

```powershell
$sk = "$env:USERPROFILE\.openclaw\workspace\skills\sys-guard-triage\SKILL.md"
Copy-Item $sk "$sk.v01.bak"
Copy-Item .\v02-bundle\skills\sys-guard-triage\SKILL.md $sk -Force
```

**6d. Install the code** (sibling layout, as in 5a):

```powershell
$V = "$env:USERPROFILE\openclaw-v02"
Copy-Item .\v02-bundle\openclaw-v02 $V -Recurse -Force
New-Item -ItemType Directory -Force "$V\node-mcp" | Out-Null
Copy-Item "$env:USERPROFILE\openclaw-node-mcp\report-client.js" "$V\node-mcp\"
```

**6e. Separate v0.2 TLS dir:**

```powershell
$T = 'C:\ProgramData\openclaw\mcp-tls-v02'
New-Item -ItemType Directory -Force $T | Out-Null
icacls $T /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "sysadmin:(OI)(CI)F"
Copy-Item C:\ProgramData\openclaw\mcp-tls\report-ingest.token $T\
```

**6f. OpenSSL.** `register-node.js` shells out to `openssl`, which Windows does
not ship. Check first:

```powershell
openssl version
```

If that fails and Git for Windows is not installed either, install OpenSSL —
confirm the package id with `winget search openssl` before installing — and open
a new PowerShell so it is on `PATH`.

**6g. Enroll once**, with the enrollment secret copied to
`C:\ProgramData\openclaw\enrollment.secret`:

```powershell
node "$V\registration\register-node.js" `
  --url https://<ORCH_IP>:8772/register `
  --secret-file C:\ProgramData\openclaw\enrollment.secret `
  --tls-dir $T `
  --ca C:\ProgramData\openclaw\mcp-tls\ca.crt
Remove-Item C:\ProgramData\openclaw\enrollment.secret
```

**6h. Poll client as a Scheduled Task.**

```powershell
$node = (Get-Command node).Source
$oc   = (Get-Command openclaw.cmd).Source
@"
`$env:OPENCLAW_BIN   = '$oc'
`$env:TASK_SPOOL_DIR = 'C:\ProgramData\openclaw\spool'
& '$node' '$V\registration\poll-client.js' --url https://<ORCH_IP>:8773/poll --tls-dir '$T' --interval 300
"@ | Set-Content -Encoding UTF8 "$V\start-poll-client.ps1"

$a = New-ScheduledTaskAction -Execute 'powershell.exe' `
       -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$V\start-poll-client.ps1`""
$t = New-ScheduledTaskTrigger -AtStartup
$s = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
Register-ScheduledTask -TaskName openclaw-poll-client -Action $a -Trigger $t -Settings $s `
  -User "$env:COMPUTERNAME\sysadmin" -Password (Read-Host 'sysadmin password') -RunLevel Highest
Start-ScheduledTask -TaskName openclaw-poll-client
```

---

## Step 7 — Verify end to end

```bash
# orchestrator: bindings recorded for each enrolled node
jq 'map_values({hostname, macs, ips, last_seen})' ~/.openclaw/workspace/state/bindings.json

# enqueue a test directive
node ~/openclaw-v02/registration/enqueue-directive.js \
  --hostname oc-windows-11 --directive "Connectivity test: report host uptime and listening ports."

journalctl -u openclaw-poll -f      # expect "poll <uid> ... -> 1 pending", then an ack
```

Within one poll interval: the node log shows `dispatched directive`, then
`submitted report for …`; the orchestrator's report spool gets the report; the
dashboard shows it. On the next `soc-alert-poll` run, `macs=[…]` is populated
from the bindings.

---

## Rollback

```bash
# orchestrator
sudo systemctl disable --now openclaw-registration openclaw-poll
cp ~/v01-backup-*/server.js ~/openclaw-report-sink/server.js
cp ~/v01-backup-*/soc-alert-poll.SKILL.md ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md
sudo systemctl restart openclaw-report-sink
# Ubuntu node
sudo systemctl disable --now openclaw-poll-client
```

```powershell
# Windows node
Unregister-ScheduledTask -TaskName openclaw-poll-client -Confirm:$false
$sk = "$env:USERPROFILE\.openclaw\workspace\skills\sys-guard-triage\SKILL.md"
Copy-Item "$sk.v01.bak" $sk -Force
```

The v0.1 TLS material, node servers, and push path were never modified, so
nothing else needs restoring. The `mcp-tls-v02` dirs, `~/openclaw-v02`, and
`~/v02-bundle` can be removed at leisure.
